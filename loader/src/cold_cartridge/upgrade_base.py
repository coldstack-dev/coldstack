"""`cold-cartridge upgrade-base`: move a signed cartridge to a changed base file, behind an eval gate, with rollback."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import bundle, cli, conformance, registry, serve

ROLLBACK_SCHEMA = "coldcartridge-rollback/v1"
RECORD = "rollback.json"
KEPT_BASE = "base.gguf"
RENAME_SWAP = 2
AT_FDCWD = -100
NO_SWAP = {errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}


def _hash_base(path, label):
    bundle.refuse_links(path, label)
    return bundle.sha256_file(path, follow=False)


def _index_base(path, label):
    bundle.refuse_links(path, label)
    return bundle._index(path, adapter=False, follow=False)


def compare_bases(adapter_index, new, old=None):
    """Refuse a base the adapter does not fit; with the old file, also refuse missing or reshaped tensors."""
    try:
        new_index = _index_base(new, "--base")
        bundle.check_against_base(adapter_index, new_index)
    except bundle.BundleError as exc:
        raise bundle.BundleError(f"the new base is incompatible with this cartridge: {exc}") from None
    diff = {"architecture": new_index.fields["general.architecture"], "tensors": len(new_index.tensors)}
    if old is None:
        return diff
    old_index = _index_base(old, "--old-base")
    before, after = old_index.tensors, new_index.tensors
    missing = sorted(before.keys() - after.keys())
    reshaped = sorted(n for n in before.keys() & after.keys() if before[n].shape != after[n].shape)
    if missing or reshaped:
        raise bundle.BundleError("the new base is incompatible with the old one: "
                                 f"{len(missing)} missing tensors {missing[:3]}, "
                                 f"{len(reshaped)} reshaped tensors {reshaped[:3]}")
    fields = old_index.fields.keys() | new_index.fields.keys()
    return dict(diff, added_tensors=len(after.keys() - before.keys()),
                retyped_tensors=sum(before[n].type != after[n].type for n in before),
                changed_metadata=sorted(k for k in fields if old_index.fields.get(k) != new_index.fields.get(k)))


def _stage(target):
    return Path(tempfile.mkdtemp(prefix=f".{target.name}.", suffix=".partial", dir=target.parent))


def _check_snapshot_path(snapshot):
    if ".." in snapshot.parts:
        raise bundle.BundleError(f"rollback snapshot {snapshot} must not contain '..'")
    bundle.refuse_links(snapshot, "rollback snapshot")


def _check_owner_only(path):
    """Refuse links, special files and anything another user can open, from path down."""
    try:
        st = os.lstat(path)
        folder = stat.S_ISDIR(st.st_mode)
        if not folder and not stat.S_ISREG(st.st_mode):
            raise bundle.BundleError(f"rollback snapshot: {path} must be a real file or directory, not a link")
        if os.name != "nt" and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
            raise bundle.BundleError(f"rollback snapshot: {path} must be owned by you with mode "
                                     f"{'0700' if folder else '0600'}")
        for name in sorted(os.listdir(path)) if folder else ():
            _check_owner_only(path / name)
    except OSError as exc:
        raise bundle.BundleError(f"rollback snapshot: {path}: {exc.strerror}") from None


def _read_snapshot(snapshot, trust, into, certified_key_ids=None):
    """Return (record, verified bundle copy, kept base path or None) from an owner-only snapshot directory."""
    _check_snapshot_path(snapshot)
    _check_owner_only(snapshot)
    if not snapshot.is_dir():
        raise bundle.BundleError(f"rollback snapshot {snapshot} must be a directory")
    try:
        fd = bundle._open_regular(snapshot / RECORD)
    except OSError as exc:
        raise bundle.BundleError(f"{RECORD} must be a regular file ({exc.strerror})") from None
    record = bundle.parse(bundle._read_regular_fd_bounded(fd, bundle.META_LIMIT, RECORD), label=RECORD)
    bundle.keys(record, "schema id revision base_sha256 architecture created_at")
    if (record["schema"] != ROLLBACK_SCHEMA or not bundle.matches(record["id"], bundle.SLUG)
            or not bundle.matches(record["revision"], bundle.HEX)):
        raise bundle.BundleError(f"invalid {RECORD}")
    saved = bundle.verify(snapshot / f"{record['id']}.cold", trust, into=into, certified_key_ids=certified_key_ids)
    base = saved.manifest["base"]
    if ((saved.manifest["id"], saved.revision, base["sha256"], base["architecture"])
            != (record["id"], record["revision"], record["base_sha256"], record["architecture"])):
        raise bundle.BundleError(f"{RECORD} does not match the bundle saved next to it")
    kept = snapshot / KEPT_BASE
    if not os.path.lexists(kept):
        return record, saved, None
    if bundle.sha256_file(kept, follow=False) != record["base_sha256"]:
        raise bundle.BundleError(f"{KEPT_BASE} in the rollback snapshot is not the pinned old base")
    return record, saved, kept


def take_snapshot(dest, path, revision, trust, *, old_base=None, certified_key_ids=None):
    """Save the verified bundle (and old base, if given) in a 0700 directory, then read it back."""
    _check_snapshot_path(dest)
    if path.resolve() in (dest.resolve(), *dest.resolve().parents):
        raise bundle.BundleError("the rollback snapshot cannot be inside the bundle")
    if not os.path.lexists(dest):
        stage = _stage(dest)
        try:
            saved = bundle.verify(path, trust, into=stage / path.name, certified_key_ids=certified_key_ids)
            record = {"schema": ROLLBACK_SCHEMA, "id": saved.manifest["id"], "revision": saved.revision,
                      "base_sha256": saved.manifest["base"]["sha256"],
                      "architecture": saved.manifest["base"]["architecture"],
                      "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            fd = os.open(stage / RECORD, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(record, f, indent=2)
            bundle._publish(stage, dest)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
    with tempfile.TemporaryDirectory(prefix="cold-rollback-") as tmp:
        record, _, kept = _read_snapshot(dest, trust, Path(tmp) / "bundle", certified_key_ids)
    if record["revision"] != revision:
        raise bundle.BundleError(f"{dest} already holds another revision; pick another --snapshot-dir")
    if old_base is not None and kept is None:
        partial = dest / f"{KEPT_BASE}.partial"
        partial.unlink(missing_ok=True)
        try:
            bundle.refuse_links(old_base, "--old-base")
            if bundle._copy_regular(old_base, partial, follow=False)[1] != record["base_sha256"]:
                raise bundle.BundleError("--old-base changed while it was being saved")
            os.rename(partial, dest / KEPT_BASE)
        finally:
            partial.unlink(missing_ok=True)


def _exchange(a, b):
    """Swap two directories in one step. False where the platform or file system cannot."""
    if sys.platform not in ("linux", "darwin"):
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    a, b, swap = os.fsencode(a), os.fsencode(b), ctypes.c_uint(RENAME_SWAP)
    try:
        if sys.platform == "linux":
            failed = libc.renameat2(AT_FDCWD, a, AT_FDCWD, b, swap)
        else:
            failed = libc.renamex_np(a, b, swap)
    except AttributeError:
        return False
    if not failed:
        return True
    code = ctypes.get_errno()
    if code in NO_SWAP:
        return False
    raise OSError(code, os.strerror(code), os.fsdecode(b))


def _install(candidate, target):
    """Put candidate at target whole, or leave target as it was."""
    with serve.defer_interrupts(reraise=True):
        if not os.path.lexists(target):
            os.rename(candidate, target)
            return
        if _exchange(candidate, target):
            return
        aside = Path(tempfile.mkdtemp(prefix=f".{target.name}.", suffix=".replaced", dir=target.parent))
        try:
            os.rename(target, aside / target.name)
            try:
                os.rename(candidate, target)
            except BaseException:
                os.rename(aside / target.name, target)
                raise
            shutil.rmtree(aside, ignore_errors=True)
        except BaseException:
            if not os.path.lexists(aside / target.name):
                aside.rmdir()
            raise


def _copy_modes(source, dest):
    for name in ("", *sorted(bundle.MEMBERS)):
        if os.path.lexists(source / name):
            os.chmod(dest / name, stat.S_IMODE(os.lstat(source / name).st_mode) & (0o644 if name else 0o755))


def _run_eval(command, env, report):
    code = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=2).returncode
    report["eval"] = {"command": list(command), "exit_code": code}
    if code:
        raise bundle.BundleError(f"the eval gate failed with exit code {code}")


def _fresh_receipt(path, public, base_sha256, old_receipt):
    """Return the eval's receipt, ready to embed, only if it names the new base and is not the old receipt."""
    if not os.path.lexists(path):
        return None
    receipt = bundle.parse(bundle._read_regular_bounded(path, bundle.META_LIMIT, "the eval receipt"),
                           label="the eval receipt")
    if type(receipt) is not dict:
        raise bundle.BundleError("the eval receipt must be a JSON object")
    if receipt.pop("base_sha256", None) != base_sha256:
        raise bundle.BundleError(f"the eval receipt must set base_sha256 to the new base's SHA-256 {base_sha256}")
    receipt["attestation"] = bundle.build_attestation(public)
    bundle.validate_eval_receipt(receipt)
    if old_receipt is not None and receipt == dict(old_receipt, attestation=receipt["attestation"]):
        raise bundle.BundleError("the eval receipt is a copy of the old receipt, which measured the old base")
    return receipt


def _check_conformance(path, trust, certified_key_ids):
    result = conformance.certify(path, trust=trust, certified_key_ids=certified_key_ids or ())
    failed = [f"{c['id']}: {'; '.join(c['details'])}" for c in result["clauses"] if c["status"] == "FAIL"]
    if failed:
        raise bundle.BundleError("conformance failed:\n  " + "\n  ".join(failed))
    return f"{result['passed']}/{result['total']}"


def upgrade(path, new_base, *, trust, key=None, eval_command=(), old_base=None, snapshot_dir=None, dry_run=False,
            certified_key_ids=None, require_safety_eval=False, regression_limits=None):
    """Return a report. The bundle changes only when its status is UPGRADED."""
    path, new_base = Path(path), Path(new_base)
    current = bundle.verify(path, trust, certified_key_ids=certified_key_ids)
    manifest, revision = current.manifest, current.revision
    old_sha, new_sha = manifest["base"]["sha256"], _hash_base(new_base, "--base")
    if new_sha == old_sha:
        raise bundle.BundleError(f"the base is unchanged: {new_base.name} still has the pinned SHA-256 {old_sha}")
    if old_base is not None and _hash_base(old_base, "--old-base") != old_sha:
        raise bundle.BundleError(f"--old-base is not the pinned old base (it needs SHA-256 {old_sha})")
    diff = compare_bases(bundle._index(path / "adapter.gguf"), new_base, old_base)
    report = {"status": "DRY_RUN", "bundle": str(path), "revision": revision,
              "base": {"file": new_base.name, "old_sha256": old_sha, "new_sha256": new_sha, **diff}}
    _check_conformance(path, trust, certified_key_ids)
    if dry_run:
        if require_safety_eval or regression_limits:
            raise bundle.BundleError("safety_eval_missing: --dry-run cannot run the required eval")
        return report
    if key is None or not eval_command:
        raise bundle.BundleError("an upgrade needs --key and an eval command after --; "
                                 "use --dry-run to only compare the bases")
    public = key.public_key()
    if public.public_bytes_raw() not in {p.public_bytes_raw() for p in trust.get(manifest["creator"], [])}:
        raise bundle.BundleError(f"--key is not a trusted key for creator {manifest['creator']!r}")
    snapshot = Path(snapshot_dir or path.parent.resolve() / f"{manifest['id']}.rollback-{revision[:12]}")
    take_snapshot(snapshot, path, revision, trust, old_base=old_base, certified_key_ids=certified_key_ids)
    report["snapshot"] = str(snapshot)
    stage = None
    try:
        stage = _stage(path)
        receipt_path = stage / "eval-receipt.json"
        env = dict(serve.child_env(), COLD_BASE=str(new_base.absolute()), COLD_BUNDLE=str(path.absolute()),
                   COLD_ADAPTER=str((path / "adapter.gguf").absolute()), COLD_BASE_SHA256=new_sha,
                   COLD_EVAL_RECEIPT=str(receipt_path))
        _run_eval(eval_command, env, report)
        receipt = _fresh_receipt(receipt_path, public, new_sha, manifest.get("eval_receipt"))
        bundle.check_regression_policy(receipt, require_safety_eval, regression_limits)
        if _hash_base(new_base, "--base") != new_sha:
            raise bundle.BundleError("the new base changed while the eval ran; run the upgrade again")
        candidate = stage / path.name
        if bundle.verify(path, trust, into=candidate, certified_key_ids=certified_key_ids).revision != revision:
            raise bundle.BundleError("the bundle changed while the eval ran; run the upgrade again")
        upgraded = dict(manifest, base=dict(manifest["base"], sha256=new_sha))
        stale = upgraded.pop("eval_receipt", None)
        if receipt is not None:
            upgraded["eval_receipt"] = receipt
        report["eval_receipt"] = ("written by the eval" if receipt else
                                  "removed, it measured the old base" if stale else None)
        bundle.validate(upgraded)
        report.update(bundle.regression_blocks(receipt))
        raw = bundle.encode(upgraded)
        (candidate / bundle.MANIFEST).write_bytes(raw)
        (candidate / bundle.SIGNATURE).write_bytes(key.sign(raw))
        _copy_modes(path, candidate)
        report["conformance"] = _check_conformance(candidate, trust, certified_key_ids)
        bundle.verify(candidate, trust, certified_key_ids=certified_key_ids)
        if bundle.read_bundle_binding(path)[0] != revision:
            raise bundle.BundleError("the bundle changed while the eval ran; run the upgrade again")
        _install(candidate, path)
    except (bundle.BundleError, OSError) as exc:
        return dict(report, status="FAILED", error=str(exc))
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    return dict(report, status="UPGRADED", revision=hashlib.sha256(raw).hexdigest(), old_revision=revision)


def rollback(path, snapshot, *, trust, certified_key_ids=None):
    """Put the bundle saved in a snapshot back, byte for byte."""
    path, snapshot = Path(path), Path(snapshot)
    _check_snapshot_path(snapshot)
    stage = _stage(path)
    try:
        record, saved, kept = _read_snapshot(snapshot, trust, stage / "saved.cold", certified_key_ids)
        if path.name != f"{record['id']}.cold":
            raise bundle.BundleError(f"the snapshot holds {record['id']}.cold, not {path.name}")
        report = {"status": "ROLLED_BACK", "bundle": str(path), "revision": record["revision"],
                  "base": {"sha256": record["base_sha256"], "saved_copy": str(kept) if kept else None}}
        if os.path.lexists(path):
            if path.is_symlink() or not path.is_dir():
                raise bundle.BundleError(f"{path} must be a real directory, not a link or file")
            for name in os.listdir(path):
                if name not in bundle.MEMBERS or not stat.S_ISREG(os.lstat(path / name).st_mode):
                    raise bundle.BundleError(f"refusing to replace {path}: {name} is not a cartridge file")
            try:
                if bundle.verify(path, trust, certified_key_ids=certified_key_ids).revision == record["revision"]:
                    return dict(report, status="UNCHANGED")
            except bundle.BundleError:
                pass
            _copy_modes(path, saved.path)
        _install(saved.path, path)
        return report
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge upgrade-base",
        description="Move a signed cartridge to a base GGUF whose bytes changed, only if your eval and the spec "
                    "checks pass. A rollback snapshot is saved first.",
        epilog="Arguments after -- are the eval command; exit code 0 means pass. It gets COLD_BASE, "
               "COLD_BASE_SHA256, COLD_ADAPTER and COLD_BUNDLE, and may write a coldcartridge-eval/v1 receipt with "
               "base_sha256 set to COLD_BASE_SHA256 to the path in COLD_EVAL_RECEIPT.")
    p.add_argument("bundle", type=Path, help="bundle directory path or installed cartridge ID")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--base", type=Path, help="the new base GGUF (it may have the old file's name)")
    mode.add_argument("--rollback", type=Path, metavar="SNAPSHOT", help="put back the bundle saved in this snapshot")
    p.add_argument("--old-base", type=Path, help="the old base GGUF: compare every tensor and save a copy for rollback")
    p.add_argument("--key", type=Path, help="creator private key from cold-keygen")
    p.add_argument("--trust", type=Path, default=None,
                   help="file of '<creator> <hex public key>' lines (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    p.add_argument("--snapshot-dir", type=Path,
                   help="where to save the rollback snapshot (default: <id>.rollback-<revision> next to the bundle)")
    p.add_argument("--dry-run", action="store_true", help="only compare the bases; change nothing")
    cli._eval_options(p)
    return p


def _rollback_command(a, path, snapshot):
    command = ["cold-cartridge", "upgrade-base", str(path), "--rollback", snapshot]
    if a.trust is not None:
        command += ["--trust", str(a.trust)]
    for key_id in a.certified_key_id:
        command += ["--certified-key-id", key_id]
    return shlex.join(command)


def run(a):
    limits = cli._regression_limits(a)
    if a.rollback is not None and limits:
        print("FAIL: --rollback cannot be used with regression limits", file=sys.stderr)
        return 2
    path = registry.resolve_bundle_ref(a.bundle)
    trust = bundle.load_trust(a.trust or bundle.default_trust_path())
    certified = registry._effective_certified_key_ids(a.trust, a.certified_key_id)
    if a.rollback is not None:
        if a.old_base or a.key or a.snapshot_dir or a.dry_run or a.extra or a.require_safety_eval:
            raise bundle.BundleError("--rollback only takes the bundle, --trust and --certified-key-id")
        report = rollback(path, a.rollback, trust=trust, certified_key_ids=certified)
        print(report["status"] if a.format == "text" else json.dumps(report, indent=2))
        return 0
    report = upgrade(path, a.base, trust=trust, key=bundle.load_private_key(a.key) if a.key else None,
                     eval_command=a.extra, old_base=a.old_base, snapshot_dir=a.snapshot_dir, dry_run=a.dry_run,
                     certified_key_ids=certified, require_safety_eval=a.require_safety_eval, regression_limits=limits)
    if "snapshot" in report:
        report["rollback_command"] = _rollback_command(a, path, report["snapshot"])
    if a.format == "text":
        print(f"{report['status']} {report['base']['new_sha256']} {bundle.regression_text(report)}".rstrip())
        if "rollback_command" in report:
            print(report["rollback_command"])
    else:
        print(json.dumps(report, indent=2))
    if report["status"] == "FAILED":
        print(f"FAIL: {report['error']}\nThe bundle was not changed and still pins the old base.", file=sys.stderr)
        return 1
    return 0
