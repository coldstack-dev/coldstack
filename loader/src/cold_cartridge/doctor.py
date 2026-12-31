"""`cold-cartridge doctor`: audit a folder of .cold cartridges offline for damage, trust, base drift and collisions."""

import argparse
import json
import os
import re
import shlex
import sys
from pathlib import Path

from . import bundle, cli, conformance, gguf, registry, scan, upgrade_base

SCHEMA = "coldcartridge-doctor/v1"
STATUSES = ("healthy", "base_drift", "untrusted", "invalid")
DETAIL_LIMIT = 5
DETAIL_CHARS = 300
PRIVACY_CLAUSES = {"COLD-015", "COLD-016", "COLD-017"}
PRIVATE = re.compile("|".join(f"(?:{p})" for p, _ in bundle.PRIVATE + conformance.SECRETS), re.I)
ADVICE = {
    "invalid": "Do not load it. Get a fresh signed copy from its creator.",
    "untrusted": "Pass its creator's public key with --trust if you trust them; otherwise do not load it.",
}
COLLISIONS = {
    "duplicate_id": "These bundles share one id, so requests for one client can reach another client's cartridge.",
    "shared_voice_adapter": "These voice cartridges hold the same weights, so two ids speak in one client's voice.",
}


def _check_path(path, label):
    """Refuse '..', links in any component, and paths that do not exist."""
    if ".." in path.parts:
        raise bundle.BundleError(f"{label} {path} must not contain '..'")
    bundle.refuse_links(path, label)
    if not os.path.lexists(path):
        raise bundle.BundleError(f"{label} {path} does not exist")


def _shown(path):
    """The path as typed when relative, else only its last part, so reports never hold a host path."""
    return path.name if path.is_absolute() else path.as_posix()


def _is_cold(name):
    return name.lower().endswith(".cold")


def _is_snapshot(dirs, files):
    return (upgrade_base.RECORD in files and set(files) <= {upgrade_base.RECORD, upgrade_base.KEPT_BASE}
            and len(dirs) == 1 and _is_cold(dirs[0]))


def discover(targets):
    """Return ({absolute path: shown name}, skipped entries, folders without a cartridge), following no links."""
    found, skipped, empty = {}, [], []

    def fail(exc):
        raise exc

    def add(path, shown):
        key = os.path.abspath(path)
        if key not in found:
            taken, name, n = set(found.values()), shown, 1
            while name in taken:
                n += 1
                name = f"{shown}#{n}"
            found[key] = name

    for target in sorted(map(Path, targets)):
        _check_path(target, "path")
        if _is_cold(target.name):
            add(target, _shown(target))
            continue
        if not target.is_dir():
            raise bundle.BundleError(f"path {target} is not a folder or a .cold cartridge")
        cartridges = 0
        for folder, dirs, files in os.walk(target, onerror=fail):
            folder = Path(folder)
            prefix = Path("" if target.is_absolute() else target) / folder.relative_to(target)
            if folder != target and _is_snapshot(dirs, files):
                skipped.append({"path": prefix.as_posix(), "reason": "upgrade-base rollback snapshot"})
                dirs.clear()
                continue
            dirs[:] = sorted(d for d in dirs if _is_cold(d) or not d.startswith("."))
            for name in sorted((*dirs, *files)):
                path, shown = folder / name, (prefix / name).as_posix()
                archive = name.lower().endswith(".cold.tar.gz")
                if path.is_symlink() and (name in dirs or archive or _is_cold(name)):
                    raise bundle.BundleError(f"path {path} must be a real file or directory, not a link")
                if _is_cold(name):
                    cartridges += 1
                    add(path, shown)
                elif archive:
                    skipped.append({"path": shown, "reason": "transport archive, not an installed cartridge"})
            dirs[:] = [d for d in dirs if not _is_cold(d)]
        if not cartridges:
            empty.append(_shown(target))
    return found, sorted(skipped, key=lambda s: s["path"]), empty


def read_base(path):
    """Hash and index the base from one open file."""
    _check_path(path, "--base")
    with bundle._open_binary(path, follow=False) as f:
        try:
            index = gguf.read_index(f, adapter=False)
        except ValueError as exc:
            raise bundle.BundleError(f"--base {path}: {exc}") from None
        return scan.sha256_stream(f), index


def load_trust(paths):
    """Return (merged trust, the shown name of the first file that lists each (creator, public_key_bytes))."""
    if not paths:
        return bundle.load_trust(bundle.default_trust_path()), {}
    trust, sources = {}, {}
    for path in paths:
        _check_path(path, "--trust")
        shown = _shown(path)
        for creator, publics in bundle.load_trust(path, follow=False).items():
            trust.setdefault(creator, []).extend(publics)
            for pub in publics:
                sources.setdefault((creator, pub.public_bytes_raw()), shown)
    return trust, sources


def _redact(text):
    text = re.sub(r"[^\s'\"()]+", lambda m: "[redacted]" if PRIVATE.search(m[0]) else m[0], text)
    return text if len(text) <= DETAIL_CHARS else text[:DETAIL_CHARS] + "..."


def _details(clause, path, shown):
    details = clause["details"]
    if clause["id"] in PRIVACY_CLAUSES:
        details = [re.sub(r" \(.*\)$", "", d, flags=re.S) for d in details]
    out = [_redact(d.replace(path, shown).replace(repr(path)[1:-1], shown)) for d in details[:DETAIL_LIMIT]]
    if len(details) > DETAIL_LIMIT:
        out.append(f"and {len(details) - DETAIL_LIMIT} more")
    return out


def _read(get):
    try:
        return get()
    except (OSError, ValueError):
        return None


def _signature(b, manifest):
    if (_read(lambda: b.signer) or (None,))[0] is not None:
        return "trusted"
    if b.lstat(bundle.SIGNATURE) is None:
        return "unsigned"
    creator = manifest.get("creator")
    if bundle.matches(creator, bundle.SLUG) and not b.trust.get(creator):
        return "untrusted"
    return "bad"


SIGNATURE_FAILURES = {
    "unsigned": ("unsigned", f"{bundle.SIGNATURE} is missing"),
    "untrusted": ("untrusted", "no --trust key is listed for this creator"),
    "bad": ("bad_signature", "the manifest was changed, or signed with a key that is not in --trust"),
}


def _check_base(index, pinned, base):
    """Return the base failures, if any."""
    base_sha256, base_index = base
    failures = []
    if pinned != base_sha256:
        failures.append({"code": "base_drift", "details": [f"pins base {pinned}, but --base is {base_sha256}"]})
    try:
        bundle.check_against_base(index, base_index)
    except bundle.BundleError as exc:
        failures.append({"code": "base_incompatible", "details": [_redact(str(exc))]})
    return failures


def examine(path, shown, trust, *, base=None, certified_key_ids=None, require_safety_eval=False,
            regression_limits=None):
    """Audit one cartridge. Returns (report entry, signed adapter SHA-256 or None, signer public key bytes or None)."""
    b = conformance.Bundle(path, trust=trust, certified_key_ids=certified_key_ids or ())
    clauses = conformance.run(b)
    manifest = _read(lambda: b.manifest) or {}
    signer_pub = (_read(lambda: b.signer) or (None,))[0]
    signature = _signature(b, manifest)
    failures = []
    if signature in SIGNATURE_FAILURES:
        code, detail = SIGNATURE_FAILURES[signature]
        failures.append({"code": code, "details": [detail]})
    failed = [c for c in clauses if c["status"] == "FAIL"]
    failures += [{"code": c["id"], "details": _details(c, path, shown)} for c in failed]
    index = (_read(lambda: b.strict_index) or (None,))[0]
    pinned = _read(lambda: b.field("base", "sha256"))
    base_failures = (_check_base(index, pinned, base)
                     if base and index is not None and bundle.matches(pinned, bundle.HEX) else [])
    codes = {f["code"] for f in base_failures}
    if {c["id"] for c in failed} - ({"COLD-010", "COLD-011"} if signature == "untrusted" else set()):
        status = "invalid"
    elif codes == {"base_incompatible"}:
        status = "invalid"
    elif signature == "untrusted":
        status = "untrusted"
    else:
        status = "base_drift" if codes else "healthy"
    receipt = manifest.get("eval_receipt") if not failed else None
    if not failed:
        try:
            bundle.check_regression_policy(receipt, require_safety_eval, regression_limits)
        except bundle.BundleError as exc:
            status = "invalid"
            code = "safety_eval_missing" if str(exc).startswith("safety_eval_missing:") else "regression_limit"
            failures.append({"code": code, "details": [str(exc)]})

    def known(name, pattern):
        value = manifest.get(name)
        return value if bundle.matches(value, pattern) else None
    adapter = _read(lambda: b.field("files", "adapter.gguf", "sha256"))
    return ({"path": shown, "id": known("id", bundle.SLUG), "creator": known("creator", bundle.SLUG),
             "release": known("release", bundle.RELEASE), "kind": known("kind", "voice|expert"),
             "status": status, "signature": signature,
             "base_sha256": pinned if bundle.matches(pinned, bundle.HEX) else None,
             "failures": failures + base_failures, "recommendation": ADVICE.get(status),
             **bundle.regression_blocks(receipt)},
            adapter if bundle.matches(adapter, bundle.HEX) else None,
            signer_pub.public_bytes_raw() if signer_pub is not None else None)


def _drift_advice(entry, base_shown, trust_shown):
    if any(f["code"] == "base_incompatible" for f in entry["failures"]):
        return "This adapter does not fit --base. Check it against the base file it pins."
    command = ["cold-cartridge", "upgrade-base", entry["path"], "--base", base_shown]
    if trust_shown:
        command += ["--trust", trust_shown]
    return f"Run: {shlex.join([*command, '--dry-run'])} (then repeat with --key and your eval command)"


def _collisions(entries, adapters):
    groups = {}
    for entry, adapter in zip(entries, adapters):
        if entry["id"]:
            groups.setdefault(("duplicate_id", entry["id"]), []).append(entry)
        if entry["kind"] == "voice" and adapter:
            groups.setdefault(("shared_voice_adapter", adapter), []).append(entry)
    return [{"code": code, "value": value, "paths": [e["path"] for e in group], "detail": COLLISIONS[code]}
            for (code, value), group in sorted(groups.items())
            if len(group) > 1 and (code == "duplicate_id" or len({e["id"] for e in group}) > 1)]


def audit(targets, *, base=None, trust_paths=(), certified_key_ids=(), strict=False, require_safety_eval=False,
          regression_limits=None):
    """Audit every cartridge under targets and return the report. Raises on a refused or unreadable input path."""
    found, skipped, empty = discover(targets)
    trust, sources = load_trust(trust_paths)
    certified = registry._effective_certified_key_ids(trust_paths or None, certified_key_ids)
    base_info = read_base(Path(base)) if base is not None else None
    results = [examine(path, shown, trust, base=base_info, certified_key_ids=certified,
                       require_safety_eval=require_safety_eval, regression_limits=regression_limits)
               for path, shown in sorted(found.items(), key=lambda item: item[1])]
    entries = [entry for entry, _, _ in results]
    for entry, _, signer_key in results:
        if entry["status"] == "base_drift":
            entry["recommendation"] = _drift_advice(entry, _shown(Path(base)), sources.get((entry["creator"], signer_key)))
    collisions = _collisions(entries, [adapter for _, adapter, _ in results])
    counts = {status: sum(e["status"] == status for e in entries) for status in STATUSES}
    passed = counts["healthy"] == len(entries) and not collisions and not (strict and empty)
    return {"schema_version": SCHEMA, "status": "PASS" if passed else "FAIL",
            "base_sha256": base_info[0] if base_info else None,
            "summary": {"total": len(entries), **counts, "collisions": len(collisions)},
            "cartridges": entries, "collisions": collisions, "skipped": skipped, "empty_folders": empty}


def format_text(report):
    def clean(value):
        return scan._sanitize_terminal(str(value).encode("utf-8", "backslashreplace").decode("utf-8"))
    counts = report["summary"]
    lines = [f"Fleet check: {report['status']} - {counts['total']} cartridges: "
             + ", ".join(f"{counts[s]} {s}" for s in STATUSES) + f"; {counts['collisions']} collisions",
             f"Base SHA-256: {report['base_sha256'] or 'not checked (pass --base)'}"]
    if report["cartridges"]:
        rows = [("STATUS", "CARTRIDGE", "KIND", "SIGNATURE")]
        rows += [(e["status"], clean(e["path"]), e["kind"] or "-", e["signature"]) for e in report["cartridges"]]
        widths = [max(map(len, column)) for column in zip(*rows)]
        table = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
        lines += ["", table[0]]
        for line, entry in zip(table[1:], report["cartridges"]):
            lines.append(line)
            if deltas := bundle.regression_text(entry):
                lines.append(f"    {deltas}")
            lines += [f"    {f['code']}: {clean('; '.join(f['details']))}" for f in entry["failures"]]
            if entry["recommendation"]:
                lines.append(f"    -> {clean(entry['recommendation'])}")
    if report["collisions"]:
        lines += ["", "Collisions:"]
        for c in report["collisions"]:
            lines += [f"  {c['code']} {c['value']}: {clean(', '.join(c['paths']))}", f"    {c['detail']}"]
    if report["skipped"]:
        lines += ["", "Not checked:"] + [f"  {clean(s['path'])} ({s['reason']})" for s in report["skipped"]]
    if report["empty_folders"]:
        lines += ["", *(f"No .cold cartridges in {clean(name)}" for name in report["empty_folders"])]
    return "\n".join(lines)


def _parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge doctor",
        description="Check every .cold cartridge in a folder, offline: signature, SHA-256s, COLD-001 to COLD-019, "
                    "base file drift, and id or voice collisions between clients.",
        epilog="Exit 0: all healthy. Exit 1: a cartridge is invalid, untrusted or drifted, or two collide. "
               "Exit 2: bad usage, a missing path, or a path that goes through a link or '..'.")
    p.add_argument("paths", nargs="+", type=Path, metavar="path",
                   help="folder to search (with subfolders) or .cold cartridge")
    p.add_argument("--base", type=Path, help="the base GGUF you serve; flags every cartridge that pins another file")
    p.add_argument("--trust", nargs="+", action="extend", type=Path, default=[], metavar="FILE",
                   help="files of '<creator> <hex public key>' lines (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    cli._eval_options(p, default_format="text")
    p.add_argument("--strict", action="store_true", help="also fail when a folder holds no cartridges")
    return p


def main(argv=None):
    """Exit 0 all healthy, 1 problems found, 2 bad usage or a refused path."""
    try:
        a = _parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code
    try:
        report = audit(a.paths, base=a.base, trust_paths=a.trust, certified_key_ids=a.certified_key_id,
                       strict=a.strict, require_safety_eval=a.require_safety_eval,
                       regression_limits=cli._regression_limits(a))
    except (OSError, ValueError) as exc:
        print(f"FAIL: {scan._sanitize_terminal(exc)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    print(json.dumps(report, indent=2) if a.format == "json" else format_text(report))
    return 0 if report["status"] == "PASS" else 1
