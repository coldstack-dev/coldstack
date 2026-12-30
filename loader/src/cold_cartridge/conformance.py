"""`cold-cartridge certify`: grade a .cold v2 bundle against every numbered clause of COLD-FORMAT-SPEC.md."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
from functools import cached_property
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import bundle, gguf, receipt, scan

SPEC = "cold-v2"
TEXTS = ("LICENSE.txt", "NOTICE.txt")
TAR_ENTRY_LIMIT = 16
TAR_TOTAL_LIMIT = bundle.ADAPTER_LIMIT + 2 * bundle.TEXT_LIMIT + 2 * bundle.META_LIMIT
PATH_KINDS = {"Windows absolute path", "network share path", "local absolute path", "file URL"}
SECRETS = [
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", "email address"),
    (r"\bsk-[A-Za-z0-9_-]{20,}", "API key (sk-)"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{20,}", "GitHub token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"\bhf_[A-Za-z0-9]{30,}", "Hugging Face token"),
    (r"\bAIza[0-9A-Za-z_-]{35}", "Google API key"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key block"),
    (r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}", "bearer token"),
]
CLAUSES = []


def clause(cid, section, title):
    def register(fn):
        CLAUSES.append((cid, section, title, fn))
        return fn
    return register


class Bundle:
    """What the clauses inspect: a bundle directory, read without following links."""

    def __init__(self, root, *, trust=None, revoked=None, strict=False, certified_key_ids=(), tar_problems=None,
                 modes=None):
        self.root, self.trust, self.revoked, self.strict = Path(root), trust or {}, revoked, strict
        self.certified_key_ids, self.tar_problems, self._modes = certified_key_ids, tar_problems, modes

    def lstat(self, name):
        try:
            return os.lstat(self.root / name)
        except OSError:
            return None

    def regular(self, name):
        st = self.lstat(name)
        return st is not None and stat.S_ISREG(st.st_mode)

    def read(self, name, limit):
        if not self.regular(name):
            return None
        fd = bundle._open_regular(self.root / name)
        with os.fdopen(fd, "rb") as f:
            data = f.read(limit + 1)
        return data if len(data) <= limit else None

    @cached_property
    def names(self):
        try:
            return set(os.listdir(self.root))
        except OSError:
            return set()

    @cached_property
    def modes(self):
        if self._modes is not None:
            return self._modes
        return {name: st.st_mode for name in sorted(self.names) if (st := self.lstat(name))}

    @cached_property
    def raw(self):
        return self.read(bundle.MANIFEST, bundle.META_LIMIT)

    @cached_property
    def parsed(self):
        if self.raw is None:
            return None, f"{bundle.MANIFEST} is missing, not a regular file, or over {bundle.META_LIMIT} bytes"
        try:
            return bundle.parse(self.raw), None
        except bundle.BundleError as exc:
            return None, str(exc)

    @cached_property
    def manifest(self):
        m = self.parsed[0]
        return m if isinstance(m, dict) else None

    def field(self, *path):
        value = self.manifest
        for key in path:
            if not isinstance(value, dict) or key not in value:
                return None
            value = value[key]
        return value

    @cached_property
    def texts(self):
        return {name: self.read(name, bundle.TEXT_LIMIT) for name in TEXTS}

    @cached_property
    def adapter_path(self):
        return self.root / "adapter.gguf" if self.regular("adapter.gguf") else None

    def _index(self, adapter):
        if self.adapter_path is None:
            return None, "adapter.gguf is missing or not a regular file"
        fd = bundle._open_regular(self.adapter_path)
        with os.fdopen(fd, "rb") as f:
            try:
                return gguf.read_index(f, adapter=adapter), None
            except ValueError as exc:
                return None, str(exc)

    @cached_property
    def strict_index(self):
        return self._index(True)

    @cached_property
    def index(self):
        return self._index(False)

    @cached_property
    def signer(self):
        """(public key, None) for the trusted key that signed the manifest, else (None, reason)."""
        sig = self.read(bundle.SIGNATURE, bundle.META_LIMIT)
        if sig is None:
            return None, f"{bundle.SIGNATURE} is missing or not a regular file"
        if len(sig) != 64:
            return None, f"{bundle.SIGNATURE} is {len(sig)} bytes, expected 64"
        if self.raw is None:
            return None, f"{bundle.MANIFEST} is unreadable"
        creator = self.field("creator")
        keys = self.trust.get(creator, []) if isinstance(creator, str) else []
        if not keys:
            return None, f"no trusted key for creator {creator!r}"
        for public in keys:
            try:
                public.verify(sig, self.raw)
                return public, None
            except InvalidSignature:
                continue
        return None, "Ed25519 signature does not verify under any trusted key for this creator"

    def privacy_texts(self):
        if self.raw is not None:
            yield bundle.MANIFEST, self.raw.decode("utf-8", "replace")
        for name, data in self.texts.items():
            if data is not None:
                yield name, data.decode("utf-8", "replace")
        index = self.index[0]
        if index is not None:
            for label, text in gguf.strings(index):
                yield f"adapter.gguf {label}", text


def _privacy(b, kinds):
    patterns = [(p, why) for p, why in bundle.PRIVATE if why in kinds]
    return [f"{label}: {why} ({m.group(0)!r})" for label, text in b.privacy_texts()
            for p, why in patterns if (m := re.search(p, text, re.I))]


@clause("COLD-001", "1", "Container is a `<id>.cold` directory or a safe `<id>.cold.tar.gz` transport archive")
def _container(b):
    problems = list(b.tar_problems or [])
    st = b.lstat("")
    if st is None or not stat.S_ISDIR(st.st_mode):
        problems.append("bundle is not a real directory")
    if b.root.suffix != ".cold":
        problems.append(f"bundle directory {b.root.name!r} does not end in .cold")
    cid = b.field("id")
    if isinstance(cid, str) and b.root.name != f"{cid}.cold":
        problems.append(f"bundle directory {b.root.name!r} does not match manifest id {cid!r}")
    return problems


@clause("COLD-002", "1", "Exactly the five members: no missing, unexpected or stray files")
def _members(b):
    missing, extra = sorted(bundle.MEMBERS - b.names), sorted(b.names - bundle.MEMBERS)
    return ([f"missing member: {n}" for n in missing]) + [f"unexpected member: {n}" for n in extra]


@clause("COLD-003", "1", "Every member is a single-link regular file: no symlinks, directories, FIFOs or devices")
def _regular(b):
    problems = []
    for name in sorted(b.names):
        st = b.lstat(name)
        if st is None or not stat.S_ISREG(st.st_mode):
            problems.append(f"{name} is not a regular file")
        elif st.st_nlink != 1 and b._modes is None:
            problems.append(f"{name} is hard-linked ({st.st_nlink} links)")
    return problems


@clause("COLD-004", "1", "Clean permissions: nothing world-writable, executable, setuid, setgid or sticky")
def _permissions(b):
    problems = []
    for name, mode in sorted(b.modes.items()):
        if mode & stat.S_IWOTH:
            problems.append(f"{name} is world-writable ({stat.S_IMODE(mode):o})")
        if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
            problems.append(f"{name} has setuid/setgid/sticky bits ({stat.S_IMODE(mode):o})")
        if mode & 0o111 and not stat.S_ISDIR(mode):
            problems.append(f"{name} is executable ({stat.S_IMODE(mode):o})")
    st = b.lstat("")
    if st is not None and st.st_mode & stat.S_IWOTH:
        problems.append(f"bundle directory is world-writable ({stat.S_IMODE(st.st_mode):o})")
    return problems


@clause("COLD-005", "2", "manifest.v2.json is strict UTF-8 JSON under 1 MiB: no duplicate keys or non-finite numbers")
def _manifest_json(b):
    m, error = b.parsed
    if error:
        return [error]
    return [] if isinstance(m, dict) else ["manifest is not a JSON object"]


@clause("COLD-006", "2", "Manifest matches manifest.v2.schema.json exactly: every required field present, no unknown fields")
def _schema(b):
    if b.manifest is None:
        return ["manifest unavailable"]
    try:
        bundle.validate(b.manifest)
    except bundle.BundleError as exc:
        return [str(exc)]
    return []


@clause("COLD-007", "2", "release is a semantic version `x.y.z` without leading zeros")
def _semver(b):
    release = b.field("release")
    return [] if bundle.matches(release, bundle.RELEASE) else [f"release {release!r} is not semver x.y.z"]


@clause("COLD-008", "2", "License and attribution: allowed licenses, UTF-8 LICENSE/NOTICE text, rights_sha256 binds NOTICE")
def _license(b):
    problems = []
    lic = b.field("license")
    if not isinstance(lic, dict):
        return ["license block missing"]
    for key in ("adapter", "base"):
        if lic.get(key) not in bundle.LICENSES:
            problems.append(f"license.{key} {lic.get(key)!r} is not one of {', '.join(bundle.LICENSES)}")
    if type(lic.get("commercial_safe")) is not bool:
        problems.append("license.commercial_safe must be true or false")
    for name, data in b.texts.items():
        if data is None:
            problems.append(f"{name} is missing, not a regular file, or too large")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{name} is not UTF-8 text")
            continue
        if not text.strip():
            problems.append(f"{name} is empty")
    notice = b.texts["NOTICE.txt"]
    if notice is not None and lic.get("rights_sha256") != hashlib.sha256(notice).hexdigest():
        problems.append("license.rights_sha256 is not the SHA-256 of NOTICE.txt")
    return problems


@clause("COLD-009", "4", "Every payload file has its signed byte size and SHA-256")
def _digests(b):
    files = b.field("files")
    if not isinstance(files, dict):
        return ["manifest has no files block"]
    problems = []
    for name in bundle.PAYLOAD:
        entry = files.get(name)
        if not isinstance(entry, dict):
            problems.append(f"{name} has no manifest entry")
        elif not b.regular(name):
            problems.append(f"{name} is missing or not a regular file")
        else:
            size = b.lstat(name).st_size
            if size != entry.get("bytes") or bundle.sha256_file(b.root / name) != entry.get("sha256"):
                problems.append(f"{name} does not match its signed size and SHA-256")
    return problems


@clause("COLD-010", "4", "manifest.v2.sig is a valid 64-byte Ed25519 signature by a key trusted for `creator`, "
        "which also signed any embedded eval_receipt")
def _signature(b):
    public, error = b.signer
    if public is None:
        return [error]
    attestation = b.field("eval_receipt", "attestation")
    if attestation is not None:
        try:
            bundle._verify_receipt_attestation(attestation, public, certified_key_ids=b.certified_key_ids)
        except bundle.BundleError as exc:
            return [str(exc)]
    return []


@clause("COLD-011", "5.3", "Signing key is not revoked (`--revoked`; required with --strict)")
def _revocation(b):
    public = b.signer[0]
    if public is None:
        return ["no authenticated signer to check"]
    if b.revoked is None:
        return ["no revocation list given (--revoked) in --strict mode"] if b.strict else []
    key_id = receipt.compute_key_id(public)
    return [f"signing key_id {key_id} is revoked"] if key_id in b.revoked else []


@clause("COLD-012", "1", "adapter.gguf is a well-formed little-endian GGUF v3 LoRA within header bounds")
def _gguf(b):
    index, error = b.strict_index
    if error:
        return [error]
    try:
        bundle._adapter_fields(index)
    except bundle.BundleError as exc:
        return [str(exc)]
    return []


@clause("COLD-013", "3", "Static security scan of adapter.gguf is clean (--strict: no findings at all)")
def _scan(b):
    if b.adapter_path is None:
        return ["adapter.gguf is missing or not a regular file"]
    try:
        report = scan.scan_gguf(b.adapter_path, compute_sha256=False)
    except (OSError, ValueError) as exc:
        return [f"unreadable: {exc}"]
    bad = ("CRITICAL", "HIGH") + (("MEDIUM", "LOW") if b.strict else ())
    return [f"[{f['severity']}] {f['code']}: {f['detail']}" for f in report["findings"] if f["severity"] in bad]


@clause("COLD-014", "3", "LoRA rank metadata: complete 2-D lora_a/lora_b pairs with one positive shared rank per pair")
def _rank(b):
    index, error = b.index
    if error:
        return [error]
    pairs, problems = {}, []
    for tensor in index.tensors.values():
        target, _, side = tensor.name.rpartition(".")
        if side not in ("lora_a", "lora_b"):
            problems.append(f"{tensor.name} is not a lora_a/lora_b tensor")
        elif len(tensor.shape) != 2:
            problems.append(f"{tensor.name} is not 2-D")
        else:
            pairs.setdefault(target, {})[side] = tensor.shape
    for target, pair in sorted(pairs.items()):
        if pair.keys() != {"lora_a", "lora_b"}:
            problems.append(f"incomplete LoRA pair for {target}")
        elif pair["lora_a"][1] != pair["lora_b"][0]:
            problems.append(f"rank differs between lora_a and lora_b for {target}")
    if not pairs and not problems:
        problems.append("adapter has no LoRA tensors")
    return problems


@clause("COLD-015", "7", "No local absolute paths (home folders, Windows drive paths, file URLs, network shares) in any text or metadata")
def _paths(b):
    return _privacy(b, PATH_KINDS)


@clause("COLD-016", "7", "No embedded email addresses, API keys, tokens or private keys")
def _secrets(b):
    return [f"{label}: {why} ({m.group(0)[:12]}...)" for label, text in b.privacy_texts()
            for pattern, why in SECRETS if (m := re.search(pattern, text))]


@clause("COLD-017", "7", "No internal hostnames or private IP addresses in any text or metadata")
def _hosts(b):
    return _privacy(b, {"private IP address", "internal hostname"})


@clause("COLD-018", "3", "Reproducible pins: base, runtime and parent hashes are well-formed, distinct, non-placeholder")
def _pins(b):
    problems = []
    pins = {"base.sha256": b.field("base", "sha256"), "base.runtime_sha256": b.field("base", "runtime_sha256")}
    parent = b.field("parent_sha256")
    if parent is not None:
        pins["parent_sha256"] = parent
    for name, value in pins.items():
        if not bundle.matches(value, bundle.HEX):
            problems.append(f"{name} is not a lowercase 64-hex SHA-256")
        elif len(set(value)) == 1:
            problems.append(f"{name} is a placeholder hash ({value[:8]}...)")
    if pins["base.sha256"] is not None and pins["base.sha256"] == pins["base.runtime_sha256"]:
        problems.append("base.sha256 and base.runtime_sha256 are the same hash")
    files = b.field("files") or {}
    if parent is not None and parent in {e.get("sha256") for e in files.values() if isinstance(e, dict)}:
        problems.append("parent_sha256 names a file of this cartridge")
    return problems


@clause("COLD-019", "3", "Compatible tags: adapter architecture equals base.architecture; tensors are F32/F16")
def _compat(b):
    index, error = b.index
    if error:
        return [error]
    problems = []
    arch, pinned = index.fields.get("general.architecture"), b.field("base", "architecture")
    if arch != pinned:
        problems.append(f"adapter architecture {arch!r} differs from base.architecture {pinned!r}")
    types = sorted({t.type for t in index.tensors.values()} - {0, 1})
    if types:
        problems.append(f"adapter has non-F32/F16 tensor types {types}")
    return problems


def run(b):
    results = []
    for cid, section, title, check in CLAUSES:
        try:
            problems = check(b)
        except Exception as exc:
            problems = [f"check error: {type(exc).__name__}: {exc}"]
        results.append({"id": cid, "section": section, "title": title,
                        "status": "FAIL" if problems else "PASS", "details": problems})
    return results


def _safe_leaf(name):
    return re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name) is not None and name not in (".", "..")


def unpack(archive, dest):
    """Extract a .cold.tar.gz into dest; return (bundle dir, problems, tar header modes)."""
    problems, modes, seen, tops, total = [], {}, set(), set(), 0
    try:
        with tarfile.open(archive, "r|gz") as tf:
            for n, m in enumerate(tf):
                if n >= TAR_ENTRY_LIMIT:
                    problems.append(f"more than {TAR_ENTRY_LIMIT} archive entries")
                    break
                name = m.name
                parts = name.rstrip("/").split("/")
                if name in seen:
                    problems.append(f"duplicate entry {name!r}")
                    continue
                seen.add(name)
                if name.startswith("/") or "\\" in name or ".." in parts or "" in parts or "." in parts:
                    problems.append(f"unsafe entry path {name!r}")
                    continue
                tops.add(parts[0])
                if m.isdir():
                    if len(parts) != 1:
                        problems.append(f"nested directory {name!r}")
                    else:
                        modes["."] = m.mode | stat.S_IFDIR
                    continue
                if not m.isreg():
                    problems.append(f"entry {name!r} is a link, device or FIFO")
                    continue
                if len(parts) != 2 or not _safe_leaf(parts[1]):
                    problems.append(f"entry {name!r} is not a file directly inside the bundle directory")
                    continue
                limit = bundle.PAYLOAD_LIMITS.get(parts[1], bundle.META_LIMIT)
                total += m.size
                if m.size > limit or total > TAR_TOTAL_LIMIT:
                    problems.append(f"entry {name!r} exceeds its size limit")
                    break
                if parts[1] not in bundle.MEMBERS:
                    problems.append(f"unknown member {name!r}")
                out = dest / parts[0]
                out.mkdir(mode=0o700, exist_ok=True)
                src = tf.extractfile(m)
                with open(out / parts[1], "xb") as f:
                    while chunk := src.read(1 << 20):
                        f.write(chunk)
                modes[parts[1]] = m.mode | stat.S_IFREG
    except (tarfile.TarError, OSError, EOFError) as exc:
        problems.append(f"unreadable archive: {exc}")
    if len(tops) > 1:
        problems.append(f"archive has more than one top-level entry: {sorted(tops)}")
    top = sorted(tops)[0] if tops else archive.name[:-len(".tar.gz")]
    if not top.endswith(".cold"):
        problems.append(f"archive top-level directory {top!r} does not end in .cold")
    root = dest / top if _safe_leaf(top) else dest / "unnamed.cold"
    root.mkdir(mode=0o700, exist_ok=True)
    return root, problems, modes


def certify(path, *, trust=None, revoked=None, strict=False, certified_key_ids=()):
    path = Path(path)
    if path.name.endswith(".cold.tar.gz") and path.is_file() and not path.is_symlink():
        with tempfile.TemporaryDirectory(prefix="cold-certify-") as tmp:
            root, problems, modes = unpack(path, Path(tmp))
            b = Bundle(root, trust=trust, revoked=revoked, strict=strict, certified_key_ids=certified_key_ids,
                       tar_problems=problems, modes=modes)
            return report(path, run(b), strict)
    return report(path, run(Bundle(path, trust=trust, revoked=revoked, strict=strict,
                                   certified_key_ids=certified_key_ids)), strict)


def report(path, results, strict):
    passed = sum(r["status"] == "PASS" for r in results)
    return {"spec": SPEC, "bundle": str(path), "strict": strict,
            "status": "CONFORMANT" if passed == len(results) else "NON_CONFORMANT",
            "passed": passed, "total": len(results), "clauses": results}


def _clean(text):
    return scan._sanitize_terminal(text)


def format_text(rep):
    lines = [f".cold v2 certification: {rep['status']} ({rep['passed']}/{rep['total']} clauses) - {_clean(rep['bundle'])}"]
    for r in rep["clauses"]:
        lines.append(f"  {r['status']}  {r['id']}  {r['title']}")
        lines += [f"          - {_clean(d)}" for d in r["details"]]
    return "\n".join(lines)


def format_markdown(rep):
    def cell(text):
        return _clean(text).replace("|", "\\|").replace("`", "'")
    color = "brightgreen" if rep["status"] == "CONFORMANT" else "red"
    lines = [f"![.cold v2 {rep['status']}](https://img.shields.io/badge/.cold%20v2-{rep['status']}-{color})",
             "", f"**.cold v2 certification: {rep['status']}** ({rep['passed']}/{rep['total']} clauses"
             f"{', strict' if rep['strict'] else ''})", "",
             "| Clause | Spec § | Requirement | Result |", "| --- | --- | --- | --- |"]
    for r in rep["clauses"]:
        result = "✅ PASS" if r["status"] == "PASS" else "❌ FAIL: " + "; ".join(cell(d) for d in r["details"])
        lines.append(f"| {r['id']} | {r['section']} | {r['title'].replace('|', '/')} | {result} |")
    return "\n".join(lines)


def _parser():
    p = argparse.ArgumentParser(prog="cold-cartridge certify",
                                description="Grade a .cold v2 bundle against every clause of the .cold spec.")
    p.add_argument("bundle", type=Path, help="<id>.cold directory or <id>.cold.tar.gz")
    p.add_argument("--trust", type=Path, default=None,
                   help="file of '<creator> <hex public key>' lines (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    p.add_argument("--revoked", type=Path, help="JSON revocation list ({'revoked_key_ids': [...]}) of key IDs")
    p.add_argument("--strict", action="store_true",
                   help="also fail on MEDIUM/LOW scan findings and require --revoked")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    fmt.add_argument("--json", dest="format", action="store_const", const="json")
    fmt.add_argument("--markdown", dest="format", action="store_const", const="markdown")
    return p


def main(argv=None):
    """Exit 0 CONFORMANT, 1 NON_CONFORMANT, 2 bad usage."""
    try:
        a = _parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code
    if not os.path.lexists(a.bundle):
        print(f"FAIL: {a.bundle} does not exist", file=sys.stderr)
        return 2
    try:
        trust = bundle.load_trust(a.trust or bundle.default_trust_path())
        certified = a.certified_key_id or (bundle.DEFAULT_CERTIFIED_KEY_IDS if a.trust is None else ())
        revoked = None
        if a.revoked is not None:
            revoked = receipt._parse_revocation_payload(receipt._read_small_text(a.revoked))
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    rep = certify(a.bundle, trust=trust, revoked=revoked, strict=a.strict, certified_key_ids=certified)
    print({"json": lambda r: json.dumps(r, indent=2), "markdown": format_markdown,
           "text": format_text}[a.format](rep))
    return 0 if rep["status"] == "CONFORMANT" else 1
