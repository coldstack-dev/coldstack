"""The .cold v2 bundle: pack, sign and verify a five-file cartridge directory."""

import hashlib
import json
import math
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .gguf import read_index, strings, write_minimal_adapter

MANIFEST = "manifest.v2.json"
SIGNATURE = "manifest.v2.sig"
PAYLOAD = ("adapter.gguf", "LICENSE.txt", "NOTICE.txt")
MEMBERS = frozenset((MANIFEST, SIGNATURE, *PAYLOAD))
META_LIMIT = 1024 * 1024
TEXT_LIMIT = 1024 * 1024
ADAPTER_LIMIT = 4 << 30
PAYLOAD_LIMITS = {"adapter.gguf": ADAPTER_LIMIT, "LICENSE.txt": TEXT_LIMIT, "NOTICE.txt": TEXT_LIMIT}
HEX = r"[0-9a-f]{64}"
SLUG = r"[a-z0-9][a-z0-9-]{0,63}"
RELEASE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
LICENSES = ("Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause")
PRIVATE = [
    (r"\b[A-Za-z]:\\", "Windows absolute path"),
    (r"\\\\[\w.-]+\\", "network share path"),
    (r"(?<![\w.:/])/(?:home|Users|mnt|root|srv|var|tmp|opt|media|Volumes|private)/", "local absolute path"),
    (r"file://", "file URL"),
    (r"\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|internal|corp|home\.arpa|ts\.net)\b", "internal hostname"),
]


class BundleError(ValueError):
    pass


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def keys(value, expected):
    if type(value) is not dict or value.keys() != set(expected.split()):
        raise BundleError(f"expected exactly these fields: {expected}")


def parse(data):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise BundleError("duplicate JSON key")
        return result

    def invalid(value):
        raise BundleError(f"invalid JSON constant {value}")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except BundleError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BundleError(f"manifest is not valid JSON: {exc}") from None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def validate(m):
    keys(m, "type version id release creator kind parent_sha256 registers plugins license base files")
    if (m["type"] != "coldvoice-cartridge" or type(m["version"]) is not int or m["version"] != 2
            or not matches(m["id"], SLUG) or not matches(m["creator"], SLUG)
            or not matches(m["release"], RELEASE) or m["kind"] not in ("voice", "expert")):
        raise BundleError("invalid cartridge identity")
    if m["parent_sha256"] is not None and not matches(m["parent_sha256"], HEX):
        raise BundleError("invalid signed training parent")
    registers = m["registers"]
    if (not isinstance(registers, list) or not registers
            or not all(matches(v, r"[a-z][a-z0-9_-]{0,63}") for v in registers)
            or len(set(registers)) != len(registers)):
        raise BundleError("invalid registers")
    if not isinstance(m["plugins"], list):
        raise BundleError("invalid plugin list")
    ids = set()
    for plugin in m["plugins"]:
        keys(plugin, "id version sha256")
        if (not matches(plugin["id"], SLUG) or plugin["id"] in ids
                or not matches(plugin["version"], r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
                or not matches(plugin["sha256"], HEX)):
            raise BundleError("invalid plugin reference")
        ids.add(plugin["id"])
    lic = m["license"]
    keys(lic, "adapter base commercial_safe rights_sha256")
    if (lic["adapter"] not in LICENSES or lic["base"] not in LICENSES
            or type(lic["commercial_safe"]) is not bool or not matches(lic["rights_sha256"], HEX)):
        raise BundleError("invalid licensing metadata")
    base = m["base"]
    keys(base, "sha256 runtime_sha256 architecture")
    if (not matches(base["sha256"], HEX) or not matches(base["runtime_sha256"], HEX)
            or not matches(base["architecture"], r"[a-z0-9][a-z0-9_.-]{0,63}")):
        raise BundleError("invalid base/runtime pin")
    keys(m["files"], " ".join(PAYLOAD))
    for entry in m["files"].values():
        keys(entry, "bytes sha256")
        if type(entry["bytes"]) is not int or entry["bytes"] < 1 or not matches(entry["sha256"], HEX):
            raise BundleError("invalid member descriptor")
    if lic["rights_sha256"] != m["files"]["NOTICE.txt"]["sha256"]:
        raise BundleError("license.rights_sha256 must equal the SHA-256 of NOTICE.txt")


def load_trust(path):
    """One `<creator> <64-hex ed25519 public key>` per line; # starts a comment."""
    trust = {}
    for number, line in enumerate(Path(path).read_text("utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not matches(parts[0], SLUG) or not matches(parts[1], HEX):
            raise BundleError(f"{path}:{number}: expected '<creator> <64-hex public key>'")
        trust.setdefault(parts[0], []).append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(parts[1])))
    return trust


def generate_key(creator, private_path, public_path):
    if not matches(creator, SLUG):
        raise BundleError("creator must be a lowercase slug")
    key = Ed25519PrivateKey.generate()
    created = []
    try:
        for path, text, mode in (
                (private_path, key.private_bytes_raw().hex(), 0o600),
                (public_path, f"{creator} {key.public_key().public_bytes_raw().hex()}", 0o644)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            created.append(path)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
    except BaseException:
        for path in created:
            os.unlink(path)
        raise


def load_private_key(path):
    text = Path(path).read_text("utf-8").strip()
    if not matches(text, HEX):
        raise BundleError("private key file must hold 64 hex characters")
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))


def privacy_findings(label, text, deny=()):
    patterns = PRIVATE + [(p, "denied pattern") for p in deny]
    return [f"{label}: {why} ({re.search(p, text, re.I).group(0)!r})"
            for p, why in patterns if re.search(p, text, re.I)]


def _adapter_fields(index, architecture=None):
    fields = index.fields
    if fields.get("general.type") != "adapter" or fields.get("adapter.type") != "lora":
        raise BundleError("adapter.gguf is not a GGUF LoRA adapter")
    alpha = fields.get("adapter.lora.alpha")
    if type(alpha) not in (float, int) or not math.isfinite(alpha) or alpha <= 0:
        raise BundleError("invalid adapter alpha")
    arch = fields.get("general.architecture")
    if not matches(arch, r"[a-z0-9][a-z0-9_.-]{0,63}"):
        raise BundleError("adapter.gguf is missing a valid general.architecture")
    if architecture is not None and arch != architecture:
        raise BundleError("adapter architecture differs from the manifest")


def check_against_base(adapter_index, base_index):
    if base_index.fields.get("general.type", "model") != "model":
        raise BundleError("base file is not a GGUF model")
    if base_index.fields.get("general.architecture") != adapter_index.fields.get("general.architecture"):
        raise BundleError("adapter architecture differs from the base model")
    shapes = {name: t.shape for name, t in base_index.tensors.items()}
    pairs = {}
    for tensor in adapter_index.tensors.values():
        name, _, side = tensor.name.rpartition(".")
        if side not in ("lora_a", "lora_b") or name not in shapes:
            raise BundleError(f"adapter targets a tensor the base lacks: {tensor.name}")
        if name.endswith("token_embd.weight") or len(tensor.shape) != 2:
            raise BundleError("expected ordinary dense 2-D LoRA tensors")
        pair = pairs.setdefault(name, {})
        if side in pair:
            raise BundleError("duplicate LoRA side")
        pair[side] = tuple(map(int, tensor.shape))
    for name, pair in pairs.items():
        if pair.keys() != {"lora_a", "lora_b"}:
            raise BundleError(f"incomplete LoRA pair for {name}")
        (width, rank), (other_rank, height) = pair["lora_a"], pair["lora_b"]
        if rank != other_rank or shapes[name] != (width, height):
            raise BundleError(f"adapter shape differs from base for {name}")


def _header_findings(index, deny):
    return [finding for label, text in strings(index)
            for finding in privacy_findings(f"adapter {label}", text, deny)]


def _index(path, adapter=True):
    with open(path, "rb") as f:
        try:
            return read_index(f, adapter=adapter)
        except ValueError as exc:
            raise BundleError(f"{'adapter.gguf' if adapter else 'base model'}: {exc}") from None


def _check_payload_limits(files):
    for name in PAYLOAD:
        limit = PAYLOAD_LIMITS[name]
        if files[name]["bytes"] > limit:
            raise BundleError(f"{name} exceeds the maximum allowed size of {limit} bytes")


def _publish(stage, out):
    if os.name == "nt":
        os.rename(stage, out)
        return
    try:
        os.mkdir(out)
    except FileExistsError:
        raise BundleError(f"{out} already exists") from None
    try:
        os.rename(stage, out)
    except OSError:
        try:
            os.rmdir(out)
        except OSError:
            pass
        raise


def pack(out, *, card, adapter, license_text, notice_text, key, base_sha256, runtime_sha256,
         deny=(), strip_metadata=False):
    """card: id, creator, release, kind, registers, license{adapter, base, commercial_safe}[, parent_sha256, plugins]."""
    out = Path(out)
    if out.suffix != ".cold":
        raise BundleError("output must be a directory named <id>.cold")
    if out.exists():
        raise BundleError(f"{out} already exists")
    required, optional = set("id release creator kind registers license".split()), {"parent_sha256", "plugins"}
    if type(card) is not dict or not required <= card.keys() <= required | optional:
        raise BundleError(f"card needs {sorted(required)} and may add {sorted(optional)}")
    keys(card["license"], "adapter base commercial_safe")
    findings = []
    for label, text in (("card", json.dumps(card)), ("LICENSE.txt", license_text), ("NOTICE.txt", notice_text)):
        findings += privacy_findings(label, text, deny)
    if findings:
        raise BundleError("refusing to bundle private data:\n  " + "\n  ".join(findings))
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.", suffix=".partial", dir=out.parent))
    try:
        source = stage / "adapter.source"
        _copy_regular(adapter, source)
        index = _index(source)
        _adapter_fields(index)
        metadata = _header_findings(index, deny)
        if metadata and not strip_metadata:
            raise BundleError("refusing to bundle private data:\n  " + "\n  ".join(
                metadata + ["rerun with --strip-metadata to drop adapter metadata"]))
        if strip_metadata:
            write_minimal_adapter(source, stage / "adapter.gguf")
            source.unlink()
            left = _header_findings(_index(stage / "adapter.gguf"), deny)
            if left:
                raise BundleError("private data remains after stripping metadata:\n  " + "\n  ".join(left))
        else:
            source.rename(stage / "adapter.gguf")
        (stage / "LICENSE.txt").write_bytes(license_text.encode("utf-8"))
        (stage / "NOTICE.txt").write_bytes(notice_text.encode("utf-8"))
        files = {name: {"bytes": (stage / name).stat().st_size, "sha256": sha256_file(stage / name)}
                 for name in PAYLOAD}
        _check_payload_limits(files)
        manifest = {
            "type": "coldvoice-cartridge", "version": 2,
            "id": card["id"], "release": card["release"], "creator": card["creator"], "kind": card["kind"],
            "parent_sha256": card.get("parent_sha256"), "registers": card["registers"],
            "plugins": card.get("plugins", []),
            "license": dict(card["license"], rights_sha256=files["NOTICE.txt"]["sha256"]),
            "base": {"sha256": base_sha256, "runtime_sha256": runtime_sha256,
                     "architecture": index.fields["general.architecture"]},
            "files": files,
        }
        validate(manifest)
        raw = encode(manifest)
        if len(raw) > META_LIMIT:
            raise BundleError(f"{MANIFEST} exceeds the maximum allowed size of {META_LIMIT} bytes")
        (stage / MANIFEST).write_bytes(raw)
        (stage / SIGNATURE).write_bytes(key.sign(raw))
        _publish(stage, out)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return hashlib.sha256(raw).hexdigest(), manifest


@dataclass(frozen=True)
class Verified:
    source: Path
    path: Path
    revision: str
    manifest: dict
    base_checked: bool

    @property
    def adapter(self):
        return self.path / "adapter.gguf"


NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
NONBLOCK = getattr(os, "O_NONBLOCK", 0)
BINARY = getattr(os, "O_BINARY", 0)


def _open_regular(name, dir_fd=None, follow=False):
    fd = os.open(name, os.O_RDONLY | BINARY | NONBLOCK | (0 if follow else NOFOLLOW), dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BundleError(f"{Path(name).name} must be a regular file, not a link or directory")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _copy_fd(fd, dest, limit=None, over_message=None):
    h, size = hashlib.sha256(), 0
    try:
        out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | BINARY, 0o600)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as src, os.fdopen(out, "wb") as dst:
        while True:
            want = 1 << 20 if limit is None else min(1 << 20, limit - size + 1)
            chunk = src.read(want)
            if not chunk:
                break
            size += len(chunk)
            if limit is not None and size > limit:
                raise BundleError(over_message or f"{Path(dest).name} is too large")
            h.update(chunk)
            dst.write(chunk)
    return size, h.hexdigest()


def _copy_regular(path, dest):
    try:
        fd = _open_regular(path, follow=True)
    except OSError as exc:
        raise BundleError(f"cannot open {path} as a regular file: {exc.strerror}") from None
    return _copy_fd(fd, dest)


def _check_members(path, dfd):
    names = set(os.listdir(dfd) if dfd is not None else os.listdir(path))
    if names != MEMBERS:
        missing, extra = sorted(MEMBERS - names), sorted(names - MEMBERS)
        raise BundleError(f"missing or unexpected member (missing={missing}, unexpected={extra})")
    for name in sorted(MEMBERS):
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False) if dfd is not None else os.lstat(path / name)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
        if not stat.S_ISREG(st.st_mode):
            raise BundleError(f"{name} must be a regular file, not a link or directory")


def _copy_member(path, dfd, name, dest, limit, over_message=None):
    if dfd is not None:
        try:
            fd = _open_regular(name, dfd)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
    else:
        if not stat.S_ISREG(os.lstat(path / name).st_mode):
            raise BundleError(f"{name} must be a regular file, not a link or directory")
        try:
            fd = _open_regular(path / name)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
    return _copy_fd(fd, dest, limit=limit, over_message=over_message)


def stage_base(base, into, in_place=False):
    if in_place:
        return check_trusted_store(base)
    dest = Path(into) / "base.gguf"
    _copy_regular(base, dest)
    return dest


def check_trusted_store(path):
    if os.name == "nt":
        raise BundleError("--base-in-place needs POSIX ownership checks; copy the base instead")
    raw = os.fspath(path)
    if not raw or ".." in raw.split("/"):
        raise BundleError(f"{path} must not contain '..' traversal with --base-in-place")
    candidate = Path(raw) if os.path.isabs(raw) else Path(os.getcwd()) / raw
    trusted = (0, os.getuid())
    for parent in candidate.parents:
        st = os.lstat(parent)
        if (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid not in trusted
                or st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise BundleError(f"{parent} can be changed by other users; the base is not in a trusted store")
    st = os.lstat(candidate)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o222 or st.st_uid not in trusted:
        raise BundleError(f"{candidate} is not a trusted immutable base: it must be a regular, read-only, "
                          "single-link file owned by you or root")
    if os.path.realpath(candidate) != str(candidate):
        raise BundleError(f"{path} resolves through a link; the base is not in a trusted store")
    return candidate


def verify(path, trust, base=None, into=None):
    """Check members, signature, hashes and the adapter header; with base, also the base pin and shapes."""
    if into is None:
        with tempfile.TemporaryDirectory(prefix="cold-verify-") as tmp:
            verified = verify(path, trust, base, Path(tmp) / "bundle")
        return Verified(Path(path), Path(path), verified.revision, verified.manifest, verified.base_checked)
    path, into = Path(path), Path(into)
    if path.suffix != ".cold" or path.is_symlink() or not path.is_dir():
        raise BundleError("expected a .cold bundle directory")
    into.mkdir(mode=0o700)
    dfd = None
    if os.open in os.supports_dir_fd:
        try:
            dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | NOFOLLOW)
        except OSError as exc:
            raise BundleError(f"expected a .cold bundle directory ({exc.strerror})") from None
    try:
        _check_members(path, dfd)
        _copy_member(path, dfd, MANIFEST, into / MANIFEST, META_LIMIT)
        _copy_member(path, dfd, SIGNATURE, into / SIGNATURE, META_LIMIT)
        raw = (into / MANIFEST).read_bytes()
        manifest = parse(raw)
        validate(manifest)
        signature = (into / SIGNATURE).read_bytes()
        if len(signature) != 64:
            raise BundleError("manifest.v2.sig must be 64 bytes")
        candidates = trust.get(manifest["creator"], [])
        if not candidates:
            raise BundleError(f"no trusted key for creator {manifest['creator']!r}")
        for public in candidates:
            try:
                public.verify(signature, raw)
                break
            except InvalidSignature:
                continue
        else:
            raise BundleError("bad signature")
        _check_payload_limits(manifest["files"])
        for name in PAYLOAD:
            entry = manifest["files"][name]
            got = _copy_member(
                path, dfd, name, into / name, limit=entry["bytes"],
                over_message=f"{name} does not match its signed size and SHA-256",
            )
            if got != (entry["bytes"], entry["sha256"]):
                raise BundleError(f"{name} does not match its signed size and SHA-256")
    finally:
        if dfd is not None:
            os.close(dfd)
    adapter_index = _index(into / "adapter.gguf")
    _adapter_fields(adapter_index, manifest["base"]["architecture"])
    if base is not None:
        if sha256_file(base) != manifest["base"]["sha256"]:
            raise BundleError("base model mismatch: this cartridge was built for another base file")
        check_against_base(adapter_index, _index(base, adapter=False))
    return Verified(path, into, hashlib.sha256(raw).hexdigest(), manifest, base is not None)


def runtime_warning(verified, runtime):
    if runtime is None or not Path(runtime).is_file():
        return None
    if sha256_file(runtime) != verified.manifest["base"]["runtime_sha256"]:
        return (f"note: {verified.manifest['id']} was tested with a different llama.cpp build; "
                "continuing because builds differ per platform")
    return None
