"""Local XDG cartridge store and verified catalog pull/list for ColdStack Cartridges."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import bundle, scan

DEFAULT_CATALOG_URL = "https://raw.githubusercontent.com/ColdStack-dev/cold-cartridges/main/catalog.json"
CATALOG_MAX_BYTES = 8 << 20
ARCHIVE_MAX_BYTES = 4 << 30
HTTP_TIMEOUT = 120


class RegistryError(RuntimeError):
    pass


def data_root() -> Path:
    """Return canonical ColdStack XDG data directory (~/.local/share/coldstack)."""
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "coldstack"


def cartridges_dir(store_dir: Path | None = None) -> Path:
    return Path(store_dir) if store_dir is not None else (data_root() / "cartridges")


def models_dir() -> Path:
    return data_root() / "models"


def resolve_bundle_ref(ref: str | Path, *, store_dir: Path | None = None) -> Path:
    """Resolve either a filesystem path or an installed cartridge ID slug."""
    raw = str(ref)
    candidate = Path(raw)
    if candidate.exists():
        return candidate
    if bundle.matches(raw, bundle.SLUG):
        root = cartridges_dir(store_dir)
        nested = root / raw / f"{raw}.cold"
        if nested.is_dir():
            return nested
        direct = root / f"{raw}.cold"
        if direct.is_dir():
            return direct
        raise RegistryError(
            f"cartridge {raw!r} is not installed in {root}; "
            f"run `cold-cartridge pull {raw}` first"
        )
    return candidate


def _is_remote(source: str) -> bool:
    return source.startswith(("http://", "https://"))


def _read_source_bytes(source: str, *, limit: int) -> bytes:
    if _is_remote(source):
        parsed = urllib.parse.urlsplit(source)
        if parsed.scheme != "https":
            raise RegistryError(f"refusing non-HTTPS remote URL: {source!r}")
        req = urllib.request.Request(source, headers={"User-Agent": "cold-loader/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                buf = bytearray()
                while chunk := resp.read(1 << 16):
                    buf.extend(chunk)
                    if len(buf) > limit:
                        raise RegistryError(f"remote response from {source!r} exceeded {limit} bytes")
                return bytes(buf)
        except (urllib.error.URLError, OSError) as exc:
            raise RegistryError(f"failed to fetch {source!r}: {exc}") from None
    path = Path(source)
    if not path.is_file():
        raise RegistryError(f"catalog file not found: {path}")
    data = path.read_bytes()
    if len(data) > limit:
        raise RegistryError(f"file {path} exceeded {limit} bytes")
    return data


def _download_verified(source: str, dest: Path, *, expected_sha256: str, expected_bytes: int | None) -> None:
    if expected_bytes is not None and expected_bytes > ARCHIVE_MAX_BYTES:
        raise RegistryError(f"archive size {expected_bytes} exceeds limit {ARCHIVE_MAX_BYTES}")
    max_bytes = expected_bytes if expected_bytes is not None else ARCHIVE_MAX_BYTES
    digest = hashlib.sha256()
    total = 0

    if _is_remote(source):
        parsed = urllib.parse.urlsplit(source)
        if parsed.scheme != "https":
            raise RegistryError(f"refusing non-HTTPS download URL: {source!r}")
        req = urllib.request.Request(source, headers={"User-Agent": "cold-loader/0.1"})
        try:
            stream = urllib.request.urlopen(req, timeout=HTTP_TIMEOUT)
        except (urllib.error.URLError, OSError) as exc:
            raise RegistryError(f"failed to download {source!r}: {exc}") from None
    else:
        src_path = Path(source)
        if not src_path.is_file():
            raise RegistryError(f"local archive not found: {src_path}")
        stream = src_path.open("rb")

    with stream, dest.open("wb") as out:
        while chunk := stream.read(1 << 20):
            total += len(chunk)
            if total > max_bytes:
                raise RegistryError(f"downloaded archive exceeded expected size ({max_bytes} bytes)")
            digest.update(chunk)
            out.write(chunk)

    if expected_bytes is not None and total != expected_bytes:
        raise RegistryError(f"archive byte count mismatch: expected {expected_bytes}, got {total}")
    actual_sha = digest.hexdigest()
    if actual_sha != expected_sha256:
        raise RegistryError(
            f"archive SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
        )


def _safe_extract_bundle_tar(archive: Path, workdir: Path, expected_id: str) -> Path:
    """Safely extract a .cold.tar.gz archive, rejecting path traversal, symlinks, and unexpected members."""
    expected_root = f"{expected_id}.cold"
    seen_files: set[str] = set()
    extract_root = workdir / expected_root
    extract_root.mkdir(mode=0o700)

    try:
        with tarfile.open(archive, "r:gz") as tf:
            members = tf.getmembers()
            if len(members) > 32:
                raise RegistryError(f"archive contains too many entries ({len(members)})")
            for member in members:
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise RegistryError(f"refusing unsafe tar entry type: {member.name!r}")
                raw_name = member.name.rstrip("/")
                if raw_name.startswith("./"):
                    raw_name = raw_name[2:]
                if not raw_name or raw_name.startswith("/") or "\\" in raw_name:
                    raise RegistryError(f"refusing unsafe tar path: {member.name!r}")
                parts = Path(raw_name).parts
                if any(p in ("", ".", "..") for p in parts):
                    raise RegistryError(f"refusing path traversal entry: {member.name!r}")
                if parts[0] != expected_root:
                    raise RegistryError(f"unexpected top-level tar entry {parts[0]!r}; expected {expected_root!r}")
                if member.isdir():
                    if len(parts) != 1:
                        raise RegistryError(f"unexpected nested directory in bundle tar: {member.name!r}")
                    continue
                if not member.isfile():
                    raise RegistryError(f"refusing non-regular tar entry: {member.name!r}")
                if len(parts) != 2 or parts[1] not in bundle.MEMBERS:
                    raise RegistryError(f"unexpected bundle member: {member.name!r}")
                fname = parts[1]
                if fname in seen_files:
                    raise RegistryError(f"duplicate tar entry for {fname!r}")
                seen_files.add(fname)
                limit = bundle.PAYLOAD_LIMITS.get(fname, bundle.META_LIMIT)
                if member.size < 0 or member.size > limit:
                    raise RegistryError(f"tar entry {fname!r} size {member.size} exceeds limit {limit}")
                src = tf.extractfile(member)
                if src is None:
                    raise RegistryError(f"could not read tar entry {fname!r}")
                dest_file = extract_root / fname
                written = 0
                with src, dest_file.open("wb") as dst:
                    while chunk := src.read(1 << 20):
                        written += len(chunk)
                        if written > limit:
                            raise RegistryError(f"tar entry {fname!r} exceeded size limit during extraction")
                        dst.write(chunk)
    except tarfile.TarError as exc:
        raise RegistryError(f"invalid .cold.tar.gz archive: {exc}") from None

    if seen_files != set(bundle.MEMBERS):
        missing = sorted(set(bundle.MEMBERS) - seen_files)
        raise RegistryError(f"bundle archive missing required member(s): {missing}")
    return extract_root


def load_catalog(catalog_source: str | Path = DEFAULT_CATALOG_URL) -> dict:
    raw = _read_source_bytes(str(catalog_source), limit=CATALOG_MAX_BYTES)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RegistryError(f"invalid catalog JSON: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("cartridges"), list):
        raise RegistryError("catalog JSON must contain a 'cartridges' list")
    return data


def pull_cartridge(
    cartridge_id: str,
    *,
    catalog_source: str | Path = DEFAULT_CATALOG_URL,
    trust_path: Path | None = None,
    store_dir: Path | None = None,
    force: bool = False,
) -> dict:
    """Download, SHA-256 verify, statically scan (STATUS: CLEAN), Ed25519 verify, and install a cartridge."""
    if not bundle.matches(cartridge_id, bundle.SLUG):
        raise RegistryError(f"invalid cartridge id {cartridge_id!r}")
    catalog = load_catalog(catalog_source)
    entry = next((c for c in catalog["cartridges"] if c.get("id") == cartridge_id), None)
    if entry is None:
        avail = sorted(str(c.get("id")) for c in catalog["cartridges"] if c.get("id"))
        raise RegistryError(f"cartridge {cartridge_id!r} not found in catalog; available: {', '.join(avail)}")

    bundle_sha = entry.get("bundle_sha256", "")
    bundle_bytes = entry.get("bundle_bytes")
    release_url = entry.get("release_url", "")
    if not bundle.matches(bundle_sha, bundle.HEX) or not isinstance(release_url, str) or not release_url:
        raise RegistryError(f"catalog entry for {cartridge_id!r} is missing valid release_url/bundle_sha256")

    # Resolve relative release_url against local catalog file directory when testing offline
    if not _is_remote(release_url) and not _is_remote(str(catalog_source)):
        rel_p = Path(release_url)
        if not rel_p.is_absolute():
            release_url = str((Path(catalog_source).resolve().parent / rel_p).resolve())

    dest_root = cartridges_dir(store_dir)
    dest_root.mkdir(parents=True, exist_ok=True)
    slot_dir = dest_root / cartridge_id
    final_dir = slot_dir / f"{cartridge_id}.cold"
    if final_dir.exists() and not force:
        trusted = bundle.load_trust(trust_path or bundle.default_trust_path())
        v = bundle.verify(final_dir, trusted)
        return {
            "id": cartridge_id,
            "status": "already_installed",
            "path": str(final_dir),
            "revision": v.revision,
            "adapter_sha256": v.manifest["files"]["adapter.gguf"]["sha256"],
            "base_sha256": v.manifest["base"]["sha256"],
        }

    trusted = bundle.load_trust(trust_path or bundle.default_trust_path())
    slot_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix=f".pull-{cartridge_id}-", dir=slot_dir))
    try:
        archive = workdir / f"{cartridge_id}.cold.tar.gz"
        _download_verified(release_url, archive, expected_sha256=bundle_sha, expected_bytes=bundle_bytes)
        extracted = _safe_extract_bundle_tar(archive, workdir, cartridge_id)

        # Gate 1: Static GGUF security scan MUST be CLEAN
        scan_report = scan.scan_gguf(extracted / "adapter.gguf", compute_sha256=False)
        if scan_report.get("status") != "CLEAN":
            raise RegistryError(
                f"refusing to install {cartridge_id!r}: static GGUF scan returned {scan_report.get('status')} "
                f"({len(scan_report.get('findings', []))} finding(s))"
            )

        # Gate 2: Ed25519 signature + manifest + adapter SHA-256 verification
        verified = bundle.verify(extracted, trusted)
        if verified.manifest["id"] != cartridge_id:
            raise RegistryError(
                f"bundle manifest id {verified.manifest['id']!r} does not match requested {cartridge_id!r}"
            )
        if "revision" in entry and verified.revision != entry["revision"]:
            raise RegistryError(
                f"bundle revision mismatch: catalog={entry['revision']}, verified={verified.revision}"
            )

        # Atomic replace into final_dir
        backup = None
        if final_dir.exists():
            backup = workdir / f"{cartridge_id}.old"
            os.rename(final_dir, backup)
        try:
            os.rename(extracted, final_dir)
        except BaseException:
            if backup is not None and backup.exists() and not final_dir.exists():
                os.rename(backup, final_dir)
            raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    return {
        "id": cartridge_id,
        "status": "installed",
        "path": str(final_dir),
        "revision": verified.revision,
        "adapter_sha256": verified.manifest["files"]["adapter.gguf"]["sha256"],
        "base_sha256": verified.manifest["base"]["sha256"],
        "scan_status": scan_report["status"],
        "has_prompt_profile": verified.prompt_profile is not None,
    }


def list_installed(*, store_dir: Path | None = None) -> list[dict]:
    root = cartridges_dir(store_dir)
    if not root.is_dir():
        return []
    items: list[dict] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        bundle_dir = child if child.suffix == ".cold" else (child / f"{child.name}.cold")
        manifest_path = bundle_dir / bundle.MANIFEST
        if not manifest_path.is_file():
            continue
        try:
            m = bundle.parse(manifest_path.read_bytes())
            items.append({
                "id": m["id"],
                "release": m["release"],
                "creator": m["creator"],
                "kind": m["kind"],
                "base_sha256": m["base"]["sha256"],
                "adapter_bytes": m["files"]["adapter.gguf"]["bytes"],
                "has_prompt_profile": "prompt_profile" in m,
                "path": str(bundle_dir),
            })
        except (bundle.BundleError, KeyError, OSError):
            continue
    return items


def list_remote(*, catalog_source: str | Path = DEFAULT_CATALOG_URL) -> list[dict]:
    catalog = load_catalog(catalog_source)
    out: list[dict] = []
    for c in catalog["cartridges"]:
        out.append({
            "id": c.get("id"),
            "family": c.get("family"),
            "tier": c.get("tier"),
            "base_model": c.get("base_model"),
            "adapter_bytes": c.get("adapter_bytes"),
            "summary": c.get("summary", ""),
        })
    return out
