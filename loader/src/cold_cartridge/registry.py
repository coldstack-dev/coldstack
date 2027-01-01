"""Local XDG cartridge store and verified catalog pull/list for ColdStack Cartridges."""

from __future__ import annotations

import gzip
import hashlib
import http.client
import ipaddress
import json
import os
import shutil
import socket
import ssl
import tarfile
import tempfile
import urllib.parse
import zlib
from pathlib import Path
from typing import NamedTuple

from . import __version__, bundle, scan, serve

DEFAULT_CATALOG_URL = "https://raw.githubusercontent.com/coldstack-dev/coldstack/main/loader/catalog.json"
CATALOG_MAX_BYTES = 8 << 20
ARCHIVE_MAX_BYTES = 4 << 30
MAX_EXTRACTED_BYTES = bundle.ADAPTER_LIMIT + (4 * bundle.META_LIMIT)
MAX_TAR_ENTRIES = len(bundle.MEMBERS) + 1  # root <id>.cold dir + 5 required files
MAX_DECOMPRESSED_BYTES = MAX_EXTRACTED_BYTES + (16 << 20)
MAX_TAR_HEADER_BYTES = 1 << 20
MAX_REDIRECTS = 5
REDIRECT_CODES = frozenset((301, 302, 303, 307, 308))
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


class _RemoteTarget(NamedTuple):
    host: str
    port: int
    path: str
    ips: tuple[str, ...]


def _resolve_and_validate_remote_url(url: str) -> _RemoteTarget:
    """Enforce HTTPS-only public destinations and return the validated IPs to pin the connection to."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RegistryError(f"refusing non-HTTPS or malformed remote URL: {url!r}")
    if parsed.username or parsed.password:
        raise RegistryError(f"refusing remote URL with embedded credentials: {url!r}")
    host = parsed.hostname.rstrip(".").lower()
    try:
        port = parsed.port or 443
    except ValueError:
        raise RegistryError(f"refusing remote URL with invalid port: {url!r}") from None
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    if host in ("localhost", "ip6-localhost", "ip6-loopback") or host.endswith((".local", ".internal", ".localhost")):
        raise RegistryError(f"refusing private or loopback host in URL: {url!r}")
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None
    if ip_literal is not None:
        if not ip_literal.is_global:
            raise RegistryError(f"refusing non-public IP destination: {url!r}")
        return _RemoteTarget(host, port, path, (str(ip_literal),))
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RegistryError(f"could not resolve host {host!r}: {exc}") from None
    ips: list[str] = []
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if not addr.is_global:
            raise RegistryError(f"refusing non-public resolved IP {addr} for host {host!r}")
        if str(addr) not in ips:
            ips.append(str(addr))
    if not ips:
        raise RegistryError(f"no DNS results for host {host!r}")
    return _RemoteTarget(host, port, path, tuple(ips))


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose TCP socket goes to a pre-validated IP while TLS verifies the URL hostname."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        try:
            self.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _request_pinned(target: _RemoteTarget) -> http.client.HTTPResponse:
    last_exc: Exception | None = None
    for ip in target.ips:
        conn = _PinnedHTTPSConnection(target.host, target.port, ip, HTTP_TIMEOUT)
        try:
            conn.request("GET", target.path, headers={"User-Agent": f"cold-loader/{__version__}"})
            return conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            last_exc = exc
    raise RegistryError(f"failed to fetch https://{target.host}{target.path}: {last_exc}")


def _open_https(url: str) -> http.client.HTTPResponse:
    for _ in range(MAX_REDIRECTS + 1):
        resp = _request_pinned(_resolve_and_validate_remote_url(url))
        if resp.status in REDIRECT_CODES:
            location = resp.getheader("Location")
            resp.close()
            if not location:
                raise RegistryError(f"redirect from {url!r} has no Location header")
            url = urllib.parse.urljoin(url, location)
            continue
        if resp.status != 200:
            resp.close()
            raise RegistryError(f"failed to fetch {url!r}: HTTP {resp.status}")
        return resp
    raise RegistryError(f"too many HTTP redirects (>{MAX_REDIRECTS})")


def _read_source_bytes(source: str, *, limit: int) -> bytes:
    if _is_remote(source):
        with _open_https(source) as resp:
            buf = bytearray()
            while chunk := resp.read(1 << 16):
                buf.extend(chunk)
                if len(buf) > limit:
                    raise RegistryError(f"remote response from {source!r} exceeded {limit} bytes")
            return bytes(buf)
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
        stream = _open_https(source)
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


class _BoundedDecompressedReader:
    """File-like reader that enforces a total cap and a re-armable per-phase budget on decompressed bytes."""

    def __init__(self, raw, total_limit: int):
        self._raw = raw
        self._total_left = total_limit
        self._budget_left = 0
        self._phase = "header"

    def arm(self, budget: int, phase: str) -> None:
        # tarfile reads ahead up to one record, so each phase gets that much slack.
        self._budget_left = budget + tarfile.RECORDSIZE
        self._phase = phase

    def read(self, size: int = -1) -> bytes:
        cap = min(self._budget_left, self._total_left) + 1
        data = self._raw.read(cap if size is None or size < 0 else min(size, cap))
        self._budget_left -= len(data)
        self._total_left -= len(data)
        if self._total_left < 0:
            raise RegistryError(f"archive decompressed size exceeds limit {MAX_DECOMPRESSED_BYTES}")
        if self._budget_left < 0:
            raise RegistryError(f"tar {self._phase} exceeded its byte budget")
        return data


def _safe_extract_bundle_tar(archive: Path, workdir: Path, expected_id: str) -> Path:
    """Stream-extract a .cold.tar.gz archive, bounding every decompressed byte, including tar headers."""
    expected_root = f"{expected_id}.cold"
    seen_files: set[str] = set()
    seen_root_dir = False
    entry_count = 0
    total_written = 0
    extract_root = workdir / expected_root
    extract_root.mkdir(mode=0o700)

    try:
        with archive.open("rb") as raw, gzip.GzipFile(fileobj=raw, mode="rb") as gz:
            reader = _BoundedDecompressedReader(gz, MAX_DECOMPRESSED_BYTES)
            reader.arm(MAX_TAR_HEADER_BYTES, "header")
            with tarfile.open(fileobj=reader, mode="r|") as tf:
                while (member := tf.next()) is not None:
                    entry_count += 1
                    if entry_count > MAX_TAR_ENTRIES:
                        raise RegistryError(f"archive contains too many entries (>{MAX_TAR_ENTRIES})")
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
                        if seen_root_dir:
                            raise RegistryError(f"duplicate root directory entry in bundle tar: {member.name!r}")
                        seen_root_dir = True
                        reader.arm(MAX_TAR_HEADER_BYTES, "header")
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
                    if total_written + member.size > MAX_EXTRACTED_BYTES:
                        raise RegistryError(f"archive extracted size exceeds limit {MAX_EXTRACTED_BYTES}")
                    reader.arm(-(-member.size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE, "payload")
                    src = tf.extractfile(member)
                    if src is None:
                        raise RegistryError(f"could not read tar entry {fname!r}")
                    dest_file = extract_root / fname
                    written = 0
                    with src, dest_file.open("wb") as dst:
                        while chunk := src.read(1 << 16):
                            written += len(chunk)
                            total_written += len(chunk)
                            if written > limit or total_written > MAX_EXTRACTED_BYTES:
                                raise RegistryError(f"tar entry {fname!r} exceeded size limit during extraction")
                            dst.write(chunk)
                    reader.arm(MAX_TAR_HEADER_BYTES, "header")
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error) as exc:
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


def _effective_certified_key_ids(trust_path: Path | None, certified_key_ids):
    if certified_key_ids:
        return list(certified_key_ids)
    if trust_path is None:
        return sorted(bundle.DEFAULT_CERTIFIED_KEY_IDS)
    return None


def pull_cartridge(
    cartridge_id: str,
    *,
    catalog_source: str | Path = DEFAULT_CATALOG_URL,
    trust_path: Path | None = None,
    certified_key_ids=None,
    store_dir: Path | None = None,
    force: bool = False,
) -> dict:
    """Download, SHA-256 verify, statically scan (STATUS: CLEAN), Ed25519 verify, and install a cartridge."""
    if not bundle.matches(cartridge_id, bundle.SLUG):
        raise RegistryError(f"invalid cartridge id {cartridge_id!r}")
    catalog_str = str(catalog_source)
    catalog_is_remote = _is_remote(catalog_str)
    catalog = load_catalog(catalog_str)
    entry = next((c for c in catalog["cartridges"] if c.get("id") == cartridge_id), None)
    if entry is None:
        avail = sorted(str(c.get("id")) for c in catalog["cartridges"] if c.get("id"))
        raise RegistryError(f"cartridge {cartridge_id!r} not found in catalog; available: {', '.join(avail)}")

    bundle_sha = entry.get("bundle_sha256", "")
    bundle_bytes = entry.get("bundle_bytes")
    release_url = entry.get("release_url", "")
    if not bundle.matches(bundle_sha, bundle.HEX) or not isinstance(release_url, str) or not release_url:
        raise RegistryError(f"catalog entry for {cartridge_id!r} is missing valid release_url/bundle_sha256")

    if catalog_is_remote:
        if not release_url.startswith("https://"):
            raise RegistryError(
                f"remote catalog must specify an https:// release_url for {cartridge_id!r}, got {release_url!r}"
            )
    elif not _is_remote(release_url):
        rel_p = Path(release_url)
        if not rel_p.is_absolute():
            release_url = str((Path(catalog_str).resolve().parent / rel_p).resolve())

    dest_root = cartridges_dir(store_dir)
    dest_root.mkdir(parents=True, exist_ok=True)
    slot_dir = dest_root / cartridge_id
    final_dir = slot_dir / f"{cartridge_id}.cold"
    trusted = bundle.load_trust(trust_path or bundle.default_trust_path())
    eff_cert_ids = _effective_certified_key_ids(trust_path, certified_key_ids)

    if final_dir.exists() and not force:
        v = bundle.verify(final_dir, trusted, certified_key_ids=eff_cert_ids)
        return {
            "id": cartridge_id,
            "status": "already_installed",
            "path": str(final_dir),
            "revision": v.revision,
            "adapter_sha256": v.manifest["files"]["adapter.gguf"]["sha256"],
            "base_sha256": v.manifest["base"]["sha256"],
        }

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
        verified = bundle.verify(extracted, trusted, certified_key_ids=eff_cert_ids)
        if verified.manifest["id"] != cartridge_id:
            raise RegistryError(
                f"bundle manifest id {verified.manifest['id']!r} does not match requested {cartridge_id!r}"
            )
        if "revision" in entry and verified.revision != entry["revision"]:
            raise RegistryError(
                f"bundle revision mismatch: catalog={entry['revision']}, verified={verified.revision}"
            )

        # Crash-safe install/replace: keep backup OUTSIDE workdir under deferred interrupts so
        # workdir cleanup can never delete the previous install if replacement fails.
        backup_dir = None
        with serve.defer_interrupts(reraise=True):
            if final_dir.exists():
                backup_dir = Path(tempfile.mkdtemp(prefix=f".bak-{cartridge_id}-", dir=slot_dir)) / f"{cartridge_id}.cold"
                os.rename(final_dir, backup_dir)
            try:
                os.rename(extracted, final_dir)
            except BaseException:
                if backup_dir is not None and backup_dir.exists() and not final_dir.exists():
                    os.rename(backup_dir, final_dir)
                raise
            if backup_dir is not None:
                shutil.rmtree(backup_dir.parent, ignore_errors=True)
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
