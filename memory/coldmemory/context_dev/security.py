"""Security, SSRF, secret-scrubbing, locked file IO, and atomic filesystem primitives (pure stdlib)."""

from __future__ import annotations

import contextlib
import errno
import ipaddress
import os
import re
import secrets
import socket
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

DEFAULT_API_HOST = "api.context.dev"
DEFAULT_OAUTH_HOST = "www.context.dev"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".ts.net", ".home.arpa", ".lan")
_SLUG_SAFE = re.compile(r"[^a-z0-9]+")


class SecurityError(ValueError):
    """Raised when a URL, endpoint, secret, or filesystem path violates safety policy."""


class DnsResolutionError(SecurityError):
    """Raised when pre-flight DNS resolution fails (transient network/DNS failure, not a blocked IP)."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects on API/OAuth calls so bearer tokens cannot leak cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refused HTTP {code} redirect from authenticated/API endpoint",
            headers,
            fp,
        )


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_global:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    return False


def validate_public_url(raw_url: str, *, label: str = "URL", resolve_dns: bool = True) -> str:
    """Client-side pre-flight validation for public http(s) URLs (rejects local/private IPs, userinfo, control chars).

    Note: validates the target URL locally before sending it to Context.dev; provider-side fetching and any
    target redirects happen on Context.dev's infrastructure.
    """
    if not isinstance(raw_url, str) or not raw_url:
        raise SecurityError(f"{label} must be a non-empty http(s) URL.")
    # Check control characters BEFORE stripping whitespace so leading/trailing \r, \n, \t, \x00 are rejected
    if _has_control_chars(raw_url):
        raise SecurityError(f"{label} must not contain control characters.")
    url = raw_url.strip(" ")
    if not url:
        raise SecurityError(f"{label} must be a non-empty http(s) URL.")
    if len(url) > 2048:
        raise SecurityError(f"{label} exceeds 2,048 characters.")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise SecurityError(f"{label} must use http:// or https://: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise SecurityError(f"{label} must not include embedded credentials.")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SecurityError(f"{label} must include a valid hostname.")
    try:
        _ = parts.port
    except ValueError as exc:
        raise SecurityError(f"{label} has an invalid port.") from exc

    if host in _LOOPBACK_HOSTS or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        raise SecurityError(f"{label} targets a local/internal host and is blocked: {host!r}")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise SecurityError(f"{label} targets a non-public IP address and is blocked: {host!r}")
    else:
        if "." not in host:
            raise SecurityError(f"{label} must use a fully qualified public hostname: {host!r}")
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
            except OSError as exc:
                raise DnsResolutionError(f"{label} DNS resolution failed for {host!r}: {exc}") from exc
            for info in infos:
                addr = info[4][0]
                try:
                    resolved_ip = ipaddress.ip_address(addr.split("%")[0])
                except ValueError:
                    continue
                if _is_forbidden_ip(resolved_ip):
                    raise SecurityError(f"{label} resolves to a non-public IP address ({resolved_ip}) and is blocked.")
    return url


def validate_endpoint_url(
    endpoint: str,
    *,
    allowed_hosts: tuple[str, ...] = (DEFAULT_API_HOST,),
    allow_loopback_http: bool = False,
) -> str:
    """Validate an API or OAuth endpoint URL (strictly HTTPS to official host, or loopback in tests)."""
    if not isinstance(endpoint, str) or not endpoint:
        raise SecurityError("Endpoint URL must be non-empty.")
    if _has_control_chars(endpoint):
        raise SecurityError("Endpoint URL must not contain control characters.")
    url = endpoint.strip(" ")
    if not url:
        raise SecurityError("Endpoint URL must be non-empty.")
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise SecurityError("Endpoint URL must not contain embedded userinfo.")
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise SecurityError("Endpoint URL missing hostname.")
    try:
        _ = parts.port
    except ValueError as exc:
        raise SecurityError("Endpoint URL has an invalid port.") from exc

    is_loopback = host in _LOOPBACK_HOSTS
    if allow_loopback_http and is_loopback and parts.scheme in ("http", "https"):
        return url
    if parts.scheme != "https":
        raise SecurityError(f"Refusing non-HTTPS endpoint: {url!r}")
    if host not in allowed_hosts:
        raise SecurityError(f"Refusing untrusted endpoint host {host!r}; expected one of {allowed_hosts}.")
    return url


def scrub_secret(text: str, *secrets_to_hide: str | None) -> str:
    """Remove any secret token occurrences from text before logging or raising errors."""
    out = text
    for sec in secrets_to_hide:
        if sec and isinstance(sec, str) and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


def safe_slug(raw: str, *, max_len: int = 64) -> str:
    """Produce a safe lowercase ASCII filename slug with no traversal or path separators."""
    cleaned = _SLUG_SAFE.sub("-", raw.lower()).strip("-")
    if not cleaned:
        cleaned = "item"
    return cleaned[:max_len].strip("-") or "item"


_MACOS_SYSTEM_ROOT_SYMLINKS = {
    "var": "private/var",
    "tmp": "private/tmp",
    "etc": "private/etc",
}


def _normalize_macos_system_prefix(path: Path) -> Path:
    """On macOS only, rewrite immutable OS root symlinks (/var, /tmp, /etc -> /private/*) without resolving user symlinks."""
    if sys.platform != "darwin":
        return path
    if ".." in Path(path).parts:
        raise SecurityError(f"Refusing path with '..' component: {path}")
    abs_path = Path(os.path.abspath(str(path)))
    parts = abs_path.parts
    if len(parts) < 2 or parts[0] != "/":
        return path
    expected_target = _MACOS_SYSTEM_ROOT_SYMLINKS.get(parts[1])
    if expected_target is None:
        return path
    root_link = f"/{parts[1]}"
    try:
        if os.path.islink(root_link) and os.readlink(root_link).lstrip("/") == expected_target:
            return Path("/", *expected_target.split("/"), *parts[2:])
    except OSError:
        pass
    return path


def verify_no_symlink_ancestors(path: Path) -> None:
    """Reject symlinked path components along any existing ancestor of `path`."""
    cur = _normalize_macos_system_prefix(path)
    visited: set[Path] = set()
    while cur not in visited:
        visited.add(cur)
        if cur.is_symlink():
            raise SecurityError(f"Refusing symlinked path component: {cur}")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def ensure_private_dir(path: Path) -> Path:
    """Create directory (setting 0700 on POSIX only when newly created) and reject symlinked ancestors."""
    verify_no_symlink_ancestors(path)
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and not existed:
        os.chmod(path, 0o700)
    return path


def _open_nofollow(path: Path) -> int:
    norm_path = _normalize_macos_system_prefix(path)
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")):
        verify_no_symlink_ancestors(norm_path)
        return os.open(str(norm_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    parts = [p for p in os.path.abspath(norm_path).split(os.sep) if p]
    if not parts:
        raise SecurityError(f"Expected regular file, refused: {path}")
    *dirs, leaf = parts
    dir_fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in dirs:
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SecurityError(f"Refusing symlinked path component: {part} in {path}") from None
                raise
            os.close(dir_fd)
            dir_fd = next_fd
        return os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def read_regular_file_bytes(
    path: Path,
    *,
    require_0600: bool = False,
    reject_hardlinks: bool = True,
    max_bytes: int | None = None,
) -> bytes:
    """Open file with O_NOFOLLOW, verify via fstat(fd) (no TOCTOU), reject hard links & symlinks, and read."""
    try:
        fd = _open_nofollow(path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecurityError(f"Refusing symlinked file: {path}") from None
        raise SecurityError(f"Unable to open file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"Expected regular file, refused: {path}")
        if reject_hardlinks and st.st_nlink > 1:
            raise SecurityError(f"Refusing hard-linked file (st_nlink={st.st_nlink}): {path}")
        if require_0600 and os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                raise SecurityError(f"Secret file {path} has overly permissive mode {oct(mode)}; expected 0600.")
        if max_bytes is not None and st.st_size > max_bytes:
            raise SecurityError(f"File {path} exceeds maximum allowed size ({max_bytes} bytes).")
        with os.fdopen(fd, "rb") as handle:
            fd = -1  # ownership transferred to handle
            data = handle.read(max_bytes + 1 if max_bytes is not None else -1)
        if max_bytes is not None and len(data) > max_bytes:
            raise SecurityError(f"File {path} exceeded maximum allowed size ({max_bytes} bytes).")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path, *, timeout_s: float = 15.0, private_dir: bool = False) -> Iterator[None]:
    """Cross-process exclusive file lock using O_NOFOLLOW + fcntl.flock on POSIX, O_EXCL fallback elsewhere."""
    if private_dir:
        ensure_private_dir(lock_path.parent)
    else:
        verify_no_symlink_ancestors(lock_path.parent)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.is_symlink():
        raise SecurityError(f"Refusing symlinked lock file: {lock_path}")
    if fcntl is not None:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityError(f"Refusing symlinked lock file: {lock_path}") from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                raise SecurityError(f"Refusing unsafe lock file: {lock_path}")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        return

    # Non-POSIX fallback: atomic O_CREAT | O_EXCL lockfile creation with bounded retry
    deadline = time.monotonic() + timeout_s
    fd = -1
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise SecurityError(f"Timed out acquiring exclusive lock: {lock_path}") from None
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd >= 0:
            os.close(fd)
        lock_path.unlink(missing_ok=True)


def ensure_safe_child_path(root_dir: Path, rel_path: Path | str) -> Path:
    """Ensure `root_dir / rel_path` stays inside `root_dir` and has no symlinked components."""
    verify_no_symlink_ancestors(root_dir)
    root_resolved = root_dir.resolve()
    raw = root_dir / rel_path
    if raw.is_symlink():
        raise SecurityError(f"Refusing symlinked destination: {raw}")
    cur = raw.parent
    while cur != root_dir and cur != cur.parent:
        if cur.is_symlink():
            raise SecurityError(f"Refusing symlinked parent directory: {cur}")
        cur = cur.parent
    resolved = raw.resolve()
    if root_resolved != resolved and root_resolved not in resolved.parents:
        raise SecurityError(f"Refused path traversal outside {root_resolved}: {resolved}")
    return resolved


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Atomically write bytes via sibling temp file + os.replace, refusing symlink targets."""
    verify_no_symlink_ancestors(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=f".{secrets.token_hex(4)}.tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix" and mode is not None:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        if os.name == "posix" and mode is not None:
            os.chmod(path, mode)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text via sibling temp file + os.replace."""
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)
