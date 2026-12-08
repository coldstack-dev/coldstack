"""Pure-stdlib live Notion sync connector for ColdMemory.

Syncs shared Notion pages and databases into a local Markdown mirror folder
that ColdMemory indexes as a standard ``notion:`` source, with zero overhead on
the recall hot path.

Security guarantees:
- Pure Python standard library only (zero third-party dependencies).
- Strict HTTPS-only host allowlist (``api.notion.com`` only; no HTTP redirects).
- Token read only from ``COLDMEMORY_NOTION_TOKEN``, ``NOTION_TOKEN``, a custom
  ``--token-env`` variable, or an owner-only ``0600`` JSON config file.
- Tokens are never logged, printed, persisted into state/Markdown, or exposed
  in error messages.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import email.utils
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import time
from typing import Any, Callable, Iterable
import urllib.error
import urllib.parse
import urllib.request

from . import redact

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

NOTION_API_HOST = "api.notion.com"
NOTION_API_BASE = "https://api.notion.com/v1"
NOTION_VERSION = "2022-06-28"
DEFAULT_TOKEN_ENVS = ("COLDMEMORY_NOTION_TOKEN", "NOTION_TOKEN")
STATE_FILENAME = ".notion-sync-state.json"
LOCK_FILENAME = ".notion-sync.lock"
STATE_SCHEMA_VERSION = 1

MAX_BLOCK_DEPTH = 12
MAX_NOTE_BYTES = 1 << 20
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_RETRIES_429 = 5
MAX_RETRY_AFTER_S = 60.0
MAX_PAGINATION_PAGES = 1000
DEFAULT_PAGE_SIZE = 100
DEFAULT_TIMEOUT_S = 30.0

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_NOTION_ID_HEX = re.compile(r"^[0-9a-f]{32}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_SAFE_LINK_SCHEMES = frozenset({"http", "https", "mailto"})
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_BACKTICK_RUN_RE = re.compile(r"`+")
_LIST_LINE_RE = re.compile(r"^\s*(?:-(?:\s|$)|\d+\.(?:\s|$))")


class NotionSyncError(ValueError):
    """Base error for Notion sync operations (never exposes bearer tokens)."""


class NotionSecurityError(NotionSyncError):
    """Raised when an endpoint URL, redirect, token file, or mirror path violates safety rules."""


class NotionAuthError(NotionSyncError):
    """Raised when a Notion integration token is missing, invalid, or rejected."""


class NotionApiError(NotionSyncError):
    """Raised when the Notion API returns an HTTP or payload error."""

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class NotionRateLimitError(NotionApiError):
    """Raised when Notion HTTP 429 retries are exhausted."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so Notion bearer tokens can never leak cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refused HTTP {code} redirect from Notion API endpoint",
            headers,
            fp,
        )


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def scrub_token(text: str, token: str | None = None) -> str:
    """Remove the active Notion token and any recognized secret patterns from text."""
    out = str(text)
    if token and len(token) >= 4:
        out = out.replace(token, redact.MARK)
    return redact.scrub(out)


def default_notion_out(*, home: Path | str | None = None, env: dict[str, str] | None = None) -> Path:
    """Default local mirror folder under XDG_DATA_HOME or ~/.local/share/coldmemory-notion."""
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    xdg = env_map.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".local" / "share"
    return (base / "coldmemory-notion").absolute()


def default_token_config_path(*, home: Path | str | None = None, env: dict[str, str] | None = None) -> Path:
    """Default owner-only (0600) Notion token config file path."""
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    xdg = env_map.get("XDG_CONFIG_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".config"
    return (base / "coldmemory" / "notion.json").absolute()


def normalize_notion_id(raw_id: str) -> str:
    """Validate and normalize a Notion page/database/block ID to 32 lowercase hex characters."""
    if not isinstance(raw_id, str):
        raise ValueError("Notion ID must be a string")
    cleaned = raw_id.strip().lower().replace("-", "")
    if not _NOTION_ID_HEX.fullmatch(cleaned):
        raise ValueError("invalid Notion ID format (expected a 32-character hex ID or UUID)")
    return cleaned


def format_notion_uuid(raw_id: str) -> str:
    """Return a validated Notion ID formatted as a canonical hyphenated UUID."""
    h = normalize_notion_id(raw_id)
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def parse_iso_utc(raw: str, *, label: str = "timestamp") -> datetime:
    """Strictly parse an ISO-8601 date or timestamp into a timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{label} must be a non-empty ISO-8601 date or timestamp")
    value = raw.strip()
    if _DATE_ONLY_RE.fullmatch(value):
        try:
            dt = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"invalid {label}: {raw!r}") from exc
        return dt
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"invalid {label}: {raw!r} (use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_notion_api_base(api_base: str, *, allow_loopback_http: bool = False) -> str:
    """Enforce HTTPS-only requests to api.notion.com (or loopback only when explicitly enabled in tests)."""
    if not isinstance(api_base, str) or not api_base:
        raise NotionSecurityError("Notion API URL must be non-empty.")
    if _has_control_chars(api_base):
        raise NotionSecurityError("Notion API URL must not contain control characters.")
    url = api_base.strip(" ")
    if not url:
        raise NotionSecurityError("Notion API URL must be non-empty.")
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise NotionSecurityError("Notion API URL must not include embedded credentials.")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise NotionSecurityError("Notion API URL is missing a hostname.")
    try:
        port = parts.port
    except ValueError as exc:
        raise NotionSecurityError("Notion API URL has an invalid port.") from exc

    if allow_loopback_http and host in _LOOPBACK_HOSTS and parts.scheme in ("http", "https"):
        return url.rstrip("/")

    if parts.scheme != "https":
        raise NotionSecurityError(f"Refusing non-HTTPS Notion API URL: {url!r}")
    if host != NOTION_API_HOST:
        raise NotionSecurityError(
            f"Refusing untrusted Notion API host {host!r}; only {NOTION_API_HOST!r} is allowed."
        )
    if port not in (None, 443):
        raise NotionSecurityError(f"Refusing non-standard port {port} for {NOTION_API_HOST}.")
    return url.rstrip("/")


def _verify_no_symlink_ancestors(path: Path) -> None:
    cur = Path(os.path.abspath(str(path)))
    visited: set[Path] = set()
    while cur not in visited:
        visited.add(cur)
        if cur.is_symlink():
            raise NotionSecurityError(f"Refusing symlinked path component: {cur}")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _open_regular_nofollow(path: Path, *, require_0600: bool = False, max_bytes: int = 1 << 20) -> bytes:
    """Open a regular file without following symlinks and verify ownership/permissions via fstat."""
    _verify_no_symlink_ancestors(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NotionSecurityError(f"Refusing symlinked file: {path}") from None
        raise NotionSecurityError(f"Cannot read {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotionSecurityError(f"Expected a regular file, refused: {path}")
        if st.st_nlink > 1:
            raise NotionSecurityError(f"Refusing hard-linked file: {path}")
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise NotionSecurityError(f"Refusing file not owned by current user: {path}")
            if require_0600 and (stat.S_IMODE(st.st_mode) & 0o077):
                mode = oct(stat.S_IMODE(st.st_mode))
                raise NotionSecurityError(
                    f"Notion token file {path} has permissions {mode}; run 'chmod 600 {path}' first."
                )
        if st.st_size > max_bytes:
            raise NotionSecurityError(f"File {path} exceeds maximum allowed size ({max_bytes} bytes).")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise NotionSecurityError(f"File {path} exceeded maximum allowed size ({max_bytes} bytes).")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text via sibling temp file + fsync + os.replace."""
    _verify_no_symlink_ancestors(path)
    if path.is_symlink():
        raise NotionSecurityError(f"Refusing symlinked target file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=f".{secrets.token_hex(4)}.tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        if os.name == "posix":
            os.chmod(path, mode)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _ensure_safe_child(root_dir: Path, rel_path: str) -> Path:
    """Ensure ``root_dir / rel_path`` stays strictly inside ``root_dir`` with no symlinks."""
    if not rel_path or rel_path.startswith(("/", "\\")) or ".." in Path(rel_path).parts:
        raise NotionSecurityError(f"Refusing unsafe mirror filename: {rel_path!r}")
    _verify_no_symlink_ancestors(root_dir)
    root_resolved = root_dir.resolve()
    candidate = root_dir / rel_path
    if candidate.is_symlink():
        raise NotionSecurityError(f"Refusing symlinked mirror file: {candidate}")
    resolved = candidate.resolve()
    if root_resolved != resolved.parent and root_resolved not in resolved.parents:
        raise NotionSecurityError(f"Refusing path outside Notion mirror folder: {resolved}")
    return resolved


@contextlib.contextmanager
def _mirror_lock(out_dir: Path):
    """Acquire an exclusive lock on the Notion mirror folder during sync writes."""
    _verify_no_symlink_ancestors(out_dir)
    existed = out_dir.exists()
    out_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and not existed:
        os.chmod(out_dir, 0o700)
    lock_path = out_dir / LOCK_FILENAME
    if lock_path.is_symlink():
        raise NotionSecurityError(f"Refusing symlinked lock file: {lock_path}")
    if fcntl is None:  # pragma: no cover - non-POSIX fallback
        yield
        return
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise NotionSecurityError(f"Refusing unsafe lock file: {lock_path}")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def resolve_notion_token(
    *,
    token_env: str | None = None,
    token_file: Path | str | None = None,
    env: dict[str, str] | None = None,
    home: Path | str | None = None,
) -> tuple[str, str]:
    """Resolve the Notion integration token without ever accepting it via CLI argv.

    Returns ``(token, source_description)`` where ``source_description`` never contains the secret.
    """
    env_map = os.environ if env is None else env

    if token_env is not None:
        env_name = token_env.strip()
        if not _ENV_NAME_RE.fullmatch(env_name):
            raise NotionAuthError(f"Invalid environment variable name for --token-env: {token_env!r}")
        raw = (env_map.get(env_name) or "").strip()
        if not raw:
            raise NotionAuthError(
                f"Notion token not found in ${env_name}. "
                f"Create an internal integration in Notion and run: export {env_name}='<your-token>'"
            )
        if _has_control_chars(raw):
            raise NotionAuthError(f"Notion token in ${env_name} contains invalid control characters.")
        return raw, f"env:{env_name}"

    for env_name in DEFAULT_TOKEN_ENVS:
        raw = (env_map.get(env_name) or "").strip()
        if raw:
            if _has_control_chars(raw):
                raise NotionAuthError(f"Notion token in ${env_name} contains invalid control characters.")
            return raw, f"env:{env_name}"

    cfg_path = Path(token_file).expanduser().absolute() if token_file else default_token_config_path(home=home, env=env_map)
    if cfg_path.exists() or cfg_path.is_symlink():
        raw_bytes = _open_regular_nofollow(cfg_path, require_0600=True, max_bytes=64 * 1024)
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise NotionAuthError(f"Notion token config {cfg_path} is not valid JSON.") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("token"), str) or not parsed["token"].strip():
            raise NotionAuthError(f"Notion token config {cfg_path} must contain a non-empty JSON 'token' string.")
        token = parsed["token"].strip()
        if _has_control_chars(token):
            raise NotionAuthError(f"Notion token in {cfg_path} contains invalid control characters.")
        return token, f"file:{cfg_path}"

    raise NotionAuthError(
        "No Notion token found. Set NOTION_TOKEN or COLDMEMORY_NOTION_TOKEN in your environment "
        f"(or store {{\"token\": \"...\"}} in a chmod-600 file at {cfg_path})."
    )


def _parse_retry_after(header_val: str | None, attempt: int, *, max_delay_s: float = MAX_RETRY_AFTER_S) -> float:
    """Parse HTTP Retry-After (seconds or HTTP-date) with bounded exponential fallback."""
    if header_val:
        raw = header_val.strip()
        try:
            seconds = float(raw)
            if seconds >= 0:
                return min(seconds, max_delay_s)
        except ValueError:
            pass
        try:
            dt = email.utils.parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
            return min(max(0.0, delta), max_delay_s)
        except (TypeError, ValueError, OverflowError):
            pass
    return min(float(2 ** attempt), max_delay_s)


def _read_http_error(exc: urllib.error.HTTPError, token: str) -> tuple[str | None, str]:
    err_code: str | None = None
    try:
        body = exc.read(4096).decode("utf-8", errors="replace").strip()
        parsed = json.loads(body) if body else {}
        if isinstance(parsed, dict):
            code_val = parsed.get("code") or parsed.get("error")
            err_code = str(code_val) if code_val else None
            detail = str(parsed.get("message") or parsed.get("error_description") or body)
        else:
            detail = body
    except (OSError, ValueError):
        detail = str(exc.reason or f"HTTP {exc.code}")
    finally:
        try:
            exc.close()
        except Exception:
            pass
    if err_code:
        err_code = scrub_token(err_code, token)
    return err_code, scrub_token(detail, token)


class NotionClient:
    """Pure-stdlib Notion REST API client (strict host allowlist, no redirects, 429 backoff)."""

    def __init__(
        self,
        token: str,
        *,
        api_base: str = NOTION_API_BASE,
        notion_version: str = NOTION_VERSION,
        allow_loopback_http: bool = False,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_retries_429: int = MAX_RETRIES_429,
        max_retry_after_s: float = MAX_RETRY_AFTER_S,
        sleep_fn: Callable[[float], None] = time.sleep,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        if not isinstance(token, str) or not token.strip() or _has_control_chars(token):
            raise NotionAuthError("Notion token must be a non-empty string without control characters.")
        self._token = token.strip()
        self.api_base = validate_notion_api_base(api_base, allow_loopback_http=allow_loopback_http)
        self.notion_version = notion_version
        self.allow_loopback_http = allow_loopback_http
        self.timeout_s = float(timeout_s)
        self.max_retries_429 = max(0, int(max_retries_429))
        self.max_retry_after_s = max(0.0, float(max_retry_after_s))
        self._sleep = sleep_fn
        self._opener = opener

    def __repr__(self) -> str:
        return f"NotionClient(api_base={self.api_base!r}, notion_version={self.notion_version!r})"

    def _build_url(self, path: str, query: dict[str, Any] | None = None) -> str:
        clean_path = "/" + path.lstrip("/")
        if ".." in clean_path.split("/"):
            raise NotionSecurityError(f"Refusing unsafe API path: {path!r}")
        url = f"{self.api_base}{clean_path}"
        if query:
            pairs = [(k, str(v)) for k, v in query.items() if v is not None]
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"
        # Re-verify the full URL against the allowlist before every request.
        validate_notion_api_base(url, allow_loopback_http=self.allow_loopback_http)
        return url

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a Notion REST API call with strict redirect refusal and polite 429 backoff."""
        url = self._build_url(path, query=query)
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Notion-Version": self.notion_version,
            "Accept": "application/json",
            "User-Agent": "coldmemory-notion-sync/1.0",
        }
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        opener = self._opener if self._opener is not None else urllib.request.build_opener(_NoRedirectHandler)

        for attempt in range(self.max_retries_429 + 1):
            req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
            try:
                with opener.open(req, timeout=self.timeout_s) as resp:
                    raw = resp.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise NotionApiError(
                            f"Notion API response exceeded {MAX_RESPONSE_BYTES} bytes on {path}."
                        )
                    text = raw.decode("utf-8", errors="replace")
                    try:
                        parsed = json.loads(text) if text.strip() else {}
                    except ValueError as exc:
                        raise NotionApiError(
                            f"Notion API returned invalid JSON on {method.upper()} {path}."
                        ) from exc
                    if not isinstance(parsed, dict):
                        raise NotionApiError(
                            f"Notion API returned an unexpected payload type on {method.upper()} {path}."
                        )
                    return parsed
            except urllib.error.HTTPError as exc:
                status = int(getattr(exc, "code", 0) or 0)
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                err_code, detail = _read_http_error(exc, self._token)

                if status in (301, 302, 303, 307, 308):
                    raise NotionSecurityError(
                        f"Refused HTTP {status} redirect from Notion API on {method.upper()} {path}."
                    ) from None

                if status == 429:
                    if attempt < self.max_retries_429:
                        delay = _parse_retry_after(retry_after, attempt, max_delay_s=self.max_retry_after_s)
                        self._sleep(delay)
                        continue
                    raise NotionRateLimitError(
                        f"Notion rate limit (HTTP 429) persisted after {self.max_retries_429} retries on "
                        f"{method.upper()} {path}: {detail[:240]}",
                        status_code=429,
                        error_code=err_code or "rate_limited",
                    ) from None

                if status == 401:
                    raise NotionAuthError(
                        f"Notion rejected your integration token (HTTP 401): {detail[:240]}"
                    ) from None

                if status == 403:
                    raise NotionAuthError(
                        f"Notion denied access (HTTP 403) on {path}. "
                        f"Make sure the page or database is shared with your integration: {detail[:240]}"
                    ) from None

                raise NotionApiError(
                    f"Notion API {method.upper()} {path} failed (HTTP {status}"
                    + (f", {err_code}" if err_code else "")
                    + f"): {detail[:240]}",
                    status_code=status,
                    error_code=err_code,
                ) from None
            except urllib.error.URLError as exc:
                reason = scrub_token(str(exc.reason), self._token)
                raise NotionApiError(
                    f"Could not reach Notion API on {method.upper()} {path}: {reason}"
                ) from None
            except TimeoutError:
                raise NotionApiError(
                    f"Timed out waiting for Notion API on {method.upper()} {path}."
                ) from None

        raise NotionRateLimitError(f"Notion rate limit retries exhausted on {method.upper()} {path}.")

    def _paginate_post(self, path: str, base_body: dict[str, Any], *, page_size: int = DEFAULT_PAGE_SIZE) -> Iterable[dict[str, Any]]:
        cursor: str | None = None
        seen_cursors: set[str] = set()
        for _ in range(MAX_PAGINATION_PAGES):
            body = dict(base_body)
            body["page_size"] = min(max(1, int(page_size)), 100)
            if cursor is not None:
                body["start_cursor"] = cursor
            payload = self.request_json("POST", path, json_body=body)
            results = payload.get("results")
            if not isinstance(results, list):
                raise NotionApiError(
                    f"Notion API returned malformed listing (missing 'results' list) on POST {path}."
                )
            for item in results:
                if not isinstance(item, dict):
                    raise NotionApiError(
                        f"Notion API returned non-object item in 'results' on POST {path}."
                    )
                yield item
            has_more = payload.get("has_more")
            if not isinstance(has_more, bool):
                raise NotionApiError(
                    f"Notion API returned malformed pagination ('has_more' must be boolean) on POST {path}."
                )
            if not has_more:
                return
            next_cursor = payload.get("next_cursor")
            if not isinstance(next_cursor, str) or not next_cursor.strip():
                raise NotionApiError(
                    f"Notion API returned incomplete pagination (has_more=true without next_cursor) on POST {path}."
                )
            if next_cursor in seen_cursors:
                raise NotionApiError(f"Notion API repeated pagination cursor on POST {path}.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        raise NotionApiError(f"Notion API pagination exceeded {MAX_PAGINATION_PAGES} pages on POST {path}.")

    def search(self, *, filter_object: str | None = None, page_size: int = DEFAULT_PAGE_SIZE) -> Iterable[dict[str, Any]]:
        """Yield shared pages and/or databases via POST /v1/search sorted by last_edited_time descending."""
        body: dict[str, Any] = {
            "sort": {"direction": "descending", "timestamp": "last_edited_time"},
        }
        if filter_object is not None:
            if filter_object not in ("page", "database"):
                raise ValueError(f"filter_object must be 'page' or 'database', got {filter_object!r}")
            body["filter"] = {"property": "object", "value": filter_object}
        yield from self._paginate_post("/search", body, page_size=page_size)

    def get_database(self, database_id: str) -> dict[str, Any]:
        """Fetch metadata for one Notion database via GET /v1/databases/{id}."""
        uid = format_notion_uuid(database_id)
        return self.request_json("GET", f"/databases/{uid}")

    def query_database(
        self,
        database_id: str,
        *,
        filter_body: dict[str, Any] | None = None,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> Iterable[dict[str, Any]]:
        """Yield all page rows from a Notion database via POST /v1/databases/{id}/query."""
        uid = format_notion_uuid(database_id)
        body: dict[str, Any] = {}
        if filter_body is not None:
            body["filter"] = filter_body
        yield from self._paginate_post(f"/databases/{uid}/query", body, page_size=page_size)

    def list_block_children(self, block_id: str, *, page_size: int = DEFAULT_PAGE_SIZE) -> list[dict[str, Any]]:
        """Fetch all direct child blocks for ``block_id`` via paginated GET /v1/blocks/{id}/children."""
        uid = format_notion_uuid(block_id)
        cursor: str | None = None
        seen_cursors: set[str] = set()
        collected: list[dict[str, Any]] = []
        size = min(max(1, int(page_size)), 100)
        for _ in range(MAX_PAGINATION_PAGES):
            query: dict[str, Any] = {"page_size": size}
            if cursor is not None:
                query["start_cursor"] = cursor
            payload = self.request_json("GET", f"/blocks/{uid}/children", query=query)
            results = payload.get("results")
            if not isinstance(results, list):
                raise NotionApiError(
                    f"Notion API returned malformed listing (missing 'results' list) on GET /blocks/{uid}/children."
                )
            for block in results:
                if not isinstance(block, dict):
                    raise NotionApiError(
                        f"Notion API returned non-object block in 'results' on GET /blocks/{uid}/children."
                    )
                collected.append(block)
            has_more = payload.get("has_more")
            if not isinstance(has_more, bool):
                raise NotionApiError(
                    f"Notion API returned malformed pagination ('has_more' must be boolean) on GET /blocks/{uid}/children."
                )
            if not has_more:
                return collected
            next_cursor = payload.get("next_cursor")
            if not isinstance(next_cursor, str) or not next_cursor.strip():
                raise NotionApiError(
                    f"Notion API returned incomplete pagination (has_more=true without next_cursor) on GET /blocks/{uid}/children."
                )
            if next_cursor in seen_cursors:
                raise NotionApiError(f"Notion API repeated pagination cursor on GET /blocks/{uid}/children.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        raise NotionApiError(f"Notion API pagination exceeded {MAX_PAGINATION_PAGES} pages on GET /blocks/{uid}/children.")

    def fetch_block_tree(
        self,
        block_id: str,
        *,
        max_depth: int = MAX_BLOCK_DEPTH,
        _depth: int = 0,
        _visited: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Recursively fetch child blocks with depth and cycle guards.

        Child pages and child databases are not expanded inline because they are
        synced as standalone Markdown notes.
        """
        if _depth >= max_depth:
            return []
        visited = set() if _visited is None else _visited
        norm_root = normalize_notion_id(block_id)
        if norm_root in visited:
            return []
        visited.add(norm_root)

        blocks = self.list_block_children(block_id)
        enriched: list[dict[str, Any]] = []
        for raw_block in blocks:
            if raw_block.get("archived") or raw_block.get("in_trash"):
                continue
            block = dict(raw_block)
            btype = str(block.get("type") or "")
            bid = block.get("id")
            if (
                block.get("has_children")
                and isinstance(bid, str)
                and btype not in ("child_page", "child_database")
            ):
                if _depth + 1 < max_depth:
                    try:
                        norm_bid = normalize_notion_id(bid)
                    except ValueError:
                        norm_bid = ""
                    if norm_bid and norm_bid not in visited:
                        block["_children"] = self.fetch_block_tree(
                            bid,
                            max_depth=max_depth,
                            _depth=_depth + 1,
                            _visited=visited,
                        )
                else:
                    block["_truncated_children"] = True
            enriched.append(block)
        return enriched


# ---------------------------------------------------------------------------
# Rich-text, property, and block-to-Markdown rendering
# ---------------------------------------------------------------------------


def _safe_href(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    url = raw.strip()
    if not url or _has_control_chars(url):
        return ""
    if url.startswith(("/", "#")):
        return url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() in _SAFE_LINK_SCHEMES:
        return url
    return ""


def _inline_code(text: str) -> str:
    runs = _BACKTICK_RUN_RE.findall(text)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if text.startswith("`") or text.endswith("`") or (text.startswith(" ") and text.endswith(" ") and text.strip()):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _wrap_emphasis(text: str, prefix: str, suffix: str) -> str:
    if not text or not text.strip():
        return text
    lead = len(text) - len(text.lstrip(" \t"))
    trail = len(text) - len(text.rstrip(" \t"))
    end = len(text) - trail if trail else len(text)
    core = text[lead:end]
    return f"{text[:lead]}{prefix}{core}{suffix}{text[end:]}"


def render_rich_text(items: Any) -> str:
    """Convert a Notion rich_text array into readable Markdown with annotations and links."""
    if not isinstance(items, list):
        return ""
    parts: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        plain = item.get("plain_text")
        if not isinstance(plain, str):
            if item_type == "text" and isinstance(item.get("text"), dict):
                plain = str(item["text"].get("content") or "")
            elif item_type == "equation" and isinstance(item.get("equation"), dict):
                plain = str(item["equation"].get("expression") or "")
            else:
                plain = ""
        if not plain:
            continue

        if item_type == "equation":
            rendered = f"${plain}$"
        else:
            rendered = plain

        annotations = item.get("annotations") if isinstance(item.get("annotations"), dict) else {}
        if annotations.get("code"):
            rendered = _inline_code(rendered)
        if annotations.get("bold") and annotations.get("italic"):
            rendered = _wrap_emphasis(rendered, "***", "***")
        elif annotations.get("bold"):
            rendered = _wrap_emphasis(rendered, "**", "**")
        elif annotations.get("italic"):
            rendered = _wrap_emphasis(rendered, "*", "*")
        if annotations.get("strikethrough"):
            rendered = _wrap_emphasis(rendered, "~~", "~~")

        href = _safe_href(item.get("href"))
        if not href and item_type == "text" and isinstance(item.get("text"), dict):
            link_obj = item["text"].get("link")
            if isinstance(link_obj, dict):
                href = _safe_href(link_obj.get("url"))
        if href:
            safe_url = href.replace(")", "%29")
            lead = len(rendered) - len(rendered.lstrip(" \t"))
            trail = len(rendered) - len(rendered.rstrip(" \t"))
            end = len(rendered) - trail if trail else len(rendered)
            core = rendered[lead:end]
            if core:
                rendered = f"{rendered[:lead]}[{core}]({safe_url}){rendered[end:]}"
        parts.append(rendered)
    return "".join(parts)


def plain_rich_text(items: Any) -> str:
    """Return unformatted plain text from a Notion rich_text array."""
    if not isinstance(items, list):
        return ""
    out: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        pt = item.get("plain_text")
        if isinstance(pt, str):
            out.append(pt)
        elif isinstance(item.get("text"), dict) and isinstance(item["text"].get("content"), str):
            out.append(item["text"]["content"])
    return "".join(out).strip()


def _format_property_value(prop: dict[str, Any]) -> str:
    ptype = str(prop.get("type") or "")
    val = prop.get(ptype)
    if ptype == "title":
        return plain_rich_text(val)
    if ptype == "rich_text":
        return render_rich_text(val).strip()
    if ptype in ("select", "status"):
        return str(val.get("name") or "").strip() if isinstance(val, dict) else ""
    if ptype == "multi_select":
        if isinstance(val, list):
            return ", ".join(str(x.get("name")).strip() for x in val if isinstance(x, dict) and x.get("name"))
        return ""
    if ptype == "date":
        if isinstance(val, dict) and val.get("start"):
            start = str(val["start"])
            end = str(val["end"]) if val.get("end") else ""
            return f"{start} to {end}" if end else start
        return ""
    if ptype == "checkbox":
        return "yes" if val is True else ("no" if val is False else "")
    if ptype == "number":
        return "" if val is None else str(val)
    if ptype in ("url", "email", "phone_number", "created_time", "last_edited_time"):
        return str(val).strip() if isinstance(val, str) else ""
    if ptype == "people":
        if isinstance(val, list):
            names = [str(p.get("name") or p.get("id") or "").strip() for p in val if isinstance(p, dict)]
            return ", ".join(n for n in names if n)
        return ""
    if ptype == "created_by" or ptype == "last_edited_by":
        if isinstance(val, dict):
            return str(val.get("name") or val.get("id") or "").strip()
        return ""
    if ptype == "relation":
        if isinstance(val, list):
            ids = [str(r.get("id") or "").strip() for r in val if isinstance(r, dict) and r.get("id")]
            return ", ".join(ids)
        return ""
    if ptype == "unique_id":
        if isinstance(val, dict) and val.get("number") is not None:
            prefix = str(val.get("prefix") or "").strip()
            return f"{prefix}-{val['number']}" if prefix else str(val["number"])
        return ""
    if ptype == "formula":
        if isinstance(val, dict):
            ftype = str(val.get("type") or "")
            return _format_property_value({"type": ftype, ftype: val.get(ftype)})
        return ""
    if ptype == "rollup":
        if isinstance(val, dict):
            rtype = str(val.get("type") or "")
            if rtype == "array" and isinstance(val.get("array"), list):
                items = [_format_property_value(x) for x in val["array"] if isinstance(x, dict)]
                return ", ".join(x for x in items if x)
            return _format_property_value({"type": rtype, rtype: val.get(rtype)})
        return ""
    return ""


def extract_page_title(page: dict[str, Any]) -> str:
    """Extract a Notion page's title from its properties (fallback: 'Untitled')."""
    props = page.get("properties")
    if isinstance(props, dict):
        for prop in props.values():
            if isinstance(prop, dict) and prop.get("type") == "title":
                title = plain_rich_text(prop.get("title"))
                if title:
                    return title
    if isinstance(page.get("title"), list):
        title = plain_rich_text(page.get("title"))
        if title:
            return title
    return "Untitled"


def extract_database_title(db: dict[str, Any]) -> str:
    """Extract a Notion database's title (fallback: 'Untitled Database')."""
    title = plain_rich_text(db.get("title"))
    return title or "Untitled Database"


def extract_page_properties(page: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract sorted non-title, non-empty page properties as ``(name, value)`` pairs."""
    props = page.get("properties")
    if not isinstance(props, dict):
        return []
    out: list[tuple[str, str]] = []
    for name in sorted(props.keys()):
        prop = props[name]
        if not isinstance(prop, dict) or prop.get("type") == "title":
            continue
        val = _format_property_value(prop).replace("\r\n", " ").replace("\n", " ").strip()
        if val:
            out.append((str(name).strip(), val))
    return out


def _escape_table_cell(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "<br>").replace("|", "\\|").strip()


def _render_table(block: dict[str, Any]) -> list[str]:
    children = block.get("_children")
    if not isinstance(children, list) or not children:
        return []
    rows: list[list[str]] = []
    for child in children:
        if not isinstance(child, dict) or child.get("type") != "table_row":
            continue
        trow = child.get("table_row")
        cells = trow.get("cells") if isinstance(trow, dict) else None
        if isinstance(cells, list):
            rows.append([_escape_table_cell(render_rich_text(cell)) for cell in cells])
    if not rows:
        return []
    width = max((len(r) for r in rows), default=0)
    if width == 0:
        return []
    padded = [r + [""] * (width - len(r)) for r in rows]
    table_meta = block.get("table") if isinstance(block.get("table"), dict) else {}
    has_header = bool(table_meta.get("has_column_header", True))
    lines: list[str] = []
    if has_header:
        header = padded[0]
        body = padded[1:]
    else:
        header = [""] * width
        body = padded
    lines.append("| " + " | ".join(header) + " |")
    lines.append("| " + " | ".join(["---"] * width) + " |")
    for row in body:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _code_fence(text: str) -> str:
    runs = _BACKTICK_RUN_RE.findall(text)
    return "`" * max(3, max((len(r) for r in runs), default=0) + 1)


def _prefix_blockquote(lines: list[str]) -> list[str]:
    return [f"> {line}" if line else ">" for line in lines]


def _render_media_url(data: dict[str, Any]) -> str:
    mtype = data.get("type")
    if mtype == "external" and isinstance(data.get("external"), dict):
        return _safe_href(data["external"].get("url"))
    if mtype == "file" and isinstance(data.get("file"), dict):
        return _safe_href(data["file"].get("url"))
    return ""


def render_blocks(blocks: list[dict[str, Any]], *, indent: int = 0) -> list[str]:
    """Convert a tree of Notion blocks into clean Markdown lines."""
    lines: list[str] = []
    pad = " " * indent
    numbered_counter = 0

    for block in blocks:
        if not isinstance(block, dict):
            continue
        btype = str(block.get("type") or "")
        data = block.get(btype) if isinstance(block.get(btype), dict) else {}
        children = block.get("_children") if isinstance(block.get("_children"), list) else []

        if btype == "numbered_list_item":
            numbered_counter += 1
        else:
            numbered_counter = 0

        emitted: list[str] = []

        if btype in ("heading_1", "heading_2", "heading_3"):
            level = int(btype[-1])
            text = render_rich_text(data.get("rich_text")).strip()
            if text:
                emitted.append(f"{'#' * level} {text}")
            if children:
                if emitted:
                    emitted.append("")
                emitted.extend(render_blocks(children, indent=indent))

        elif btype == "paragraph":
            text = render_rich_text(data.get("rich_text")).strip()
            if text:
                for subline in text.splitlines():
                    emitted.append(f"{pad}{subline}")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 2))

        elif btype == "bulleted_list_item":
            text = render_rich_text(data.get("rich_text")).strip()
            emitted.append(f"{pad}- {text}" if text else f"{pad}-")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 2))

        elif btype == "numbered_list_item":
            text = render_rich_text(data.get("rich_text")).strip()
            emitted.append(f"{pad}{numbered_counter}. {text}" if text else f"{pad}{numbered_counter}.")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 3))

        elif btype == "to_do":
            checked = "x" if data.get("checked") else " "
            text = render_rich_text(data.get("rich_text")).strip()
            emitted.append(f"{pad}- [{checked}] {text}" if text else f"{pad}- [{checked}]")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 2))

        elif btype == "quote":
            text = render_rich_text(data.get("rich_text")).strip()
            q_lines = text.splitlines() if text else []
            if children:
                child_lines = render_blocks(children, indent=0)
                if q_lines and child_lines:
                    q_lines.append("")
                q_lines.extend(child_lines)
            for ql in _prefix_blockquote(q_lines):
                emitted.append(f"{pad}{ql}")

        elif btype == "callout":
            icon_str = ""
            icon = data.get("icon")
            if isinstance(icon, dict) and icon.get("type") == "emoji" and isinstance(icon.get("emoji"), str):
                icon_str = icon["emoji"].strip() + " "
            text = render_rich_text(data.get("rich_text")).strip()
            c_lines: list[str] = []
            if text:
                raw_lines = text.splitlines()
                c_lines.append(f"{icon_str}{raw_lines[0]}".strip())
                c_lines.extend(raw_lines[1:])
            elif icon_str:
                c_lines.append(icon_str.strip())
            if children:
                child_lines = render_blocks(children, indent=0)
                if c_lines and child_lines:
                    c_lines.append("")
                c_lines.extend(child_lines)
            for cl in _prefix_blockquote(c_lines):
                emitted.append(f"{pad}{cl}")

        elif btype == "code":
            code_text = plain_rich_text(data.get("rich_text"))
            # Preserve exact code block indentation/newlines from raw rich_text
            if isinstance(data.get("rich_text"), list):
                code_text = "".join(
                    str(item.get("plain_text") or "")
                    for item in data["rich_text"]
                    if isinstance(item, dict)
                )
            lang = str(data.get("language") or "").strip().lower()
            if lang == "plain text":
                lang = ""
            fence = _code_fence(code_text)
            emitted.append(f"{pad}{fence}{lang}")
            for cl in code_text.splitlines() or [""]:
                emitted.append(f"{pad}{cl}")
            emitted.append(f"{pad}{fence}")
            caption = render_rich_text(data.get("caption")).strip()
            if caption:
                emitted.append(f"{pad}*{caption}*")

        elif btype == "table":
            for tl in _render_table(block):
                emitted.append(f"{pad}{tl}")

        elif btype == "toggle":
            text = render_rich_text(data.get("rich_text")).strip()
            if text:
                emitted.append(f"{pad}- **{text}**")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 2))

        elif btype == "child_page":
            title = str(data.get("title") or "Untitled").strip()
            emitted.append(f"{pad}- Child page: **{title}**")

        elif btype == "child_database":
            title = str(data.get("title") or "Untitled Database").strip()
            emitted.append(f"{pad}- Database: **{title}**")

        elif btype == "divider":
            emitted.append(f"{pad}---")

        elif btype in ("bookmark", "embed", "link_preview"):
            url = _safe_href(data.get("url"))
            caption = render_rich_text(data.get("caption")).strip()
            if url:
                label = caption or url
                emitted.append(f"{pad}[{label}]({url.replace(')', '%29')})")
            elif caption:
                emitted.append(f"{pad}{caption}")

        elif btype in ("image", "file", "pdf", "video", "audio"):
            url = _render_media_url(data)
            caption = render_rich_text(data.get("caption")).strip() or btype
            if url:
                bang = "!" if btype == "image" else ""
                emitted.append(f"{pad}{bang}[{caption}]({url.replace(')', '%29')})")

        elif btype == "equation":
            expr = str(data.get("expression") or "").strip()
            if expr:
                emitted.append(f"{pad}$$")
                emitted.append(f"{pad}{expr}")
                emitted.append(f"{pad}$$")

        elif btype in ("synced_block", "column_list", "column"):
            if children:
                emitted.extend(render_blocks(children, indent=indent))

        else:
            # Graceful fallback for other block types carrying rich_text.
            text = render_rich_text(data.get("rich_text")).strip()
            if text:
                emitted.append(f"{pad}{text}")
            if children:
                emitted.extend(render_blocks(children, indent=indent + 2))

        if block.get("_truncated_children"):
            emitted.append(f"{pad}<!-- nested blocks truncated at depth {MAX_BLOCK_DEPTH} -->")

        if emitted:
            is_list = btype in ("bulleted_list_item", "numbered_list_item", "to_do", "toggle", "child_page", "child_database")
            if lines and not (is_list and _LIST_LINE_RE.match(lines[-1])):
                if lines[-1] != "":
                    lines.append("")
            lines.extend(emitted)

    return lines


def _yaml_scalar(value: str) -> str:
    """Render a safe single-line YAML scalar compatible with ColdMemory's frontmatter parser."""
    cleaned = re.sub(r"[\r\n\t]+", " ", str(value)).strip()
    if not cleaned:
        return '""'
    needs_quotes = (
        cleaned.startswith(("[", "{", "-", "?", ":", "*", "&", "!", "|", ">", "'", '"', "%", "@", "`"))
        or ": " in cleaned
        or " #" in cleaned
        or '"' in cleaned
    )
    if not needs_quotes:
        return cleaned
    escaped = cleaned.replace("\\", "\\\\").replace('"', "'")
    return f'"{escaped}"'


def _parent_type(obj: dict[str, Any]) -> str:
    parent = obj.get("parent")
    if isinstance(parent, dict) and isinstance(parent.get("type"), str):
        return parent["type"]
    return "workspace"


def _parent_database_id(obj: dict[str, Any]) -> str | None:
    parent = obj.get("parent")
    if not isinstance(parent, dict):
        return None
    if parent.get("type") == "database_id" and isinstance(parent.get("database_id"), str):
        try:
            return normalize_notion_id(parent["database_id"])
        except ValueError:
            return None
    return None


def safe_note_filename(title: str, notion_id: str, *, prefix: str = "") -> str:
    """Build a safe local Markdown filename matching ColdMemory's ``<slug> <32hex>.md`` convention."""
    hex32 = normalize_notion_id(notion_id)
    scrubbed_title = redact.scrub(title or "untitled")
    slug = _SLUG_RE.sub("-", scrubbed_title.lower()).strip("-")
    if not slug:
        slug = "untitled"
    slug = slug[:64].strip("-") or "untitled"
    if prefix:
        slug = f"{prefix}-{slug}"
    filename = f"{slug} {hex32}.md"
    # Guarantee ColdMemory's ingest.check_rel will never reject the filename as secret-like.
    if redact.scrub(filename) != filename:
        filename = f"{prefix + '-' if prefix else ''}page {hex32}.md"
    return filename


def _scrub_source_url(raw_url: Any, norm_id: str, token_to_scrub: str | None = None) -> str:
    url = _safe_href(raw_url) or f"https://www.notion.so/{norm_id}"
    return scrub_token(url, token_to_scrub)


def render_page_markdown(
    page: dict[str, Any],
    blocks: list[dict[str, Any]],
    *,
    token_to_scrub: str | None = None,
) -> str:
    """Render a Notion page and its block tree into Markdown with YAML frontmatter."""
    norm_id = normalize_notion_id(str(page.get("id") or ""))
    title = scrub_token(extract_page_title(page), token_to_scrub)
    last_edited = scrub_token(str(page.get("last_edited_time") or "").strip(), token_to_scrub)
    source_url = _scrub_source_url(page.get("url"), norm_id, token_to_scrub)
    ptype = scrub_token(_parent_type(page), token_to_scrub)
    db_id = _parent_database_id(page)

    fm_lines = [
        "---",
        f"notion_id: {norm_id}",
        f"title: {_yaml_scalar(title)}",
        f"last_edited_time: {_yaml_scalar(last_edited)}",
        f"source_url: {_yaml_scalar(source_url)}",
        f"parent_type: {_yaml_scalar(ptype)}",
    ]
    if db_id:
        fm_lines.append(f"database_id: {db_id}")
    fm_lines.append("---")

    body_lines: list[str] = [f"# {title}"]
    props = extract_page_properties(page)
    if props:
        body_lines.append("")
        for key, val in props:
            clean_key = scrub_token(re.sub(r"[\r\n:]+", " ", key).strip(), token_to_scrub)
            clean_val = scrub_token(val, token_to_scrub)
            if clean_key and clean_val:
                body_lines.append(f"{clean_key}: {clean_val}")

    rendered_blocks = render_blocks(blocks)
    if rendered_blocks:
        body_lines.append("")
        body_lines.extend(rendered_blocks)

    body_text = scrub_token("\n".join(body_lines), token_to_scrub)
    # Collapse runs of 3+ blank lines while preserving formatting.
    body_text = re.sub(r"\n{3,}", "\n\n", body_text).strip()
    full_doc = "\n".join(fm_lines) + "\n\n" + body_text + "\n"
    return scrub_token(full_doc, token_to_scrub)


def render_database_markdown(
    database: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    token_to_scrub: str | None = None,
) -> str:
    """Render a Notion database summary page with frontmatter and a readable row index."""
    norm_id = normalize_notion_id(str(database.get("id") or ""))
    title = scrub_token(extract_database_title(database), token_to_scrub)
    last_edited = scrub_token(str(database.get("last_edited_time") or "").strip(), token_to_scrub)
    source_url = _scrub_source_url(database.get("url"), norm_id, token_to_scrub)
    ptype = scrub_token(_parent_type(database), token_to_scrub)
    description = scrub_token(render_rich_text(database.get("description")).strip(), token_to_scrub)

    fm_lines = [
        "---",
        f"notion_id: {norm_id}",
        f"title: {_yaml_scalar(title)}",
        f"last_edited_time: {_yaml_scalar(last_edited)}",
        f"source_url: {_yaml_scalar(source_url)}",
        f"parent_type: {_yaml_scalar(ptype)}",
        "notion_object: database",
        "---",
    ]

    body_lines: list[str] = [f"# {title}"]
    if description:
        body_lines.extend(["", description])

    active_rows = [r for r in rows if not (r.get("archived") or r.get("in_trash"))]
    if active_rows:
        body_lines.extend(["", "## Entries", ""])
        for row in active_rows:
            row_id = normalize_notion_id(str(row.get("id") or ""))
            row_title = scrub_token(extract_page_title(row), token_to_scrub)
            row_file = safe_note_filename(row_title, row_id)
            row_props = extract_page_properties(row)
            summary_bits = [
                f"{scrub_token(k, token_to_scrub)}: {scrub_token(v, token_to_scrub)}"
                for k, v in row_props[:4]
            ]
            suffix = f" ({'; '.join(summary_bits)})" if summary_bits else ""
            body_lines.append(f"- [{row_title}]({urllib.parse.quote(row_file)}){suffix}")
    else:
        body_lines.extend(["", "No active entries."])

    body_text = scrub_token("\n".join(body_lines), token_to_scrub)
    body_text = re.sub(r"\n{3,}", "\n\n", body_text).strip()
    full_doc = "\n".join(fm_lines) + "\n\n" + body_text + "\n"
    return scrub_token(full_doc, token_to_scrub)


# ---------------------------------------------------------------------------
# Sync state persistence (0600, atomic)
# ---------------------------------------------------------------------------


def _empty_state() -> dict[str, Any]:
    return {"schema_version": STATE_SCHEMA_VERSION, "last_sync_at": None, "items": {}}


def _scrub_json_value(value: Any, token_to_scrub: str | None = None) -> Any:
    if isinstance(value, str):
        return scrub_token(value, token_to_scrub)
    if isinstance(value, list):
        return [_scrub_json_value(v, token_to_scrub) for v in value]
    if isinstance(value, dict):
        return {
            scrub_token(str(k), token_to_scrub): _scrub_json_value(v, token_to_scrub)
            for k, v in value.items()
        }
    return value


def load_sync_state(out_dir: Path) -> dict[str, Any]:
    """Load ``.notion-sync-state.json`` safely without following symlinks."""
    state_path = out_dir / STATE_FILENAME
    if not state_path.exists() and not state_path.is_symlink():
        return _empty_state()
    raw = _open_regular_nofollow(state_path, require_0600=False, max_bytes=16 * 1024 * 1024)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise NotionSyncError(f"Notion sync state file {state_path} is corrupted JSON.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("items"), dict):
        raise NotionSyncError(f"Notion sync state file {state_path} has an invalid format.")
    return data


def save_sync_state(out_dir: Path, state: dict[str, Any], *, token_to_scrub: str | None = None) -> None:
    """Persist ``.notion-sync-state.json`` atomically with owner-only 0600 permissions."""
    cleaned = _scrub_json_value(state, token_to_scrub)
    payload = json.dumps(cleaned, indent=2, sort_keys=True) + "\n"
    _atomic_write_text(out_dir / STATE_FILENAME, payload, mode=0o600)


def _persist_state(out_dir: Path, items: dict[str, dict[str, Any]], *, token_to_scrub: str | None = None) -> None:
    save_sync_state(
        out_dir,
        {
            "schema_version": STATE_SCHEMA_VERSION,
            "last_sync_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "items": items,
        },
        token_to_scrub=token_to_scrub,
    )


def _assert_no_untracked_collision(out_dir: Path, rel_path: str, prev: dict[str, Any] | None) -> Path:
    """Refuse to overwrite an existing file in ``out_dir`` that is not owned by this item in sync state."""
    target = _ensure_safe_child(out_dir, rel_path)
    owned_by_self = prev is not None and (
        prev.get("rel_path") == rel_path or prev.get("pending_rel_path") == rel_path
    )
    if os.path.lexists(target) and not owned_by_self:
        raise NotionSyncError(
            f"Refusing to overwrite untracked file already present in Notion mirror: {target}"
        )
    return target


def _bound_note_markdown(markdown: str, *, rel_path: str, max_bytes: int = MAX_NOTE_BYTES) -> tuple[str, str | None]:
    """Ensure rendered Markdown stays within ColdMemory's 1 MiB per-note ingest limit.

    Returns ``(bounded_markdown, warning_message_or_none)``.
    """
    encoded = markdown.encode("utf-8")
    if len(encoded) <= max_bytes:
        return markdown, None
    notice = (
        "\n\n[Truncated: Notion note exceeded ColdMemory's 1 MiB per-note limit; "
        "open source_url in Notion for the full content.]\n"
    )
    notice_bytes = notice.encode("utf-8")
    budget = max(0, max_bytes - len(notice_bytes))
    trimmed = encoded[:budget].decode("utf-8", "ignore").rstrip()
    bounded = trimmed + notice
    # Safety check in case rstrip/re-encode changed anything.
    while len(bounded.encode("utf-8")) > max_bytes and trimmed:
        trimmed = trimmed[:-64].rstrip()
        bounded = trimmed + notice
    warning = (
        f"note '{rel_path}' exceeded ColdMemory's {max_bytes} byte limit ({len(encoded)} bytes) "
        "and was truncated so ColdMemory can still index it"
    )
    return bounded, warning


def _require_item_id(obj: dict[str, Any], *, context: str) -> str:
    """Fail closed when a Notion search/query item has a missing or malformed ID."""
    raw_id = obj.get("id")
    if not isinstance(raw_id, str):
        raise NotionApiError(f"Notion API returned an item with a missing ID in {context}.")
    try:
        return normalize_notion_id(raw_id)
    except ValueError:
        raise NotionApiError(f"Notion API returned an item with an invalid ID in {context}.") from None


# ---------------------------------------------------------------------------
# Core incremental sync engine
# ---------------------------------------------------------------------------


def _is_archived_or_trashed(obj: dict[str, Any]) -> bool:
    return bool(obj.get("archived")) or bool(obj.get("in_trash"))


def _matches_since(obj: dict[str, Any], since_dt: datetime | None) -> bool:
    if since_dt is None:
        return True
    raw = obj.get("last_edited_time")
    if not isinstance(raw, str) or not raw.strip():
        return True
    try:
        return parse_iso_utc(raw, label="last_edited_time") >= since_dt
    except ValueError:
        return True


def _plan_and_sync(
    client: NotionClient,
    out_dir: Path,
    state: dict[str, Any],
    *,
    dry_run: bool,
    since_dt: datetime | None,
    database_ids: list[str] | None,
    max_depth: int,
    max_note_bytes: int = MAX_NOTE_BYTES,
) -> dict[str, Any]:
    prev_items: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in state.get("items", {}).items() if isinstance(v, dict)
    }
    new_items: dict[str, dict[str, Any]] = {k: dict(v) for k, v in prev_items.items()}

    pages_by_id: dict[str, dict[str, Any]] = {}
    databases_by_id: dict[str, dict[str, Any]] = {}
    db_rows: dict[str, list[dict[str, Any]]] = {}
    archived_seen: set[str] = set()
    inventory_ids: set[str] = set()
    complete_db_ids: set[str] = set()
    search_complete = False
    scoped_db_ids: set[str] | None = None

    if database_ids is not None:
        scoped_db_ids = {normalize_notion_id(did) for did in database_ids}
        for db_id in sorted(scoped_db_ids):
            try:
                db_obj = client.get_database(db_id)
            except NotionApiError as exc:
                if exc.status_code == 404:
                    archived_seen.add(db_id)
                    continue
                raise
            _require_item_id(db_obj, context="GET /databases")
            if _is_archived_or_trashed(db_obj):
                archived_seen.add(db_id)
                continue
            databases_by_id[db_id] = db_obj
            inventory_ids.add(db_id)
            rows = list(client.query_database(db_id))
            complete_db_ids.add(db_id)
            db_rows[db_id] = rows
            for row in rows:
                rid = _require_item_id(row, context="POST /databases/query")
                if _is_archived_or_trashed(row):
                    archived_seen.add(rid)
                    continue
                inventory_ids.add(rid)
                if not _matches_since(row, since_dt):
                    continue
                pages_by_id[rid] = row
    else:
        search_complete = True
        for obj in client.search():
            norm_id = _require_item_id(obj, context="POST /search")
            if _is_archived_or_trashed(obj):
                archived_seen.add(norm_id)
                continue
            # Search results are sorted descending by last_edited_time, so stop early once older than --since.
            if since_dt is not None and not _matches_since(obj, since_dt):
                search_complete = False
                break
            inventory_ids.add(norm_id)
            obj_type = obj.get("object")
            if obj_type == "page":
                pages_by_id[norm_id] = obj
            elif obj_type == "database":
                databases_by_id[norm_id] = obj

        # Query discovered databases to capture rows and build readable database index notes.
        for db_id in sorted(databases_by_id):
            rows = list(client.query_database(db_id))
            complete_db_ids.add(db_id)
            db_rows[db_id] = rows
            for row in rows:
                rid = _require_item_id(row, context="POST /databases/query")
                if _is_archived_or_trashed(row):
                    archived_seen.add(rid)
                    continue
                inventory_ids.add(rid)
                if since_dt is not None and not _matches_since(row, since_dt):
                    continue
                existing = pages_by_id.get(rid)
                if existing is None or str(row.get("last_edited_time") or "") >= str(existing.get("last_edited_time") or ""):
                    pages_by_id[rid] = row

    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []
    retired: list[str] = []
    databases_synced: list[str] = []
    warnings: list[str] = []

    token_secret = client._token

    # 1. Sync pages incrementally (skip block fetches when last_edited_time and file are unchanged).
    for page_id in sorted(pages_by_id):
        page = pages_by_id[page_id]
        title = scrub_token(extract_page_title(page), token_secret)
        last_edited = scrub_token(str(page.get("last_edited_time") or "").strip(), token_secret)
        rel_path = safe_note_filename(title, page_id)
        db_id = _parent_database_id(page)
        prev = prev_items.get(page_id)

        if (
            prev is not None
            and not prev.get("pending")
            and prev.get("kind") == "page"
            and prev.get("last_edited_time") == last_edited
            and isinstance(prev.get("rel_path"), str)
            and prev.get("rel_path") == rel_path
            and (out_dir / prev["rel_path"]).is_file()
        ):
            unchanged.append(rel_path)
            continue

        # Refuse to overwrite untracked pre-existing files (checked before fetching or writing).
        if out_dir.is_dir():
            _assert_no_untracked_collision(out_dir, rel_path, prev)

        if prev is None:
            added.append(rel_path)
        else:
            updated.append(rel_path)

        if not dry_run:
            blocks = client.fetch_block_tree(page_id, max_depth=max_depth)
            markdown = render_page_markdown(page, blocks, token_to_scrub=token_secret)
            markdown, size_warning = _bound_note_markdown(markdown, rel_path=rel_path, max_bytes=max_note_bytes)
            if size_warning:
                warnings.append(size_warning)
            target = _assert_no_untracked_collision(out_dir, rel_path, prev)
            source_url = _scrub_source_url(page.get("url"), page_id, token_secret)

            # Write-ahead ownership record BEFORE publishing target so crashes never strand untracked files.
            wal_entry = (
                dict(prev)
                if prev is not None
                else {
                    "kind": "page",
                    "title": title,
                    "last_edited_time": "",
                    "rel_path": rel_path,
                    "database_id": db_id,
                    "source_url": source_url,
                }
            )
            wal_entry["pending"] = True
            wal_entry["pending_rel_path"] = rel_path
            new_items[page_id] = wal_entry
            _persist_state(out_dir, new_items, token_to_scrub=token_secret)

            _atomic_write_text(target, markdown, mode=0o600)
            old_paths = (
                {
                    p
                    for p in (prev.get("rel_path"), prev.get("pending_rel_path"))
                    if isinstance(p, str) and p and p != rel_path
                }
                if prev is not None
                else set()
            )
            for old_rel in sorted(old_paths):
                old_target = _ensure_safe_child(out_dir, old_rel)
                old_target.unlink(missing_ok=True)
            new_items[page_id] = {
                "kind": "page",
                "title": title,
                "last_edited_time": last_edited,
                "rel_path": rel_path,
                "database_id": db_id,
                "source_url": source_url,
            }
            _persist_state(out_dir, new_items, token_to_scrub=token_secret)

    # 2. Sync database index pages (render only in-window or already-mirrored rows so --since never links missing files).
    for db_id in sorted(databases_by_id):
        db = databases_by_id[db_id]
        title = scrub_token(extract_database_title(db), token_secret)
        rows = db_rows.get(db_id, [])
        visible_rows: list[dict[str, Any]] = []
        for row in rows:
            if _is_archived_or_trashed(row):
                continue
            rid = _require_item_id(row, context="POST /databases/query")
            if since_dt is None or rid in pages_by_id:
                visible_rows.append(row)
                continue
            tracked = prev_items.get(rid) if dry_run else new_items.get(rid)
            if tracked and isinstance(tracked.get("rel_path"), str) and (out_dir / tracked["rel_path"]).is_file():
                visible_rows.append(row)

        active_row_sig = sorted(
            f"{normalize_notion_id(str(r.get('id') or ''))}:{r.get('last_edited_time') or ''}"
            for r in visible_rows
        )
        db_stamp = scrub_token(
            f"{db.get('last_edited_time') or ''}|{len(active_row_sig)}|{','.join(active_row_sig)}",
            token_secret,
        )
        rel_path = safe_note_filename(title, db_id, prefix="db")
        prev = prev_items.get(db_id)
        databases_synced.append(rel_path)

        if (
            prev is not None
            and not prev.get("pending")
            and prev.get("kind") == "database"
            and prev.get("last_edited_time") == db_stamp
            and prev.get("rel_path") == rel_path
            and (out_dir / prev["rel_path"]).is_file()
        ):
            unchanged.append(rel_path)
            continue

        if out_dir.is_dir():
            _assert_no_untracked_collision(out_dir, rel_path, prev)

        if prev is None:
            added.append(rel_path)
        else:
            updated.append(rel_path)

        if not dry_run:
            markdown = render_database_markdown(db, visible_rows, token_to_scrub=token_secret)
            markdown, size_warning = _bound_note_markdown(markdown, rel_path=rel_path, max_bytes=max_note_bytes)
            if size_warning:
                warnings.append(size_warning)
            target = _assert_no_untracked_collision(out_dir, rel_path, prev)
            source_url = _scrub_source_url(db.get("url"), db_id, token_secret)

            wal_entry = (
                dict(prev)
                if prev is not None
                else {
                    "kind": "database",
                    "title": title,
                    "last_edited_time": "",
                    "rel_path": rel_path,
                    "database_id": db_id,
                    "source_url": source_url,
                }
            )
            wal_entry["pending"] = True
            wal_entry["pending_rel_path"] = rel_path
            new_items[db_id] = wal_entry
            _persist_state(out_dir, new_items, token_to_scrub=token_secret)

            _atomic_write_text(target, markdown, mode=0o600)
            old_paths = (
                {
                    p
                    for p in (prev.get("rel_path"), prev.get("pending_rel_path"))
                    if isinstance(p, str) and p and p != rel_path
                }
                if prev is not None
                else set()
            )
            for old_rel in sorted(old_paths):
                old_target = _ensure_safe_child(out_dir, old_rel)
                old_target.unlink(missing_ok=True)
            new_items[db_id] = {
                "kind": "database",
                "title": title,
                "last_edited_time": db_stamp,
                "rel_path": rel_path,
                "database_id": db_id,
                "source_url": source_url,
            }
            _persist_state(out_dir, new_items, token_to_scrub=token_secret)

    # 3. Retire deleted, archived, trashed, or unshared items whenever inventory for their scope is complete.
    complete_workspace = scoped_db_ids is None and search_complete
    for item_id, prev in sorted(prev_items.items()):
        should_retire = False
        if item_id in archived_seen or prev.get("database_id") in archived_seen:
            should_retire = True
        elif item_id not in inventory_ids:
            if complete_workspace:
                should_retire = True
            elif prev.get("database_id") in complete_db_ids:
                should_retire = True
            elif scoped_db_ids is not None and item_id in scoped_db_ids:
                should_retire = True

        if not should_retire:
            continue

        paths_to_remove = []
        for candidate_rel in (prev.get("rel_path"), prev.get("pending_rel_path")):
            if isinstance(candidate_rel, str) and candidate_rel and candidate_rel not in paths_to_remove:
                paths_to_remove.append(candidate_rel)
        if paths_to_remove:
            retired.append(paths_to_remove[0])
            if not dry_run:
                for rel_to_remove in paths_to_remove:
                    target = _ensure_safe_child(out_dir, rel_to_remove)
                    target.unlink(missing_ok=True)
        if not dry_run:
            new_items.pop(item_id, None)

    if not dry_run:
        _persist_state(out_dir, new_items, token_to_scrub=token_secret)

    return {
        "added": len(added),
        "updated": len(updated),
        "unchanged": len(unchanged),
        "retired": len(retired),
        "databases": len(databases_synced),
        "total_tracked": len(new_items) if not dry_run else (len(prev_items) + len(added) - len(retired)),
        "warnings": warnings,
        "files": {
            "added": added,
            "updated": updated,
            "unchanged": unchanged,
            "retired": retired,
        },
    }


def sync_notion(
    out_dir: Path | str,
    *,
    token: str | None = None,
    token_env: str | None = None,
    token_file: Path | str | None = None,
    dry_run: bool = False,
    since: str | None = None,
    database_ids: list[str] | None = None,
    max_depth: int = MAX_BLOCK_DEPTH,
    client: NotionClient | None = None,
    env: dict[str, str] | None = None,
    home: Path | str | None = None,
) -> dict[str, Any]:
    """Sync a Notion workspace (or specific databases) into a local Markdown mirror folder."""
    started = time.perf_counter()
    target_dir = Path(out_dir).expanduser().absolute()
    _verify_no_symlink_ancestors(target_dir)
    if target_dir.is_symlink():
        raise NotionSecurityError(f"Refusing symlinked Notion mirror folder: {target_dir}")
    if target_dir.exists() and not target_dir.is_dir():
        raise NotionSyncError(f"Notion mirror path is not a directory: {target_dir}")

    since_dt = parse_iso_utc(since, label="--since") if since else None
    normalized_dbs = _parse_database_ids(database_ids) if database_ids is not None else None

    if client is None:
        if token is not None:
            resolved_token, token_source = token.strip(), "direct"
        else:
            resolved_token, token_source = resolve_notion_token(
                token_env=token_env,
                token_file=token_file,
                env=env,
                home=home,
            )
        client = NotionClient(resolved_token)
    else:
        token_source = "client"

    if dry_run:
        state = load_sync_state(target_dir) if target_dir.is_dir() else _empty_state()
        summary = _plan_and_sync(
            client,
            target_dir,
            state,
            dry_run=True,
            since_dt=since_dt,
            database_ids=normalized_dbs,
            max_depth=max_depth,
        )
    else:
        with _mirror_lock(target_dir):
            state = load_sync_state(target_dir)
            summary = _plan_and_sync(
                client,
                target_dir,
                state,
                dry_run=False,
                since_dt=since_dt,
                database_ids=normalized_dbs,
                max_depth=max_depth,
            )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    return {
        "out": str(target_dir),
        "dry_run": bool(dry_run),
        "since": since,
        "database_ids": normalized_dbs or [],
        "token_source": token_source,
        "elapsed_ms": elapsed_ms,
        **summary,
    }


# ---------------------------------------------------------------------------
# Reindex integration with ColdMemory store
# ---------------------------------------------------------------------------


def _resolved_str(path: Path | str) -> str:
    p = Path(path).expanduser()
    try:
        return str(p.resolve())
    except OSError:
        return str(p.absolute())


def _retire_empty_bundle(store_path: Path, bid: str) -> dict[str, Any] | None:
    """Surgically clear an unsigned, untrained private bundle when all source notes were retired.

    Preserves ``lock``, ``queue.jsonl``, and any unrelated files in the bundle folder;
    removes only ``current.json`` and compiled hex revision directories.
    """
    import shutil
    from . import cartridge_spec as spec
    from . import ingest, init_cmd, sync_cmd

    with init_cmd._store_init_lock(store_path):
        home_bundle = spec._home(store_path, bid, create=False)
        with spec._locked(home_bundle):
            live = spec.load(store_path, bid)
            if (
                live.manifest.get("scope") != "private"
                or live.manifest.get("version") != 1
                or live.trained
                or sync_cmd._has_retained_signed_or_trained(store_path, bid)
            ):
                return None
            corpus = ingest.Corpus(live.sources)
            corpus.refresh()
            if corpus.notes:
                return None
            current_ptr = home_bundle / "current.json"
            if os.path.lexists(current_ptr) and not current_ptr.is_symlink():
                current_ptr.unlink(missing_ok=True)
            for entry in list(home_bundle.iterdir()):
                if spec.HEX.fullmatch(entry.name) and not entry.is_symlink() and entry.is_dir():
                    shutil.rmtree(entry)
            return {
                "id": bid,
                "status": "retired_empty",
                "previous_revision": live.revision,
                "notes": 0,
            }


def reindex_notion_mirror(
    out_dir: Path | str,
    *,
    store: Path | str | None = None,
    bundle_id: str | None = None,
    allow_retire_empty: bool = False,
    home: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Refresh ColdMemory bundles that track ``out_dir``, or compile a new ``notion`` bundle."""
    from . import cartridge_spec as spec
    from . import ingest, init_cmd, sync_cmd

    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    mirror_path = Path(out_dir).expanduser().absolute()
    mirror_resolved = _resolved_str(mirror_path)
    store_path = (
        Path(store).expanduser().absolute()
        if store
        else init_cmd.default_store(home=home_dir, env=env_map)
    )

    init_cmd._check_store_outside_sources(
        store_path,
        [ingest.Source("notion", mirror_path.name or "notion", str(mirror_path))],
    )

    # Check whether an existing local bundle in store_path already tracks this mirror folder.
    matching_ids: list[str] = []
    if store_path.is_dir():
        spec._check_private(store_path, directory=True)
        if bundle_id:
            ident = spec.slug(bundle_id)
            existing_ids = [ident] if (store_path / ident / "current.json").is_file() else []
        else:
            existing_ids = sync_cmd._discover_bundle_ids(store_path)
        for bid in existing_ids:
            try:
                loaded = spec.load(store_path, bid)
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if any(_resolved_str(src.root) == mirror_resolved for src in loaded.sources):
                matching_ids.append(bid)

    if matching_ids:
        updated_bundles: list[dict[str, Any]] = []
        for bid in matching_ids:
            ns = type("_SyncArgs", (), {"store": str(store_path), "id": bid, "sessions": False, "sessions_out": None})()
            payload, _ = sync_cmd.sync_store(ns, home=home_dir, env=env_map)
            for item in payload.get("bundles", []):
                if item.get("status") == "skipped_empty" and allow_retire_empty:
                    retired_info = _retire_empty_bundle(store_path, bid)
                    updated_bundles.append(retired_info if retired_info is not None else item)
                else:
                    updated_bundles.append(item)
        return {
            "store": str(store_path),
            "mode": "synced_existing",
            "bundles": updated_bundles,
        }

    # No existing bundle tracks this mirror folder yet; compile a new local unsigned private bundle.
    sources = [ingest.Source("notion", mirror_path.name or "notion", str(mirror_path.resolve()))]
    corpus = ingest.Corpus(sources)
    corpus.refresh()
    if not corpus.notes:
        return {
            "store": str(store_path),
            "mode": "skipped_empty",
            "bundles": [],
        }

    init_cmd._ensure_private_store(store_path)
    with init_cmd._store_init_lock(store_path):
        chosen_id, _, _ = init_cmd._resolve_bundle_id(
            store_path,
            bundle_id,
            sources,
            force=False,
            default_id="notion",
        )
        home_bundle = spec._home(store_path, chosen_id, create=True)
        with spec._locked(home_bundle):
            compiled = spec._compile_bundle_locked(store_path, chosen_id, sources, "private", corpus=corpus)
            spec.warm_index(compiled)
    return {
        "store": str(store_path),
        "mode": "compiled_new",
        "bundles": [
            {
                "id": chosen_id,
                "status": "updated",
                "revision": compiled.revision,
                "notes": len(corpus.notes),
            }
        ],
    }


# ---------------------------------------------------------------------------
# CLI subcommand: coldmemory sync-notion
# ---------------------------------------------------------------------------


def _parse_database_ids(raw_values: list[str] | None) -> list[str] | None:
    if raw_values is None:
        return None
    if len(raw_values) == 0:
        raise ValueError("--database-id must include at least one valid Notion database ID")
    ids: list[str] = []
    for item in raw_values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("--database-id must include at least one valid Notion database ID")
        parts = item.split(",")
        for part in parts:
            cleaned = part.strip()
            if not cleaned:
                raise ValueError("--database-id contains an empty entry; pass valid Notion database ID(s)")
            ids.append(normalize_notion_id(cleaned))
    if not ids:
        raise ValueError("--database-id must include at least one valid Notion database ID")
    return ids


def run(args, *, home=None, env=None, stdout=None, client: NotionClient | None = None) -> int:
    """Execute ``coldmemory sync-notion`` and print a plain-English or JSON summary."""
    out_stream = sys.stdout if stdout is None else stdout
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)

    out_dir = (
        Path(args.out).expanduser().absolute()
        if getattr(args, "out", None)
        else default_notion_out(home=home_dir, env=env_map)
    )
    db_ids = _parse_database_ids(getattr(args, "database_id", None))
    dry_run = bool(getattr(args, "dry_run", False))
    reindex = bool(getattr(args, "reindex", False))

    result = sync_notion(
        out_dir,
        token_env=getattr(args, "token_env", None),
        dry_run=dry_run,
        since=getattr(args, "since", None),
        database_ids=db_ids,
        client=client,
        env=env_map,
        home=home_dir,
    )

    reindex_result = None
    if reindex and not dry_run:
        reindex_result = reindex_notion_mirror(
            out_dir,
            store=getattr(args, "store", None),
            bundle_id=getattr(args, "id", None),
            allow_retire_empty=bool(result.get("retired", 0) > 0),
            home=home_dir,
            env=env_map,
        )
        result["reindex"] = reindex_result
        for item in reindex_result.get("bundles") or []:
            st = item.get("status")
            if st in ("skipped_signed", "skipped_trained", "skipped_retained_signed_or_trained"):
                result.setdefault("warnings", []).append(
                    f"bundle '{item['id']}' was NOT refreshed ({st}); recompile and sign explicitly to update signed or trained bundles"
                )
    elif reindex and dry_run:
        result["reindex"] = {"skipped": "dry_run"}

    if getattr(args, "json", False):
        print(json.dumps(result, indent=2), file=out_stream)
        return 0

    elapsed_ms = result["elapsed_ms"]
    if dry_run:
        print(f"Notion sync dry run ({elapsed_ms:.1f} ms) - no files written or removed", file=out_stream)
        print(f"  Mirror:    {result['out']}", file=out_stream)
        print(
            f"  Pages:     {result['added']} to add, {result['updated']} to update, "
            f"{result['unchanged']} unchanged, {result['retired']} to remove",
            file=out_stream,
        )
        if result["databases"]:
            print(f"  Databases: {result['databases']} discovered", file=out_stream)
        if reindex:
            print("  Reindex:   skipped during dry run", file=out_stream)
        return 0

    print(f"Notion sync complete ({elapsed_ms:.1f} ms) - {result['out']}", file=out_stream)
    print(
        f"  Pages:     {result['added']} added, {result['updated']} updated, "
        f"{result['unchanged']} unchanged, {result['retired']} removed",
        file=out_stream,
    )
    if result["databases"]:
        print(f"  Databases: {result['databases']} synced", file=out_stream)
    if reindex_result is not None:
        bundles = reindex_result.get("bundles") or []
        if not bundles:
            print(
                f"  Reindex:   no notes to index in {reindex_result['store']} ({reindex_result['mode']})",
                file=out_stream,
            )
        for item in bundles:
            bid = item["id"]
            st = item["status"]
            if st == "updated":
                print(
                    f"  Reindex:   bundle '{bid}' updated ({item['notes']} notes, rev {item['revision'][:12]})",
                    file=out_stream,
                )
            elif st == "unchanged":
                print(
                    f"  Reindex:   bundle '{bid}' unchanged ({item['notes']} notes, rev {item['revision'][:12]})",
                    file=out_stream,
                )
            elif st == "retired_empty":
                print(
                    f"  Reindex:   bundle '{bid}' cleared (0 notes remaining; deleted pages forgotten)",
                    file=out_stream,
                )
            elif st in ("skipped_signed", "skipped_trained", "skipped_retained_signed_or_trained"):
                print(
                    f"  Reindex:   WARNING: bundle '{bid}' skipped ({st}; recompile and sign explicitly to update)",
                    file=out_stream,
                )
            else:
                print(f"  Reindex:   bundle '{bid}' ({st})", file=out_stream)
    for warning in result.get("warnings") or []:
        print(f"  Warning:   {warning}", file=out_stream)
    return 0


def register(commands):
    sub = commands.add_parser(
        "sync-notion",
        help="sync shared Notion pages and databases into a local Markdown mirror for ColdMemory",
    )
    sub.set_defaults(run=run)
    sub.add_argument(
        "--out",
        help="folder for synced Notion Markdown files (default: $XDG_DATA_HOME/coldmemory-notion or ~/.local/share/coldmemory-notion)",
    )
    sub.add_argument(
        "--dry-run",
        action="store_true",
        help="preview pages to add, update, or remove without writing or deleting files",
    )
    sub.add_argument(
        "--token-env",
        help="environment variable holding your Notion integration token (default: COLDMEMORY_NOTION_TOKEN, then NOTION_TOKEN)",
    )
    sub.add_argument(
        "--since",
        help="only sync pages edited on or after this ISO-8601 date or timestamp (for example 2026-12-01)",
    )
    sub.add_argument(
        "--database-id",
        action="append",
        help="sync only a specific Notion database ID (repeatable)",
    )
    sub.add_argument(
        "--reindex",
        action="store_true",
        help="immediately refresh the ColdMemory store after syncing",
    )
    sub.add_argument(
        "--store",
        help="ColdMemory store folder for --reindex (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)",
    )
    sub.add_argument(
        "--id",
        help="bundle ID to update or create when --reindex is set",
    )
    sub.add_argument(
        "--json",
        action="store_true",
        help="print a structured JSON sync summary",
    )
    return sub
