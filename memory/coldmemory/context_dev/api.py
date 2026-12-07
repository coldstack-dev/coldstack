"""Pure-stdlib Context.dev HTTP client supporting Keyless, Native PKCE OAuth, BYOK, Parse, and Monitors."""

from __future__ import annotations

import json
import mimetypes
import posixpath
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .oauth import AuthMode, ContextAuthError, ContextAuthManager
from .security import (
    DEFAULT_API_HOST,
    NoRedirectHandler,
    SecurityError,
    read_regular_file_bytes,
    scrub_secret,
    validate_endpoint_url,
    validate_public_url,
)

DEFAULT_API_BASE = "https://api.context.dev/v1"
DEFAULT_READER_BASE = "https://r.context.dev"
MAX_JSON_RESPONSE_BYTES = 30 * 1024 * 1024
MAX_PARSE_FILE_BYTES = 50 * 1024 * 1024
MONITOR_SCHEDULES = {
    "hourly": (1, "hours"),
    "every_6_hours": (6, "hours"),
    "daily": (1, "days"),
    "weekly": (7, "days"),
    "monthly": (30, "days"),
}


class ContextApiError(RuntimeError):
    """Raised on Context.dev HTTP or payload errors (never exposes bearer tokens)."""

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class ZdrOcrConflictError(ContextApiError):
    """Raised fail-closed when ZDR conflicts with PDF OCR (Context.dev skips OCR under zdr=enabled)."""


def _read_http_error(exc: urllib.error.HTTPError, token: str | None) -> tuple[str | None, str]:
    """Read, close, and scrub an HTTPError body into (error_code, detail)."""
    err_code = None
    try:
        err_text = exc.read(4096).decode("utf-8", errors="replace").strip()
        err_obj = json.loads(err_text) if err_text else {}
        if isinstance(err_obj, dict):
            err_code = str(err_obj.get("error_code") or err_obj.get("code") or err_obj.get("error") or "") or None
            detail = str(err_obj.get("message") or err_obj.get("error_description") or err_text)
        else:
            detail = err_text
    except (OSError, ValueError):
        detail = str(exc.reason or f"HTTP {exc.code}")
    finally:
        exc.close()
    if err_code:
        err_code = scrub_secret(err_code, token)
    return err_code, scrub_secret(detail, token)


@dataclass
class CreditLedger:
    total_credits: int = 0
    calls: list[dict[str, Any]] = field(default_factory=list)

    def record(self, *, endpoint: str, credits: int, auth_mode: str, request_id: str | None, note: str) -> None:
        self.total_credits += max(0, int(credits))
        self.calls.append(
            {
                "endpoint": endpoint,
                "credits": max(0, int(credits)),
                "auth_mode": auth_mode,
                "request_id": request_id,
                "note": note,
            }
        )


class ContextApiClient:
    """Zero-dependency Context.dev API client wired to ContextAuthManager."""

    def __init__(
        self,
        auth: ContextAuthManager | None = None,
        *,
        api_base: str = DEFAULT_API_BASE,
        reader_base: str = DEFAULT_READER_BASE,
        allow_loopback_http: bool = False,
        timeout_s: float = 45.0,
        resolve_dns: bool | None = None,
    ) -> None:
        self.auth = auth or ContextAuthManager(allow_loopback_http=allow_loopback_http)
        self.api_base = validate_endpoint_url(
            api_base.rstrip("/"),
            allowed_hosts=(DEFAULT_API_HOST,),
            allow_loopback_http=allow_loopback_http,
        ).rstrip("/")
        self.reader_base = validate_endpoint_url(
            reader_base.rstrip("/"),
            allowed_hosts=("r.context.dev",),
            allow_loopback_http=allow_loopback_http,
        ).rstrip("/")
        self.allow_loopback_http = allow_loopback_http
        self.resolve_dns = (not allow_loopback_http) if resolve_dns is None else bool(resolve_dns)
        self.timeout_s = float(timeout_s)
        self.ledger = CreditLedger()

    def _build_url(self, path: str, query: dict[str, Any] | None = None) -> str:
        clean_path = "/" + path.lstrip("/")
        url = f"{self.api_base}{clean_path}"
        if query:
            pairs: list[tuple[str, str]] = []
            for k, v in query.items():
                if v is None:
                    continue
                if isinstance(v, bool):
                    pairs.append((k, "true" if v else "false"))
                else:
                    pairs.append((k, str(v)))
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"
        return url

    def _assert_oauth_allowed(self, path: str, json_body: dict[str, Any] | None, raw_body: bytes | None) -> None:
        norm_path = posixpath.normpath("/" + urllib.parse.unquote(path).lstrip("/"))
        if "/org/browser/profiles" in norm_path:
            self.auth.assert_feature_allowed("browser_profiles")
        body = json_body
        if body is None and raw_body is not None and norm_path.split("?", 1)[0].endswith("/web/scrape"):
            if self.auth.current_auth_mode() != AuthMode.OAUTH:
                return
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise ContextAuthError("Refusing unparseable raw /web/scrape body under OAuth.") from None
            if not isinstance(body, dict):
                raise ContextAuthError("Refusing non-object raw /web/scrape body under OAuth.")
        if isinstance(body, dict):
            sp = body.get("sharedParams")
            if isinstance(sp, dict) and sp.get("profile"):
                self.auth.assert_feature_allowed("browser_profiles")

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
        required_scope: str | None = "data:execute",
        allow_keyless: bool = False,
        expect_zdr: bool = False,
        note: str = "",
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Execute an HTTP request against Context.dev API with automatic locked OAuth refresh retry on 401."""
        self._assert_oauth_allowed(path, json_body, raw_body)

        url = self._build_url(path, query=query)
        mode, token = self.auth.get_bearer_token(required_scope=required_scope, allow_keyless=allow_keyless)

        for attempt in range(2):
            headers = {
                "Accept": "application/json",
                "User-Agent": "coldstack-context/0.1",
            }
            if token:
                headers["Authorization"] = f"Bearer {token}"
            body_bytes = raw_body
            if json_body is not None:
                body_bytes = json.dumps(json_body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            elif content_type:
                headers["Content-Type"] = content_type

            req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
            opener = urllib.request.build_opener(NoRedirectHandler)
            try:
                with opener.open(req, timeout=float(timeout_s or self.timeout_s)) as resp:
                    if expect_zdr:
                        if (resp.headers.get("X-Context-ZDR") or "").strip().lower() != "true":
                            raise ContextApiError(
                                f"Requested ZDR on {path} but server did not confirm X-Context-ZDR: true.",
                                status_code=int(resp.status),
                                error_code="ZDR_UNCONFIRMED",
                            )
                    raw = resp.read(MAX_JSON_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_JSON_RESPONSE_BYTES:
                        raise ContextApiError(f"Context.dev response exceeded {MAX_JSON_RESPONSE_BYTES} bytes on {path}.")
                    text = scrub_secret(raw.decode("utf-8", errors="replace"), token)
                    parsed = json.loads(text) if text.strip() else {}
                    if not isinstance(parsed, dict):
                        raise ContextApiError(f"Unexpected non-object JSON payload from {path}.")
                    credits_used = 0
                    km = parsed.get("key_metadata")
                    if isinstance(km, dict) and isinstance(km.get("credits_consumed"), (int, float)):
                        credits_used = int(km["credits_consumed"])
                    elif isinstance(parsed.get("credits_used"), (int, float)):
                        credits_used = int(parsed["credits_used"])
                    req_id = parsed.get("request_id") if isinstance(parsed.get("request_id"), str) else None
                    self.ledger.record(
                        endpoint=f"{method.upper()} {path}",
                        credits=credits_used,
                        auth_mode=mode.value,
                        request_id=req_id,
                        note=note,
                    )
                    return parsed
            except urllib.error.HTTPError as exc:
                err_code, detail = _read_http_error(exc, token)
                if exc.code == 401 and mode == AuthMode.OAUTH and attempt == 0:
                    refreshed = self.auth.refresh_oauth_token(failed_access_token=token)
                    token = refreshed.access_token
                    continue
                if expect_zdr and err_code == "PDF_IMAGES_ONLY":
                    raise ZdrOcrConflictError(
                        "PDF contains scanned images only and Context.dev skips OCR when zdr=enabled. "
                        "Use local offline OCR for confidential documents, or explicitly disable ZDR for public documents.",
                        status_code=exc.code,
                        error_code=err_code,
                    ) from None
                raise ContextApiError(
                    f"{method.upper()} {path} failed (HTTP {exc.code}"
                    + (f", {err_code}" if err_code else "")
                    + f"): {detail[:260]}",
                    status_code=exc.code,
                    error_code=err_code,
                ) from None
            except urllib.error.URLError as exc:
                raise ContextApiError(
                    f"{method.upper()} {path} network error: {scrub_secret(str(exc.reason), token)}"
                ) from None

        raise ContextApiError(f"{method.upper()} {path} failed after OAuth refresh retry.")

    def _resolve(self, resolve_dns: bool | None) -> bool:
        return self.resolve_dns if resolve_dns is None else bool(resolve_dns)

    def shortcut_read(self, target_url: str, *, resolve_dns: bool | None = None) -> str:
        """Keyless 0-credit read via https://r.context.dev/<url> (no Authorization header sent)."""
        clean = validate_public_url(target_url, label="target URL", resolve_dns=self._resolve(resolve_dns))
        url = f"{self.reader_base}/{clean}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "text/markdown, text/plain;q=0.9", "User-Agent": "coldstack-context/0.1"},
            method="GET",
        )
        opener = urllib.request.build_opener(NoRedirectHandler)
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read(MAX_JSON_RESPONSE_BYTES + 1)
                if len(raw) > MAX_JSON_RESPONSE_BYTES:
                    raise ContextApiError("r.context.dev response exceeded max size.")
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    raise ContextApiError(f"r.context.dev returned empty content for {clean}.")
                self.ledger.record(
                    endpoint="GET r.context.dev",
                    credits=0,
                    auth_mode=AuthMode.KEYLESS.value,
                    request_id=resp.headers.get("X-Request-Id"),
                    note=f"shortcut_read:{clean}",
                )
                return text
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ContextApiError(f"r.context.dev HTTP {exc.code} for {clean}.", status_code=exc.code) from None
        except urllib.error.URLError as exc:
            raise ContextApiError(f"r.context.dev network error for {clean}: {exc.reason}") from None

    def scrape(
        self,
        url: str,
        *,
        markdown: bool = True,
        html: bool = False,
        highlights: str | bool | None = None,
        main_content_only: bool = True,
        parser: str | None = None,
        parser_params: dict[str, Any] | None = None,
        zdr: bool = False,
        max_age_ms: int | None = None,
        allow_keyless: bool = True,
        resolve_dns: bool | None = None,
        note: str = "scrape",
    ) -> dict[str, Any]:
        """Call POST /v1/web/scrape with SSRF validation and automatic keyless/keyed gating."""
        clean_url = validate_public_url(url, label="scrape URL", resolve_dns=self._resolve(resolve_dns))
        needs_auth = bool(parser or highlights or zdr or max_age_ms is not None)
        body: dict[str, Any] = {"url": clean_url}
        if parser:
            body["formats"] = {"parse": True}
            body["parseParams"] = {"type": "prebuilt", "parser": parser, **(parser_params or {})}
        else:
            formats: dict[str, Any] = {}
            if markdown:
                formats["markdown"] = {"mainContentOnly": True} if main_content_only else True
            if html:
                formats["html"] = True
            if highlights is True:
                formats["highlights"] = True
            elif isinstance(highlights, str) and highlights.strip():
                formats["highlights"] = {"query": highlights.strip()}
            body["formats"] = formats
        if zdr:
            body["zdr"] = "enabled"
        if max_age_ms is not None:
            body["maxAgeMs"] = int(max_age_ms)
        return self.request_json(
            "POST",
            "/web/scrape",
            json_body=body,
            required_scope="data:execute",
            allow_keyless=(allow_keyless and not needs_auth),
            expect_zdr=zdr,
            note=note,
        )

    def map_urls(
        self,
        domain: str,
        *,
        url_regex: str | None = None,
        search: str | None = None,
        zdr: bool = False,
        note: str = "map_urls",
    ) -> list[str]:
        """Call GET /v1/web/urls?domain=... and return deduplicated public URLs."""
        clean_domain = domain.strip().lower()
        if clean_domain.startswith(("http://", "https://")):
            clean_domain = (
                urllib.parse.urlsplit(validate_public_url(clean_domain, label="domain", resolve_dns=self.resolve_dns)).hostname or ""
            ).lower()
        else:
            validate_public_url(f"https://{clean_domain}", label="domain", resolve_dns=self.resolve_dns)
        query: dict[str, Any] = {"domain": clean_domain}
        if url_regex:
            query["urlRegex"] = url_regex
        if search:
            query["search"] = search
        if zdr:
            query["zdr"] = "enabled"
        resp = self.request_json("GET", "/web/urls", query=query, required_scope="data:execute", allow_keyless=False, expect_zdr=zdr, note=note)
        raw_items = resp.get("urls") or resp.get("data") or []
        out: list[str] = []
        seen: set[str] = set()
        for item in raw_items:
            u = item.get("url") if isinstance(item, dict) else (item if isinstance(item, str) else "")
            if not isinstance(u, str) or not u.strip():
                continue
            try:
                cu = validate_public_url(u, label="mapped URL", resolve_dns=False)
            except SecurityError:
                continue
            if cu not in seen:
                seen.add(cu)
                out.append(cu)
        return out

    def parse_document(
        self,
        file_path: str | Path,
        *,
        ocr: bool = False,
        include_numbered_pages: bool = True,
        start_page: int | None = None,
        end_page: int | None = None,
        zdr: bool = False,
        note: str = "parse_document",
        raw_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        """Upload a local PDF/DOCX/PPTX/XLSX to POST /v1/parse with strict ZDR-vs-OCR fail-closed guard."""
        if zdr and ocr:
            raise ZdrOcrConflictError(
                "Refused ocr=True with zdr=True: Context.dev skips PDF OCR when zdr=enabled. "
                "Keep scanned private PDFs on local offline OCR, or pass zdr=False explicitly for public documents."
            )
        p = Path(file_path).expanduser()
        data = (
            raw_bytes
            if raw_bytes is not None
            else read_regular_file_bytes(p, require_0600=False, reject_hardlinks=True, max_bytes=MAX_PARSE_FILE_BYTES)
        )
        if not data:
            raise SecurityError(f"Input document is empty: {p}")

        query: dict[str, Any] = {
            "ocr": ocr,
            "includeNumberedPages": include_numbered_pages,
        }
        ext = p.suffix.lstrip(".").lower()
        if ext:
            query["extension"] = ext
        if start_page is not None:
            query["pdf[start]"] = int(start_page)
        if end_page is not None:
            query["pdf[end]"] = int(end_page)
        if zdr:
            query["zdr"] = "enabled"
        return self.request_json(
            "POST",
            "/parse",
            query=query,
            raw_body=data,
            content_type=mimetypes.guess_type(p.name)[0] or "application/octet-stream",
            required_scope="data:execute",
            allow_keyless=False,
            expect_zdr=zdr,
            note=note,
            timeout_s=90.0,
        )

    def create_monitor(
        self,
        *,
        url: str,
        name: str,
        monitor_type: str = "page",
        schedule: str = "daily",
        instructions: str | None = None,
    ) -> dict[str, Any]:
        """Create a managed Context.dev monitor (page/sitemap = 1 cr/run)."""
        clean_url = validate_public_url(url, label="monitor URL", resolve_dns=self.resolve_dns)
        if monitor_type not in ("page", "sitemap"):
            raise ValueError("monitor_type must be 'page' or 'sitemap' for Living ColdMemory.")
        if schedule not in MONITOR_SCHEDULES:
            raise ValueError(f"schedule must be one of {sorted(MONITOR_SCHEDULES)}.")
        target: dict[str, Any] = {"type": monitor_type, "url": clean_url}
        if instructions and instructions.strip():
            if monitor_type == "sitemap":
                raise ValueError("Sitemap monitors only support exact change detection; instructions are not allowed.")
            target["instructions"] = instructions.strip()[:1000]
        frequency, unit = MONITOR_SCHEDULES[schedule]
        body: dict[str, Any] = {
            "name": name.strip()[:120],
            "target": target,
            "schedule": {"type": "interval", "frequency": frequency, "unit": unit},
        }
        return self.request_json(
            "POST",
            "/monitors",
            json_body=body,
            required_scope="monitors:write",
            allow_keyless=False,
            note=f"create_monitor:{monitor_type}",
        )

    def delete_monitor(self, monitor_id: str) -> dict[str, Any]:
        clean_id = urllib.parse.quote(monitor_id.strip(), safe="")
        if not clean_id:
            raise ValueError("monitor_id is required.")
        return self.request_json(
            "DELETE",
            f"/monitors/{clean_id}",
            required_scope="monitors:write",
            allow_keyless=False,
            note=f"delete_monitor:{clean_id}",
        )

    def get_monitor_changes(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        monitor_id: str | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Poll GET /v1/monitors/changes (0 credits! Works behind laptop NAT with zero public ports)."""
        query: dict[str, Any] = {
            "monitor_id": monitor_id or None,
            "limit": max(1, min(int(limit), 100)),
            "since": since or None,
            "until": until or None,
            "cursor": cursor or None,
        }
        return self.request_json(
            "GET",
            "/monitors/changes",
            query=query,
            required_scope="monitors:read",
            allow_keyless=False,
            note="poll_monitor_changes",
        )

    def get_monitor_runs(
        self,
        status: str | None = None,
        monitor_id: str | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List monitor runs via GET /v1/monitors/runs (e.g. status=failed or skipped)."""
        query: dict[str, Any] = {
            "status": status or None,
            "monitor_id": monitor_id or None,
            "limit": max(1, min(int(limit), 100)),
            "cursor": cursor or None,
        }
        return self.request_json(
            "GET",
            "/monitors/runs",
            query=query,
            required_scope="monitors:read",
            allow_keyless=False,
            note="list_monitor_runs",
        )
