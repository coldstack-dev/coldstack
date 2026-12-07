"""Context.dev Native PKCE OAuth 2.0 (loopback 127.0.0.1/callback) & auth manager (pure stdlib)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .security import (
    DEFAULT_OAUTH_HOST,
    NoRedirectHandler,
    atomic_write_text,
    ensure_private_dir,
    exclusive_file_lock,
    read_regular_file_bytes,
    scrub_secret,
    validate_endpoint_url,
)

AUTHORIZE_URL = "https://www.context.dev/oauth2/authorize"
TOKEN_URL = "https://www.context.dev/oauth2/token"
REVOKE_URL = "https://www.context.dev/oauth2/revoke"
DEFAULT_SCOPES = ("data:execute", "monitors:write")
DEFAULT_CALLBACK_TIMEOUT_S = 300.0
EXPIRY_SKEW_S = 60.0
MAX_OAUTH_RESPONSE_BYTES = 1024 * 1024


def default_token_path() -> Path:
    """Resolve ${XDG_CONFIG_HOME:-$HOME/.config}/coldstack/context-oauth.json."""
    xdg = (os.environ.get("XDG_CONFIG_HOME") or "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return base / "coldstack" / "context-oauth.json"


DEFAULT_TOKEN_PATH = default_token_path()


class AuthMode(str, Enum):
    OAUTH = "oauth"
    API_KEY = "api_key"
    KEYLESS = "keyless"


class ContextAuthError(RuntimeError):
    """Raised when Context.dev authentication, OAuth PKCE, refresh, or scope checks fail."""


@dataclass
class OAuthTokenRecord:
    client_id: str
    access_token: str
    refresh_token: str | None
    expires_at: float
    scope: str
    organization_id: str | None = None
    token_type: str = "Bearer"
    obtained_at: float = 0.0
    user: dict[str, Any] | None = None

    def is_expired(self, *, now: float | None = None, skew_s: float = EXPIRY_SKEW_S) -> bool:
        cur = time.time() if now is None else now
        return cur >= (self.expires_at - skew_s)

    def has_scope(self, needed: str) -> bool:
        granted = set(self.scope.split())
        if needed in granted:
            return True
        if needed == "monitors:read" and "monitors:write" in granted:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OAuthTokenRecord:
        if not isinstance(data, dict):
            raise ContextAuthError("Corrupt OAuth token store: expected JSON object.")
        tok = str(data.get("access_token") or "").strip()
        client_id = str(data.get("client_id") or "").strip()
        if not tok or not client_id:
            raise ContextAuthError("Corrupt OAuth token store: missing client_id or access_token.")
        refresh = data.get("refresh_token")
        return cls(
            client_id=client_id,
            access_token=tok,
            refresh_token=str(refresh).strip() if isinstance(refresh, str) and refresh.strip() else None,
            expires_at=float(data.get("expires_at") or 0.0),
            scope=str(data.get("scope") or ""),
            organization_id=str(data["organization_id"]) if data.get("organization_id") else None,
            token_type=str(data.get("token_type") or "Bearer"),
            obtained_at=float(data.get("obtained_at") or 0.0),
            user=data.get("user") if isinstance(data.get("user"), dict) else None,
        )


def pkce_challenge(verifier: str) -> str:
    """Compute RFC 7636 S256 Base64url code_challenge from verifier."""
    if not (43 <= len(verifier) <= 128):
        raise ValueError("PKCE code_verifier length must be between 43 and 128 characters.")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def pkce_pair() -> tuple[str, str]:
    """Generate a cryptographically random (code_verifier, code_challenge) S256 pair."""
    verifier = secrets.token_urlsafe(48)
    return verifier, pkce_challenge(verifier)


def build_authorize_url(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    scopes: tuple[str, ...] = DEFAULT_SCOPES,
    authorize_url: str = AUTHORIZE_URL,
    allow_loopback_http: bool = False,
) -> str:
    """Construct the Context.dev OAuth 2.0 PKCE authorization URL."""
    clean_id = (client_id or "").strip()
    if not clean_id:
        raise ContextAuthError("client_id is required for Context.dev Native OAuth.")
    base = validate_endpoint_url(
        authorize_url,
        allowed_hosts=(DEFAULT_OAUTH_HOST,),
        allow_loopback_http=allow_loopback_http,
    )
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": clean_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if scopes:
        params["scope"] = " ".join(scopes)
    return f"{base}?{urllib.parse.urlencode(params)}"


class _LoopbackCallbackServer:
    """Temporary one-shot HTTP server on 127.0.0.1:<ephemeral>/callback ignoring forged state."""

    def __init__(self, expected_state: str) -> None:
        self.expected_state = expected_state
        self.result: dict[str, str] | None = None
        self._event = threading.Event()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
                got_state = params.get("state", "")
                valid = parsed.path == "/callback" and bool(got_state) and secrets.compare_digest(
                    got_state, parent.expected_state
                )
                if not valid:
                    self._reply(400, "Unexpected request.")
                    return
                parent.result = params
                if params.get("code"):
                    self._reply(200, "Connected to Context.dev. You can close this tab.")
                else:
                    self._reply(200, "Context.dev connection cancelled. You can close this tab.")
                parent._event.set()

            def _reply(self, status: int, body: str) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self.port: int = int(self._httpd.server_address[1])
        self.redirect_uri: str = f"http://127.0.0.1:{self.port}/callback"
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return self.redirect_uri

    def wait(self, timeout_s: float = DEFAULT_CALLBACK_TIMEOUT_S) -> dict[str, str]:
        try:
            if not self._event.wait(timeout=timeout_s):
                raise ContextAuthError("Context.dev sign-in timed out before receiving callback.")
            assert self.result is not None
            return self.result
        finally:
            self.close()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class ContextAuthManager:
    """Manages Context.dev Native PKCE OAuth tokens, locked rotating refresh, BYOK keys, and keyless fallback."""

    def __init__(
        self,
        *,
        client_id: str | None = None,
        token_path: str | Path | None = None,
        api_key: str | None = None,
        key_file: str | Path | None = None,
        scopes: tuple[str, ...] = DEFAULT_SCOPES,
        authorize_url: str = AUTHORIZE_URL,
        token_url: str = TOKEN_URL,
        revoke_url: str = REVOKE_URL,
        allow_loopback_http: bool = False,
        timeout_s: float = 30.0,
    ) -> None:
        self.client_id = (client_id or os.environ.get("CONTEXT_DEV_OAUTH_CLIENT_ID") or "").strip() or None
        self.token_path = Path(token_path).expanduser() if token_path is not None else default_token_path()
        self.scopes = tuple(scopes)
        self.authorize_url = validate_endpoint_url(
            authorize_url,
            allowed_hosts=(DEFAULT_OAUTH_HOST,),
            allow_loopback_http=allow_loopback_http,
        )
        self.token_url = validate_endpoint_url(
            token_url,
            allowed_hosts=(DEFAULT_OAUTH_HOST,),
            allow_loopback_http=allow_loopback_http,
        )
        self.revoke_url = validate_endpoint_url(
            revoke_url,
            allowed_hosts=(DEFAULT_OAUTH_HOST,),
            allow_loopback_http=allow_loopback_http,
        )
        self.allow_loopback_http = allow_loopback_http
        self.timeout_s = float(timeout_s)
        self._api_key = self._resolve_static_api_key(api_key=api_key, key_file=key_file)

    @staticmethod
    def _resolve_static_api_key(*, api_key: str | None, key_file: str | Path | None) -> str | None:
        if api_key and api_key.strip():
            return api_key.strip()
        if key_file is not None:
            p = Path(key_file).expanduser()
            raw = read_regular_file_bytes(p, require_0600=True, reject_hardlinks=True, max_bytes=4096)
            val = raw.decode("utf-8").strip()
            if not val:
                raise ContextAuthError(f"API key file is empty: {p}")
            return val
        env_key = (os.environ.get("CONTEXT_DEV_API_KEY") or "").strip()
        return env_key or None

    def _lock_path(self) -> Path:
        return self.token_path.with_name(f".{self.token_path.name}.lock")

    def load_oauth_record(self) -> OAuthTokenRecord | None:
        if not self.token_path.exists() and not self.token_path.is_symlink():
            return None
        raw_bytes = read_regular_file_bytes(
            self.token_path,
            require_0600=True,
            reject_hardlinks=True,
            max_bytes=128 * 1024,
        )
        try:
            raw = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ContextAuthError(f"Failed to parse OAuth token file {self.token_path}: {exc}") from exc
        return OAuthTokenRecord.from_dict(raw)

    def _save_oauth_record(self, record: OAuthTokenRecord) -> None:
        ensure_private_dir(self.token_path.parent)
        atomic_write_text(
            self.token_path,
            json.dumps(record.to_dict(), indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def _post_form(
        self,
        url: str,
        form: dict[str, str],
        *,
        hide_secrets: tuple[str | None, ...] = (),
    ) -> tuple[int, dict[str, Any]]:
        data = urllib.parse.urlencode(form).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "coldstack-context-oauth/0.1",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(NoRedirectHandler)
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read(MAX_OAUTH_RESPONSE_BYTES + 1)
                if len(raw) > MAX_OAUTH_RESPONSE_BYTES:
                    raise ContextAuthError("OAuth endpoint response exceeded maximum allowed size.")
                text = raw.decode("utf-8", errors="replace").strip()
                payload = json.loads(text) if text else {}
                if not isinstance(payload, dict):
                    payload = {}
                return int(resp.status), payload
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                err_raw = exc.read(4096).decode("utf-8", errors="replace").strip()
                parsed = json.loads(err_raw) if err_raw else {}
                if isinstance(parsed, dict):
                    err_code = parsed.get("error") or ""
                    err_desc = parsed.get("error_description") or parsed.get("message") or ""
                    detail = f"{err_code}: {err_desc}".strip(": ") or err_raw
                else:
                    detail = err_raw
            except (OSError, ValueError):
                detail = str(exc.reason or f"HTTP {exc.code}")
            finally:
                exc.close()
            detail = scrub_secret(detail, *hide_secrets)
            raise ContextAuthError(f"OAuth request failed (HTTP {exc.code}): {detail[:240]}") from None
        except urllib.error.URLError as exc:
            raise ContextAuthError(f"OAuth request network failure: {scrub_secret(str(exc.reason), *hide_secrets)}") from None

    def _parse_token_response(
        self,
        payload: dict[str, Any],
        *,
        client_id: str,
        fallback_scope: str = "",
    ) -> OAuthTokenRecord:
        tok = str(payload.get("access_token") or "").strip()
        if not tok:
            raise ContextAuthError("Context.dev token response missing access_token.")
        now = time.time()
        expires_in = float(payload.get("expires_in") or 3600.0)
        refresh = payload.get("refresh_token")
        return OAuthTokenRecord(
            client_id=client_id,
            access_token=tok,
            refresh_token=str(refresh).strip() if isinstance(refresh, str) and refresh.strip() else None,
            expires_at=now + max(60.0, expires_in),
            scope=str(payload.get("scope") or fallback_scope),
            organization_id=str(payload["organization_id"]) if payload.get("organization_id") else None,
            token_type=str(payload.get("token_type") or "Bearer"),
            obtained_at=now,
            user=payload.get("user") if isinstance(payload.get("user"), dict) else None,
        )

    def login_pkce(
        self,
        *,
        client_id: str | None = None,
        scopes: tuple[str, ...] | None = None,
        open_browser: Callable[[str], object] = print,
        timeout_s: float = DEFAULT_CALLBACK_TIMEOUT_S,
    ) -> OAuthTokenRecord:
        """Run interactive Native PKCE S256 login on http://127.0.0.1:<port>/callback and persist 0600 tokens."""
        cid = (client_id or self.client_id or "").strip()
        if not cid:
            raise ContextAuthError("Missing Context.dev OAuth client_id (pass client_id or set CONTEXT_DEV_OAUTH_CLIENT_ID).")
        use_scopes = tuple(scopes) if scopes is not None else self.scopes
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(24)

        server = _LoopbackCallbackServer(expected_state=state)
        redirect_uri = server.start()
        try:
            auth_url = build_authorize_url(
                client_id=cid,
                redirect_uri=redirect_uri,
                state=state,
                code_challenge=challenge,
                scopes=use_scopes,
                authorize_url=self.authorize_url,
                allow_loopback_http=self.allow_loopback_http,
            )
            open_browser(auth_url)
            callback_params = server.wait(timeout_s=timeout_s)
        finally:
            server.close()

        code = (callback_params.get("code") or "").strip()
        if not code:
            err = callback_params.get("error") or "access_denied"
            desc = callback_params.get("error_description") or ""
            raise ContextAuthError(f"Context.dev OAuth sign-in did not succeed ({err}): {desc}".strip(": "))

        _, payload = self._post_form(
            self.token_url,
            {
                "grant_type": "authorization_code",
                "client_id": cid,
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
            },
            hide_secrets=(verifier, code),
        )
        record = self._parse_token_response(payload, client_id=cid, fallback_scope=" ".join(use_scopes))
        with exclusive_file_lock(self._lock_path(), private_dir=True):
            self._save_oauth_record(record)
        return record

    def refresh_oauth_token(self, *, failed_access_token: str | None = None) -> OAuthTokenRecord:
        """Rotate refresh token safely under an exclusive file lock so concurrent processes never reuse an old token."""
        with exclusive_file_lock(self._lock_path()):
            current = self.load_oauth_record()
            if current is None:
                raise ContextAuthError("No Context.dev OAuth connection found; run connect first.")
            if failed_access_token and current.access_token != failed_access_token and not current.is_expired():
                return current
            if failed_access_token is None and not current.is_expired():
                return current
            if not current.refresh_token:
                raise ContextAuthError("Context.dev OAuth token expired and has no refresh_token; reconnect required.")
            _, payload = self._post_form(
                self.token_url,
                {
                    "grant_type": "refresh_token",
                    "client_id": current.client_id,
                    "refresh_token": current.refresh_token,
                },
                hide_secrets=(current.refresh_token, current.access_token),
            )
            updated = self._parse_token_response(payload, client_id=current.client_id, fallback_scope=current.scope)
            if not updated.refresh_token:
                updated.refresh_token = current.refresh_token
            self._save_oauth_record(updated)
            return updated

    def revoke(self, *, force_local_delete: bool = False) -> bool:
        """Revoke the stored OAuth connection at Context.dev; delete local tokens ONLY after remote revoke succeeds (unless forced)."""
        if not self.token_path.exists() and not self.token_path.is_symlink():
            return False
        with exclusive_file_lock(self._lock_path()):
            record = self.load_oauth_record()
            if record is None:
                return False
            token_to_revoke = record.refresh_token or record.access_token
            try:
                self._post_form(
                    self.revoke_url,
                    {"token": token_to_revoke, "client_id": record.client_id},
                    hide_secrets=(record.refresh_token, record.access_token),
                )
            except ContextAuthError:
                if force_local_delete:
                    self.token_path.unlink(missing_ok=True)
                raise
            self.token_path.unlink(missing_ok=True)
            return True

    def current_auth_mode(self) -> AuthMode:
        if self._api_key:
            return AuthMode.API_KEY
        if self.token_path.exists() or self.token_path.is_symlink():
            return AuthMode.OAUTH
        return AuthMode.KEYLESS

    def get_bearer_token(
        self,
        *,
        required_scope: str | None = None,
        allow_keyless: bool = False,
    ) -> tuple[AuthMode, str | None]:
        """Resolve (AuthMode, bearer_token) preferring explicit API key, then OAuth (auto-refreshing), then keyless."""
        if self._api_key:
            return AuthMode.API_KEY, self._api_key

        record = self.load_oauth_record()
        if record is not None:
            if record.is_expired():
                record = self.refresh_oauth_token()
            if required_scope and not record.has_scope(required_scope):
                raise ContextAuthError(
                    f"Connected Context.dev OAuth token lacks required scope {required_scope!r} (granted: {record.scope!r})."
                )
            return AuthMode.OAUTH, record.access_token

        if allow_keyless:
            return AuthMode.KEYLESS, None
        raise ContextAuthError(
            "This Context.dev operation requires authentication. Connect with Native PKCE OAuth (`coldmemory context login`) or set CONTEXT_DEV_API_KEY."
        )

    def assert_feature_allowed(self, feature: str) -> None:
        """Enforce documented Context.dev OAuth restrictions (e.g., 403 on Browser Profiles)."""
        if feature == "browser_profiles" and self.current_auth_mode() == AuthMode.OAUTH:
            raise ContextAuthError(
                "Context.dev OAuth apps cannot access Browser Profiles (API returns 403). Keep gated/private accounts on local export."
            )

    def status_summary(self) -> dict[str, Any]:
        mode = self.current_auth_mode()
        if mode == AuthMode.API_KEY:
            return {"mode": mode.value, "authenticated": True, "source": "api_key"}
        if mode == AuthMode.OAUTH:
            rec = self.load_oauth_record()
            assert rec is not None
            return {
                "mode": mode.value,
                "authenticated": True,
                "client_id": rec.client_id,
                "organization_id": rec.organization_id,
                "scope": rec.scope,
                "expires_at": rec.expires_at,
                "expired": rec.is_expired(),
                "has_refresh_token": bool(rec.refresh_token),
                "token_path": str(self.token_path),
            }
        return {"mode": mode.value, "authenticated": False, "note": "Keyless mode available for basic single-URL scrape/read."}
