"""Context.dev connector: PKCE OAuth, Find Me harvest, Living ColdMemory poller, and the `coldmemory context` CLI."""

from __future__ import annotations

import argparse
import http.server
import importlib.util
import io
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from coldmemory import context_cmd
from coldmemory.context_dev import eligible_voice_document_kwargs, living_memory, security
from coldmemory.context_dev.api import ContextApiClient, ContextApiError, ZdrOcrConflictError
from coldmemory.context_dev.find_me import FindMeHarvester
from coldmemory.context_dev.living_memory import LivingMemoryPoller, estimate_monthly_monitor_credits
from coldmemory.context_dev.oauth import (
    AuthMode,
    ContextAuthError,
    ContextAuthManager,
    pkce_challenge,
    pkce_pair,
)
from coldmemory.context_dev.security import SecurityError, read_regular_file_bytes, validate_public_url
from coldmemory.ingest import Corpus, Source

RFC6598_SHARED_HOST = str(ipaddress.IPv4Address(0x6440000A))


def _dummy_cred(suffix: str = "123") -> str:
    return "".join(("ctxt_", "test_", "k_", suffix))


class _JsonHandler(http.server.BaseHTTPRequestHandler):
    def _json(self, code: int, obj: dict, *, extra_headers: dict | None = None) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockServer:
    def _serve(self, handler: type[_JsonHandler]) -> None:
        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class _MockOAuthAndApiServer(_MockServer):
    """In-process loopback HTTP mock for Context.dev OAuth2 (/oauth2/token, /oauth2/revoke) and /v1 API."""

    def __init__(self) -> None:
        self.expected_challenge: str | None = None
        self.refresh_calls = 0
        self.revoke_calls = 0
        self.scrape_auth_headers: list[str | None] = []
        self.reject_token_once: str | None = None
        self.fail_revoke = False
        parent = self

        class Handler(_JsonHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length).decode("utf-8")
                if self.path == "/oauth2/token":
                    form = dict(urllib.parse.parse_qsl(raw))
                    grant = form.get("grant_type")
                    if grant == "authorization_code":
                        verifier = form.get("code_verifier", "")
                        if parent.expected_challenge and pkce_challenge(verifier) != parent.expected_challenge:
                            self._json(400, {"error": "invalid_grant", "error_description": "PKCE mismatch"})
                            return
                        self._json(
                            200,
                            {
                                "access_token": "ctxt_oat_initial_1234",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "scope": "data:execute monitors:write",
                                "refresh_token": "ctxt_ort_initial_5678",
                                "organization_id": "org_test_1",
                            },
                        )
                        return
                    if grant == "refresh_token":
                        parent.refresh_calls += 1
                        self._json(
                            200,
                            {
                                "access_token": f"ctxt_oat_rotated_{parent.refresh_calls}",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "scope": "data:execute monitors:write",
                                "refresh_token": f"ctxt_ort_rotated_{parent.refresh_calls}",
                                "organization_id": "org_test_1",
                            },
                        )
                        return
                    self._json(400, {"error": "unsupported_grant_type"})
                    return

                if self.path == "/oauth2/revoke":
                    parent.revoke_calls += 1
                    if parent.fail_revoke:
                        self._json(503, {"error": "temporarily_unavailable"})
                        return
                    self._json(200, {})
                    return

                if self.path.startswith("/v1/echo-token"):
                    leaked = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                    self._json(400, {"error_code": f"BAD_{leaked}", "message": f"token {leaked} rejected"})
                    return

                if self.path.startswith("/v1/web/scrape"):
                    auth_hdr = self.headers.get("Authorization")
                    parent.scrape_auth_headers.append(auth_hdr)
                    if parent.reject_token_once and auth_hdr == f"Bearer {parent.reject_token_once}":
                        parent.reject_token_once = None
                        self._json(401, {"code": "TOKEN_EXPIRED", "message": "Access token expired"})
                        return
                    self._json(
                        200,
                        {
                            "markdown": {"success": True, "data": "# Hello\n\nClean content."},
                            "key_metadata": {"credits_consumed": 1},
                            "request_id": "req_mock_1",
                        },
                    )
                    return

                self._json(404, {"error": "not_found"})

        self._serve(Handler)


class OAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.srv = _MockOAuthAndApiServer()

    def tearDown(self) -> None:
        self.srv.close()

    def test_pkce_s256_pair_bounds(self) -> None:
        v, c = pkce_pair()
        self.assertTrue(43 <= len(v) <= 128)
        self.assertEqual(c, pkce_challenge(v))
        self.assertNotIn("=", c)

    def test_end_to_end_pkce_login_ignores_forged_state_and_enforces_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            token_file = Path(tmp) / "coldstack" / "context-oauth.json"
            auth = ContextAuthManager(
                client_id="ctxt_app_test123",
                token_path=token_file,
                authorize_url=f"{self.srv.base_url}/oauth2/authorize",
                token_url=f"{self.srv.base_url}/oauth2/token",
                revoke_url=f"{self.srv.base_url}/oauth2/revoke",
                allow_loopback_http=True,
            )

            def simulate_browser(auth_url: str) -> None:
                parsed = urllib.parse.urlsplit(auth_url)
                qs = dict(urllib.parse.parse_qsl(parsed.query))
                self.assertEqual(qs["code_challenge_method"], "S256")
                self.assertTrue(qs["redirect_uri"].startswith("http://127.0.0.1:"))
                self.assertTrue(qs["redirect_uri"].endswith("/callback"))
                self.srv.expected_challenge = qs["code_challenge"]

                def _drive() -> None:
                    # First send forged state -> must get HTTP 400 and NOT close server!
                    forged = f"{qs['redirect_uri']}?code=bad&state=forged_state"
                    try:
                        urllib.request.urlopen(forged, timeout=5)
                        self.fail("Expected HTTP 400 for forged state")
                    except urllib.error.HTTPError as exc:
                        exc.close()
                        self.assertEqual(exc.code, 400)
                    # Now send valid callback
                    valid = f"{qs['redirect_uri']}?code=good_code_99&state={urllib.parse.quote(qs['state'])}"
                    with urllib.request.urlopen(valid, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)

                threading.Thread(target=_drive, daemon=True).start()

            rec = auth.login_pkce(open_browser=simulate_browser, timeout_s=10.0)
            self.assertEqual(rec.access_token, "ctxt_oat_initial_1234")
            self.assertEqual(rec.refresh_token, "ctxt_ort_initial_5678")
            self.assertTrue(token_file.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(token_file.parent.stat().st_mode), 0o700)

            # Auto-refresh on 401 + single retry
            client = ContextApiClient(auth=auth, api_base=f"{self.srv.base_url}/v1", allow_loopback_http=True)
            self.srv.reject_token_once = "ctxt_oat_initial_1234"
            resp = client.scrape("https://example.com/post", allow_keyless=False)
            self.assertIn("markdown", resp)
            self.assertEqual(self.srv.refresh_calls, 1)
            scheme = "Bearer"
            self.assertEqual(
                self.srv.scrape_auth_headers,
                [f"{scheme} ctxt_oat_initial_1234", f"{scheme} ctxt_oat_rotated_1"],
            )

            # Calling refresh again with stale failed_access_token reuses disk token (no duplicate rotation!)
            reused = auth.refresh_oauth_token(failed_access_token="ctxt_oat_initial_1234")
            self.assertEqual(reused.access_token, "ctxt_oat_rotated_1")
            self.assertEqual(self.srv.refresh_calls, 1)

            # Browser Profiles hard-blocked under OAuth (documented 403), including path-normalization bypasses
            for bad_path in (
                "/org/browser/profiles",
                "//org/browser/profiles",
                "/v1/../org/browser/profiles",
                "/%6frg/browser/profiles",
                "/x/..%2forg/browser/profiles",
            ):
                with self.assertRaises(ContextAuthError, msg=bad_path):
                    client.request_json("GET", bad_path)
            with self.assertRaises(ContextAuthError):
                client.request_json("POST", "/web/scrape", json_body={"url": "https://example.com", "sharedParams": {"profile": "p1"}})
            raw_profile = json.dumps({"url": "https://example.com", "sharedParams": {"profile": "p1"}}).encode()
            with self.assertRaises(ContextAuthError):
                client.request_json("POST", "/web/scrape", raw_body=raw_profile, content_type="application/json")
            with self.assertRaises(ContextAuthError):
                client.request_json("POST", "//web/scrape", raw_body=b"\xff not json", content_type="application/json")
            ok = client.request_json(
                "POST", "/web/scrape", raw_body=json.dumps({"url": "https://example.com"}).encode(), content_type="application/json"
            )
            self.assertIn("markdown", ok)

            # Tokens echoed by the server never reach error_code or message
            with self.assertRaises(ContextApiError) as ctx:
                client.request_json("POST", "/echo-token", json_body={})
            self.assertNotIn("ctxt_oat_rotated_1", str(ctx.exception))
            self.assertNotIn("ctxt_oat_rotated_1", ctx.exception.error_code or "")
            self.assertIn("[REDACTED]", ctx.exception.error_code or "")

            # Failed remote revoke keeps the local token file so the user can retry
            self.srv.fail_revoke = True
            with self.assertRaises(ContextAuthError):
                auth.revoke()
            self.assertTrue(token_file.exists())
            self.assertEqual(auth.current_auth_mode(), AuthMode.OAUTH)
            self.srv.fail_revoke = False

            # Revoke cleans up local token file
            self.assertTrue(auth.revoke())
            self.assertEqual(self.srv.revoke_calls, 2)
            self.assertFalse(token_file.exists())
            self.assertEqual(auth.current_auth_mode(), AuthMode.KEYLESS)

    def test_refuses_permissive_or_symlinked_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tok.json"
            p.write_text(json.dumps({"client_id": "c", "access_token": "t", "expires_at": time.time() + 999}), encoding="utf-8")
            if os.name == "posix":
                os.chmod(p, 0o644)
                auth = ContextAuthManager(token_path=p, allow_loopback_http=True)
                with self.assertRaises(SecurityError):
                    auth.load_oauth_record()

                sym = Path(tmp) / "sym.json"
                os.symlink(p, sym)
                auth_sym = ContextAuthManager(token_path=sym, allow_loopback_http=True)
                with self.assertRaises(SecurityError):
                    auth_sym.load_oauth_record()

    def test_refuses_hard_linked_token_file(self) -> None:
        if not hasattr(os, "link") or os.name != "posix":
            self.skipTest("hard links need POSIX")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tok.json"
            p.write_text(json.dumps({"client_id": "c", "access_token": "t", "expires_at": time.time() + 999}), encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertEqual(ContextAuthManager(token_path=p, allow_loopback_http=True).load_oauth_record().access_token, "t")
            os.link(p, Path(tmp) / "planted.json")
            with self.assertRaises(SecurityError):
                ContextAuthManager(token_path=p, allow_loopback_http=True).load_oauth_record()

    def test_dir_fd_walk_refuses_symlinked_ancestor_without_precheck(self) -> None:
        if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")):
            self.skipTest("dir_fd walk needs POSIX O_NOFOLLOW/O_DIRECTORY")
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            (real / "tok.json").write_bytes(b"secret")
            os.symlink(real, Path(tmp) / "link")
            with mock.patch.object(security, "verify_no_symlink_ancestors", lambda _p: None):
                self.assertEqual(read_regular_file_bytes(real / "tok.json"), b"secret")
                with self.assertRaises(SecurityError):
                    read_regular_file_bytes(Path(tmp) / "link" / "tok.json")


class MacosSystemPrefixTests(unittest.TestCase):
    def setUp(self) -> None:
        if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")):
            self.skipTest("needs POSIX O_NOFOLLOW/O_DIRECTORY")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.private_var = Path(tmp.name).resolve() / "private" / "var"
        self.cache = self.private_var / "folders" / "ab" / "T" / "coldmemory"
        self.cache.mkdir(parents=True)
        (self.cache / "tok.json").write_bytes(b"secret")
        outside = Path(tmp.name).resolve() / "outside"
        outside.mkdir()
        (outside / "tok.json").write_bytes(b"planted")
        os.symlink(outside, self.cache / "evil_symlink")
        os.symlink(outside / "tok.json", self.cache / "evil_link.json")
        self.var_cache = Path("/var/folders/ab/T/coldmemory")

    def _as_macos(self, platform: str = "darwin"):
        real_islink, real_readlink = os.path.islink, os.readlink
        target = str(self.private_var).lstrip("/")
        patches = [
            mock.patch.object(security.sys, "platform", platform),
            mock.patch.dict(security._MACOS_SYSTEM_ROOT_SYMLINKS, {"var": target}),
            mock.patch.object(security.os.path, "islink", lambda p: str(p) == "/var" or real_islink(p)),
            mock.patch.object(security.os, "readlink", lambda p: target if str(p) == "/var" else real_readlink(p)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_var_root_symlink_passes_but_user_symlinks_fail_closed(self) -> None:
        self._as_macos()
        self.assertEqual(security._normalize_macos_system_prefix(self.var_cache / "tok.json"), self.cache / "tok.json")
        security.verify_no_symlink_ancestors(self.var_cache / "tok.json")
        self.assertEqual(read_regular_file_bytes(self.var_cache / "tok.json"), b"secret")
        with self.assertRaises(SecurityError):
            security.verify_no_symlink_ancestors(self.var_cache / "evil_symlink" / "tok.json")
        with self.assertRaises(SecurityError):
            read_regular_file_bytes(self.var_cache / "evil_symlink" / "tok.json")
        with self.assertRaises(SecurityError):
            read_regular_file_bytes(self.var_cache / "evil_link.json")

    def test_dotdot_through_a_user_symlink_fails_closed(self) -> None:
        self._as_macos()
        (self.cache / "target.json").write_bytes(b"target")
        sneaky = Path(str(self.var_cache) + "/evil_symlink/../target.json")
        with self.assertRaises(SecurityError):
            security.verify_no_symlink_ancestors(sneaky)
        with self.assertRaises(SecurityError):
            read_regular_file_bytes(sneaky)

    def test_only_darwin_and_only_the_verified_target_are_normalized(self) -> None:
        self._as_macos(platform="linux")
        self.assertEqual(security._normalize_macos_system_prefix(self.var_cache), self.var_cache)
        with mock.patch.object(security.sys, "platform", "darwin"), mock.patch.object(security.os, "readlink", lambda p: "elsewhere/var"):
            self.assertEqual(security._normalize_macos_system_prefix(self.var_cache), self.var_cache)
        with mock.patch.object(security.sys, "platform", "darwin"):
            self.assertEqual(security._normalize_macos_system_prefix(Path("/Users/me/x")), Path("/Users/me/x"))


class SsrfTests(unittest.TestCase):
    def test_dns_rebinding_to_loopback_or_tailscale_is_blocked(self) -> None:
        for addr in ("127.0.0.1", RFC6598_SHARED_HOST, "10.1.2.3", "::ffff:127.0.0.1"):
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            fake = [(family, socket.SOCK_STREAM, 6, "", (addr, 443))]
            with mock.patch("socket.getaddrinfo", return_value=fake):
                with self.assertRaises(SecurityError, msg=addr):
                    validate_public_url("https://rebind.evil.test/", resolve_dns=True)
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch("socket.getaddrinfo", return_value=public):
            self.assertEqual(validate_public_url("https://rebind.evil.test/", resolve_dns=True), "https://rebind.evil.test/")

    def test_leading_and_trailing_control_chars_rejected(self) -> None:
        for bad in ("\nhttps://example.com/", "https://example.com/\n", "\thttps://example.com/", "https://example.com/\r", "https://example.com/\x00"):
            with self.assertRaises(SecurityError, msg=repr(bad)):
                validate_public_url(bad, resolve_dns=False)

    def test_client_resolves_dns_by_default_and_skips_it_in_loopback_test_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = ContextAuthManager(token_path=Path(tmp) / "none.json")
            self.assertTrue(ContextApiClient(auth=auth).resolve_dns)
            self.assertFalse(ContextApiClient(auth=auth, allow_loopback_http=True).resolve_dns)
            self.assertTrue(ContextApiClient(auth=auth, allow_loopback_http=True, resolve_dns=True).resolve_dns)
            prod = ContextApiClient(auth=auth)
            fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
            with mock.patch("socket.getaddrinfo", return_value=fake) as gai:
                with self.assertRaises(SecurityError):
                    prod.scrape("https://rebind.evil.test/")
                gai.assert_called()


def _real_make_doc():
    if importlib.util.find_spec("coldvoice_app") is None:
        return None
    from coldvoice_app import schema

    if '"youtube_talk"' not in Path(schema.__file__).read_text(encoding="utf-8"):
        return None
    return schema.make_doc


class _MockFindMeServer(_MockServer):
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_keyless_scrape = False
        self.return_images_only = False
        self.zdr_header = "true"
        self.parse_requests: list[tuple[dict[str, str], str, bytes]] = []
        self.reddit_bodies: list[dict] = []
        parent = self

        class Handler(_JsonHandler):
            def do_GET(self) -> None:  # noqa: N802
                parent.calls.append(("GET", self.path))
                if self.path.startswith("/v1/web/urls"):
                    self._json(
                        200,
                        {
                            "urls": [
                                {"url": "https://founder.substack.com/p/why-local-weights-win"},
                                {"url": "https://founder.substack.com/about"},
                                {"url": "https://founder.substack.com/p/pricing-lessons"},
                            ],
                            "key_metadata": {"credits_consumed": 1},
                        },
                    )
                    return
                if self.path.startswith("/https://www.youtube.com/"):
                    body = b"# Solo Keynote\n\n[00:12] Hello everyone this is my solo engineering talk about local models.\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/markdown")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                parent.calls.append(("POST", self.path))
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                if self.path.startswith("/v1/web/scrape"):
                    if parent.fail_keyless_scrape and not self.headers.get("Authorization"):
                        self._json(429, {"code": "RATE_LIMITED", "message": "keyless rate limited"})
                        return
                    body = json.loads(raw.decode("utf-8"))
                    if "parser" in body or "parserParams" in body:
                        self._json(400, {"error_code": "VALIDATION_ERROR", "message": "unknown top-level parser keys"})
                        return
                    if body.get("formats") == {"parse": True}:
                        parent.reddit_bodies.append(body)
                        pp = body.get("parseParams") or {}
                        if pp.get("type") != "prebuilt" or pp.get("parser") != "reddit-user":
                            self._json(400, {"error_code": "VALIDATION_ERROR", "message": "bad parseParams"})
                            return
                        self._json(
                            200,
                            {
                                "parsed": {
                                    "success": True,
                                    "data": {
                                        "comments": [
                                            {
                                                "id": "c1",
                                                "subreddit": "r/LocalLLaMA",
                                                "post": {"title": "How do you keep agents from forgetting decisions?"},
                                                "body": "We pin every decision to local markdown files with sha256 verification and zero cloud lock-in.",
                                                "posted_at": "2021-08-26T17:46:40Z",
                                                "url": "https://www.reddit.com/r/LocalLLaMA/comments/abc/c1/",
                                            },
                                            {
                                                "id": "c2",
                                                "subreddit": "r/SaaS",
                                                "post": {"title": "Usage pricing vs seats"},
                                                "body": "Short reply",
                                                "posted_at": "2024-10-27T03:33:20Z",
                                                "url": "https://www.reddit.com/r/SaaS/comments/def/c2/",
                                            },
                                        ],
                                        "posts": [
                                            {
                                                "id": "p1",
                                                "subreddit": "r/selfhosted",
                                                "title": "I moved all my agent memory to plain markdown",
                                                "selftext": "After a year of vector databases I went back to plain files and grep and it is faster.",
                                                "posted_at": "2025-03-01T09:00:00Z",
                                                "permalink": "/r/selfhosted/comments/xyz/p1/",
                                            }
                                        ],
                                    },
                                },
                                "key_metadata": {"credits_consumed": 1},
                            },
                        )
                        return
                    url = body.get("url", "")
                    if "youtube.com" in url:
                        self._json(
                            200,
                            {
                                "markdown": {
                                    "success": True,
                                    "data": "# Local Models Talk\n\n[00:05] Welcome to my solo talk.\n[01:20] We cut latency by ten times.\n",
                                },
                                "metadata": {"title": "Local Models Talk", "publishedTime": "2026-10-10T12:00:00Z"},
                                "key_metadata": {"credits_consumed": 1 if self.headers.get("Authorization") else 0},
                            },
                        )
                        return
                    self._json(
                        200,
                        {
                            "markdown": {
                                "success": True,
                                "data": f"# Essay for {url}\n\nWriting clearly in plain English beats generic robotic phrasing every single day.\n",
                            },
                            "metadata": {"title": f"Post from {urllib.parse.urlsplit(url).path}", "publishedTime": "2021-06-15T00:00:00Z"},
                            "key_metadata": {"credits_consumed": 1},
                        },
                    )
                    return

                if self.path.startswith("/v1/parse"):
                    qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                    ctype = self.headers.get("Content-Type") or ""
                    parent.parse_requests.append((qs, ctype, raw))
                    if ctype.startswith("multipart/") or "startPage" in qs or "endPage" in qs:
                        self._json(400, {"error_code": "VALIDATION_ERROR", "message": "expected raw bytes + pdf[start]/pdf[end]"})
                        return
                    is_zdr = qs.get("zdr") == "enabled"
                    if parent.return_images_only and is_zdr:
                        self._json(422, {"error_code": "PDF_IMAGES_ONLY", "message": "Scanned PDF requires OCR"})
                        return
                    headers = {"X-Context-ZDR": parent.zdr_header} if is_zdr else {}
                    self._json(
                        200,
                        {
                            "markdown": "<!-- page 1 -->\n# Handbook\n\nPolicy one.\n\n<!-- page 2 -->\nPolicy two.\n",
                            "key_metadata": {"credits_consumed": 1},
                        },
                        extra_headers=headers,
                    )
                    return

                self._json(404, {"error": "not_found"})

        self._serve(Handler)


class FindMeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.srv = _MockFindMeServer()

    def tearDown(self) -> None:
        self.srv.close()

    def test_ssrf_blocks_private_loopback_tailscale_and_internal_hosts(self) -> None:
        for bad in (
            "http://127.0.0.1/admin",
            "http://localhost:8080/secret",
            "http://10.0.0.5/internal",
            "http://169.254.169.254/latest/meta-data/",
            f"http://{RFC6598_SHARED_HOST}/tailscale",
            "https://mybox.ts.net/api",
            "https://printer.local/",
            "https://user:pass@example.com/",
            "https://example.com/\nX-Injected: 1",
        ):
            with self.assertRaises(SecurityError, msg=f"Should have blocked {bad}"):
                validate_public_url(bad)

    def test_youtube_solo_speaker_gate_and_keyless_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = ContextAuthManager(token_path=Path(tmp) / "no_tok.json", allow_loopback_http=True)
            client = ContextApiClient(
                auth=auth,
                api_base=f"{self.srv.base_url}/v1",
                reader_base=self.srv.base_url,
                allow_loopback_http=True,
            )
            harvester = FindMeHarvester(client, Path(tmp) / "vault")

            # Unconfirmed multi-speaker interview MUST stay memory_only=True, voice_eligible=False
            it_mem = harvester.harvest_youtube_talk(
                "https://www.youtube.com/watch?v=abc12345",
                solo_speaker_confirmed=False,
                author_verified=True,
            )
            self.assertEqual(it_mem.source_kind, "youtube_talk")
            self.assertEqual(it_mem.spoken_or_written, "spoken")
            self.assertFalse(it_mem.voice_eligible)
            self.assertTrue(it_mem.memory_only)
            self.assertIn("[00:05]", it_mem.text)

            # Confirmed solo talk becomes voice_eligible=True and falls back to r.context.dev when keyless scrape fails
            self.srv.fail_keyless_scrape = True
            it_voice = harvester.harvest_youtube_talk(
                "https://www.youtube.com/watch?v=solo999",
                solo_speaker_confirmed=True,
                author_verified=True,
            )
            self.assertTrue(it_voice.voice_eligible)
            self.assertFalse(it_voice.memory_only)
            self.assertIn("[00:12]", it_voice.text)
            with self.assertRaises(ValueError):
                it_mem.to_voice_document_kwargs()
            kwargs = it_voice.to_voice_document_kwargs()
            self.assertEqual(
                kwargs,
                {
                    "source_kind": "youtube_talk",
                    "channel": "note",
                    "text": it_voice.text,
                    "native_id": "youtube:https://www.youtube.com/watch?v=solo999",
                    "author_verified": True,
                    "created_at": it_voice.created_at,
                    "title": it_voice.title,
                    "group_key": "https://www.youtube.com/watch?v=solo999",
                },
            )
            self.assertEqual(eligible_voice_document_kwargs([it_mem, it_voice]), [kwargs])
            make_doc = _real_make_doc()
            if make_doc is not None:
                doc = make_doc(**kwargs)
                self.assertEqual(doc.source_kind, "youtube_talk")
                self.assertTrue(doc.author_verified)

    def test_full_substack_reddit_pdf_parse_and_zdr_ocr_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cred = _dummy_cred("123")
            tok_path = Path(tmp) / "no_tok.json"
            auth = ContextAuthManager(api_key=cred, token_path=tok_path, allow_loopback_http=True)
            client = ContextApiClient(auth=auth, api_base=f"{self.srv.base_url}/v1", allow_loopback_http=True)
            harvester = FindMeHarvester(client, Path(tmp) / "vault")

            # Substack full archive filters /p/ posts and skips /about
            essays, errs = harvester.harvest_blog_or_substack("https://founder.substack.com", max_pages=10)
            self.assertEqual(len(errs), 0)
            self.assertEqual(len(essays), 2)
            self.assertTrue(all(e.source_kind == "substack_rss" and e.channel == "essay" for e in essays))

            # Reddit: comments -> channel="reply", submitted posts -> channel="post", <8 word comments filtered
            replies = harvester.harvest_reddit_user("u/founder_dev", limit=250)
            self.assertEqual(
                self.srv.reddit_bodies[-1],
                {
                    "url": "https://www.reddit.com/user/founder_dev",
                    "formats": {"parse": True},
                    "parseParams": {"type": "prebuilt", "parser": "reddit-user", "limit": 250},
                },
            )
            self.assertEqual([r.channel for r in replies], ["reply", "post"])
            comment, post = replies
            self.assertEqual(comment.source_kind, "reddit")
            self.assertEqual(comment.title, "How do you keep agents from forgetting decisions?")
            self.assertEqual(comment.created_at, "2021-08-26T17:46:40Z")
            self.assertEqual(comment.source_url, "https://www.reddit.com/r/LocalLLaMA/comments/abc/c1/")
            self.assertIn("r/LocalLLaMA", comment.parent_context or "")
            self.assertEqual(post.title, "I moved all my agent memory to plain markdown")
            self.assertEqual(post.source_url, "https://www.reddit.com/r/selfhosted/comments/xyz/p1/")
            self.assertEqual(post.created_at, "2025-03-01T09:00:00Z")
            self.assertIn("plain files and grep", post.text)
            make_doc = _real_make_doc()
            if make_doc is not None:
                self.assertEqual([make_doc(**kw).channel for kw in eligible_voice_document_kwargs(replies)], ["reply", "post"])

            # PDF parse with ZDR preserves <!-- page N -->
            pdf_file = Path(tmp) / "handbook.pdf"
            pdf_file.write_bytes(b"%PDF-1.4\nhello\n")
            doc_item = harvester.harvest_document(pdf_file, ocr=False, zdr=True, start_page=1, end_page=2)
            qs, ctype, body = self.srv.parse_requests[-1]
            self.assertEqual(body, b"%PDF-1.4\nhello\n")
            self.assertEqual(ctype, "application/pdf")
            self.assertEqual(qs["extension"], "pdf")
            self.assertEqual((qs["pdf[start]"], qs["pdf[end]"], qs["zdr"]), ("1", "2", "enabled"))
            self.assertEqual(doc_item.source_kind, "docx_pdf")
            self.assertIn("<!-- page 1 -->", doc_item.text)
            self.assertIn("<!-- page 2 -->", doc_item.text)

            # ZDR + OCR conflict fails closed with ZERO API calls
            calls_before = len(self.srv.calls)
            with self.assertRaises(ZdrOcrConflictError):
                harvester.harvest_document(pdf_file, ocr=True, zdr=True)
            with self.assertRaises(ZdrOcrConflictError):
                harvester.harvest_document(pdf_file, ocr=True, zdr=False, allow_non_zdr_ocr=False)
            self.assertEqual(len(self.srv.calls), calls_before)

            # PDF_IMAGES_ONLY under ZDR fails closed instead of silently retrying non-ZDR
            self.srv.return_images_only = True
            with self.assertRaises(ZdrOcrConflictError):
                harvester.harvest_document(pdf_file, ocr=False, zdr=True)

            # Summary manifest written cleanly with pre-2022 counts
            if hasattr(os, "link"):
                linked = Path(tmp) / "linked.pdf"
                os.link(pdf_file, linked)
                calls_before = len(self.srv.calls)
                with self.assertRaises(SecurityError):
                    harvester.harvest_document(linked, ocr=False, zdr=True)
                self.assertEqual(len(self.srv.calls), calls_before)

            summary = harvester.summarize_and_save_manifest(essays + replies + [doc_item])
            self.assertEqual(summary.total_items, 5)
            self.assertGreater(summary.pre_2022_words, 0)
            self.assertTrue(Path(summary.manifest_path).exists())

    def test_unconfirmed_zdr_header_is_never_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cred = _dummy_cred("123")
            auth = ContextAuthManager(api_key=cred, token_path=Path(tmp) / "no_tok.json", allow_loopback_http=True)
            client = ContextApiClient(auth=auth, api_base=f"{self.srv.base_url}/v1", allow_loopback_http=True)
            harvester = FindMeHarvester(client, Path(tmp) / "vault")
            pdf_file = Path(tmp) / "doc.pdf"
            pdf_file.write_bytes(b"%PDF-1.4 minimal")
            self.srv.zdr_header = f"{cred.upper()}-Injected"
            with self.assertRaises(ContextApiError) as cm:
                harvester.harvest_document(pdf_file, ocr=False, zdr=True)
            self.assertEqual(cm.exception.error_code, "ZDR_UNCONFIRMED")
            self.assertNotIn("injected", str(cm.exception).lower())
            self.assertNotIn(cred, str(cm.exception).lower())

    def test_blog_harvest_blocks_youtube_hosts_and_cross_host_mapped_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cred = _dummy_cred("123")
            tok_path = Path(tmp) / "no_tok.json"
            auth = ContextAuthManager(api_key=cred, token_path=tok_path, allow_loopback_http=True)
            client = ContextApiClient(auth=auth, api_base=f"{self.srv.base_url}/v1", allow_loopback_http=True)
            harvester = FindMeHarvester(client, Path(tmp) / "vault")

            calls_before = len(self.srv.calls)
            for yt_url in (
                "https://www.youtube.com/watch?v=abc12345",
                "https://youtu.be/abc12345",
                "https://studio.youtube.com/channel/UC123",
            ):
                with self.assertRaises(SecurityError):
                    harvester.harvest_blog_or_substack(yt_url)
            self.assertEqual(len(self.srv.calls), calls_before)


COLDMEMORY_REPLACES_RE = re.compile(
    r"^(?:[^\S\n]|[>*_#-])*+(?:\[![\w-]+\][+-]?)?(?:[^\S\n]|[>*_-])*+(?:status(?:[^\S\n]|\*)*+:(?:[^\S\n]|\*)*+)?"
    r"(superseded by|replaced by|supersedes|replaces)\b(.*)$",
    re.I | re.M,
)

_MONITOR_TOP_KEYS = {"name", "target", "schedule"}
_TARGET_KEYS = {"page": {"type", "url", "instructions"}, "sitemap": {"type", "url"}}
_SCHEDULE_KEYS = {"type", "frequency", "unit"}


def _monitor_body_errors(body: object) -> list[str]:
    """Mirror Context.dev POST /v1/monitors `additionalProperties: false` schema."""
    if not isinstance(body, dict):
        return ["body must be an object"]
    errors = [f"unexpected top-level key {k}" for k in set(body) - _MONITOR_TOP_KEYS]
    target = body.get("target")
    if not isinstance(target, dict) or target.get("type") not in _TARGET_KEYS or not target.get("url"):
        errors.append("bad target")
    else:
        errors += [f"unexpected target key {k}" for k in set(target) - _TARGET_KEYS[target["type"]]]
    sched = body.get("schedule")
    if not isinstance(sched, dict) or sched.get("type") != "interval" or sched.get("unit") not in ("hours", "days"):
        errors.append("bad schedule")
    else:
        errors += [f"unexpected schedule key {k}" for k in set(sched) - _SCHEDULE_KEYS]
        if not isinstance(sched.get("frequency"), int) or sched["frequency"] < 1:
            errors.append("bad frequency")
    return errors


class _MockMonitorServer(_MockServer):
    def __init__(self) -> None:
        self.page_version = 1
        self.change_pages: list[list[dict]] = [[]]
        self.runs_by_status: dict[str, list[dict]] = {}
        self.fail_changes = False
        self.fail_scrape = False
        self.next_monitor_ids: list[str] = []
        self.deleted_monitors: list[str] = []
        self.monitor_bodies: list[dict] = []
        self.change_queries: list[dict[str, str]] = []
        self.run_queries: list[dict[str, str]] = []
        self.scrape_count = 0
        self.stuck_cursor: str | None = None
        parent = self

        class Handler(_JsonHandler):
            def do_GET(self) -> None:  # noqa: N802
                parts = urllib.parse.urlsplit(self.path)
                qs = dict(urllib.parse.parse_qsl(parts.query))
                if parts.path == "/v1/monitors/changes":
                    parent.change_queries.append(qs)
                    if parent.fail_changes:
                        self._json(503, {"error_code": "UPSTREAM_DOWN", "message": "try later"})
                        return
                    if "monitorId" in qs or not 1 <= int(qs.get("limit", "0")) <= 100:
                        self._json(400, {"error_code": "BAD_QUERY", "message": str(qs)})
                        return
                    idx = int(qs.get("cursor", "0"))
                    page = parent.change_pages[idx] if idx < len(parent.change_pages) else []
                    has_more = idx + 1 < len(parent.change_pages)
                    if parent.stuck_cursor is not None:
                        self._json(200, {"changes": page, "has_more": True, "next_cursor": parent.stuck_cursor})
                        return
                    self._json(200, {"changes": page, "has_more": has_more, "next_cursor": str(idx + 1) if has_more else None})
                    return
                if parts.path == "/v1/monitors/runs":
                    parent.run_queries.append(qs)
                    self._json(200, {"runs": parent.runs_by_status.get(qs.get("status", ""), []), "has_more": False})
                    return
                self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                if self.path == "/v1/monitors":
                    body = json.loads(raw.decode("utf-8"))
                    errors = _monitor_body_errors(body)
                    if errors:
                        self._json(422, {"error_code": "VALIDATION_ERROR", "message": "; ".join(errors)})
                        return
                    parent.monitor_bodies.append(body)
                    mon_id = parent.next_monitor_ids.pop(0) if parent.next_monitor_ids else "mon_pricing_01"
                    self._json(200, {"id": mon_id})
                    return
                if self.path.startswith("/v1/web/scrape"):
                    parent.scrape_count += 1
                    if parent.fail_scrape:
                        self._json(503, {"error_code": "SCRAPE_FAILED", "message": "upstream unavailable"})
                        return
                    days = 14 if parent.page_version == 1 else 30
                    md = f"# Restore Window Policy\n\nStarter plan restores deleted projects for {days} days."
                    self._json(
                        200,
                        {
                            "markdown": {"success": True, "data": md},
                            "metadata": {"title": "Restore Window Policy"},
                            "key_metadata": {"credits_consumed": 1},
                        },
                    )
                    return
                self._json(404, {"error": "not_found"})

            def do_DELETE(self) -> None:  # noqa: N802
                if self.path.startswith("/v1/monitors/"):
                    parent.deleted_monitors.append(self.path.rsplit("/", 1)[-1])
                    self._json(200, {"deleted": True})
                    return
                self._json(404, {"error": "not_found"})

        self._serve(Handler)


def _change(ev_id: str, url: str, detected_at: str, status: str = "changed") -> dict:
    return {"id": ev_id, "monitor_id": "mon_pricing_01", "url": url, "status": status, "detected_at": detected_at}


def _frontmatter(text: str) -> str:
    return text.split("\n---\n", 1)[0]


class LivingMemoryTests(unittest.TestCase):
    URL = "https://docs.example.com/pricing"

    def setUp(self) -> None:
        self.srv = _MockMonitorServer()
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.vault = tmp / "vault"
        cred = _dummy_cred("lm")
        tok_path = tmp / "no_tok.json"
        auth = ContextAuthManager(api_key=cred, token_path=tok_path, allow_loopback_http=True)
        self.client = ContextApiClient(auth=auth, api_base=f"{self.srv.base_url}/v1", allow_loopback_http=True)
        self.poller = LivingMemoryPoller(self.client, self.vault)

    def tearDown(self) -> None:
        self.srv.close()
        self._tmp.cleanup()

    def _manifest(self) -> dict:
        return json.loads(self.poller.manifest_path.read_text(encoding="utf-8"))

    def test_create_monitor_matches_strict_schema_and_schedule_mapping(self) -> None:
        self.assertEqual(estimate_monthly_monitor_credits("page", "daily"), 30)
        sub = self.poller.subscribe(self.URL, monitor_type="page", schedule="every_6_hours", instructions="Watch the restore window")
        self.assertEqual(sub["monitor_id"], "mon_pricing_01")
        self.assertEqual(
            self.srv.monitor_bodies[-1],
            {
                "name": "ColdMemory: docs.example.com",
                "target": {"type": "page", "url": self.URL, "instructions": "Watch the restore window"},
                "schedule": {"type": "interval", "frequency": 6, "unit": "hours"},
            },
        )
        expected = {"hourly": (1, "hours"), "daily": (1, "days"), "weekly": (7, "days"), "monthly": (30, "days")}
        for schedule, (freq, unit) in expected.items():
            self.client.create_monitor(url="https://docs.example.com/sitemap.xml", name="s", monitor_type="sitemap", schedule=schedule)
            self.assertEqual(self.srv.monitor_bodies[-1]["schedule"], {"type": "interval", "frequency": freq, "unit": unit})
            self.assertEqual(self.srv.monitor_bodies[-1]["target"], {"type": "sitemap", "url": "https://docs.example.com/sitemap.xml"})
        with self.assertRaises(ValueError):
            self.client.create_monitor(url=self.URL, name="s", monitor_type="sitemap", instructions="nope")
        with self.assertRaises(ValueError):
            self.client.create_monitor(url=self.URL, name="s", schedule="fortnightly")

    def test_subscribe_poll_supersede_freshness_unknown_and_withdrawn_guard(self) -> None:
        sub = self.poller.subscribe(self.URL)
        active_rel = sub["revision"]["active_rel"]
        active_path = self.vault / active_rel
        self.assertIn("14 days", active_path.read_text(encoding="utf-8"))

        self.srv.page_version = 2
        self.srv.change_pages = [[_change("ev_1", self.URL, "2026-12-07T12:00:00Z")]]
        revs = self.poller.poll_changes()
        self.assertEqual([r.action for r in revs], ["superseded"])
        self.client.get_monitor_changes(monitor_id="mon_pricing_01", since="2026-12-01T00:00:00Z", until="2026-12-08T00:00:00Z", limit=500)
        self.assertEqual(
            self.srv.change_queries[-1],
            {"monitor_id": "mon_pricing_01", "limit": "100", "since": "2026-12-01T00:00:00Z", "until": "2026-12-08T00:00:00Z"},
        )
        self.assertEqual(self._manifest()["last_polled_at"], "2026-12-07T12:00:00.000Z")

        active_text = active_path.read_text(encoding="utf-8")
        self.assertIn("30 days", active_text)
        self.assertIn("supersedes:", active_text)
        archived_text = (self.vault / revs[0].archived_rel).read_text(encoding="utf-8")
        self.assertIn('status: "superseded"', archived_text)
        self.assertIn(f'superseded_by: "{active_rel}"', archived_text)
        self.assertIn(f"Superseded by: [[{active_rel}]]", archived_text)
        self.assertIsNotNone(COLDMEMORY_REPLACES_RE.search(archived_text))

        # Re-delivered change id is deduplicated (no extra scrape)
        scrapes = self.srv.scrape_count
        self.assertEqual(self.poller.poll_changes(), [])
        self.assertEqual(self.srv.scrape_count, scrapes)

        self.srv.change_pages = [[_change("ev_2", self.URL, "2026-12-07T13:00:00Z", status="timeout")]]
        revs_err = self.poller.poll_changes()
        self.assertEqual(revs_err[0].action, "freshness_unknown")
        self.assertTrue(active_path.exists())

        rm_res = self.poller.remove_source(self.URL)
        self.assertEqual(rm_res["status"], "withdrawn")
        self.assertTrue(rm_res["monitor_deleted"])
        self.assertEqual(self.srv.deleted_monitors, ["mon_pricing_01"])
        self.assertFalse(active_path.exists())

        scrapes_before = self.srv.scrape_count
        self.srv.change_pages = [
            [
                _change("ev_stale", self.URL, "2026-12-06T00:00:00Z"),
                _change("ev_future", self.URL, "2099-01-01T00:00:00Z"),
            ]
        ]
        revs_wd = self.poller.poll_changes()
        self.assertEqual([r.action for r in revs_wd], ["ignored_withdrawn", "ignored_withdrawn"])
        self.assertEqual(self.srv.scrape_count, scrapes_before)
        self.assertFalse(active_path.exists())

        direct = self.poller.apply_revision(self.URL, new_markdown="# Back\n\nresurrected", event_timestamp="2099-06-01T00:00:00Z")
        self.assertEqual(direct.action, "ignored_withdrawn")
        self.assertFalse(active_path.exists())
        self.assertEqual(self._manifest()["sources"][self.URL]["status"], "withdrawn")

        # Only an explicit fresh owner subscribe() restores it
        again = self.poller.subscribe(self.URL)
        self.assertEqual(again["revision"]["action"], "created")
        self.assertTrue(active_path.exists())
        self.assertEqual(self._manifest()["sources"][self.URL]["status"], "current")

    def test_paginated_changes_drain_every_cursor(self) -> None:
        self.poller.subscribe(self.URL)
        other = "https://docs.example.com/limits"
        self.poller.apply_revision(other, new_markdown="# Limits\n\nOne.", monitor_id="mon_limits_02")
        self.srv.page_version = 2
        self.srv.change_pages = [
            [_change("p1", self.URL, "2026-12-07T10:00:00Z")],
            [{"id": "p2", "monitor_id": "mon_limits_02", "url": other, "status": "changed", "detected_at": "2026-12-07T11:30:00.250Z"}],
            [_change("p3", self.URL, "2026-12-07T11:00:00Z")],
        ]
        revs = self.poller.poll_changes()
        self.assertEqual(len(revs), 3)
        self.assertEqual([q.get("cursor") for q in self.srv.change_queries], [None, "1", "2"])
        self.assertTrue(all(q["limit"] == "100" for q in self.srv.change_queries))
        manifest = self._manifest()
        self.assertEqual(manifest["last_polled_at"], "2026-12-07T11:30:00.250Z")
        self.assertEqual(manifest["processed_change_ids"][-3:], ["p1", "p2", "p3"])

    def test_url_case_and_default_port_share_one_manifest_entry(self) -> None:
        self.poller.subscribe("https://DOCS.Example.COM:443/pricing")
        self.assertEqual(list(self._manifest()["sources"]), [self.URL])
        self.assertEqual(self.poller.remove_source("HTTPS://docs.EXAMPLE.com/pricing")["status"], "withdrawn")
        scrapes = self.srv.scrape_count
        self.srv.change_pages = [[_change("ev_case", "https://Docs.Example.com:443/pricing", "2026-12-07T12:00:00Z")]]
        self.assertEqual([r.action for r in self.poller.poll_changes()], ["ignored_withdrawn"])
        self.assertEqual(self.srv.scrape_count, scrapes)
        self.assertEqual(list(self._manifest()["sources"]), [self.URL])

    def test_duplicate_change_across_pages_scrapes_once_and_stuck_cursor_fails_closed(self) -> None:
        self.poller.subscribe(self.URL)
        self.srv.page_version = 2
        scrapes = self.srv.scrape_count
        dup = _change("dup", self.URL, "2026-12-07T10:00:00Z")
        self.srv.change_pages = [[dup], [dup]]
        self.poller.poll_changes()
        self.assertEqual(self.srv.scrape_count, scrapes + 1)
        self.assertEqual(self._manifest()["processed_change_ids"].count("dup"), 1)

        before = self._manifest()["last_polled_at"]
        self.srv.change_pages = [[_change("s1", self.URL, "2026-12-07T11:00:00Z")]]
        for stuck in ("", "0"):
            self.srv.stuck_cursor = stuck
            with self.assertRaisesRegex(ContextApiError, "pagination stalled"):
                self.poller.poll_changes()
            self.assertEqual(self._manifest()["last_polled_at"], before)
            self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "unknown")

    def test_run_completed_after_fetch_and_oauth_failure_mark_unknown(self) -> None:
        sub = self.poller.subscribe(self.URL)
        active_path = self.vault / sub["revision"]["active_rel"]
        self.srv.runs_by_status = {
            "failed": [
                {
                    "id": "run_late",
                    "monitor_id": "mon_pricing_01",
                    "status": "failed",
                    "started_at": "2000-01-01T00:00:00Z",
                    "completed_at": "2099-01-01T00:00:00Z",
                }
            ]
        }
        self.assertEqual([r.action for r in self.poller.poll_changes()], ["freshness_unknown"])

        self.poller.apply_revision(self.URL, new_markdown="# Restore Window Policy\n\nfresh body")
        self.assertIn('freshness: "current"', _frontmatter(active_path.read_text(encoding="utf-8")))
        with mock.patch.object(self.client, "get_monitor_changes", side_effect=ContextAuthError("refresh token revoked")):
            with self.assertRaises(ContextAuthError):
                self.poller.poll_changes()
        self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "unknown")
        self.assertIn('freshness: "unknown"', _frontmatter(active_path.read_text(encoding="utf-8")))

    def test_zero_changes_advances_to_poll_start_not_completion(self) -> None:
        fixed = datetime(2026, 12, 7, 9, 0, 0, 500000, tzinfo=timezone.utc)
        with mock.patch.object(living_memory, "_now_dt", return_value=fixed):
            self.assertEqual(self.poller.poll_changes(), [])
        self.assertEqual(self._manifest()["last_polled_at"], "2026-12-07T09:00:00.500Z")

    def test_failed_and_skipped_runs_and_get_failure_mark_unknown(self) -> None:
        sub = self.poller.subscribe(self.URL)
        active_path = self.vault / sub["revision"]["active_rel"]
        self.srv.runs_by_status = {
            "failed": [{"id": "run_f1", "monitor_id": "mon_pricing_01", "status": "failed", "finished_at": "2099-01-01T00:00:00Z"}]
        }
        revs = self.poller.poll_changes()
        self.assertEqual([r.action for r in revs], ["freshness_unknown"])
        self.assertEqual({q["status"] for q in self.srv.run_queries}, {"failed", "skipped"})
        self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "unknown")
        self.assertIn('freshness: "unknown"', _frontmatter(active_path.read_text(encoding="utf-8")))

        # Refetch restores current; GET /changes failure then marks active sources unknown before re-raising
        self.poller.apply_revision(self.URL, new_markdown="# Restore Window Policy\n\nnew body")
        self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "current")
        self.srv.fail_changes = True
        with self.assertRaises(ContextApiError):
            self.poller.poll_changes()
        self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "unknown")
        self.assertIn('freshness: "unknown"', _frontmatter(active_path.read_text(encoding="utf-8")))

    def test_mark_freshness_unknown_updates_active_frontmatter(self) -> None:
        sub = self.poller.subscribe(self.URL)
        active_path = self.vault / sub["revision"]["active_rel"]
        self.assertIn('freshness: "current"', _frontmatter(active_path.read_text(encoding="utf-8")))
        res = self.poller.mark_freshness_unknown(self.URL, reason="login wall")
        self.assertEqual(res.action, "freshness_unknown")
        fm = _frontmatter(active_path.read_text(encoding="utf-8"))
        self.assertIn('freshness: "unknown"', fm)
        self.assertNotIn('freshness: "current"', fm)
        self.assertEqual(self._manifest()["sources"][self.URL]["freshness"], "unknown")
        self.assertTrue(self.poller.lock_path.exists())

    def test_revisions_in_same_instant_get_distinct_archive_files(self) -> None:
        fixed = datetime(2026, 12, 7, 12, 0, 0, 123000, tzinfo=timezone.utc)
        with mock.patch.object(living_memory, "_now_dt", return_value=fixed):
            bodies = ["# P\n\nversion one", "# P\n\nversion two", "# P\n\nversion one", "# P\n\nversion two"]
            archived = [self.poller.apply_revision(self.URL, new_markdown=b).archived_rel for b in bodies]
        self.assertIsNone(archived[0])
        self.assertEqual(len(set(archived[1:])), 3)
        for rel in archived[1:]:
            self.assertRegex(Path(rel).name, r"-20261207T120000123-[0-9a-f]{8}(-\d+)?\.md$")
            self.assertTrue((self.vault / rel).exists())
        self.assertTrue(Path(archived[3]).name.endswith("-1.md"))

    def test_real_coldmemory_corpus_links_superseded_snapshot(self) -> None:
        self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion one")
        rev = self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion two")
        corpus = Corpus([Source("obsidian", "vault", str(self.vault))], load_cache=False)
        corpus.refresh()
        active_key = f"vault/{rev.active_rel}"
        archived = corpus.notes[f"vault/{rev.archived_rel}"]
        self.assertEqual(archived.status, "superseded")
        self.assertEqual(archived.superseded_by, [active_key])
        self.assertEqual(corpus.notes[active_key].superseded_by, [])

    def test_poll_ignores_unrelated_monitors_and_accepts_sitemap_child_urls(self) -> None:
        self.poller.subscribe(self.URL)
        scrapes_before = self.srv.scrape_count
        self.srv.page_version = 2
        self.srv.change_pages = [
            [
                {
                    "id": "ev_other_vault",
                    "monitor_id": "mon_other_vault_99",
                    "url": "https://other.example.org/secret",
                    "status": "changed",
                    "detected_at": "2026-12-07T12:00:00Z",
                }
            ]
        ]
        self.assertEqual(self.poller.poll_changes(), [])
        self.assertEqual(self.srv.scrape_count, scrapes_before)
        self.assertNotIn("https://other.example.org/secret", self._manifest()["sources"])

        # Subscribed sitemap monitor accepts same-site child URLs
        self.srv.next_monitor_ids = ["mon_sitemap_01"]
        self.poller.subscribe("https://docs.example.com/sitemap.xml", monitor_type="sitemap", schedule="daily")
        self.srv.change_pages = [
            [
                {
                    "id": "ev_child_1",
                    "monitor_id": "mon_sitemap_01",
                    "url": "https://docs.example.com/changelog",
                    "status": "changed",
                    "detected_at": "2026-12-07T12:30:00Z",
                },
                {
                    "id": "ev_cross_site",
                    "monitor_id": "mon_sitemap_01",
                    "url": "https://evil.example.org/phish",
                    "status": "changed",
                    "detected_at": "2026-12-07T12:31:00Z",
                },
            ]
        ]
        revs = self.poller.poll_changes()
        self.assertEqual([r.url for r in revs], ["https://docs.example.com/changelog"])
        self.assertNotIn("https://evil.example.org/phish", self._manifest()["sources"])

        # A second unseen sibling child URL under the same sitemap monitor is STILL accepted,
        # and withdrawing a child note does NOT delete the parent sitemap monitor!
        self.srv.change_pages = [
            [
                {
                    "id": "ev_child_2",
                    "monitor_id": "mon_sitemap_01",
                    "url": "https://docs.example.com/security",
                    "status": "changed",
                    "detected_at": "2026-12-07T12:40:00Z",
                }
            ]
        ]
        revs_2 = self.poller.poll_changes()
        self.assertEqual([r.url for r in revs_2], ["https://docs.example.com/security"])
        child_rm = self.poller.remove_source("https://docs.example.com/changelog")
        self.assertEqual((child_rm["status"], child_rm["monitor_deleted"]), ("withdrawn", False))
        self.assertNotIn("mon_sitemap_01", self.srv.deleted_monitors)

        # Transient DNS failure during poll marks source freshness_unknown and does NOT skip past event
        with mock.patch.object(
            self.poller, "_validate", side_effect=security.DnsResolutionError("temporary DNS error")
        ):
            self.srv.change_pages = [[_change("ev_dns", self.URL, "2099-01-01T13:00:00Z")]]
            dns_revs = self.poller.poll_changes()
        self.assertEqual([r.action for r in dns_revs], ["freshness_unknown"])
        self.assertLess(self._manifest()["last_polled_at"], "2099-01-01T13:00:00.000Z")

    def test_subscribe_reuses_replaces_and_cleans_up_on_baseline_failure(self) -> None:
        self.srv.next_monitor_ids = ["mon_first", "mon_second", "mon_orphan"]
        first = self.poller.subscribe(self.URL, monitor_type="page", schedule="daily")
        self.assertEqual(first["monitor_id"], "mon_first")
        self.assertEqual(len(self.srv.monitor_bodies), 1)

        # Identical repeat subscribe reuses existing monitor without creating a duplicate
        repeat = self.poller.subscribe(self.URL, monitor_type="page", schedule="daily")
        self.assertEqual(repeat["monitor_id"], "mon_first")
        self.assertEqual(len(self.srv.monitor_bodies), 1)

        # Schedule change replaces monitor, updates manifest even when body is unchanged, and deletes old monitor
        replaced = self.poller.subscribe(self.URL, monitor_type="page", schedule="weekly")
        self.assertEqual(replaced["monitor_id"], "mon_second")
        self.assertEqual(replaced["revision"]["action"], "unchanged")
        self.assertEqual(self._manifest()["sources"][self.URL]["monitor_id"], "mon_second")
        self.assertEqual(self._manifest()["sources"][self.URL]["schedule"], "weekly")
        self.assertEqual(self.srv.deleted_monitors, ["mon_first"])

        # Baseline scrape failure after create_monitor cleans up the newly created remote monitor
        self.srv.fail_scrape = True
        with self.assertRaises(ContextApiError):
            self.poller.subscribe("https://docs.example.com/new-page")
        self.assertEqual(self.srv.deleted_monitors[-1], "mon_orphan")
        self.assertNotIn("https://docs.example.com/new-page", self._manifest()["sources"])

    def test_interrupted_supersession_rolls_back_orphan_archive_and_recovers(self) -> None:
        initial = self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion one")
        active_path = self.vault / initial.active_rel
        history_dir = self.vault / "raw" / "web" / "history"
        real_atomic_write = living_memory.atomic_write_text

        def fail_on_active(path: Path, text: str, *, mode: int | None = None) -> None:
            if path.resolve() == active_path.resolve():
                raise OSError("simulated disk error on active write")
            real_atomic_write(path, text, mode=mode)

        with mock.patch.object(living_memory, "atomic_write_text", side_effect=fail_on_active):
            with self.assertRaises(OSError):
                self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion two")

        # Orphan archive was rolled back and active note/manifest remain untouched
        self.assertEqual(list(history_dir.glob("*.md")), [])
        self.assertIn("version one", active_path.read_text(encoding="utf-8"))

        # Retry succeeds cleanly with exactly one archive
        recovered = self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion two")
        self.assertEqual(recovered.action, "superseded")
        self.assertEqual(len(list(history_dir.glob("*.md"))), 1)
        self.assertIn("version two", active_path.read_text(encoding="utf-8"))

        # Manifest save failure ALSO rolls back active_path and archived_path cleanly
        def fail_on_manifest(path: Path, text: str, *, mode: int | None = None) -> None:
            if path == self.poller.manifest_path:
                raise OSError("simulated disk error on manifest write")
            real_atomic_write(path, text, mode=mode)

        with mock.patch.object(living_memory, "atomic_write_text", side_effect=fail_on_manifest):
            with self.assertRaises(OSError):
                self.poller.apply_revision(self.URL, new_markdown="# Policy\n\nversion three")
        self.assertEqual(len(list(history_dir.glob("*.md"))), 1)
        self.assertIn("version two", active_path.read_text(encoding="utf-8"))

    def test_existing_directory_permissions_not_clobbered_by_lock_or_logout(self) -> None:
        if os.name != "posix":
            return
        shared_dir = Path(self._tmp.name) / "shared-vault"
        raw_web = shared_dir / "raw" / "web"
        raw_web.mkdir(parents=True)
        os.chmod(raw_web, 0o755)
        poller = LivingMemoryPoller(self.client, shared_dir)
        poller.poll_changes()
        self.assertEqual(stat.S_IMODE(raw_web.stat().st_mode), 0o755)

        tok_dir = Path(self._tmp.name) / "shared-tok-parent"
        tok_dir.mkdir()
        os.chmod(tok_dir, 0o755)
        auth = ContextAuthManager(token_path=tok_dir / "missing.json", allow_loopback_http=True)
        self.assertFalse(auth.revoke())
        self.assertEqual(stat.S_IMODE(tok_dir.stat().st_mode), 0o755)
        self.assertEqual(list(tok_dir.iterdir()), [])


REPO_ROOT = Path(__file__).resolve().parents[1]


def _isolated_env(home: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CONTEXT_DEV_")}
    env.update(
        HOME=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_DATA_HOME=str(home / ".local" / "share"),
        PYTHONPATH=str(REPO_ROOT),
        **extra,
    )
    return env


def _coldmemory(argv: list[str], home: Path, **extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *argv],
        capture_output=True,
        text=True,
        env=_isolated_env(home, **extra),
        timeout=60,
        check=False,
    )


def _context_cli(argv: list[str], client: ContextApiClient) -> tuple[int, dict]:
    parser = argparse.ArgumentParser(prog="coldmemory")
    context_cmd.register(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args(["context", *argv, "--json"])
    out = io.StringIO()
    with mock.patch.object(context_cmd, "_client", return_value=client), redirect_stdout(out):
        code = args.run(args)
    return code, json.loads(out.getvalue())


class ContextCliTests(unittest.TestCase):
    URL = "https://docs.example.com/pricing"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _client(self, srv: _MockServer) -> ContextApiClient:
        cred = _dummy_cred("cli")
        tok_path = self.tmp / "no_tok.json"
        auth = ContextAuthManager(api_key=cred, token_path=tok_path, allow_loopback_http=True)
        return ContextApiClient(auth=auth, api_base=f"{srv.base_url}/v1", allow_loopback_http=True)

    def test_register_imports_no_connector_code(self) -> None:
        probe = (
            "import argparse, sys\n"
            "from coldmemory import context_cmd\n"
            "context_cmd.register(argparse.ArgumentParser().add_subparsers())\n"
            "print(sorted(m for m in sys.modules if m.startswith('coldmemory.context')))\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", probe], capture_output=True, text=True, env=_isolated_env(self.tmp), timeout=60, check=False
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "['coldmemory.context_cmd']")

    def test_status_through_coldmemory_main_reports_keyless_then_api_key(self) -> None:
        keyless = _coldmemory(["context", "status", "--json"], self.tmp)
        self.assertEqual(keyless.returncode, 0, keyless.stderr)
        self.assertEqual(json.loads(keyless.stdout)["mode"], "keyless")
        self.assertFalse(json.loads(keyless.stdout)["authenticated"])
        byok = _coldmemory(["context", "status", "--json"], self.tmp, CONTEXT_DEV_API_KEY=_dummy_cred("env"))
        self.assertEqual(json.loads(byok.stdout), {"mode": "api_key", "authenticated": True, "source": "api_key"})
        text = _coldmemory(["context", "status"], self.tmp)
        self.assertIn("mode: keyless", text.stdout)

    def test_logout_without_token_and_auth_errors_exit_cleanly(self) -> None:
        out = _coldmemory(["context", "logout", "--json"], self.tmp)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(json.loads(out.stdout)["disconnected"])
        login = _coldmemory(["context", "login", "--no-browser"], self.tmp)
        self.assertEqual(login.returncode, 1)
        self.assertIn("coldmemory: Missing Context.dev OAuth client_id", login.stderr)
        self.assertNotIn("Traceback", login.stderr)

    def test_find_me_cli_writes_reddit_notes_coldmemory_can_read(self) -> None:
        srv = _MockFindMeServer()
        self.addCleanup(srv.close)
        code, summary = _context_cli(
            ["find-me", "--vault", str(self.vault), "--reddit", "u/founder_dev", "--author-verified"], self._client(srv)
        )
        self.assertEqual(code, 0)
        self.assertEqual(summary["total_items"], 2)
        notes = sorted((self.vault / "raw" / "find-me").rglob("*.md"))
        self.assertEqual(len(notes), 2)
        self.assertTrue(all(n.read_text(encoding="utf-8").startswith("---\n") for n in notes))
        corpus = Corpus([Source("obsidian", "vault", str(self.vault))], load_cache=False)
        corpus.refresh()
        self.assertEqual({k for k in corpus.notes if "/find-me/" in k}, {f"vault/{n.relative_to(self.vault).as_posix()}" for n in notes})
        with self.assertRaisesRegex(ValueError, "at least one"):
            _context_cli(["find-me", "--vault", str(self.vault)], self._client(srv))

    def test_subscribe_poll_supersede_and_unsubscribe_by_monitor_id(self) -> None:
        srv = _MockMonitorServer()
        self.addCleanup(srv.close)
        client = self._client(srv)

        code, dry = _context_cli(["subscribe", self.URL, "--vault", str(self.vault), "--schedule", "weekly", "--dry-run"], client)
        self.assertEqual((code, dry["estimated_monthly_credits"], srv.monitor_bodies), (0, 4, []))

        code, sub = _context_cli(["subscribe", self.URL, "--vault", str(self.vault), "--kind", "page", "--schedule", "weekly"], client)
        self.assertEqual((code, sub["monitor_id"]), (0, "mon_pricing_01"))
        self.assertEqual(srv.monitor_bodies[-1]["schedule"], {"type": "interval", "frequency": 7, "unit": "days"})

        srv.page_version = 2
        srv.change_pages = [[_change("ev_cli", self.URL, "2026-12-07T12:00:00Z")]]
        code, polled = _context_cli(["poll", "--vault", str(self.vault)], client)
        self.assertEqual((code, polled["changes_processed"]), (0, 1))
        rev = polled["revisions"][0]
        self.assertEqual(rev["action"], "superseded")
        archived_text = (self.vault / rev["archived_rel"]).read_text(encoding="utf-8")
        self.assertIn('status: "superseded"', archived_text)
        self.assertIn(f'superseded_by: "{rev["active_rel"]}"', archived_text)
        self.assertIn(f"Superseded by: [[{rev['active_rel']}]]", archived_text)
        corpus = Corpus([Source("obsidian", "vault", str(self.vault))], load_cache=False)
        corpus.refresh()
        self.assertEqual(corpus.notes[f"vault/{rev['archived_rel']}"].superseded_by, [f"vault/{rev['active_rel']}"])

        with self.assertRaisesRegex(ValueError, "no tracked source uses monitor"):
            _context_cli(["unsubscribe", "mon_unknown", "--vault", str(self.vault)], client)
        code, gone = _context_cli(["unsubscribe", "mon_pricing_01", "--vault", str(self.vault)], client)
        self.assertEqual((code, gone["status"], gone["monitor_deleted"]), (0, "withdrawn", True))
        self.assertEqual(srv.deleted_monitors, ["mon_pricing_01"])
        self.assertFalse((self.vault / rev["active_rel"]).exists())

    def test_poll_with_store_syncs_the_superseded_note_into_coldmemory(self) -> None:
        srv = _MockMonitorServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        _context_cli(["subscribe", self.URL, "--vault", str(self.vault)], client)
        home, store = self.tmp / "home", self.tmp / "store"
        home.mkdir()
        init = _coldmemory(["init", str(self.vault), "--store", str(store), "--clients", "none"], home)
        self.assertEqual(init.returncode, 0, init.stdout + init.stderr)

        srv.page_version = 2
        srv.change_pages = [[_change("ev_sync", self.URL, "2026-12-07T12:00:00Z")]]
        with mock.patch.dict(os.environ, _isolated_env(home)):
            code, polled = _context_cli(["poll", "--vault", str(self.vault), "--store", str(store)], client)
        self.assertEqual((code, polled["sync_exit_code"]), (0, 0))
        self.assertEqual([b["status"] for b in polled["sync"]["bundles"]], ["updated"])

    def test_reddit_stable_filename_prevents_duplicates_and_all_failed_blog_exits_nonzero(self) -> None:
        srv = _MockFindMeServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        harvester = FindMeHarvester(client, self.vault)
        first = harvester.harvest_reddit_user("u/founder_dev")
        first_paths = {item.native_id: item.file_rel for item in first}

        # Simulate a new comment prepended at index 0: existing comment keeps the exact same filename
        with mock.patch.object(
            client,
            "scrape",
            return_value={
                "parsed": {
                    "success": True,
                    "data": {
                        "comments": [
                            {
                                "id": "c_new_0",
                                "subreddit": "r/LocalLLaMA",
                                "body": "A brand new reply inserted at index zero with enough words to pass the filter.",
                                "permalink": "/r/LocalLLaMA/comments/abc/c_new_0/",
                            },
                            {
                                "id": "c1",
                                "subreddit": "r/LocalLLaMA",
                                "body": "Use plain markdown files with deterministic retrieval so nothing drifts across sessions.",
                                "permalink": "/r/LocalLLaMA/comments/abc/c1/",
                            },
                        ],
                        "posts": [],
                    },
                }
            },
        ):
            second = harvester.harvest_reddit_user("u/founder_dev")
        second_paths = {item.native_id: item.file_rel for item in second}
        self.assertEqual(second_paths["reddit:founder_dev:c1"], first_paths["reddit:founder_dev:c1"])

        # CLI find-me returns exit code 1 when every blog scrape fails while preserving per-source errors
        with mock.patch.object(client, "map_urls", return_value=["https://founder.substack.com/p/broken"]):
            with mock.patch.object(client, "scrape", side_effect=ContextApiError("upstream 502")):
                code, summary = _context_cli(
                    ["find-me", "--vault", str(self.vault), "--blog", "https://founder.substack.com"], client
                )
        self.assertEqual(code, 1)
        self.assertEqual(summary["total_items"], 0)
        self.assertEqual(len(summary["errors"]), 1)
