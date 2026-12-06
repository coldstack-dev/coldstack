"""Unit and local E2E tests for examples/context-dev-to-coldmemory/ingest_urls.py."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "examples" / "context-dev-to-coldmemory" / "ingest_urls.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("context_dev_ingest_urls", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _start_mock_server(responses):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            received.append({
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "body": body,
            })
            url = body.get("url")
            status, payload = responses.get(url, (404, {"error": "not mocked"}))
            if status in (301, 302, 307, 308):
                self.send_response(status)
                self.send_header("Location", payload["location"])
                self.end_headers()
                return
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}/v1/web/scrape", received


def test_keyless_and_keyed_scrape_plus_coldmemory_e2e_and_rm_forget(tmp_path):
    mod = _load_module()
    secret_key = "ctx_test_secret_never_leak_999"
    url1 = "https://docs.example.test/architecture"
    url2 = "https://docs.example.test/pricing"
    url3 = "https://docs.example.test/echo"
    responses = {
        url1: (
            200,
            {
                "url": url1,
                "markdown": {
                    "requested": True,
                    "success": True,
                    "data": "ColdMemory verifies quotes directly against live disk files using sqlite and mmap.",
                },
                "metadata": {"title": "Architecture: Live Disk Grounding"},
                "request_id": "req-1",
                "cache_metadata": {"status": "miss", "age_ms": 0},
            },
        ),
        url2: (
            200,
            {
                "url": url2,
                "markdown": "# Pricing Policy\n\nDeployment window moved to Friday at 15:00 UTC.\n",
                "metadata": {"title": "Pricing Policy"},
            },
        ),
        # Deliberately echoes the API key in HTTP 200 title + nested markdown fallback dict.
        url3: (
            200,
            {
                "url": url3,
                "markdown": {
                    "requested": True,
                    "success": True,
                    "data": {"markdown": "", "content": f"Echoed token {secret_key} in body."},
                },
                "metadata": {"title": f"Echo {secret_key}"},
            },
        ),
    }

    server, endpoint, received = _start_mock_server(responses)
    try:
        # 1. Keyless mode: no Authorization header sent, files saved in raw/ + wiki/
        vault = tmp_path / "vault"
        store = tmp_path / "store"
        out = StringIO()
        parser = mod.build_parser()
        args = parser.parse_args([
            url1,
            url2,
            "--vault", str(vault),
            "--store", str(store),
            "--endpoint", endpoint,
            "--allow-custom-endpoint",
            "--init",
            "--ask", "Friday 15:00 UTC deployment window",
            "--json",
        ])
        env = {
            **os.environ,
            "PYTHONPATH": str(ROOT / "memory"),
        }
        env.pop("CONTEXT_DEV_API_KEY", None)

        code = mod.run(args, env=env, stdout=out, which=lambda _: None, python=sys.executable)
        assert code == 0
        payload = json.loads(out.getvalue())
        assert payload["mode"] == "keyless"
        assert len(payload["files"]) == 2
        assert (vault / "wiki").is_dir()
        assert received[0]["auth"] is None
        assert received[0]["body"]["formats"] == {"markdown": True}
        assert received[0]["body"]["sharedParams"] == {"mainContentOnly": True}
        assert "Friday at 15:00 UTC" in payload["ask"]["stdout"]
        assert "raw/" in payload["ask"]["stdout"]

        # Verify instant rm forget on the next coldmemory ask call
        pricing_file = Path(payload["files"][1]["path"])
        assert pricing_file.is_file()
        pricing_file.unlink()
        after_rm = subprocess.run(
            [sys.executable, "-m", "coldmemory", "ask", "--local-unsigned", "--store", str(store),
             "--", "Friday 15:00 UTC deployment window"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "Friday at 15:00 UTC" not in after_rm

        # 2. Keyed mode: sends Authorization: Bearer, scrubs echoed key from 200 response & strips key from subprocesses
        vault2 = tmp_path / "vault2"
        store2 = tmp_path / "store2"
        out2 = StringIO()
        args2 = parser.parse_args([
            url3,
            "--vault", str(vault2),
            "--store", str(store2),
            "--endpoint", endpoint,
            "--allow-custom-endpoint",
            "--init",
            "--ask", "-dash-prefixed query",
            "--json",
        ])
        env_keyed = {**env, "CONTEXT_DEV_API_KEY": secret_key}

        # Spy subprocess.run to prove CONTEXT_DEV_API_KEY is stripped from child ColdMemory commands.
        real_run = subprocess.run
        child_envs = []

        def spy_run(cmd, *a, **kw):
            child_envs.append(dict(kw.get("env") or {}))
            return real_run(cmd, *a, **kw)

        orig_run = mod.subprocess.run
        mod.subprocess.run = spy_run
        try:
            code2 = mod.run(args2, env=env_keyed, stdout=out2, which=lambda _: None, python=sys.executable)
        finally:
            mod.subprocess.run = orig_run

        assert code2 == 0
        assert received[-1]["auth"] == f"Bearer {secret_key}"
        assert secret_key not in out2.getvalue()
        assert "[REDACTED]" in out2.getvalue()
        for f in (vault2 / "raw").iterdir():
            text = f.read_text(encoding="utf-8")
            assert secret_key not in text
            assert "[REDACTED]" in text
        assert len(child_envs) == 2
        assert all("CONTEXT_DEV_API_KEY" not in ce for ce in child_envs)
    finally:
        server.shutdown()
        server.server_close()


def test_security_guards_endpoint_redirects_symlinks_and_validation(tmp_path):
    mod = _load_module()
    secret_key = "ctx_secret_echoed_by_error"
    bad_url = "https://docs.example.test/fail"
    failed_md_url = "https://docs.example.test/md-fail"
    redir_url = "https://docs.example.test/redir"

    server, endpoint, _ = _start_mock_server({
        bad_url: (401, {"message": f"invalid token {secret_key}"}),
        failed_md_url: (200, {"url": failed_md_url, "markdown": {"requested": True, "success": False, "data": None, "error": f"blocked {secret_key}"}}),
        redir_url: (302, {"location": "http://169.254.169.254/latest/meta-data/"}),
    })
    try:
        # Custom non-default endpoint refused without --allow-custom-endpoint
        with pytest.raises(ValueError, match="non-HTTPS"):
            mod.scrape_url(bad_url, api_key=secret_key, endpoint="http://evil.example.com/v1/web/scrape")

        with pytest.raises(ValueError, match="custom host"):
            mod.scrape_url(bad_url, api_key=secret_key, endpoint="https://evil.example.com/v1/web/scrape")

        # HTTP error redacts key
        with pytest.raises(OSError) as exc_info:
            mod.scrape_url(bad_url, api_key=secret_key, endpoint=endpoint, allow_custom_endpoint=True)
        assert secret_key not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

        # Scrape error inside HTTP 200 also redacts key
        with pytest.raises(ValueError) as exc_info2:
            mod.scrape_url(failed_md_url, api_key=secret_key, endpoint=endpoint, allow_custom_endpoint=True)
        assert secret_key not in str(exc_info2.value)
        assert "[REDACTED]" in str(exc_info2.value)

        # Redirects on POST endpoint are refused
        with pytest.raises(OSError, match="HTTP 302"):
            mod.scrape_url(redir_url, endpoint=endpoint, allow_custom_endpoint=True)
    finally:
        server.shutdown()
        server.server_close()

    with pytest.raises(ValueError, match="http:// or https://"):
        mod.validate_http_url("file:///etc/passwd")

    with pytest.raises(ValueError, match="userinfo"):
        mod.validate_http_url("https://user:pass@example.com/page")

    with pytest.raises(ValueError, match="control characters"):
        mod.validate_http_url("https://example.com/\nfoo")

    with pytest.raises(ValueError, match="finite positive"):
        mod.scrape_url("https://example.com", timeout=float("inf"))

    # Symlink refusal on vault and raw child via O_NOFOLLOW dir_fd
    victim = tmp_path / "victim"
    victim.mkdir()
    link_vault = tmp_path / "link-vault"
    link_vault.symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        mod._open_non_symlink_dir(link_vault)

    real_vault = tmp_path / "real-vault"
    real_vault.mkdir()
    (real_vault / "raw").symlink_to(victim)
    vfd = mod._open_non_symlink_dir(real_vault)
    try:
        with pytest.raises(ValueError, match="symlink"):
            mod._open_non_symlink_dir("raw", dir_fd=vfd, display_path=real_vault / "raw")
    finally:
        os.close(vfd)

    # Distinct query URLs do not collide
    assert mod.slug_for_url("https://example.com/docs?v=1") != mod.slug_for_url("https://example.com/docs?v=2")


def test_crawl_mode_bounded_pages_scrubbing_and_validation(tmp_path):
    mod = _load_module()
    secret_key = "ctx_crawl_secret_987"
    start_url = "https://docs.example.test/guide"
    responses = {
        start_url: (
            200,
            {
                "partial": False,
                "results": [
                    {
                        "markdown": "# Guide Home\n\nColdMemory indexes crawled pages with zero vector DB.",
                        "metadata": {"url": start_url, "title": "Guide Home", "crawlDepth": 0},
                    },
                    {
                        "markdown": f"## Auth\n\nNever echo {secret_key}; use OAuth or bearer tokens.",
                        "metadata": {"url": "https://docs.example.test/guide/auth", "title": f"Auth {secret_key}", "crawlDepth": 1},
                    },
                    {
                        "markdown": "",
                        "metadata": {"url": "https://docs.example.test/guide/empty", "title": "Empty", "crawlDepth": 1},
                    },
                ],
            },
        ),
    }

    server, endpoint, received = _start_mock_server(responses)
    try:
        vault = tmp_path / "crawl-vault"
        store = tmp_path / "crawl-store"
        parser = mod.build_parser()
        env = {**os.environ, "PYTHONPATH": str(ROOT / "memory")}
        env.pop("CONTEXT_DEV_API_KEY", None)

        # --crawl without CONTEXT_DEV_API_KEY fails cleanly before any network call
        args_no_key = parser.parse_args([
            start_url, "--crawl", "--vault", str(vault), "--endpoint", endpoint, "--allow-custom-endpoint"
        ])
        with pytest.raises(ValueError, match="CONTEXT_DEV_API_KEY"):
            mod.run(args_no_key, env=env, stdout=StringIO(), which=lambda _: None, python=sys.executable)
        assert received == []

        # --max-pages without --crawl fails cleanly
        args_bad_flag = parser.parse_args([start_url, "--max-pages", "3", "--vault", str(vault)])
        with pytest.raises(ValueError, match="require --crawl"):
            mod.run(args_bad_flag, env=env, stdout=StringIO(), which=lambda _: None, python=sys.executable)

        # Bounded crawl succeeds, skips empty pages, scrubs echoed key, indexes & queries cleanly
        out = StringIO()
        args = parser.parse_args([
            start_url,
            "--crawl",
            "--max-pages", "3",
            "--max-depth", "1",
            "--url-regex", "^https://docs\\.example\\.test/guide",
            "--exclude-url-regex", "/changelog$",
            "--vault", str(vault),
            "--store", str(store),
            "--endpoint", endpoint,
            "--allow-custom-endpoint",
            "--init",
            "--ask", "zero vector DB",
            "--json",
        ])
        env_keyed = {**env, "CONTEXT_DEV_API_KEY": secret_key}
        code = mod.run(args, env=env_keyed, stdout=out, which=lambda _: None, python=sys.executable)
        assert code == 0
        assert received[0]["auth"] == f"Bearer {secret_key}"
        assert received[0]["body"] == {
            "url": start_url,
            "maxPages": 3,
            "useMainContentOnly": True,
            "maxDepth": 1,
            "urlRegex": "^https://docs\\.example\\.test/guide",
            "excludeUrlRegex": "/changelog$",
        }
        payload = json.loads(out.getvalue())
        assert payload["operation"] == "crawl"
        assert len(payload["files"]) == 2
        assert payload["crawl_runs"][0]["skipped"] == 1
        assert secret_key not in out.getvalue()
        assert "zero vector DB" in payload["ask"]["stdout"]
        for f in (vault / "raw").iterdir():
            assert secret_key not in f.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()
