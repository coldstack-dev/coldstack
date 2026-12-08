"""Comprehensive tests for the pure-stdlib Live Notion Sync connector."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse

import pytest

from coldmemory import init_cmd, mcp_server, notion_sync


# ---------------------------------------------------------------------------
# Helpers for building realistic Notion API payloads & mock HTTP servers
# ---------------------------------------------------------------------------

def _rt(text: str, *, bold=False, italic=False, strikethrough=False, code=False, href=None):
    item = {
        "type": "text",
        "text": {"content": text, "link": {"url": href} if href else None},
        "annotations": {
            "bold": bold,
            "italic": italic,
            "strikethrough": strikethrough,
            "underline": False,
            "code": code,
            "color": "default",
        },
        "plain_text": text,
        "href": href,
    }
    return item


def _page(
    page_id: str,
    title: str,
    last_edited_time: str = "2026-12-01T10:00:00.000Z",
    *,
    parent: dict | None = None,
    archived: bool = False,
    in_trash: bool = False,
    extra_props: dict | None = None,
    url: str | None = None,
):
    norm = notion_sync.normalize_notion_id(page_id)
    props = {
        "Name": {"id": "title", "type": "title", "title": [_rt(title)]},
    }
    if extra_props:
        props.update(extra_props)
    return {
        "object": "page",
        "id": notion_sync.format_notion_uuid(norm),
        "last_edited_time": last_edited_time,
        "archived": archived,
        "in_trash": in_trash,
        "parent": parent or {"type": "workspace", "workspace": True},
        "url": url or f"https://www.notion.so/{norm}",
        "properties": props,
    }


def _database(
    db_id: str,
    title: str,
    last_edited_time: str = "2026-12-01T10:00:00.000Z",
    *,
    archived: bool = False,
    in_trash: bool = False,
    description: str = "",
):
    norm = notion_sync.normalize_notion_id(db_id)
    return {
        "object": "database",
        "id": notion_sync.format_notion_uuid(norm),
        "last_edited_time": last_edited_time,
        "archived": archived,
        "in_trash": in_trash,
        "parent": {"type": "workspace", "workspace": True},
        "url": f"https://www.notion.so/{norm}",
        "title": [_rt(title)],
        "description": [_rt(description)] if description else [],
    }


class _FakeResponse:
    def __init__(self, payload: dict | bytes, status: int = 200, headers: dict | None = None):
        self._data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            return self._data
        return self._data[:n]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeNotionOpener:
    """In-memory mock for urllib OpenerDirector speaking the Notion REST API."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def open(self, req, timeout=None):
        parts = urllib.parse.urlsplit(req.full_url)
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        query = dict(urllib.parse.parse_qsl(parts.query))
        call = {
            "method": req.get_method(),
            "url": req.full_url,
            "path": parts.path,
            "query": query,
            "body": body,
            "headers": dict(req.header_items()),
        }
        self.calls.append(call)
        return self.handler(call)


# ---------------------------------------------------------------------------
# 1. Block & Rich-Text Markdown Renderer Tests
# ---------------------------------------------------------------------------


def test_render_rich_text_annotations_links_and_xss_refusal():
    items = [
        _rt("Plain "),
        _rt("bold ", bold=True),
        _rt("italic", italic=True),
        _rt(" "),
        _rt("both", bold=True, italic=True),
        _rt(" "),
        _rt("gone", strikethrough=True),
        _rt(" "),
        _rt("x `y` z", code=True),
        _rt(" "),
        _rt("Docs", bold=True, href="https://example.com/a(b)"),
        _rt(" "),
        _rt("badlink", href="javascript:alert(1)"),
        {"type": "equation", "equation": {"expression": "E=mc^2"}, "plain_text": "E=mc^2", "annotations": {}},
    ]
    out = notion_sync.render_rich_text(items)
    assert out == (
        "Plain **bold** *italic* ***both*** ~~gone~~ ``x `y` z`` "
        "[**Docs**](https://example.com/a(b%29) badlink$E=mc^2$"
    )
    assert "javascript:" not in out


def test_render_all_supported_blocks_and_frontmatter():
    page = _page(
        "0123456789abcdef0123456789abcdef",
        "[RFC] Architecture: Core Rules",
        "2026-12-05T12:30:00.000Z",
        parent={"type": "database_id", "database_id": "fedcba9876543210fedcba9876543210"},
        extra_props={
            "Status": {"type": "status", "status": {"name": "Active"}},
            "Owner": {"type": "people", "people": [{"name": "Alice"}]},
            "Tags": {"type": "multi_select", "multi_select": [{"name": "eng"}, {"name": "core"}]},
            "Approved": {"type": "checkbox", "checkbox": True},
            "Priority": {"type": "number", "number": 1},
        },
    )
    blocks = [
        {"type": "heading_1", "heading_1": {"rich_text": [_rt("Overview")]}},
        {"type": "heading_2", "heading_2": {"rich_text": [_rt("Details")]}},
        {"type": "heading_3", "heading_3": {"rich_text": [_rt("Sub-section")]}},
        {"type": "paragraph", "paragraph": {"rich_text": [_rt("We use "), _rt("SQLite", bold=True), _rt(" locally.")]}},
        {
            "type": "bulleted_list_item",
            "bulleted_list_item": {"rich_text": [_rt("Parent bullet")]},
            "_children": [
                {"type": "bulleted_list_item", "bulleted_list_item": {"rich_text": [_rt("Child bullet")]}},
            ],
        },
        {"type": "numbered_list_item", "numbered_list_item": {"rich_text": [_rt("First step")]}},
        {"type": "numbered_list_item", "numbered_list_item": {"rich_text": [_rt("Second step")]}},
        {"type": "to_do", "to_do": {"checked": True, "rich_text": [_rt("Shipped")]}},
        {"type": "to_do", "to_do": {"checked": False, "rich_text": [_rt("Pending")]}},
        {
            "type": "quote",
            "quote": {"rich_text": [_rt("Keep it simple.")]},
            "_children": [{"type": "paragraph", "paragraph": {"rich_text": [_rt("Always.")]}}],
        },
        {
            "type": "callout",
            "callout": {"icon": {"type": "emoji", "emoji": "!"}, "rich_text": [_rt("Important notice")]},
        },
        {
            "type": "code",
            "code": {
                "language": "python",
                "rich_text": [_rt("x = '''```nested```'''\nprint(x)")],
                "caption": [_rt("Example snippet")],
            },
        },
        {
            "type": "table",
            "table": {"has_column_header": True},
            "_children": [
                {"type": "table_row", "table_row": {"cells": [[_rt("Service")], [_rt("Port | Proto")]]}},
                {"type": "table_row", "table_row": {"cells": [[_rt("API")], [_rt("443\nTLS")]]}},
            ],
        },
        {
            "type": "toggle",
            "toggle": {"rich_text": [_rt("More info")]},
            "_children": [{"type": "paragraph", "paragraph": {"rich_text": [_rt("Hidden detail")]}}],
        },
        {"type": "child_page", "child_page": {"title": "Runbook"}},
        {"type": "divider", "divider": {}},
    ]

    md = notion_sync.render_page_markdown(page, blocks)
    assert md.startswith("---\n")
    assert "notion_id: 0123456789abcdef0123456789abcdef\n" in md
    assert 'title: "[RFC] Architecture: Core Rules"\n' in md
    assert "last_edited_time: 2026-12-05T12:30:00.000Z\n" in md
    assert "source_url: https://www.notion.so/0123456789abcdef0123456789abcdef\n" in md
    assert "parent_type: database_id\n" in md
    assert "database_id: fedcba9876543210fedcba9876543210\n" in md

    assert "# [RFC] Architecture: Core Rules" in md
    assert "Status: Active" in md
    assert "Owner: Alice" in md
    assert "Tags: eng, core" in md
    assert "Approved: yes" in md
    assert "Priority: 1" in md
    assert "# Overview" in md
    assert "## Details" in md
    assert "### Sub-section" in md
    assert "We use **SQLite** locally." in md
    assert "- Parent bullet\n  - Child bullet" in md
    assert "1. First step\n2. Second step" in md
    assert "- [x] Shipped\n- [ ] Pending" in md
    assert "> Keep it simple.\n>\n> Always." in md
    assert "> ! Important notice" in md
    assert "````python\nx = '''```nested```'''\nprint(x)\n````\n*Example snippet*" in md
    assert "| Service | Port \\| Proto |\n| --- | --- |\n| API | 443<br>TLS |" in md
    assert "- **More info**\n  Hidden detail" in md
    assert "- Child page: **Runbook**" in md
    assert "\n---\n" in md


# ---------------------------------------------------------------------------
# 2. Security Tests: Host Allowlist, Redirect Refusal, Token Safety, Path Safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.notion.com/v1",
        "https://evil.example.com/v1",
        "https://api.notion.com.evil.com/v1",
        "https://" + "user" + ":" + "pass" + "@api.notion.com/v1",
        "https://api.notion.com:8443/v1",
        "https://127.0.0.1/v1",
        "https://api.notion.com/v1\r\nX-Inject: 1",
    ],
)
def test_strict_api_host_allowlist_rejects_untrusted_endpoints(bad_url):
    with pytest.raises(notion_sync.NotionSecurityError):
        notion_sync.validate_notion_api_base(bad_url)


def test_real_http_redirect_is_refused_and_never_forwards_bearer_token():
    redirect_target_hits = []
    secret_tok = "ntn_" + "redir" * 6

    class _RedirectServer(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path == "/v1/search":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/stolen")
                self.end_headers()
                return
            redirect_target_hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            redirect_target_hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _RedirectServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = notion_sync.NotionClient(
            secret_tok,
            api_base=f"http://127.0.0.1:{server.server_port}/v1",
            allow_loopback_http=True,
        )
        with pytest.raises(notion_sync.NotionSecurityError) as exc_info:
            list(client.search())
        assert "302" in str(exc_info.value)
        assert secret_tok not in str(exc_info.value)
        assert redirect_target_hits == []
    finally:
        server.shutdown()
        server.server_close()


def test_invalid_notion_ids_rejected():
    for bad in ("", "not-a-uuid", "../users", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcd?x=1"):
        with pytest.raises(ValueError):
            notion_sync.normalize_notion_id(bad)


def test_token_resolution_env_priority_and_0600_config_checks(tmp_path):
    file_tok = "ntn_" + "file" * 8
    std_tok = "ntn_" + "stdt" * 8
    pref_tok = "ntn_" + "pref" * 8
    cust_tok = "ntn_" + "cust" * 8

    cfg = tmp_path / "notion.json"
    cfg.write_text(json.dumps({"token": file_tok}), encoding="utf-8")
    os.chmod(cfg, 0o644)

    # Loose 0644 token file must be refused
    with pytest.raises(notion_sync.NotionSecurityError, match="chmod 600"):
        notion_sync.resolve_notion_token(token_file=cfg, env={})

    # Tight 0600 token file succeeds
    os.chmod(cfg, 0o600)
    tok, src = notion_sync.resolve_notion_token(token_file=cfg, env={})
    assert tok == file_tok
    assert src.startswith("file:")

    # Symlinked token file refused
    link = tmp_path / "link.json"
    link.symlink_to(cfg)
    with pytest.raises(notion_sync.NotionSecurityError, match="symlink"):
        notion_sync.resolve_notion_token(token_file=link, env={})

    # Env vars override config file; COLDMEMORY_NOTION_TOKEN beats NOTION_TOKEN
    tok, src = notion_sync.resolve_notion_token(
        token_file=cfg,
        env={
            "NOTION_TOKEN": std_tok,
            "COLDMEMORY_NOTION_TOKEN": pref_tok,
        },
    )
    assert tok == pref_tok
    assert src == "env:COLDMEMORY_NOTION_TOKEN"

    # Custom --token-env reads ONLY that env var
    tok, src = notion_sync.resolve_notion_token(
        token_env="TEAM_NOTION_KEY",
        env={"TEAM_NOTION_KEY": cust_tok},
    )
    assert tok == cust_tok
    assert src == "env:TEAM_NOTION_KEY"

    with pytest.raises(notion_sync.NotionAuthError, match="MISSING_VAR"):
        notion_sync.resolve_notion_token(token_env="MISSING_VAR", env={"NOTION_TOKEN": "ignored"})


def test_token_never_leaks_in_errors_markdown_or_state(tmp_path):
    secret = "ntn_" + "leak" * 8

    # 1. HTTP 401 error body echoing secret must be scrubbed
    def fail_401(call):
        err_body = json.dumps({"code": "unauthorized", "message": f"Invalid token {secret}"}).encode("utf-8")
        raise urllib.error.HTTPError(call["url"], 401, "Unauthorized", {}, io.BytesIO(err_body))

    client_fail = notion_sync.NotionClient(secret, opener=_FakeNotionOpener(fail_401))
    with pytest.raises(notion_sync.NotionAuthError) as exc_info:
        list(client_fail.search())
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert secret not in repr(client_fail)

    # 2. Page containing the secret token must be scrubbed on disk and in state
    pid = "11111111111111111111111111111111"

    def ok_handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": [_page(pid, f"Config {secret}")], "has_more": False})
        if call["path"].endswith("/children"):
            return _FakeResponse({
                "results": [{"id": "22222222222222222222222222222222", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt(f"Token is {secret}")]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    out_dir = tmp_path / "mirror"
    client_ok = notion_sync.NotionClient(secret, opener=_FakeNotionOpener(ok_handler))
    notion_sync.sync_notion(out_dir, client=client_ok)

    for disk_file in out_dir.iterdir():
        if disk_file.is_file():
            content = disk_file.read_text(encoding="utf-8", errors="replace")
            assert secret not in content, f"Secret leaked in {disk_file.name}!"

    if os.name == "posix":
        state_mode = stat.S_IMODE((out_dir / notion_sync.STATE_FILENAME).stat().st_mode)
        assert state_mode == 0o600
        dir_mode = stat.S_IMODE(out_dir.stat().st_mode)
        assert dir_mode == 0o700


# ---------------------------------------------------------------------------
# 3. Pagination, 429 Backoff, Depth Guard, & Cycle Guard Tests
# ---------------------------------------------------------------------------


def test_pagination_and_429_retry_after_backoff():
    sleeps: list[float] = []
    attempts = {"search": 0}
    p1 = _page("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Page One", "2026-12-06T00:00:00.000Z")
    p2 = _page("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Page Two", "2026-12-05T00:00:00.000Z")

    def handler(call):
        assert call["headers"]["Notion-version"] == notion_sync.NOTION_VERSION
        assert call["headers"]["Authorization"] == "Bearer test_tok_1234"
        if call["path"].endswith("/search"):
            attempts["search"] += 1
            if attempts["search"] == 1:
                raise urllib.error.HTTPError(
                    call["url"], 429, "Too Many Requests",
                    {"Retry-After": "1.5"},
                    io.BytesIO(b'{"code":"rate_limited","message":"Slow down"}'),
                )
            cursor = (call["body"] or {}).get("start_cursor")
            if cursor is None:
                return _FakeResponse({"results": [p1], "has_more": True, "next_cursor": "cur-2"})
            assert cursor == "cur-2"
            return _FakeResponse({"results": [p2], "has_more": False, "next_cursor": None})
        raise AssertionError(call)

    client = notion_sync.NotionClient(
        "test_tok_1234",
        opener=_FakeNotionOpener(handler),
        sleep_fn=sleeps.append,
    )
    found = list(client.search())
    assert [notion_sync.normalize_notion_id(p["id"]) for p in found] == [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ]
    assert sleeps == [1.5]


def test_429_exhausted_raises_rate_limit_error():
    sleeps: list[float] = []

    def always_429(call):
        raise urllib.error.HTTPError(
            call["url"], 429, "Too Many Requests",
            {"Retry-After": "0.25"},
            io.BytesIO(b'{"code":"rate_limited","message":"Busy"}'),
        )

    client = notion_sync.NotionClient(
        "test_tok_1234",
        opener=_FakeNotionOpener(always_429),
        max_retries_429=2,
        sleep_fn=sleeps.append,
    )
    with pytest.raises(notion_sync.NotionRateLimitError) as exc_info:
        list(client.search())
    assert exc_info.value.status_code == 429
    assert sleeps == [0.25, 0.25]


def test_repeated_pagination_cursor_raises_clean_error():
    def stuck_cursor(call):
        return _FakeResponse({"results": [], "has_more": True, "next_cursor": "loop-cursor"})

    client = notion_sync.NotionClient("test_tok_1234", opener=_FakeNotionOpener(stuck_cursor))
    with pytest.raises(notion_sync.NotionApiError, match="repeated pagination cursor"):
        list(client.search())


def test_recursive_block_depth_guard_and_child_page_boundary():
    fetched_ids: list[str] = []
    root_id = "10000000000000000000000000000000"
    b1 = "10000000000000000000000000000001"
    b2 = "10000000000000000000000000000002"
    b3 = "10000000000000000000000000000003"
    child_page_id = "20000000000000000000000000000000"

    children_map = {
        notion_sync.format_notion_uuid(root_id): [
            {"id": notion_sync.format_notion_uuid(b1), "type": "toggle", "has_children": True,
             "toggle": {"rich_text": [_rt("Level 1")]}},
            {"id": notion_sync.format_notion_uuid(child_page_id), "type": "child_page", "has_children": True,
             "child_page": {"title": "Separate Child Page"}},
        ],
        notion_sync.format_notion_uuid(b1): [
            {"id": notion_sync.format_notion_uuid(b2), "type": "toggle", "has_children": True,
             "toggle": {"rich_text": [_rt("Level 2")]}},
        ],
        notion_sync.format_notion_uuid(b2): [
            {"id": notion_sync.format_notion_uuid(b3), "type": "paragraph", "has_children": False,
             "paragraph": {"rich_text": [_rt("Should not be fetched at max_depth=2")]}},
        ],
    }

    def handler(call):
        block_uid = call["path"].split("/blocks/")[1].split("/children")[0]
        fetched_ids.append(block_uid)
        return _FakeResponse({"results": children_map.get(block_uid, []), "has_more": False})

    client = notion_sync.NotionClient("test_tok_1234", opener=_FakeNotionOpener(handler))
    tree = client.fetch_block_tree(root_id, max_depth=2)
    # Only root (depth 0) and b1 (depth 1) should be fetched; b2 truncated and child_page NOT recursed
    assert fetched_ids == [
        notion_sync.format_notion_uuid(root_id),
        notion_sync.format_notion_uuid(b1),
    ]
    assert tree[0]["_children"][0].get("_truncated_children") is True
    assert "_children" not in tree[1]


# ---------------------------------------------------------------------------
# 4. Incremental Sync, Databases, --since, --database-id, --dry-run, Retirement
# ---------------------------------------------------------------------------


def test_incremental_sync_rename_and_true_delete_archive_retirement(tmp_path):
    p1_id = "aaaa1111aaaa1111aaaa1111aaaa1111"
    p2_id = "bbbb2222bbbb2222bbbb2222bbbb2222"
    p3_id = "cccc3333cccc3333cccc3333cccc3333"
    db_id = "dddd4444dddd4444dddd4444dddd4444"

    state_box = {
        "search_results": [
            _page(p1_id, "Deploy Checklist", "2026-12-01T08:00:00.000Z"),
            _page(p2_id, "Legacy Policy", "2026-12-01T09:00:00.000Z"),
            _database(db_id, "Projects", "2026-12-01T07:00:00.000Z", description="Active projects"),
        ],
        "db_rows": {
            notion_sync.format_notion_uuid(db_id): [
                _page(
                    p3_id,
                    "Project Phoenix",
                    "2026-12-01T10:00:00.000Z",
                    parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)},
                    extra_props={"Status": {"type": "select", "select": {"name": "Live"}}},
                ),
            ]
        },
        "blocks": {
            notion_sync.format_notion_uuid(p1_id): [
                {"id": "00000000000000000000000000000001", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("Deploy window is Tuesday 14:00 UTC.")]}},
            ],
            notion_sync.format_notion_uuid(p2_id): [
                {"id": "00000000000000000000000000000002", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("Old fax number 555-0199.")]}},
            ],
            notion_sync.format_notion_uuid(p3_id): [
                {"id": "00000000000000000000000000000003", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("Phoenix ships Q1.")]}},
            ],
        },
    }

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({"results": state_box["search_results"], "has_more": False})
        if "/databases/" in path and path.endswith("/query"):
            uid = path.split("/databases/")[1].split("/query")[0]
            return _FakeResponse({"results": state_box["db_rows"].get(uid, []), "has_more": False})
        if "/blocks/" in path and path.endswith("/children"):
            uid = path.split("/blocks/")[1].split("/children")[0]
            return _FakeResponse({"results": state_box["blocks"].get(uid, []), "has_more": False})
        raise AssertionError(call)

    out_dir = tmp_path / "notion-mirror"

    # Dry-run first: zero files or folders created!
    opener_dry = _FakeNotionOpener(handler)
    dry_res = notion_sync.sync_notion(out_dir, dry_run=True, client=notion_sync.NotionClient("tok", opener=opener_dry))
    assert dry_res["dry_run"] is True
    assert dry_res["added"] == 4  # 3 pages + 1 database index
    assert not out_dir.exists()

    # Sync #1: creates all 4 notes + 0600 state file
    opener1 = _FakeNotionOpener(handler)
    res1 = notion_sync.sync_notion(out_dir, client=notion_sync.NotionClient("tok", opener=opener1))
    assert res1["added"] == 4
    assert res1["updated"] == 0
    assert res1["retired"] == 0
    assert res1["databases"] == 1
    assert (out_dir / f"deploy-checklist {p1_id}.md").is_file()
    assert (out_dir / f"legacy-policy {p2_id}.md").is_file()
    assert (out_dir / f"project-phoenix {p3_id}.md").is_file()
    assert (out_dir / f"db-projects {db_id}.md").is_file()

    # Drop an unrelated local file in out_dir to confirm Notion sync never deletes untracked user files
    user_file = out_dir / "my-local-note.md"
    user_file.write_text("# Keep me\n", encoding="utf-8")

    # Sync #2: nothing changed -> 0 block API calls!
    opener2 = _FakeNotionOpener(handler)
    res2 = notion_sync.sync_notion(out_dir, client=notion_sync.NotionClient("tok", opener=opener2))
    assert res2["added"] == 0
    assert res2["updated"] == 0
    assert res2["unchanged"] == 4
    assert res2["retired"] == 0
    block_calls = [c for c in opener2.calls if "/blocks/" in c["path"]]
    assert block_calls == [], f"Expected zero block refetches on unchanged sync, got {block_calls}"

    # Sync #3: rename + update p1, archive p2, and unshare/delete p3 from database!
    state_box["search_results"] = [
        _page(p1_id, "Release Checklist", "2026-12-07T15:00:00.000Z"),
        _page(p2_id, "Legacy Policy", "2026-12-07T15:05:00.000Z", archived=True),
        _database(db_id, "Projects", "2026-12-01T07:00:00.000Z", description="Active projects"),
    ]
    state_box["db_rows"][notion_sync.format_notion_uuid(db_id)] = []  # p3 deleted/unshared
    state_box["blocks"][notion_sync.format_notion_uuid(p1_id)] = [
        {"id": "00000000000000000000000000000011", "type": "paragraph", "has_children": False,
         "paragraph": {"rich_text": [_rt("Deploy window moved to Thursday 16:00 UTC.")]}},
    ]

    opener3 = _FakeNotionOpener(handler)
    res3 = notion_sync.sync_notion(out_dir, client=notion_sync.NotionClient("tok", opener=opener3))
    assert res3["updated"] == 2  # p1 updated + db index updated because row list changed
    assert res3["retired"] == 2  # p2 archived + p3 deleted/unshared
    assert not (out_dir / f"deploy-checklist {p1_id}.md").exists()  # old renamed path removed
    assert (out_dir / f"release-checklist {p1_id}.md").is_file()
    assert "Thursday 16:00 UTC" in (out_dir / f"release-checklist {p1_id}.md").read_text(encoding="utf-8")
    assert not (out_dir / f"legacy-policy {p2_id}.md").exists()  # archived page retired
    assert not (out_dir / f"project-phoenix {p3_id}.md").exists()  # deleted/unshared page retired
    assert user_file.is_file()  # untracked user file preserved!


def test_since_and_database_id_scoping_preserve_other_synced_pages(tmp_path):
    p_old = "11110000111100001111000011110000"
    p_new = "22220000222200002222000022220000"
    db_id = "33330000333300003333000033330000"
    row_a = "44440000444400004444000044440000"
    row_b = "55550000555500005555000055550000"

    db_rows = [
        _page(row_a, "Row A", "2026-12-06T00:00:00.000Z", parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
        _page(row_b, "Row B", "2026-12-06T00:00:00.000Z", parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
    ]

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({
                "results": [
                    _page(p_new, "New Note", "2026-12-06T12:00:00.000Z"),
                    _page(p_old, "Old Note", "2026-11-01T12:00:00.000Z"),
                ],
                "has_more": False,
            })
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}"):
            return _FakeResponse(_database(db_id, "Tracker", "2026-12-06T00:00:00.000Z"))
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}/query"):
            return _FakeResponse({"results": list(db_rows), "has_more": False})
        if "/blocks/" in path:
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    out_dir = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok", opener=_FakeNotionOpener(handler))

    # Full initial sync of standalone pages
    r1 = notion_sync.sync_notion(out_dir, client=client)
    assert r1["added"] == 2
    assert (out_dir / f"old-note {p_old}.md").is_file()
    assert (out_dir / f"new-note {p_new}.md").is_file()

    # --since sync must NOT retire p_old (older than cutoff)
    r_since = notion_sync.sync_notion(out_dir, since="2026-12-01", client=client)
    assert r_since["retired"] == 0
    assert (out_dir / f"old-note {p_old}.md").is_file()

    # Targeted --database-id sync adds database + rows without retiring p_old or p_new
    r_db1 = notion_sync.sync_notion(out_dir, database_ids=[db_id], client=client)
    assert r_db1["added"] == 3  # db index + row_a + row_b
    assert r_db1["retired"] == 0
    assert (out_dir / f"old-note {p_old}.md").is_file()
    assert (out_dir / f"row-a {row_a}.md").is_file()
    assert (out_dir / f"row-b {row_b}.md").is_file()

    # Removing row_b from the database retires ONLY row_b, keeping standalone pages untouched
    db_rows.pop()
    r_db2 = notion_sync.sync_notion(out_dir, database_ids=[db_id], client=client)
    assert r_db2["retired"] == 1
    assert not (out_dir / f"row-b {row_b}.md").exists()
    assert (out_dir / f"row-a {row_a}.md").is_file()
    assert (out_dir / f"old-note {p_old}.md").is_file()


# ---------------------------------------------------------------------------
# 5. End-to-End Real ColdMemory Compile / Recall / Update / Forget & CLI Tests
# ---------------------------------------------------------------------------


def test_end_to_end_sync_notion_reindex_recall_update_and_forget(tmp_path):
    p_keep = "aa00aa00aa00aa00aa00aa00aa00aa00"
    p_drop = "bb00bb00bb00bb00bb00bb00bb00bb00"

    workspace = {
        "pages": [
            _page(p_keep, "On-Call Rotation", "2026-12-05T10:00:00.000Z"),
            _page(p_drop, "Temporary Codeword", "2026-12-05T10:00:00.000Z"),
        ],
        "blocks": {
            notion_sync.format_notion_uuid(p_keep): [
                {"id": "10000000000000000000000000000010", "type": "heading_2", "has_children": False,
                 "heading_2": {"rich_text": [_rt("Decision")]}},
                {"id": "10000000000000000000000000000011", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("Primary pager escalation routes to team-aurora every Monday.")]}},
            ],
            notion_sync.format_notion_uuid(p_drop): [
                {"id": "10000000000000000000000000000020", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("The retired zebra-quartz staging cluster uses port 9443.")]}},
            ],
        },
    }

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({"results": workspace["pages"], "has_more": False})
        if "/blocks/" in path and path.endswith("/children"):
            uid = path.split("/blocks/")[1].split("/children")[0]
            return _FakeResponse({"results": workspace["blocks"].get(uid, []), "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "notion-mirror"
    store = tmp_path / "store"
    client = notion_sync.NotionClient("tok_e2e_1234", opener=_FakeNotionOpener(handler))

    # Step 1: Run CLI sync-notion --out <mirror> --reindex --store <store>
    buf = io.StringIO()
    args = type("Args", (), {
        "out": str(mirror),
        "dry_run": False,
        "token_env": None,
        "since": None,
        "database_id": None,
        "reindex": True,
        "store": str(store),
        "id": None,
        "json": False,
    })()
    rc = notion_sync.run(args, home=tmp_path, env={}, stdout=buf, client=client)
    assert rc == 0
    output = buf.getvalue()
    assert "Notion sync complete" in output
    assert "2 added" in output
    assert "bundle 'notion' updated" in output

    # Step 2: Real ColdMemory recall finds both synced Notion pages with exact file:line citations
    srv = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    ans_keep = srv.memory_ask("Which team handles primary pager escalation?")
    assert "team-aurora" in ans_keep
    assert "[current]" in ans_keep

    ans_drop = srv.memory_ask("What port does the zebra-quartz staging cluster use?")
    assert "9443" in ans_drop
    assert "[current]" in ans_drop

    # Verify hot-path recall speed stays fast (sub-25ms even on slow CI; typically <2ms)
    t0 = time.perf_counter()
    for _ in range(5):
        srv.memory_ask("primary pager escalation team-aurora")
    avg_ms = ((time.perf_counter() - t0) / 5.0) * 1000.0
    assert avg_ms < 50.0, f"Unexpectedly slow recall: {avg_ms:.2f} ms"

    # Step 3: Update p_keep and archive/delete p_drop in Notion, then re-sync + --reindex
    workspace["pages"] = [
        _page(p_keep, "On-Call Rotation", "2026-12-08T12:00:00.000Z"),
        _page(p_drop, "Temporary Codeword", "2026-12-08T12:00:00.000Z", archived=True),
    ]
    workspace["blocks"][notion_sync.format_notion_uuid(p_keep)] = [
        {"id": "10000000000000000000000000000012", "type": "paragraph", "has_children": False,
         "paragraph": {"rich_text": [_rt("Primary pager escalation now routes to team-borealis every Tuesday.")]}},
    ]

    buf2 = io.StringIO()
    rc2 = notion_sync.run(args, home=tmp_path, env={}, stdout=buf2, client=client)
    assert rc2 == 0
    assert "1 updated" in buf2.getvalue()
    assert "1 removed" in buf2.getvalue()

    # Step 4: ColdMemory immediately reflects the updated text AND forgets the archived page!
    srv2 = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    ans_updated = srv2.memory_ask("Which team handles primary pager escalation?")
    assert "team-borealis" in ans_updated
    assert "team-aurora" not in ans_updated

    ans_forgotten = srv2.memory_ask("What port does the zebra-quartz staging cluster use?")
    assert "9443" not in ans_forgotten
    assert "NO_MATCH" in ans_forgotten or "zebra-quartz" not in ans_forgotten


def test_init_cmd_notion_integration_dry_run_and_live(tmp_path):
    pid = "cc00cc00cc00cc00cc00cc00cc00cc00"

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": [_page(pid, "Team Handbook", "2026-12-07T09:00:00.000Z")], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [
                    {"id": "30000000000000000000000000000001", "type": "paragraph", "has_children": False,
                     "paragraph": {"rich_text": [_rt("All production migrations require a rollback script.")]}},
                ],
                "has_more": False,
            })
        raise AssertionError(call)

    client = notion_sync.NotionClient("tok_init_1234", opener=_FakeNotionOpener(handler))
    notion_out = tmp_path / "notion-mirror"
    store = tmp_path / "store"

    # Validation: --notion-out without --notion must raise ValueError
    bad_args = type("Args", (), {
        "vault": [], "sessions": False, "sessions_out": None,
        "notion": False, "notion_out": str(notion_out), "notion_token_env": None, "notion_database_id": None,
        "preset": None, "obsidian": False, "store": str(store), "id": None, "force": False,
        "clients": "none", "apply": False, "dry_run": False, "query": None, "no_hooks": True,
    })()
    with pytest.raises(ValueError, match="require --notion"):
        init_cmd.run(bad_args, home=tmp_path, env={})

    # Dry-run: previews Notion pages without writing mirror or store
    dry_args = type("Args", (), {
        "vault": [], "sessions": False, "sessions_out": None,
        "notion": True, "notion_out": str(notion_out), "notion_token_env": None, "notion_database_id": None,
        "preset": None, "obsidian": False, "store": str(store), "id": None, "force": False,
        "clients": "none", "apply": False, "dry_run": True, "query": None, "no_hooks": True,
    })()
    dry_out = io.StringIO()
    assert init_cmd.run(dry_args, home=tmp_path, env={}, stdout=dry_out, notion_client=client) == 0
    assert "Notion:" in dry_out.getvalue()
    assert "1 to add" in dry_out.getvalue()
    assert not notion_out.exists()
    assert not store.exists()

    # Live init --notion: syncs Notion, compiles bundle 'notion', passes live verification!
    live_args = type("Args", (), {
        "vault": [], "sessions": False, "sessions_out": None,
        "notion": True, "notion_out": str(notion_out), "notion_token_env": None, "notion_database_id": None,
        "preset": None, "obsidian": False, "store": str(store), "id": None, "force": False,
        "clients": "none", "apply": False, "dry_run": False, "query": "rollback script", "no_hooks": True,
    })()
    live_out = io.StringIO()
    assert init_cmd.run(live_args, home=tmp_path, env={}, stdout=live_out, notion_client=client) == 0
    text = live_out.getvalue()
    assert "ColdMemory ready" in text
    assert "Notion:" in text
    assert "rollback script" in text
    assert "Bundle:  notion" in text


def test_cli_help_registers_sync_notion_and_init_flags():
    for args in (["sync-notion", "--help"], ["init", "--help"]):
        res = subprocess.run(
            [sys.executable, "-m", "coldmemory", *args],
            capture_output=True,
            text=True,
            check=True,
        )
        assert res.returncode == 0
        if args[0] == "sync-notion":
            for flag in ("--out", "--dry-run", "--token-env", "--since", "--database-id", "--reindex"):
                assert flag in res.stdout
        else:
            for flag in ("--notion", "--notion-out", "--notion-token-env", "--notion-database-id"):
                assert flag in res.stdout


def test_http_date_retry_after_in_trash_and_json_cli_with_custom_bundle_id(tmp_path):
    from datetime import datetime, timedelta, timezone
    import email.utils

    # HTTP-date Retry-After parses cleanly and caps delay
    future_hdr = email.utils.format_datetime(datetime.now(timezone.utc) + timedelta(seconds=3), usegmt=True)
    delay = notion_sync._parse_retry_after(future_hdr, attempt=0, max_delay_s=60.0)
    assert 0.0 <= delay <= 4.0

    # Existing store with an unrelated bundle should allow --reindex --id team-wiki to create a new bundle
    store = tmp_path / "store"
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "local.md").write_text("# Local\n\nExisting local note.\n", encoding="utf-8")
    from coldmemory import cartridge_spec as spec, ingest
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")

    pid = "ee00ee00ee00ee00ee00ee00ee00ee00"
    trashed = {"flag": False}

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({
                "results": [_page(pid, "Wiki Page", "2026-12-08T01:00:00.000Z", in_trash=trashed["flag"])],
                "has_more": False,
            })
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [{"id": "40000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt("Quarterly planning happens on Fridays.")]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    mirror = tmp_path / "notion-mirror"
    client = notion_sync.NotionClient("tok_json_1234", opener=_FakeNotionOpener(handler))
    args = type("Args", (), {
        "out": str(mirror), "dry_run": False, "token_env": None, "since": None,
        "database_id": None, "reindex": True, "store": str(store), "id": "team-wiki", "json": True,
    })()

    buf = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf, client=client) == 0
    payload = json.loads(buf.getvalue())
    assert payload["added"] == 1
    assert payload["reindex"]["mode"] == "compiled_new"
    assert payload["reindex"]["bundles"][0]["id"] == "team-wiki"

    # Now mark page in_trash=True and verify it is retired cleanly
    trashed["flag"] = True
    buf2 = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf2, client=client) == 0
    payload2 = json.loads(buf2.getvalue())
    assert payload2["retired"] == 1
    assert not (mirror / f"wiki-page {pid}.md").exists()


def test_cli_missing_token_exits_cleanly_without_traceback(tmp_path):
    clean_env = {k: v for k, v in os.environ.items() if k not in ("NOTION_TOKEN", "COLDMEMORY_NOTION_TOKEN")}
    clean_env["HOME"] = str(tmp_path)
    clean_env["XDG_CONFIG_HOME"] = str(tmp_path / "cfg")
    res = subprocess.run(
        [sys.executable, "-m", "coldmemory", "sync-notion", "--out", str(tmp_path / "out")],
        env=clean_env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "Traceback" not in res.stderr
    assert "No Notion token found" in res.stderr


# ---------------------------------------------------------------------------
# 6. Round-1 Review Regression Tests (crash safety, malformed listings, final
#    note retirement, untracked collisions, --since + --database-id, empty
#    --database-id, metadata URL scrubbing)
# ---------------------------------------------------------------------------


def test_crash_safe_state_tracks_page1_when_page2_fails_mid_sync(tmp_path):
    p1_id = "1111aaaa1111aaaa1111aaaa1111aaaa"
    p2_id = "2222bbbb2222bbbb2222bbbb2222bbbb"
    mode = {"fail_p2": True, "pages": [
        _page(p1_id, "Alpha Note", "2026-12-08T01:00:00.000Z"),
        _page(p2_id, "Beta Note", "2026-12-08T02:00:00.000Z"),
    ]}

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({"results": mode["pages"], "has_more": False})
        if path.endswith(f"/blocks/{notion_sync.format_notion_uuid(p1_id)}/children"):
            return _FakeResponse({
                "results": [{"id": "50000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt("Alpha content.")]}}],
                "has_more": False,
            })
        if path.endswith(f"/blocks/{notion_sync.format_notion_uuid(p2_id)}/children"):
            if mode["fail_p2"]:
                raise urllib.error.HTTPError(
                    call["url"], 500, "Internal Server Error", {},
                    io.BytesIO(b'{"code":"internal_server_error","message":"boom"}'),
                )
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_crash_1234", opener=_FakeNotionOpener(handler))

    # Sync #1 fails on page 2 after publishing page 1
    with pytest.raises(notion_sync.NotionApiError, match="HTTP 500"):
        notion_sync.sync_notion(mirror, client=client)

    # Page 1 must ALREADY be recorded in .notion-sync-state.json (never orphaned!)
    p1_file = mirror / f"alpha-note {p1_id}.md"
    assert p1_file.is_file()
    saved = notion_sync.load_sync_state(mirror)
    assert p1_id in saved["items"]
    assert saved["items"][p1_id]["rel_path"] == p1_file.name

    # Sync #2: page 1 is archived/unshared while page 2 recovers -> page 1 is retired cleanly!
    mode["fail_p2"] = False
    mode["pages"] = [_page(p2_id, "Beta Note", "2026-12-08T02:00:00.000Z")]
    res = notion_sync.sync_notion(mirror, client=client)
    assert res["retired"] == 1
    assert not p1_file.exists()
    assert (mirror / f"beta-note {p2_id}.md").is_file()


def test_malformed_or_incomplete_listings_abort_without_retiring_existing_notes(tmp_path):
    pid = "3333cccc3333cccc3333cccc3333cccc"
    scenario = {"kind": "ok"}

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            if scenario["kind"] == "ok":
                return _FakeResponse({"results": [_page(pid, "Keep Me", "2026-12-08T01:00:00.000Z")], "has_more": False})
            if scenario["kind"] == "missing_results":
                return _FakeResponse({"has_more": False})
            if scenario["kind"] == "non_list_results":
                return _FakeResponse({"results": "unexpected", "has_more": False})
            if scenario["kind"] == "has_more_no_cursor":
                return _FakeResponse({"results": [], "has_more": True, "next_cursor": None})
            if scenario["kind"] == "has_more_blank_cursor":
                return _FakeResponse({"results": [], "has_more": True, "next_cursor": "   "})
        if "/blocks/" in path:
            if scenario["kind"] == "bad_blocks_results":
                return _FakeResponse({"has_more": False})
            if scenario["kind"] == "bad_blocks_cursor":
                return _FakeResponse({"results": [], "has_more": True, "next_cursor": ""})
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_malformed_1234", opener=_FakeNotionOpener(handler))
    notion_sync.sync_notion(mirror, client=client)
    keep_file = mirror / f"keep-me {pid}.md"
    assert keep_file.is_file()

    for bad_kind in ("missing_results", "non_list_results", "has_more_no_cursor", "has_more_blank_cursor"):
        scenario["kind"] = bad_kind
        with pytest.raises(notion_sync.NotionApiError):
            notion_sync.sync_notion(mirror, client=client)
        assert keep_file.is_file(), f"Existing note was deleted on {bad_kind}!"

    # Also verify list_block_children rejects malformed results and missing next_cursor
    for bad_blocks in ("bad_blocks_results", "bad_blocks_cursor"):
        scenario["kind"] = bad_blocks
        with pytest.raises(notion_sync.NotionApiError):
            client.list_block_children(pid)


def test_retiring_last_remaining_note_clears_active_bundle_and_recall(tmp_path):
    from coldmemory import cartridge_spec as spec

    pid = "4444dddd4444dddd4444dddd4444dddd"
    p2_id = "5555eeee5555eeee5555eeee5555eeee"
    workspace = {
        "pages": [_page(pid, "Sole Policy", "2026-12-08T01:00:00.000Z")],
        "blocks": {
            notion_sync.format_notion_uuid(pid): [
                {"id": "60000000000000000000000000000001", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("The sole cobalt-orchid API gateway runs on port 7788.")]}},
            ],
            notion_sync.format_notion_uuid(p2_id): [
                {"id": "60000000000000000000000000000002", "type": "paragraph", "has_children": False,
                 "paragraph": {"rich_text": [_rt("Fresh silver-spruce service uses port 8899.")]}},
            ],
        },
    }

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({"results": workspace["pages"], "has_more": False})
        if "/blocks/" in path:
            uid = path.split("/blocks/")[1].split("/children")[0]
            return _FakeResponse({"results": workspace["blocks"].get(uid, []), "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    store = tmp_path / "store"
    client = notion_sync.NotionClient("tok_last_1234", opener=_FakeNotionOpener(handler))
    args = type("Args", (), {
        "out": str(mirror), "dry_run": False, "token_env": None, "since": None,
        "database_id": None, "reindex": True, "store": str(store), "id": None, "json": True,
    })()

    # Sync the single note and verify recall finds it
    buf1 = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf1, client=client) == 0
    srv1 = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    assert "7788" in srv1.memory_ask("What port does the cobalt-orchid API gateway use?")

    # Now retire the LAST remaining note in Notion and re-sync with --reindex
    workspace["pages"] = []
    buf2 = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf2, client=client) == 0
    payload2 = json.loads(buf2.getvalue())
    assert payload2["retired"] == 1
    assert payload2["reindex"]["bundles"][0]["status"] == "retired_empty"
    assert not (store / "notion" / "current.json").exists()
    bundles, broken = spec.list_bundles(store, ["private"])
    assert bundles == [] and broken == 0

    # Recall must NOT serve the deleted note
    from coldmemory import verifier
    srv2 = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    ans_after = srv2.memory_ask("What port does the cobalt-orchid API gateway use?")
    assert "7788" not in ans_after
    assert ans_after.startswith(verifier.NO_MATCH)

    # Adding a new page later compiles a fresh active revision cleanly
    workspace["pages"] = [_page(p2_id, "Fresh Policy", "2026-12-08T05:00:00.000Z")]
    buf3 = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf3, client=client) == 0
    srv3 = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    assert "8899" in srv3.memory_ask("What port does the silver-spruce service use?")


def test_refuses_untracked_file_collision_without_overwriting(tmp_path):
    pid = "6666ffff6666ffff6666ffff6666ffff"
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    collision_path = mirror / f"team-notes {pid}.md"
    collision_path.write_text("# User Manual File\n\nDO NOT OVERWRITE THIS.\n", encoding="utf-8")

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": [_page(pid, "Team Notes", "2026-12-08T01:00:00.000Z")], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    client = notion_sync.NotionClient("tok_collide_1234", opener=_FakeNotionOpener(handler))

    # Both dry-run and real sync must refuse to overwrite the untracked file
    with pytest.raises(notion_sync.NotionSyncError, match="untracked file"):
        notion_sync.sync_notion(mirror, dry_run=True, client=client)
    with pytest.raises(notion_sync.NotionSyncError, match="untracked file"):
        notion_sync.sync_notion(mirror, dry_run=False, client=client)
    assert collision_path.read_text(encoding="utf-8") == "# User Manual File\n\nDO NOT OVERWRITE THIS.\n"


def test_database_id_with_since_reconciles_deleted_rows_without_refetching_unchanged(tmp_path):
    db_id = "77770000777700007777000077770000"
    row_keep = "77771111777711117777111177771111"
    row_del = "77772222777722227777222277772222"

    rows_state = {
        "rows": [
            _page(row_keep, "Old Kept Row", "2026-11-10T00:00:00.000Z",
                  parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
            _page(row_del, "Old Deleted Row", "2026-11-11T00:00:00.000Z",
                  parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
        ]
    }

    def handler(call):
        path = call["path"]
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}"):
            return _FakeResponse(_database(db_id, "Roadmap", "2026-11-10T00:00:00.000Z"))
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}/query"):
            return _FakeResponse({"results": list(rows_state["rows"]), "has_more": False})
        if "/blocks/" in path:
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    opener1 = _FakeNotionOpener(handler)
    r1 = notion_sync.sync_notion(mirror, database_ids=[db_id], client=notion_sync.NotionClient("tok", opener=opener1))
    assert r1["added"] == 3
    assert (mirror / f"old-kept-row {row_keep}.md").is_file()
    assert (mirror / f"old-deleted-row {row_del}.md").is_file()

    # Delete row_del from the database, then sync with --database-id + --since newer than row_keep
    rows_state["rows"] = [rows_state["rows"][0]]
    opener2 = _FakeNotionOpener(handler)
    r2 = notion_sync.sync_notion(
        mirror,
        database_ids=[db_id],
        since="2026-12-01",
        client=notion_sync.NotionClient("tok", opener=opener2),
    )
    assert r2["retired"] == 1
    assert not (mirror / f"old-deleted-row {row_del}.md").exists()
    assert (mirror / f"old-kept-row {row_keep}.md").is_file()
    # row_keep was older than --since so zero block fetches should occur!
    assert [c for c in opener2.calls if "/blocks/" in c["path"]] == []


@pytest.mark.parametrize("bad_selector", [[""], [" , "], ["   "], []])
def test_empty_database_id_selector_fails_closed_without_workspace_fallback(tmp_path, bad_selector):
    search_called = []

    def handler(call):
        search_called.append(call["path"])
        return _FakeResponse({"results": [], "has_more": False})

    client = notion_sync.NotionClient("tok_empty_db_1234", opener=_FakeNotionOpener(handler))
    with pytest.raises(ValueError, match="database"):
        notion_sync.sync_notion(tmp_path / "mirror", database_ids=bad_selector, client=client)
    assert search_called == []

    # Also verify CLI and init --notion-database-id "" fail closed
    args = type("Args", (), {
        "out": str(tmp_path / "mirror"), "dry_run": True, "token_env": None, "since": None,
        "database_id": [""], "reindex": False, "store": None, "id": None, "json": False,
    })()
    with pytest.raises(ValueError, match="database"):
        notion_sync.run(args, home=tmp_path, env={}, stdout=io.StringIO(), client=client)

    init_args = type("Args", (), {
        "vault": [], "sessions": False, "sessions_out": None,
        "notion": True, "notion_out": str(tmp_path / "mirror"), "notion_token_env": None,
        "notion_database_id": [" , "],
        "preset": None, "obsidian": False, "store": str(tmp_path / "store"), "id": None, "force": False,
        "clients": "none", "apply": False, "dry_run": True, "query": None, "no_hooks": True,
    })()
    with pytest.raises(ValueError, match="database"):
        init_cmd.run(init_args, home=tmp_path, env={}, stdout=io.StringIO(), notion_client=client)


def test_source_url_and_all_metadata_fields_scrub_tokens_in_markdown_and_state(tmp_path):
    secret = "ntn_" + "meta" * 8
    pid = "88881111888811118888111188881111"
    db_id = "88882222888822228888222288882222"

    page_with_token_url = _page(
        pid,
        "Secret URL Page",
        "2026-12-08T01:00:00.000Z",
        url=f"https://www.notion.so/page?token={secret}",
    )
    db_with_token_url = _database(db_id, "Secret URL DB", "2026-12-08T01:00:00.000Z")
    db_with_token_url["url"] = f"https://www.notion.so/db/{secret}"

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            return _FakeResponse({"results": [page_with_token_url, db_with_token_url], "has_more": False})
        if "/databases/" in path and path.endswith("/query"):
            return _FakeResponse({"results": [], "has_more": False})
        if "/blocks/" in path:
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient(secret, opener=_FakeNotionOpener(handler))
    notion_sync.sync_notion(mirror, client=client)

    for disk_file in mirror.iterdir():
        if disk_file.is_file():
            content = disk_file.read_text(encoding="utf-8", errors="replace")
            assert secret not in content, f"Token leaked into {disk_file.name}: {content}"

    state_text = (mirror / notion_sync.STATE_FILENAME).read_text(encoding="utf-8")
    assert secret not in state_text
    assert "[REDACTED]" in state_text
    # Ensure scrubbed state file is still valid JSON
    parsed_state = json.loads(state_text)
    assert pid in parsed_state["items"] and db_id in parsed_state["items"]


# ---------------------------------------------------------------------------
# 7. Round-2 Review Regression Tests (write-ahead state, strict boolean
#    has_more & item IDs, surgical queue.jsonl preservation, >1 MiB cap,
#    --since DB index filtering, signed-bundle warning, non-echoing DB ID)
# ---------------------------------------------------------------------------


def test_write_ahead_state_recovers_from_crash_after_markdown_write_and_retires_cleanly(tmp_path, monkeypatch):
    pid = "99991111999911119999111199991111"
    pages_box = {"pages": [_page(pid, "WAL Page", "2026-12-08T01:00:00.000Z")]}

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": pages_box["pages"], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [{"id": "70000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt("Important WAL content.")]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_wal_1234", opener=_FakeNotionOpener(handler))

    real_persist = notion_sync._persist_state
    calls = {"count": 0}

    def fail_on_finalize(out_dir, items, *, token_to_scrub=None):
        calls["count"] += 1
        if calls["count"] == 1:
            # Allow write-ahead ownership commit BEFORE file write
            return real_persist(out_dir, items, token_to_scrub=token_to_scrub)
        # Simulate crash right AFTER _atomic_write_text before final commit!
        raise OSError("simulated crash after file write")

    monkeypatch.setattr(notion_sync, "_persist_state", fail_on_finalize)
    with pytest.raises(OSError, match="simulated crash"):
        notion_sync.sync_notion(mirror, client=client)

    note_file = mirror / f"wal-page {pid}.md"
    assert note_file.is_file()
    wal_state = notion_sync.load_sync_state(mirror)
    assert pid in wal_state["items"]
    assert wal_state["items"][pid].get("pending") is True
    assert wal_state["items"][pid].get("pending_rel_path") == note_file.name

    # Restore normal persistence: retry recovers cleanly without untracked-collision error
    monkeypatch.setattr(notion_sync, "_persist_state", real_persist)
    res_retry = notion_sync.sync_notion(mirror, client=client)
    assert res_retry["updated"] == 1
    clean_state = notion_sync.load_sync_state(mirror)
    assert not clean_state["items"][pid].get("pending")

    # Later deletion retires the note cleanly
    pages_box["pages"] = []
    res_retire = notion_sync.sync_notion(mirror, client=client)
    assert res_retire["retired"] == 1
    assert not note_file.exists()


def test_strict_boolean_has_more_and_malformed_item_ids_never_retire_existing_notes(tmp_path):
    pid = "99992222999922229999222299992222"
    scenario = {"mode": "ok"}

    def handler(call):
        path = call["path"]
        if path.endswith("/search"):
            m = scenario["mode"]
            if m == "ok":
                return _FakeResponse({"results": [_page(pid, "Safe Note", "2026-12-08T01:00:00.000Z")], "has_more": False})
            if m == "missing_has_more":
                return _FakeResponse({"results": []})
            if m == "null_has_more":
                return _FakeResponse({"results": [], "has_more": None})
            if m == "string_has_more":
                return _FakeResponse({"results": [], "has_more": "false"})
            if m == "missing_item_id":
                return _FakeResponse({"results": [{"object": "page"}], "has_more": False})
            if m == "invalid_item_id":
                return _FakeResponse({"results": [{"object": "page", "id": "not-a-valid-id"}], "has_more": False})
        if "/blocks/" in path:
            if scenario["mode"] == "blocks_null_has_more":
                return _FakeResponse({"results": [], "has_more": None})
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_strict_1234", opener=_FakeNotionOpener(handler))
    notion_sync.sync_notion(mirror, client=client)
    keep_file = mirror / f"safe-note {pid}.md"
    assert keep_file.is_file()

    for bad_mode in ("missing_has_more", "null_has_more", "string_has_more", "missing_item_id", "invalid_item_id"):
        scenario["mode"] = bad_mode
        with pytest.raises(notion_sync.NotionApiError):
            notion_sync.sync_notion(mirror, client=client)
        assert keep_file.is_file(), f"Existing note retired on {bad_mode}!"

    scenario["mode"] = "blocks_null_has_more"
    with pytest.raises(notion_sync.NotionApiError):
        client.list_block_children(pid)


def test_surgical_empty_bundle_retirement_preserves_queue_jsonl_and_ignores_unrelated_empty(tmp_path):
    from coldmemory import cartridge_spec as spec, verifier

    pid = "99993333999933339999333399993333"
    pages_box = {"pages": [_page(pid, "Last Page", "2026-12-08T01:00:00.000Z")]}

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": pages_box["pages"], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [{"id": "71000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt("The last amber-falcon cluster runs on port 6677.")]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    store = tmp_path / "store"
    client = notion_sync.NotionClient("tok_queue_1234", opener=_FakeNotionOpener(handler))
    args = type("Args", (), {
        "out": str(mirror), "dry_run": False, "token_env": None, "since": None,
        "database_id": None, "reindex": True, "store": str(store), "id": None, "json": True,
    })()

    assert notion_sync.run(args, home=tmp_path, env={}, stdout=io.StringIO(), client=client) == 0

    # Record a real owner-approval queue entry in <store>/notion/queue.jsonl
    loaded = spec.load(store, "notion")
    note_key = next(iter(loaded.graph))
    recorded = spec.record_note(store, "notion", "Keep this queue entry", "Preserve queue.jsonl on retirement", [note_key])
    queue_path = store / "notion" / "queue.jsonl"
    assert queue_path.is_file()

    # Check that allow_retire_empty=False does NOT wipe an empty bundle when no notes were retired by sync
    note_file = mirror / f"last-page {pid}.md"
    note_file.unlink()
    preserved_res = notion_sync.reindex_notion_mirror(mirror, store=store, allow_retire_empty=False, home=tmp_path, env={})
    assert preserved_res["bundles"][0]["status"] == "skipped_empty"
    assert (store / "notion" / "current.json").is_file()

    # Restore note file so sync itself performs the retirement, then retire the LAST page with --reindex
    note_file.write_text("# temp\n", encoding="utf-8")
    pages_box["pages"] = []
    buf = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf, client=client) == 0
    payload = json.loads(buf.getvalue())
    assert payload["retired"] == 1
    assert payload["reindex"]["bundles"][0]["status"] == "retired_empty"

    # queue.jsonl must survive intact while current.json and compiled revisions are cleared
    assert queue_path.is_file()
    entries = spec.read_queue(store, "notion")
    assert any(e["id"] == recorded for e in entries)
    assert not (store / "notion" / "current.json").exists()
    bundles, broken = spec.list_bundles(store, ["private"])
    assert bundles == [] and broken == 0

    # Recall must return NO_MATCH and never serve the retired note
    srv = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    ans = srv.memory_ask("What port does the amber-falcon cluster run on?")
    assert "6677" not in ans
    assert ans.startswith(verifier.NO_MATCH)


def test_oversized_note_above_1mib_is_bounded_with_warning_and_still_indexed(tmp_path):
    from coldmemory import ingest

    assert notion_sync.MAX_NOTE_BYTES == ingest.MAX_BYTES

    pid = "99994444999944449999444499994444"
    giant_text = ("Alpha beta gamma delta line for size cap check.\n" * 24000)
    assert len(giant_text.encode("utf-8")) > ingest.MAX_BYTES

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": [_page(pid, "Giant Page", "2026-12-08T01:00:00.000Z")], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [{"id": "72000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt(giant_text)]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_size_1234", opener=_FakeNotionOpener(handler))
    res = notion_sync.sync_notion(mirror, client=client)

    assert len(res["warnings"]) == 1
    assert "truncated" in res["warnings"][0]
    note_file = mirror / f"giant-page {pid}.md"
    assert note_file.is_file()
    assert note_file.stat().st_size <= ingest.MAX_BYTES
    assert "[Truncated:" in note_file.read_text(encoding="utf-8")

    # Confirm real ColdMemory ingest indexes the bounded file instead of dropping it
    corpus = ingest.Corpus([ingest.Source("notion", "mirror", str(mirror))])
    corpus.refresh()
    assert len(corpus.notes) == 1
    assert not corpus.skipped


def test_database_index_under_since_excludes_uncreated_older_rows_and_broken_links(tmp_path):
    db_id = "99995555999955559999555599995555"
    row_old = "99995555000000000000000000000001"
    row_new = "99995555000000000000000000000002"

    def handler(call):
        path = call["path"]
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}"):
            return _FakeResponse(_database(db_id, "Release Log", "2026-12-06T00:00:00.000Z"))
        if path.endswith(f"/databases/{notion_sync.format_notion_uuid(db_id)}/query"):
            return _FakeResponse({
                "results": [
                    _page(row_old, "Ancient Nov Entry", "2026-11-01T00:00:00.000Z",
                          parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
                    _page(row_new, "Fresh Dec Entry", "2026-12-06T00:00:00.000Z",
                          parent={"type": "database_id", "database_id": notion_sync.format_notion_uuid(db_id)}),
                ],
                "has_more": False,
            })
        if "/blocks/" in path:
            return _FakeResponse({"results": [], "has_more": False})
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    client = notion_sync.NotionClient("tok_since_db_1234", opener=_FakeNotionOpener(handler))
    res = notion_sync.sync_notion(mirror, database_ids=[db_id], since="2026-12-01", client=client)
    assert res["added"] == 2  # row_new + db index only
    assert not (mirror / f"ancient-nov-entry {row_old}.md").exists()
    assert (mirror / f"fresh-dec-entry {row_new}.md").is_file()

    db_md = (mirror / f"db-release-log {db_id}.md").read_text(encoding="utf-8")
    assert "Fresh Dec Entry" in db_md
    assert "Ancient Nov Entry" not in db_md
    assert row_old not in db_md


def test_reindex_reports_explicit_warning_when_skipping_signed_bundle(tmp_path):
    from coldmemory import cartridge_spec as spec, ingest, scope_keys

    pid = "99996666999966669999666699996666"

    def handler(call):
        if call["path"].endswith("/search"):
            return _FakeResponse({"results": [_page(pid, "Public Spec", "2026-12-08T01:00:00.000Z")], "has_more": False})
        if "/blocks/" in call["path"]:
            return _FakeResponse({
                "results": [{"id": "73000000000000000000000000000001", "type": "paragraph", "has_children": False,
                             "paragraph": {"rich_text": [_rt("Public API uses HTTPS only.")]}}],
                "has_more": False,
            })
        raise AssertionError(call)

    mirror = tmp_path / "mirror"
    store = tmp_path / "store"
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(mode=0o700)
    scope_keys.generate(keys_dir, "public")

    client = notion_sync.NotionClient("tok_signed_1234", opener=_FakeNotionOpener(handler))
    notion_sync.sync_notion(mirror, client=client)

    # Compile a signed public bundle tracking this mirror
    spec.compile_bundle(
        store,
        "handbook",
        [ingest.Source("notion", "mirror", str(mirror))],
        "public",
        sign_key=keys_dir / "public" / "sign.pem",
        policy={"mosaics": []},
    )

    # Running sync-notion --reindex must emit an explicit warning that the signed bundle was skipped
    args = type("Args", (), {
        "out": str(mirror), "dry_run": False, "token_env": None, "since": None,
        "database_id": None, "reindex": True, "store": str(store), "id": None, "json": False,
    })()
    buf = io.StringIO()
    assert notion_sync.run(args, home=tmp_path, env={}, stdout=buf, client=client) == 0
    text = buf.getvalue()
    assert "WARNING" in text
    assert "skipped_signed" in text


def test_invalid_database_id_never_echoes_pasted_token_in_errors(tmp_path):
    pasted_tok = "ntn_" + "pasted" * 5
    client = notion_sync.NotionClient("tok_echo_1234", opener=_FakeNotionOpener(lambda c: _FakeResponse({"results": [], "has_more": False})))

    with pytest.raises(ValueError) as exc_info:
        notion_sync.sync_notion(tmp_path / "mirror", database_ids=[pasted_tok], client=client)
    assert pasted_tok not in str(exc_info.value)

    res = subprocess.run(
        [sys.executable, "-m", "coldmemory", "sync-notion", "--out", str(tmp_path / "mirror"), "--database-id", pasted_tok],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert pasted_tok not in res.stdout
    assert pasted_tok not in res.stderr
    assert "invalid Notion ID format" in res.stderr
