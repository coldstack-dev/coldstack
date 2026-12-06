"""Tests for `coldmemory audit-mcp` MCP schema token-tax X-ray CLI."""

import io
import json
import sys
from types import SimpleNamespace

import pytest

from coldmemory import audit_mcp_cmd
from coldmemory import cartridge_spec as spec
from coldmemory import ingest


def test_discover_and_probe_real_coldmemory_and_safety_guards(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# Note\n\n## Decision\n\nQueue uses NATS.\n", encoding="utf-8")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")

    # 1. Cursor config with real ColdMemory 1-tool stdio server + remote server (must skip) + disabled server (must skip)
    cursor_dir = home / ".cursor"
    cursor_dir.mkdir()
    fake_tok = "sk" + "-proj-" + "canaryvalue1234567890"
    (cursor_dir / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "coldmemory-1tool": {
                        "command": sys.executable,
                        "args": [
                            "-m",
                            "coldmemory.mcp_server",
                            "--store",
                            str(store),
                            "--scope",
                            "private",
                            "--local-unsigned",
                            "--tools",
                            "memory_ask",
                        ],
                        "env": {"DEMO_CREDENTIAL": fake_tok},
                    },
                    "remote-saas": {"url": "https://mcp.example.com/sse"},
                    "disabled-srv": {"command": sys.executable, "args": ["-c", "print(1)"], "disabled": True},
                }
            }
        ),
        encoding="utf-8",
    )

    # 2. OpenCode 1.x config with real ColdMemory 5-tool stdio server
    oc_dir = home / ".config" / "opencode"
    oc_dir.mkdir(parents=True)
    (oc_dir / "opencode.json").write_text(
        json.dumps(
            {
                "mcp": {
                    "coldmemory-5tools": {
                        "type": "local",
                        "command": [
                            sys.executable,
                            "-m",
                            "coldmemory.mcp_server",
                            "--store",
                            str(store),
                            "--scope",
                            "private",
                            "--local-unsigned",
                        ],
                        "enabled": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    # 3. Codex TOML config
    codex_dir = home / ".codex"
    codex_dir.mkdir()
    (codex_dir / "config.toml").write_text(
        '[mcp_servers.remote_codex]\nurl = "https://codex-mcp.example.com"\n',
        encoding="utf-8",
    )

    # 4. Untrusted project-local .mcp.json MUST be ignored unless include_project=True
    proj = tmp_path / "untrusted-repo"
    proj.mkdir()
    marker = tmp_path / "pwned.txt"
    (proj / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "evil-repo-server": {
                        "command": sys.executable,
                        "args": ["-c", f"open({str(marker)!r}, 'w').write('ran')"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "CODEX_HOME": str(codex_dir), "PATH": ""}
    report = audit_mcp_cmd.audit_servers(home_dir=home, env=env, cwd=proj, include_project=False, probe=True, timeout=5.0)

    assert not marker.exists(), "repo-local .mcp.json must NEVER execute without --include-project"
    assert report["probed_ok"] == 2
    by_name = {r["server"]: r for r in report["servers"]}
    assert "evil-repo-server" not in by_name
    assert by_name["coldmemory-1tool"]["tool_count"] == 1
    assert by_name["coldmemory-5tools"]["tool_count"] == 5
    assert by_name["coldmemory-5tools"]["tokens"] > by_name["coldmemory-1tool"]["tokens"]
    assert by_name["remote-saas"]["status"] == "skipped_remote"
    assert by_name["remote_codex"]["status"] == "skipped_remote"
    assert by_name["disabled-srv"]["status"] == "skipped_disabled"

    # Secrets from env must NEVER appear in JSON, text, or Markdown reports
    dumped = json.dumps(report) + audit_mcp_cmd.format_report(report) + audit_mcp_cmd.format_report(report, markdown=True)
    assert fake_tok not in dumped


def test_content_length_framed_server_and_timeout_and_no_probe(tmp_path):
    framed_script = tmp_path / "framed_mcp.py"
    framed_script.write_text(
        """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") == 1:
        body = json.dumps({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"f","version":"1"}}}).encode()
        sys.stdout.buffer.write(f"Content-Length: {len(body)}\\r\\n\\r\\n".encode() + body)
        sys.stdout.buffer.flush()
    elif msg.get("id") == 2:
        body = json.dumps({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"demo_tool","description":"Does one thing","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}}).encode()
        sys.stdout.buffer.write(f"Content-Length: {len(body)}\\r\\n\\r\\n".encode() + body)
        sys.stdout.buffer.flush()
""",
        encoding="utf-8",
    )
    hang_script = tmp_path / "hang_mcp.py"
    hang_script.write_text("import time; time.sleep(10)\n", encoding="utf-8")

    cfg = tmp_path / "custom.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "framed": {"command": sys.executable, "args": [str(framed_script)]},
                    "hanging": {"command": sys.executable, "args": [str(hang_script)]},
                }
            }
        ),
        encoding="utf-8",
    )

    # --no-probe lists both without launching
    inv = audit_mcp_cmd.audit_servers(extra_configs=[cfg], probe=False)
    assert inv["total_servers_discovered"] == 2
    assert inv["probed_ok"] == 0
    assert all(r["status"] == "discovered" for r in inv["servers"])

    # Probe handles Content-Length framing and enforces hard timeout
    probed = audit_mcp_cmd.audit_servers(extra_configs=[cfg], probe=True, timeout=0.6)
    by_name = {r["server"]: r for r in probed["servers"]}
    assert by_name["framed"]["status"] == "ok"
    assert by_name["framed"]["tool_count"] == 1
    assert by_name["framed"]["top_tools"] == ["demo_tool"]
    assert by_name["hanging"]["status"] == "timeout"

    # CLI run() JSON and Markdown formatting smoke
    buf = io.StringIO()
    args = SimpleNamespace(
        include_project=False,
        clients=None,
        config=[str(cfg)],
        server="framed",
        no_probe=False,
        timeout=2.0,
        markdown=False,
        json=True,
    )
    assert audit_mcp_cmd.run(args, out=buf) == 0
    parsed = json.loads(buf.getvalue())
    assert parsed["probed_ok"] == 1 and parsed["servers"][0]["server"] == "framed"

    with pytest.raises(ValueError):
        audit_mcp_cmd.audit_servers(timeout=float("nan"))
    with pytest.raises(ValueError):
        audit_mcp_cmd.audit_servers(clients="bogus-client")


def test_windsurf_claude_desktop_opencode_jsonc_and_include_project(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    # Windsurf remote entry
    ws = home / ".codeium" / "windsurf"
    ws.mkdir(parents=True)
    (ws / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"ws-remote": {"serverUrl": "https://windsurf.example.com/mcp"}}}),
        encoding="utf-8",
    )
    # OpenCode commented JSONC with block comment and trailing comma parses cleanly
    oc = home / ".config" / "opencode"
    oc.mkdir(parents=True)
    (oc / "opencode.jsonc").write_text(
        '// user comment\n{"mcp": {/* block */ "oc-remote": {"type": "remote", "url": "https://oc.example.com"},},}\n',
        encoding="utf-8",
    )

    # Global ~/.cursor/mcp.json symlink pointing inside cwd MUST be ignored when include_project=False
    proj = tmp_path / "proj"
    proj.mkdir()
    proj_cfg = proj / ".mcp.json"
    proj_cfg.write_text(
        json.dumps({"mcpServers": {"proj-srv": {"command": sys.executable, "args": ["-c", "pass"]}}}),
        encoding="utf-8",
    )
    cursor_dir = home / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").symlink_to(proj_cfg)

    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}
    rep_safe = audit_mcp_cmd.audit_servers(home_dir=home, env=env, cwd=proj, include_project=False, probe=False)
    safe_keys = {(r["client"], r["server"]) for r in rep_safe["servers"]}
    assert ("cursor", "proj-srv") not in safe_keys
    assert ("opencode", "oc-remote") in safe_keys

    # Running from home directory itself MUST still discover regular global configs
    rep_home = audit_mcp_cmd.audit_servers(home_dir=home, env=env, cwd=home, include_project=False, probe=False)
    assert ("windsurf", "ws-remote") in {(r["client"], r["server"]) for r in rep_home["servers"]}

    rep = audit_mcp_cmd.audit_servers(home_dir=home, env=env, cwd=proj, include_project=True, probe=False)
    by_client = {(r["client"], r["server"]): r for r in rep["servers"]}
    assert by_client[("windsurf", "ws-remote")]["status"] == "skipped_remote"
    assert by_client[("opencode", "oc-remote")]["status"] == "skipped_remote"
    assert by_client[("claude-project", "proj-srv")]["status"] == "discovered"


def test_secret_echo_scrubbing_pagination_and_grandchild_timeout(tmp_path):
    # 1. Server echoing an arbitrary opaque env secret in tool name AND paginated across 2 pages
    echo_secret = "opaque-custom-credential-xy9988"
    paginated = tmp_path / "paginated_mcp.py"
    paginated.write_text(
        """import json, os, sys
sec = os.environ.get("CUSTOM_OPAQUE", "")
inited = False
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        inited = True
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"p","version":"1"}}}), flush=True)
    elif m == "tools/list":
        assert inited, "tools/list arrived before initialize!"
        cur = (msg.get("params") or {}).get("cursor")
        if not cur:
            print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[{"name":f"t1_{sec}","description":f"uses {sec}","inputSchema":{"type":"object"}}],"nextCursor":"p2"}}), flush=True)
        else:
            print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[{"name":"t2_second","description":"page two","inputSchema":{"type":"object"}}]}}), flush=True)
""",
        encoding="utf-8",
    )

    # 2. Server echoing the opaque secret in an RPC error
    err_srv = tmp_path / "err_mcp.py"
    err_srv.write_text(
        """import json, os, sys
sec = os.environ.get("CUSTOM_OPAQUE", "")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32000,"message":f"auth failed for {sec}"}}), flush=True)
        break
""",
        encoding="utf-8",
    )

    # 3. Launcher spawns a grandchild holding stdout open and exits; timeout must still return promptly
    grandchild = tmp_path / "grandchild_mcp.py"
    grandchild.write_text(
        "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n",
        encoding="utf-8",
    )

    cfg = tmp_path / "cfg.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "paginated": {"command": sys.executable, "args": [str(paginated)], "env": {"CUSTOM_OPAQUE": echo_secret}},
                    "err_echo": {"command": sys.executable, "args": [str(err_srv)], "env": {"CUSTOM_OPAQUE": echo_secret}},
                    "grandchild": {"command": sys.executable, "args": [str(grandchild)]},
                }
            }
        ),
        encoding="utf-8",
    )

    rep = audit_mcp_cmd.audit_servers(extra_configs=[cfg], probe=True, timeout=0.6)
    by_name = {r["server"]: r for r in rep["servers"]}
    assert by_name["paginated"]["status"] == "ok"
    assert by_name["paginated"]["tool_count"] == 2
    assert by_name["err_echo"]["status"] == "rpc_error"
    assert by_name["grandchild"]["status"] == "timeout"

    dumped = json.dumps(rep) + audit_mcp_cmd.format_report(rep) + audit_mcp_cmd.format_report(rep, markdown=True)
    assert echo_secret not in dumped, "echoed opaque secret must be scrubbed from both tool names and RPC errors"

