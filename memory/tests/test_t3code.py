"""Tests for native T3 Code MCP gateway support (init --clients t3code, snippet t3code, audit-mcp t3code)."""

import argparse
from io import StringIO
import json
import sys

from coldmemory import audit_mcp_cmd, hooks_snippet, init_cmd


def _parse_init_args(argv):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    init_cmd.register(sub)
    return parser.parse_args(["init", *argv])


def test_t3code_snippet_and_auto_wire_preserves_existing_settings_and_redacted_secrets(tmp_path):
    home = tmp_path / "home"
    t3_home = tmp_path / "custom-t3"
    userdata = t3_home / "userdata"
    userdata.mkdir(parents=True)
    settings_path = userdata / "settings.json"

    existing = {
        "theme": "dark",
        "projectSettingsOverrides": {"/proj": {"model": "gemini-4-neon"}},
        "mcpServers": {
            "other-tool": {
                "command": sys.executable,
                "args": ["-c", "print('ok')"],
                "env": {"API_TOKEN": {"valueRedacted": True}},
            }
        },
    }
    settings_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# Note\n\n## Decision\n\nPrimary cache is Valkey.\n", encoding="utf-8")
    store = tmp_path / "store"
    env = {"HOME": str(home), "T3_HOME": str(t3_home), "PATH": ""}

    # 1. Auto-detect picks up t3code via absolute $T3_HOME/userdata; relative T3_HOME falls back to ~/.t3/userdata
    detected = init_cmd.detect_clients(home=home, env=env, which=lambda _: None)
    assert "t3code" in detected
    assert init_cmd._t3code_userdata_dir(home, {"T3_HOME": "relative/t3"}) == home / ".t3" / "userdata"

    # 2. init --apply merges mcpServers.coldmemory without disturbing existing keys or valueRedacted secrets
    out = StringIO()
    args = _parse_init_args([str(vault), "--store", str(store), "--clients", "t3code", "--apply"])
    init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=out, stderr=StringIO())
    assert "t3code" in out.getvalue()

    updated = json.loads(settings_path.read_text(encoding="utf-8"))
    assert updated["theme"] == "dark"
    assert updated["projectSettingsOverrides"] == existing["projectSettingsOverrides"]
    assert updated["mcpServers"]["other-tool"] == existing["mcpServers"]["other-tool"]
    assert "coldmemory" in updated["mcpServers"]
    cm_entry = updated["mcpServers"]["coldmemory"]
    assert "-m" in cm_entry["args"] and "coldmemory.mcp_server" in cm_entry["args"]

    # 3. Second --apply is idempotent (file unchanged)
    before = settings_path.read_text(encoding="utf-8")
    init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=StringIO(), stderr=StringIO())
    assert settings_path.read_text(encoding="utf-8") == before

    # 4. snippet t3code emits valid mcpServers.coldmemory JSON (while t3-code remains intact for tool updates)
    snip_gw = json.loads(hooks_snippet.snippet("t3code", store, local_unsigned=True, tools="memory_ask"))
    assert "coldmemory" in snip_gw["mcpServers"]
    snip_tool = json.loads(hooks_snippet.snippet("t3-code", store, local_unsigned=True, tools="memory_ask"))
    assert snip_tool["name"] == "coldmemory" and "server" in snip_tool

    # 5. audit-mcp discovers and probes coldmemory and reports valueRedacted placeholders on other servers
    rep = audit_mcp_cmd.audit_servers(
        home_dir=home,
        env=env,
        clients="t3code",
        server_filter="coldmemory",
        probe=True,
        timeout=5.0,
    )
    assert rep["probed_ok"] == 1
    assert rep["servers"][0]["client"] == "t3code"
    assert rep["servers"][0]["tool_count"] == 1

    inv = audit_mcp_cmd.audit_servers(home_dir=home, env=env, clients="t3code", probe=False)
    by_name = {r["server"]: r for r in inv["servers"]}
    assert by_name["other-tool"]["redacted_env_keys"] == ["API_TOKEN"]

    # 6. Refuses to clobber a valueRedacted placeholder on mcpServers.coldmemory.env.PYTHONPATH without --force
    import pytest

    redacted_cm = json.loads(settings_path.read_text(encoding="utf-8"))
    redacted_cm["mcpServers"]["coldmemory"]["env"]["PYTHONPATH"] = {"valueRedacted": True}
    settings_path.write_text(json.dumps(redacted_cm, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="valueRedacted"):
        init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=StringIO(), stderr=StringIO())
