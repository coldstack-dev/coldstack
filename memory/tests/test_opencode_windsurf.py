"""Tests for Windsurf and OpenCode MCP snippet generation and `coldmemory init` auto-wiring."""

import argparse
from io import StringIO
import json

import pytest

from coldmemory import hooks_snippet, init_cmd


def _parse_init_args(argv):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    init_cmd.register(sub)
    return parser.parse_args(["init", *argv])


def _make_vault(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir(exist_ok=True)
    (vault / "rules.md").write_text("# Rules\n\n## Decision\n\nAlways pin UTC.\n", encoding="utf-8")
    return vault


def test_snippets_for_windsurf_and_opencode(tmp_path):
    store = tmp_path / "store"
    ws = json.loads(hooks_snippet.snippet("windsurf", store, local_unsigned=True, tools="memory_ask"))
    assert "mcpServers" in ws and "coldmemory" in ws["mcpServers"]
    assert "--tools" in ws["mcpServers"]["coldmemory"]["args"]
    assert "memory_ask" in ws["mcpServers"]["coldmemory"]["args"]

    oc = json.loads(hooks_snippet.snippet("opencode", store, local_unsigned=True, tools="memory_ask"))
    entry = oc["mcp"]["coldmemory"]
    assert entry["type"] == "local"
    assert entry["enabled"] is True
    assert isinstance(entry["command"], list) and "-m" in entry["command"]
    assert "coldmemory.mcp_server" in entry["command"]
    assert "--tools" in entry["command"] and "memory_ask" in entry["command"]
    assert "PYTHONPATH" in entry["environment"]


def test_detect_and_apply_windsurf_and_opencode_idempotent(tmp_path):
    vault = _make_vault(tmp_path)
    store = tmp_path / "store"
    home = tmp_path / "home"
    xdg = tmp_path / "xdg-cfg"
    (home / ".codeium" / "windsurf").mkdir(parents=True)
    (xdg / "opencode").mkdir(parents=True)

    # Pre-populate unrelated entries to verify non-destructive merge.
    ws_path = home / ".codeium" / "windsurf" / "mcp_config.json"
    ws_path.write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")
    oc_path = xdg / "opencode" / "opencode.json"
    oc_path.write_text(
        json.dumps({"$schema": "https://opencode.ai/config.json", "mcp": {"other": {"type": "local", "command": ["echo"]}}}),
        encoding="utf-8",
    )

    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)}
    detected = init_cmd.detect_clients(home=home, env=env, which=lambda _: None)
    assert "windsurf" in detected
    assert "opencode" in detected

    # Relative XDG_CONFIG_HOME falls back to ~/.config/opencode
    assert init_cmd._opencode_dir(home, {"XDG_CONFIG_HOME": "relative/cfg"}) == home / ".config" / "opencode"

    # Apply wires both clients cleanly
    out = StringIO()
    args = _parse_init_args([str(vault), "--store", str(store), "--clients", "windsurf,opencode", "--apply"])
    init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=out, stderr=StringIO())
    text = out.getvalue()
    assert "windsurf" in text and "opencode" in text

    ws_data = json.loads(ws_path.read_text(encoding="utf-8"))
    assert "other" in ws_data["mcpServers"]
    assert "coldmemory" in ws_data["mcpServers"]

    oc_data = json.loads(oc_path.read_text(encoding="utf-8"))
    assert oc_data["$schema"] == "https://opencode.ai/config.json"
    assert "other" in oc_data["mcp"]
    cm = oc_data["mcp"]["coldmemory"]
    assert cm["type"] == "local" and cm["enabled"] is True
    assert isinstance(cm["command"], list) and "--local-unsigned" in cm["command"]
    assert "PYTHONPATH" in cm["environment"]

    # Second apply is idempotent (unchanged)
    ws_before = ws_path.read_text(encoding="utf-8")
    oc_before = oc_path.read_text(encoding="utf-8")
    out2 = StringIO()
    init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=out2, stderr=StringIO())
    assert ws_path.read_text(encoding="utf-8") == ws_before
    assert oc_path.read_text(encoding="utf-8") == oc_before


def test_opencode_default_jsonc_and_lower_precedence_config_json(tmp_path):
    vault = _make_vault(tmp_path)
    store = tmp_path / "store"
    home = tmp_path / "home"
    xdg = tmp_path / "xdg-cfg"
    (home / ".codeium" / "windsurf").mkdir(parents=True)
    oc_dir = xdg / "opencode"
    oc_dir.mkdir(parents=True)

    # Default schema-only opencode.jsonc (valid JSON, no comments) is wired cleanly under --clients auto.
    oc_jsonc = oc_dir / "opencode.jsonc"
    oc_jsonc.write_text('{"$schema": "https://opencode.ai/config.json"}\n', encoding="utf-8")
    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)}
    args = _parse_init_args([str(vault), "--store", str(store), "--clients", "auto", "--apply"])
    init_cmd.run(args, home=home, env=env, which=lambda _: None, stdout=StringIO(), stderr=StringIO())
    assert json.loads(oc_jsonc.read_text(encoding="utf-8"))["mcp"]["coldmemory"]["type"] == "local"
    assert (home / ".codeium" / "windsurf" / "mcp_config.json").is_file()

    # Lower-precedence config.json with enabled=false blocks writing an override into opencode.json without --force.
    oc_dir2 = tmp_path / "xdg-cfg2" / "opencode"
    oc_dir2.mkdir(parents=True)
    legacy_cfg = oc_dir2 / "config.json"
    legacy_cfg.write_text(
        json.dumps({"mcp": {"coldmemory": {"type": "local", "command": ["python3"], "enabled": False}}}),
        encoding="utf-8",
    )
    server = hooks_snippet.server_config(store, local_unsigned=True, tools="memory_ask")
    oc_json2 = oc_dir2 / "opencode.json"
    with pytest.raises(ValueError, match="explicitly disabled"):
        init_cmd._merge_opencode_json("", server, oc_json2, force=False, lower_siblings=(legacy_cfg,))
    rewritten, changed = init_cmd._merge_opencode_json("", server, oc_json2, force=True, lower_siblings=(legacy_cfg,))
    assert changed is True
    assert json.loads(rewritten)["mcp"]["coldmemory"]["enabled"] is True


def test_opencode_safety_guards_jsonc_remote_signed_disabled_and_force(tmp_path):
    store = tmp_path / "store"
    server = hooks_snippet.server_config(store, local_unsigned=True, tools="memory_ask")
    oc_dir = tmp_path / "opencode"
    oc_dir.mkdir()
    oc_json = oc_dir / "opencode.json"
    oc_jsonc = oc_dir / "opencode.jsonc"

    # 1. Commented opencode.jsonc is refused safely without clobbering comments
    commented = "// user comments\n{}\n"
    oc_jsonc.write_text(commented, encoding="utf-8")
    with pytest.raises(ValueError, match="JSONC"):
        init_cmd._merge_opencode_json(commented, server, oc_jsonc, force=True, jsonc_path=oc_jsonc)
    # And if targeting opencode.json while opencode.jsonc exists, refuse because jsonc takes precedence
    with pytest.raises(ValueError, match="takes precedence"):
        init_cmd._merge_opencode_json('{"mcp": {}}\n', server, oc_json, force=True, jsonc_path=oc_jsonc)
    oc_jsonc.unlink()

    # 1b. If opencode.jsonc appears after preflight while opencode.json stays absent, apply still catches it
    def _merge_oc(text):
        return init_cmd._merge_opencode_json(text, server, oc_json, force=False, jsonc_path=oc_jsonc)

    _merge_oc._always_recheck = True
    _, preflight_cached, _ = init_cmd._preflight_file(oc_json, _merge_oc)
    oc_jsonc.write_text('{"mcp": {"coldmemory": {"enabled": false}}}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="takes precedence"):
        init_cmd._apply_file_cas(oc_json, _merge_oc, preflight=preflight_cached)
    assert not oc_json.exists()
    oc_jsonc.unlink()

    # 1c. OpenCode 2.x mcp.servers map is refused even if top-level coldmemory exists,
    #     while a valid 1.x server literally named "servers" is accepted cleanly.
    with pytest.raises(ValueError, match="OpenCode 2.x"):
        init_cmd._merge_opencode_json(
            '{"mcp": {"coldmemory": {"type": "local", "command": ["python3"]}, "servers": {"other": {"command": ["echo"]}}}}',
            server,
            oc_json,
            force=False,
        )
    ok_named_servers, changed = init_cmd._merge_opencode_json(
        '{"mcp": {"servers": {"type": "local", "command": ["echo"]}}}',
        server,
        oc_json,
        force=False,
    )
    assert changed is True
    parsed_named = json.loads(ok_named_servers)["mcp"]
    assert "servers" in parsed_named and "coldmemory" in parsed_named

    # 2. Remote entry refused without --force, stripped cleanly with --force
    remote_cfg = json.dumps({
        "mcp": {
            "coldmemory": {
                "type": "remote",
                "url": "https://example.invalid/mcp",
                "headers": {"Authorization": "Bearer x"},
                "environment": {"KEEP_ME": "1"},
            }
        }
    })
    with pytest.raises(ValueError, match="non-local/remote"):
        init_cmd._merge_opencode_json(remote_cfg, server, oc_json, force=False)
    rewritten, changed = init_cmd._merge_opencode_json(remote_cfg, server, oc_json, force=True)
    assert changed is True
    parsed = json.loads(rewritten)["mcp"]["coldmemory"]
    assert parsed["type"] == "local"
    assert "url" not in parsed and "headers" not in parsed
    assert parsed["environment"]["KEEP_ME"] == "1"

    # 3. Signed scope refused without --force
    signed_cfg = json.dumps({
        "mcp": {
            "coldmemory": {
                "type": "local",
                "command": ["python3", "-m", "coldmemory.mcp_server", "--store", str(store), "--scope", "public", "--trust-key", "public=/tmp/k.pub"],
                "enabled": True,
            }
        }
    })
    with pytest.raises(ValueError, match="signed/custom scope"):
        init_cmd._merge_opencode_json(signed_cfg, server, oc_json, force=False)

    # 4. Explicitly disabled entry refused without --force, re-enabled with --force
    disabled_cfg = json.dumps({
        "mcp": {
            "coldmemory": {
                "type": "local",
                "command": [server["command"], *server["args"]],
                "enabled": False,
            }
        }
    })
    with pytest.raises(ValueError, match="explicitly disabled"):
        init_cmd._merge_opencode_json(disabled_cfg, server, oc_json, force=False)
    re_enabled, changed = init_cmd._merge_opencode_json(disabled_cfg, server, oc_json, force=True)
    assert changed is True
    assert json.loads(re_enabled)["mcp"]["coldmemory"]["enabled"] is True
