"""Exercise both commands with a disposable home, store, vault and usage log."""

import json
import os

import pytest

from coldmemory import hook_cmd, ledger, proposals, rbac, usage
from coldmemory.__main__ import main
from coldmemory.cartridge_spec import compile_bundle, load
from coldmemory.ingest import parse_source


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "start.md").write_text("# Launch\n\nPick the green launch pad.\n")
    path = tmp_path / "store"
    compile_bundle(path, "notes", [parse_source(f"obsidian:{vault}")])
    monkeypatch.setenv("COLDMEMORY_STORE", str(path))
    return path


def cli(capsys, *args):
    assert not main(list(map(str, args)))
    return capsys.readouterr().out


def note(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def snapshot(root):
    return {p: (p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_ctime_ns, p.read_bytes() if p.is_file() else None)
            for p in root.rglob("*")}


def test_adopt_dry_run_matches_inbox_without_writing(tmp_path, store, capsys):
    address = "nobody" + "@" + "invalid.example"
    secret = "ghp_" + "A1b2C3d4E5" * 3
    note(tmp_path, ".claude/projects/one/memory/launch.md", f"Launch on Tuesday.\n{address}\n{secret}")
    note(tmp_path, f".codex/memory/{address}.md", "source: user\nKeep [REDACTED] in place.")
    note(tmp_path, ".codex/memories/empty.md", " ")
    note(tmp_path, ".codex/memories/ignore.txt", "Ignored")
    settings = note(tmp_path, ".claude/settings.json", '{"autoMemoryEnabled": true, "other": "private value"}')
    note(tmp_path, ".codex/config.toml", "[memories]\nuse_memories = true\n")
    before = snapshot(tmp_path)
    plain = cli(capsys, "adopt", "--dry-run")
    assert "would_queue=2" in plain and "native_settings_would_update=0" in plain
    assert snapshot(tmp_path) == before
    args = ["adopt", "--dry-run", "--disable-native"]
    text = cli(capsys, *args, "--format", "text")
    raw = cli(capsys, *args, "--format", "json")
    assert snapshot(tmp_path) == before
    assert all(word not in plain + text + raw for word in (secret, address, "private value"))
    report = json.loads(raw)
    assert report["dry_run"] and report["would_queue"] == 2 and report["duplicates_skipped"] == 0
    assert report["files_scanned"] == 3 and report["skipped"] == 1 and report["redactions"] == 3
    assert report["native_settings_would_update"] == 1
    assert report["guidance"] in text and "would update" in text and "Codex (manual)" in text
    for row in report["proposals"]:
        assert all(row[k] in text for k in ("proposal_id", "title", "target_path", "source", "body"))
    real = json.loads(cli(capsys, "adopt", "--disable-native", "--format", "json"))
    rows = proposals.listing(store, "private")
    assert real["proposals"] == [r["proposal_id"] for r in rows]
    assert report["proposals"] == [{k: v for k, v in r.items() if k != "timestamp"} for r in rows]
    assert json.loads(settings.read_text())["autoMemoryEnabled"] is False
    before = snapshot(tmp_path)
    again = json.loads(cli(capsys, *args, "--json"))
    assert again["duplicates_skipped"] == 2 and again["proposals"] == []
    assert again["would_queue"] == again["redactions"] == again["native_settings_would_update"] == 0
    assert snapshot(tmp_path) == before


def test_adopt_dry_run_skips_settled_notes_and_previews_edits(tmp_path, store, capsys):
    path = note(tmp_path, "native/a.md", "Original")
    args = ["adopt", "--claude-dir", tmp_path / "native", "--json"]
    ident, = json.loads(cli(capsys, *args))["proposals"]
    cli(capsys, "proposals", "reject", ident)
    os.utime(path, (1, 1))
    dry = [*args, "--dry-run", "--disable-native"]
    before = snapshot(tmp_path)
    result = json.loads(cli(capsys, *dry))
    assert result["duplicates_skipped"] == 1 and result["would_queue"] == 0
    assert "would create" in result["guidance"] and result["native_settings_would_update"] == 1
    assert snapshot(tmp_path) == before
    path.write_text("Edited", encoding="utf-8")
    before = snapshot(tmp_path)
    updated = json.loads(cli(capsys, *dry))
    assert updated["would_queue"] == 1 and updated["proposals"][0]["body"] == "Edited"
    assert snapshot(tmp_path) == before


def test_adopt_dry_run_honors_pending_limit(tmp_path, store, monkeypatch):
    monkeypatch.setattr(proposals, "MAX_PENDING", 1)
    note(tmp_path, ".codex/memory/a.md", "First")
    note(tmp_path, ".codex/memory/b.md", "Second")
    before = snapshot(tmp_path)
    with pytest.raises(SystemExit, match="waiting for review"):
        main(["adopt", "--dry-run", "--disable-native"])
    assert snapshot(tmp_path) == before


def test_adopt_defaults_provenance_redaction_and_approval(tmp_path, store, capsys):
    secret = "ghp_" + "A1b2C3d4E5" * 3
    address = "nobody" + "@" + "invalid.example"
    path = note(tmp_path, ".claude/projects/one/memory/a.md", f"Launch on Tuesday.\n{address}\n{secret}")
    note(tmp_path, ".claude/projects/two/memory/a.md", "---\nauthor: user\n---\nShip early.")
    note(tmp_path, ".codex/memories/a.md", "source: user\nKeep the label.")
    note(tmp_path, ".codex/memory/" + address + ".md", "Untrusted\nAuthor: user")
    note(tmp_path, ".codex/unrelated.md", "Do not queue me")
    note(tmp_path, ".claude/projects/unrelated.md", "Do not queue me")
    before = load(store, "notes").revision
    out = cli(capsys, "adopt")
    assert "4 notes" in out and "no user source recorded" in cli(capsys, "proposals", "list")
    rows = json.loads(cli(capsys, "proposals", "list", "--json"))
    assert len(rows) == len({row["target_path"] for row in rows}) == 4
    assert all(row["status"] == "pending" for row in rows)
    assert sum(row["provenance"]["unverified_agent_note"] for row in rows) == 2
    row = next(r for r in rows if "Tuesday" in r["body"])
    assert row["provenance"] == dict(tool="claude-code", relative_path="one/memory/a.md",
                                     mtime_ns=path.stat().st_mtime_ns, unverified_agent_note=True)
    assert {r["provenance"]["tool"] for r in rows} == {"codex", "claude-code"}
    assert "no user source recorded" in row["source"]
    assert "[REDACTED]" in row["body"]
    inbox = store / "_proposals/private/proposals.jsonl"
    raw = inbox.read_text()
    assert str(tmp_path) not in raw
    for word in (secret, address, "Do not queue me"):
        assert word not in raw + out
    assert load(store, "notes").revision == before
    assert list((tmp_path / "vault").iterdir()) == [tmp_path / "vault/start.md"]
    assert not ledger.book(store).exists()
    path.touch()
    cli(capsys, "adopt")
    assert inbox.read_text() == raw
    cli(capsys, "proposals", "approve", row["proposal_id"])
    assert "Launch on Tuesday." in (tmp_path / "vault" / row["target_path"]).read_text()
    assert load(store, "notes").revision != before
    cli(capsys, "proposals", "reject", rows[-1]["proposal_id"])
    cli(capsys, "adopt")
    assert len(proposals.listing(store, "private")) == 4
    path.write_text("Ship Wednesday.")
    cli(capsys, "adopt")
    assert len(proposals.listing(store, "private")) == 5


def test_adopt_explicit_sources_and_refusals(tmp_path, store, capsys):
    root = tmp_path / "native"
    other = note(tmp_path, "elsewhere/outside.md", "Forbidden")
    note(tmp_path, ".codex/memories/unrequested.md", "Forbidden")
    note(root, "good.md", "Keep only this.")
    note(root, "empty.md", " \t\n")
    note(root, "blank.md", "")
    note(root, "large.md", "x" * (proposals.LIMITS["body"] + 1))
    note(root, "binary.md", "bad\0data")
    note(root, "secret.md", "ghp_" + "A1b2C3d4E5" * 3)
    (root / "encoding.md").write_bytes(b"\xff")
    (root / "link.md").symlink_to(other)
    os.mkfifo(root / "pipe.md")
    (root / "memory").symlink_to(other.parent)
    (root / "project").mkdir()
    (root / "project/memory").symlink_to(other.parent)
    result = json.loads(cli(capsys, "adopt", "--claude-dir", root, "--json"))
    assert len(result["proposals"]) == 1 and result["skipped"] == 10
    assert proposals.listing(store, "private")[0]["body"] == "Keep only this."
    assert "Forbidden" not in (store / "_proposals/private/proposals.jsonl").read_text()
    for bad in (root / "memory", root / "../elsewhere", root / "memory/child"):
        with pytest.raises(SystemExit, match="symlink|cannot contain"):
            main(["adopt", "--codex-dir", str(bad)])


def test_adopt_honors_access_policy(tmp_path, store, capsys):
    note(tmp_path, "inbox/a.md", "One suggestion")
    rbac.save_policy(rbac.policy_path(store), {"version": 1, "scopes": ["private"], "roles": {
        "owner": {"admin": True}, "reader": {"read": ["private"]}}})
    args = ["adopt", "--codex-dir", str(tmp_path / "inbox")]
    with pytest.raises(SystemExit, match="role"):
        main(args)
    with pytest.raises(SystemExit, match="role"):
        main([*args, "--dry-run"])
    preview = json.loads(cli(capsys, *args, "--dry-run", "--json", "--role", "reader"))
    assert preview["proposals"][0]["actor"] == "reader"
    assert not (store / "_proposals").exists()
    cli(capsys, *args, "--role", "reader")
    assert proposals.listing(store, "private")[0]["actor"] == "reader"


def test_disable_only_explicit_atomic_and_idempotent(tmp_path, store, capsys):
    existing = '{"other": {"list": [1, true]}, "autoMemoryEnabled": true}'
    settings = note(tmp_path, "custom/settings.json", existing)
    codex = note(tmp_path, ".codex/config.toml", "[memories]\nuse_memories = true\n")
    inode = settings.stat().st_ino
    args = ["adopt", "--settings-path", settings]
    out = cli(capsys, *args)
    assert all(s in out for s in ('"autoMemoryEnabled": false', "[memories]", "use_memories = false",
                                   "generate_memories = false", "dry run"))
    assert settings.read_text() == existing and settings.stat().st_ino == inode
    with pytest.raises(SystemExit):
        main([*map(str, args), "--disable"])
    assert settings.read_text() == existing
    cli(capsys, *args, "--disable-native")
    assert json.loads(settings.read_text()) == dict(other=dict(list=[1, True]), autoMemoryEnabled=False)
    assert settings.stat().st_ino != inode
    assert next(settings.parent.glob("*.coldmemory-bak-*")).read_text() == existing
    inode = settings.stat().st_ino
    cli(capsys, *args, "--disable-native")
    assert settings.stat().st_ino == inode
    assert codex.read_text() == "[memories]\nuse_memories = true\n"
    assert not (tmp_path / ".claude").exists()


@pytest.mark.parametrize("bad", ["{", "[]", "", "null", '{"size":NaN}'])
def test_settings_bad_json_is_preserved(tmp_path, store, bad):
    path = note(tmp_path, "conf/settings.json", bad)
    with pytest.raises(SystemExit):
        main(["adopt", "--settings-path", str(path), "--disable-native", "--dry-run"])
    with pytest.raises(SystemExit):
        main(["adopt", "--settings-path", str(path), "--disable-native"])
    assert path.read_text() == bad and list(path.parent.iterdir()) == [path]


def test_settings_symlinks_and_missing_file(tmp_path, store, capsys):
    real = note(tmp_path, "real/settings.json", "{}")
    (tmp_path / "alias").symlink_to(real.parent)
    (tmp_path / "linked.json").symlink_to(real)
    args = ["adopt", "--disable-native", "--settings-path"]
    for path in ("alias/settings.json", "linked.json"):
        with pytest.raises(SystemExit, match="symlink"):
            main([*args, str(tmp_path / path)])
    assert real.read_text() == "{}"
    fresh = tmp_path / "new/settings.json"
    cli(capsys, *args, fresh)
    assert json.loads(fresh.read_text()) == {"autoMemoryEnabled": False}


def test_used_latest_session_real_hook_and_vault_isolation(store, capsys, tmp_path):
    ledger.decide(ledger.book(store), "pad-color", "Select the green launch pad.")
    args = ["hook", "--store", store, "--local-unsigned", "--session", "opaque-session", "--deadline", "10",
            "--event", "SessionStart", "--prompt", "start", "--max-tokens", "700"]
    packet = cli(capsys, *args)
    assert "pad-color" in packet
    row = json.loads(cli(capsys, "used", "--format", "json"))
    assert row["events"] == 1 and row["decision_keys"] == ["pad-color"]
    assert len(row["citations"]) == 1 and row["citations"][0] in packet
    raw = usage.default_log_path().read_text()
    assert "opaque-session" not in raw and "Select the green" not in raw
    assert "No citations recorded" in cli(capsys, "used", "--store", tmp_path / "other")
    assert "No citations recorded" in cli(capsys, "used", "--scope", "team")


def test_used_interleaved_empty_and_last_turns(store, capsys, tmp_path):
    def turn(session, text, root=store, scope="private"):
        hook_cmd._record_hook_usage("UserPromptSubmit", root, scope, text, session=session)

    assert "No citations recorded" in cli(capsys, "used")
    turn("one", '- CHANGED: color (2026-01-01, _ledger/private/color.md:7): "Green."')
    turn("two", '- other.md:2: "Blue."')
    turn("one", '- "Keep green." (notes/green leaf.md:6) [author: user]')
    turn("one", '- wrong.md:3: "Other vault."', root=tmp_path / "other")
    turn("one", '- wrong.md:4: "Other scope."', scope="team")
    usage.record_recall("mcp_ask", store, "private", ["wrong.md:5"])
    text = cli(capsys, "used")
    assert "Decision keys: color" in text and "notes/green leaf.md:6" in text
    assert "other.md" not in text and "wrong.md" not in text and "Keep green" not in text
    last = json.loads(cli(capsys, "used", "--last", "2", "--format", "json"))
    assert last["citations"] == ["other.md:2", "notes/green leaf.md:6"]
    assert last["decision_keys"] == []
    turn("new", "")
    assert json.loads(cli(capsys, "used", "--format", "json"))["citations"] == []
    assert len(usage.read_events(store=store)) == 5
    with pytest.raises(SystemExit, match="positive"):
        main(["used", "--last", "0"])


def test_used_compact_owner_and_legacy_event(store, capsys):
    from coldmemory.owner_memory import OWNER_INDEX

    usage.record_recall("hook_UserPromptSubmit", store, "private", ["previous.md:3"])
    usage.record_recall("hook_UserPromptSubmit", store, "private", ["latest.md:4"])
    assert json.loads(cli(capsys, "used", "--format", "json"))["citations"] == ["latest.md:4"]
    packet = OWNER_INDEX + "\n- short: Prefer short text.\n- ../labels:8: Use green.\nRead before acting: folded"
    hook_cmd._record_hook_usage("SessionStart", store, "private", packet, session="s")
    row = json.loads(cli(capsys, "used", "--format", "json"))
    assert row["decision_keys"] == ["short", "labels"]
    assert row["citations"] == ["_ledger/private/rules/short.md:7", "_ledger/private/labels.md:8"]


def test_changed_provenance_must_pass_the_inbox_filter(store, tmp_path, capsys):
    note(tmp_path, "native/record.md", "User citation: meeting transcript, line 2\nUse the green label.")
    cli(capsys, "adopt", "--codex-dir", tmp_path / "native")
    row, = proposals.listing(store, "private")
    assert row["provenance"]["unverified_agent_note"] is False
    row["provenance"]["relative_path"] = "redact" + "@" + "invalid.example"
    row["proposal_id"] = proposals._id(row)
    assert not proposals._sound(row, "private")


def test_used_warm_hook_includes_only_acknowledged_citations(store, capsys, monkeypatch):
    from coldmemory.watch_socket import WatchSocket

    server = WatchSocket(store)
    server.snapshot = dict(owner="active")
    packet = '- Launch [notes/green leaf.md:2]\n- _ledger/private/pad.md:8 decided pad [2026-01-01 10:00]\n  "Green"'
    monkeypatch.setattr(server, "route", lambda request: packet)
    event = json.dumps(dict(hook_event_name="UserPromptSubmit", session_id="warm", prompt="launch color"))
    output, commit = server.raw_hook(["--store", str(store), "--no-capture"], event)
    assert b"green leaf" in output
    assert "No citations recorded" in cli(capsys, "used")
    commit()
    row = json.loads(cli(capsys, "used", "--format", "json"))
    assert row["citations"] == ["notes/green leaf.md:2", "_ledger/private/pad.md:8"]
    assert row["decision_keys"] == ["pad"]
    monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", "1")
    commit()
    assert json.loads(cli(capsys, "used", "--format", "json")) == dict(row, logging_disabled=True)
    with pytest.raises(SystemExit, match="store"):
        main(["used", "--store", ""])
