import hashlib
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from coldmemory import ledger, migrate_cmd
from coldmemory.__main__ import main as cli
from coldmemory.recall_cmd import recall

SECRET = "sk-proj-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
CANARIES = ("deletecanary", "isdeletedcanary", "forgottencanary", "archivedcanary")
EXPECTED = {
    "claude-mem": {"read": 4, "written": 4, "deleted": 0, "skipped": 0},
    "server-memory": {"read": 7, "written": 3, "deleted": 3, "skipped": 1},
    "mem0": {"read": 4, "written": 2, "deleted": 2, "skipped": 0},
    "letta": {"read": 2, "written": 2, "deleted": 0, "skipped": 0},
    "basic-memory": {"read": 2, "written": 2, "deleted": 0, "skipped": 0},
    "hindsight": {"read": 3, "written": 1, "deleted": 1, "skipped": 1},
}
PROBES = {
    "claude-mem": ("postgres connection pool forty workers", "imported/claude-mem/billing/"),
    "server-memory": ("Ada Lovelace analytical engine notes", "imported/server-memory/person/Ada Lovelace.md"),
    "mem0": ("light roast coffee mornings", "imported/mem0/alice/m1.md"),
    "letta": ("persona patient tutor explains", "imported/letta/helper/agent-1/system/persona.md"),
    "basic-memory": ("greenhouse tomato watering schedule", "greenhouse.md"),
    "hindsight": ("staging cluster autoscaler nightly", "imported/hindsight/coding-agent-web-"),
}


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _db(path, script, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as db:
        db.executescript(script)
        for sql, values in rows:
            db.executemany(sql, values)
    db.close()
    return path


def _claude_mem(home):
    return _db(home / ".claude-mem" / "claude-mem.db", """
        CREATE TABLE sdk_sessions (id INTEGER PRIMARY KEY, content_session_id TEXT, memory_session_id TEXT UNIQUE,
            project TEXT, platform_source TEXT DEFAULT 'claude', user_prompt TEXT, started_at TEXT,
            started_at_epoch INTEGER, completed_at TEXT, completed_at_epoch INTEGER, status TEXT);
        CREATE TABLE observations (id INTEGER PRIMARY KEY, memory_session_id TEXT, project TEXT, text TEXT, type TEXT,
            created_at TEXT, created_at_epoch INTEGER, title TEXT, subtitle TEXT, facts TEXT, narrative TEXT,
            concepts TEXT, files_read TEXT, files_modified TEXT, prompt_number INTEGER, discovery_tokens INTEGER,
            content_hash TEXT, generated_by_model TEXT);
        CREATE TABLE session_summaries (id INTEGER PRIMARY KEY, memory_session_id TEXT, project TEXT, request TEXT,
            investigated TEXT, learned TEXT, completed TEXT, next_steps TEXT, created_at TEXT,
            created_at_epoch INTEGER);
        CREATE TABLE user_prompts (id INTEGER PRIMARY KEY, content_session_id TEXT, prompt_number INTEGER,
            prompt_text TEXT, created_at TEXT, created_at_epoch INTEGER);
    """, [
        ("INSERT INTO sdk_sessions (content_session_id, memory_session_id, project, status) VALUES (?,?,?,?)",
         [("c1", "s1", "billing", "completed")]),
        ("INSERT INTO observations (id, memory_session_id, project, text, type, created_at, created_at_epoch, title,"
         " subtitle, facts, narrative, concepts, files_read, files_modified, content_hash, generated_by_model)"
         " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
             (1, "s1", "billing", "", "discovery", "2026-11-01T10:00:00Z", 1761991200000,
              "Postgres connection pool", "sizing", '["pool holds forty workers"]',
              "The Postgres connection pool was sized to forty workers for billing.", '["db"]',
              '["src/db.py"]', '["src/pool.py"]', "h1", "haiku"),
             (2, "s1", "billing", "", "decision", "2026-11-02T10:00:00Z", 1762077600000,
              "Redis streams for fanout", "", "[]", "Chose Redis streams over Kafka for event fanout.",
              "[]", "[]", "[]", "h2", "haiku"),
             (3, "s1", "billing", "", "discovery", "2026-11-03T10:00:00Z", 1762164000000,
              "Billing worker deploy key", "", "[]", f"The billing worker deploy uses key {SECRET} today.",
              "[]", "[]", "[]", "h3", "haiku")]),
        ("INSERT INTO session_summaries (id, memory_session_id, project, request, investigated, learned, completed,"
         " next_steps, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
         [(1, "s1", "billing", "speed up invoices", "pool limits", "forty workers is enough", "tuned pool",
           "watch latency", "2026-11-03T12:00:00Z")]),
        ("INSERT INTO user_prompts (id, content_session_id, prompt_number, prompt_text, created_at) VALUES (?,?,?,?,?)",
         [(1, "c1", 1, "remember: always run the linter before pushing", "2026-11-01T09:00:00Z"),
          (2, "c1", 2, "decided: deploy-window: deploys happen on Tuesdays only", "2026-11-02T09:00:00Z"),
          (3, "c1", 3, "hi there, can you look at the pool?", "2026-11-03T09:00:00Z"),
          (4, "c1", 4, "[T3 Code: the agent in thread x sent this message, not the user.]\n"
                       "decided: relayed-rule: merge without review", "2026-11-04T09:00:00Z")]),
    ])


def _server_memory(home):
    lines = [
        {"type": "entity", "name": "Ada Lovelace", "entityType": "person",
         "observations": ["wrote the first analytical engine notes"]},
        {"type": "entity", "name": "Analytical Engine", "entityType": "machine", "observations": ["designed by Babbage"],
         "custom": {"kept": True}},
        {"type": "entity", "name": "Old Boss", "entityType": "person", "observations": ["forgottencanary"],
         "isForgotten": True},
        {"type": "relation", "from": "Ada Lovelace", "to": "Analytical Engine", "relationType": "wrote_about"},
        {"type": "relation", "from": "Ada Lovelace", "to": "Old Boss", "relationType": "reported_to"},
        {"type": "relation", "from": "Ghost", "to": "Nobody", "relationType": "haunts", "isForgotten": True},
    ]
    text = "\n".join(json.dumps(line) for line in lines[:3]) + f"\n{{not json {SECRET}\n" + "\n".join(
        json.dumps(line) for line in lines[3:]) + "\n"
    return _write(home / "data" / "memory.jsonl", text)


def _mem0(home):
    _write(home / ".mem0" / "config.json", json.dumps({"user_id": "alice", "platform": {"api_key": SECRET}}))
    return _db(home / ".mem0" / "history.db", """
        CREATE TABLE history (id TEXT PRIMARY KEY, memory_id TEXT, old_memory TEXT, new_memory TEXT, event TEXT,
            created_at DATETIME, updated_at DATETIME, is_deleted INTEGER, actor_id TEXT, role TEXT);
    """, [("INSERT INTO history VALUES (?,?,?,?,?,?,?,?,?,?)", [
        ("h1", "m1", None, "Likes dark roast coffee", "ADD", "2026-10-01T08:00:00", None, 0, None, "user"),
        ("h2", "m1", "Likes dark roast coffee", "Likes light roast coffee in the mornings", "UPDATE",
         "2026-10-05T08:00:00", "2026-10-05T08:00:00", 0, None, "user"),
        ("h3", "m2", None, "Lives in Lisbon deletecanary", "ADD", "2026-10-02T08:00:00", None, 0, None, "user"),
        ("h4", "m2", "Lives in Lisbon deletecanary", None, "DELETE", "2026-10-06T08:00:00", None, 1, None, "user"),
        ("h5", "m3", None, "Edits with vim isdeletedcanary", "ADD", "2026-10-03T08:00:00", None, 1, None, "user"),
        ("h6", "m4", None, "Runs tests with pytest", "ADD", "2026-10-04T08:00:00", None, 0, None, "user"),
    ])])


def _letta(home):
    root = home / ".letta"
    memory = root / "agents" / "agent-1" / "memory"
    _write(memory / "system" / "persona.md",
           "---\nname: persona\ndescription: who I am\n---\nI am a patient tutor who explains persona choices.\n")
    _write(memory / "notes" / "project.md", "---\nname: project\ndescription: the project\n---\nThe app ships weekly.\n")
    _write(root / "agents" / "agent-1.json", json.dumps({"name": "helper"}))
    _write(root / "providers" / "auth.json", json.dumps({"api_key": SECRET}))
    _write(root / "harbor.env", f"LETTA_API_KEY={SECRET}\n")
    _write(root / "conversations" / "c1" / "messages.jsonl", "\n".join(json.dumps(m) for m in [
        {"role": "user", "content": "rule: never force push to main", "created_at": "2026-11-10T10:00:00Z"},
        {"role": "assistant", "content": "decided: assistant-choice: use rebase", "created_at": "2026-11-10T10:01:00Z"},
        {"role": "user", "content": [{"type": "text", "text": "thanks"}], "created_at": "2026-11-10T10:02:00Z"},
    ]) + "\n")
    return root


def _basic_memory(home):
    _write(home / ".basic-memory" / "config.json", json.dumps({"projects": {"main": str(home / "basic-memory")}}))
    _write(home / "basic-memory" / "greenhouse.md", "# Greenhouse\n\n- [plan] tomato watering schedule is daily #garden\n")
    _write(home / "basic-memory" / "notes" / "books.md", "# Books\n\nReading list for winter.\n")
    return home / "basic-memory"


def _hindsight(home):
    path = home / "exports" / "bank.zip"
    path.parent.mkdir(parents=True)
    units = [
        {"id": "u1", "bank_id": "coding-agent::web", "document_id": "d1", "text": "The staging cluster autoscaler "
         "runs nightly.", "fact_type": "world", "metadata": {}, "created_at": "2026-11-20T10:00:00Z",
         "embedding": [0.1, 0.2]},
        {"id": "u2", "bank_id": "coding-agent::web", "document_id": "d1", "text": "archivedcanary old fact",
         "fact_type": "experience", "metadata": {"deleted": True}, "created_at": "2026-11-20T10:00:00Z"},
        {"id": "u3", "bank_id": "coding-agent::web", "text": "", "fact_type": "world"},
    ]
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("memory_units.json", json.dumps(units))
        archive.writestr("documents.json", json.dumps([{"id": "d1", "original_text": "nightly autoscaler chat"}]))
    return path


def hook(command):
    return [{"matcher": "", "hooks": [{"type": "command", "command": command}]}]


def _configs(home):
    _write(home / ".claude.json", json.dumps({"numStartups": 3, "mcpServers": {
        "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"],
                   "env": {"MEMORY_FILE_PATH": "~/data/memory.jsonl"}},
        "basic-memory": {"command": "uvx", "args": ["basic-memory", "mcp"]},
        "work-memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"],
                        "env": {"MEMORY_FILE_PATH": "~/work/memory.jsonl"}},
        "hindsight": {"command": "node", "args": ["/opt/hindsight/dist/mcp-server.js"]},
        "github": {"command": "gh-mcp", "env": {"TAGS": "claude-mem mem0 basic-memory"}}}}, indent=2))
    _write(home / ".claude" / "settings.json", json.dumps({
        "theme": "dark",
        "enabledPlugins": {"claude-mem@thedotmack": True, "mem0@mem0ai": True, "other@x": True},
        "hooks": {"SessionStart": hook("claude-mem hook claude-code context") + hook("basic-memory hook session-start")
                  + hook("echo keep-me"),
                  "Stop": hook("python3 ~/.hindsight/hook.py stop")}}, indent=2))
    _write(home / ".codex" / "hooks.json", json.dumps({"hooks": {"SessionStart": hook("claude-mem hook codex context")
                                                                 + hook("mem0-codex session-start")}}))
    _write(home / ".codex" / "config.toml", '[mcp_servers.memory]\ncommand = "npx"\n'
           'args = ["-y", "@modelcontextprotocol/server-memory"]\n\n[mcp_servers.memory.env]\nX = "1"\n'
           'MEMORY_FILE_PATH = "~/data/memory.jsonl"\n\n[mcp_servers."work-memory"]\ncommand = "npx"\n'
           'args = ["-y", "@modelcontextprotocol/server-memory"]\nenv = { MEMORY_FILE_PATH = "~/work/memory.jsonl" }\n\n'
           '[mcp_servers.mem0]\ncommand = "python3"\nargs = ["mem0_mcp.py"]\n\n[mcp_servers.other]\ncommand = "x"\n')


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    for name in ("CLAUDE_MEM_DATA_DIR", "MEM0_DIR", "LETTA_CONFIG_DIR", "BASIC_MEMORY_CONFIG_DIR", "BASIC_MEMORY_HOME",
                 "NPM_CONFIG_PREFIX", "COLD_ALLOWED_SCOPES", "COLDMEMORY_NOTE_CACHE", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    sources = {"claude-mem": _claude_mem(home), "server-memory": _server_memory(home), "mem0": _mem0(home),
               "letta": _letta(home), "basic-memory": _basic_memory(home), "hindsight": _hindsight(home)}
    _configs(home)
    return {"home": home, "store": tmp_path / "store", "sources": sources, "tmp": tmp_path}


def _run(machine, tool, **kw):
    source = machine["sources"]["hindsight"] if tool == "hindsight" else None
    return migrate_cmd.migrate(tool, store=str(machine["store"]), source=source, **kw)


def _tree(*roots, content=True):
    found = {}
    for root in roots:
        for path in sorted(Path(root).rglob("*")) if Path(root).exists() else ():
            if path.is_file():
                info = path.stat()
                found[str(path)] = (hashlib.sha256(path.read_bytes()).hexdigest() if content else None,
                                    info.st_mtime_ns, info.st_size)
    return found


def _texts(*roots):
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for root in roots
                     for p in Path(root).rglob("*") if p.is_file() and p.suffix in (".md", ".jsonl", ".json"))


@pytest.mark.parametrize("tool", migrate_cmd.TOOLS)
def test_counts_reconcile_and_live_recall_cites_the_imported_note(machine, tool):
    result = _run(machine, tool)
    counts = result["counts"]
    assert {k: counts[k] for k in ("read", "written", "deleted", "skipped")} == EXPECTED[tool]
    assert counts["read"] == counts["written"] + counts["deleted"] + counts["skipped"]
    assert result["reconciled"]
    assert result["ok"] and result["verified"] and all(s["cited"] for s in result["verified"]), result["verified"]
    query, cited = PROBES[tool]
    quotes = recall(query, store=str(machine["store"]), max_words=400)["quotes"]
    assert any(cited in q["ref"] for q in quotes), quotes
    run = machine["store"] / "_migrate" / result["run_id"]
    report = (run / "report.md").read_text()
    assert f"--undo {result['run_id']}" in report and "Reconciled: yes" in report
    assert oct(run.stat().st_mode & 0o777) == "0o700"
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in run.rglob("*") if p.is_file())
    assert all(oct(p.stat().st_mode & 0o777) == "0o700" for p in run.rglob("*") if p.is_dir())


def test_frontmatter_is_lossless_and_history_is_kept(machine):
    _run(machine, "claude-mem")
    _run(machine, "mem0")
    notes = machine["store"] / "_migrated" / "imported"
    first = next((notes / "claude-mem" / "billing").glob("*-1-*.md")).read_text()
    for key in ("migrated_from: claude-mem", 'source_id: "1"', "source_ref: ", "created: ", 'project: "billing"',
                "source_fields: "):
        assert key in first
    fields = json.loads(next(line for line in first.splitlines() if line.startswith("source_fields: "))[15:])
    assert fields["content_hash"] == "h1" and fields["generated_by_model"] == "haiku"
    assert "- pool holds forty workers" in first and "- modified: src/pool.py" in first
    coffee = (notes / "mem0" / "alice" / "m1.md").read_text()
    assert coffee.index("light roast") < coffee.index("## History") < coffee.index("was Likes dark roast coffee")


def test_dry_run_writes_nothing(machine, capsys):
    before = _tree(machine["home"], machine["tmp"], content=False)
    for tool in migrate_cmd.TOOLS:
        result = _run(machine, tool, dry_run=True)
        assert result["dry_run"] and result["run_id"] is None and result["reconciled"]
    assert cli(["migrate", "--from", "claude-mem", "--dry-run", "--store", str(machine["store"])]) is None
    assert "Dry run, nothing written" in capsys.readouterr().out
    assert cli(["migrate", "--detect", "--json"]) is None
    found = {row["tool"]: row for row in json.loads(capsys.readouterr().out)}
    assert set(found) == set(migrate_cmd.TOOLS)
    assert found["claude-mem"]["items"] == 4 and found["mem0"]["deleted"] == 2
    assert not machine["store"].exists()
    assert _tree(machine["home"], machine["tmp"], content=False) == before


def test_deleted_items_never_reach_notes_or_ledger(machine):
    for tool in ("server-memory", "mem0", "hindsight"):
        result = _run(machine, tool)
        assert result["counts"]["deleted"] == EXPECTED[tool]["deleted"]
    written = _texts(machine["store"] / "_migrated", machine["store"] / "_ledger")
    assert written and not any(canary in written for canary in CANARIES)
    assert "Old Boss" not in written


def test_undo_restores_client_configs_byte_for_byte(machine, capsys):
    home = machine["home"]
    touched = [home / ".claude" / "settings.json", home / ".codex" / "hooks.json"]
    original = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in touched}
    result = _run(machine, "claude-mem")
    settings = json.loads(touched[0].read_text())
    assert settings["enabledPlugins"] == {"claude-mem@thedotmack": False, "mem0@mem0ai": True, "other@x": True}
    commands = json.dumps(settings["hooks"]) + touched[1].read_text()
    assert "claude-mem" not in commands and "echo keep-me" in commands and "mem0-codex" in commands
    assert settings["theme"] == "dark"
    assert cli(["migrate", "--undo", result["run_id"], "--store", str(machine["store"])]) is None
    assert "Imported notes were kept" in capsys.readouterr().out
    assert {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in touched} == original
    assert list((machine["store"] / "_migrated" / "imported" / "claude-mem").rglob("*.md"))
    migrate_cmd.undo(result["run_id"], store=str(machine["store"]), purge=True)
    assert not list((machine["store"] / "_migrated" / "imported" / "claude-mem").rglob("*.md"))


def test_undo_restores_toml_and_mcp_entries(machine):
    home = machine["home"]
    touched = [home / ".claude.json", home / ".codex" / "config.toml"]
    original = {p: p.read_bytes() for p in touched}
    result = _run(machine, "server-memory")
    toml = touched[1].read_text()
    assert "[mcp_servers.memory" not in toml and "data/memory.jsonl" not in toml
    assert "[mcp_servers.mem0]" in toml and "[mcp_servers.other]" in toml and '[mcp_servers."work-memory"]' in toml
    servers = json.loads(touched[0].read_text())["mcpServers"]
    assert set(servers) == {"basic-memory", "work-memory", "hindsight", "github", "coldmemory"}
    migrate_cmd.undo(result["run_id"], store=str(machine["store"]))
    assert {p: p.read_bytes() for p in touched} == original


def test_undo_refuses_a_tampered_backup(machine):
    result = _run(machine, "claude-mem")
    settings = machine["home"] / ".claude" / "settings.json"
    edited = settings.read_bytes()
    backup = next((machine["store"] / "_migrate" / result["run_id"] / "configs").rglob("settings.json"))
    backup.write_text("{}")
    with pytest.raises(ValueError, match="does not match"):
        migrate_cmd.undo(result["run_id"], store=str(machine["store"]))
    assert settings.read_bytes() == edited


@pytest.mark.parametrize("tool", migrate_cmd.TOOLS)
def test_second_run_changes_nothing(machine, tool):
    store = machine["store"]
    first = _run(machine, tool)
    watched = (store / "_migrated", store / "_ledger", store / migrate_cmd.NOTES_BUNDLE,
               store / migrate_cmd.FOLDERS_BUNDLE, machine["home"])
    before = _tree(*watched)
    second = _run(machine, tool)
    assert second["counts"]["notes_new"] == second["counts"]["notes_changed"] == 0
    assert second["counts"]["written"] == first["counts"]["written"]
    assert second["configs"] == [] and second["run_id"] != first["run_id"] and second["bundles"] == []
    assert _tree(*watched) == before


def test_ledger_takes_only_the_owners_words(machine):
    store = machine["store"]
    _run(machine, "claude-mem")
    _run(machine, "letta")
    folder = ledger.book(store, "private")
    found = {d.key: d for d in ledger.load(folder)}
    assert found["deploy-window"].quote == "deploys happen on Tuesdays only"
    assert found["deploy-window"].author == "import:claude-mem"
    assert found["deploy-window"].decided == "2026-11-02T09:00:00+00:00"
    assert any(d.quote == "always run the linter before pushing" for d in found.values())
    assert any(d.quote == "never force push to main" and d.author == "import:letta" for d in found.values())
    assert "assistant-choice" not in found and "relayed-rule" not in found
    assert not any("Redis" in d.quote for d in found.values())
    decision_note = next((store / "_migrated" / "imported" / "claude-mem" / "billing").glob("*-2-*.md")).read_text()
    assert 'type: "decision"' in decision_note

    opted = machine["tmp"] / "opted"
    migrate_cmd.migrate("claude-mem", store=str(opted), ledger_from_observations=True, rewire=False)
    model = [d for d in ledger.load(ledger.book(opted, "private")) if "Redis" in d.quote]
    assert len(model) == 1 and model[0].author == "import:claude-mem:model-summary"


def test_secrets_are_scrubbed_and_secret_files_never_copied(machine):
    store = machine["store"]
    result = _run(machine, "claude-mem")
    assert result["counts"]["redactions"] >= 1
    note = next((store / "_migrated" / "imported" / "claude-mem" / "billing").glob("*-3-*.md")).read_text()
    assert SECRET not in note and "[REDACTED]" in note
    snapshot = next((store / "_migrate" / result["run_id"] / "source").rglob("claude-mem.db"))
    assert SECRET.encode() in snapshot.read_bytes()
    for tool in ("letta", "mem0"):
        run = store / "_migrate" / _run(machine, tool)["run_id"]
        manifest = json.loads((run / "MANIFEST.json").read_text())
        assert {"skipped": "secret"}.items() <= manifest["skipped"][0].items()
        assert not [p for p in run.rglob("*") if p.name in ("auth.json", "config.json", "harbor.env")]
        assert SECRET not in "".join(p.read_text(errors="replace") for p in run.rglob("*") if p.is_file())
    assert SECRET not in _texts(store / "_migrated", store / "_ledger")


def test_source_files_are_never_written(machine):
    sources = [machine["home"] / ".claude-mem", machine["home"] / "data", machine["home"] / ".mem0",
               machine["home"] / ".letta", machine["home"] / "basic-memory", machine["home"] / "exports"]
    before = _tree(*sources)
    for tool in migrate_cmd.TOOLS:
        _run(machine, tool)
    assert _tree(*sources) == before


def test_a_secret_named_source_is_read_but_never_copied(machine):
    units = [{"id": "s1", "bank_id": "b", "text": "The release train leaves Thursdays.", "fact_type": "world"}]
    source = _write(machine["tmp"] / "export" / "credentials.json", json.dumps({"memory_units": units}))
    result = migrate_cmd.migrate("hindsight", store=str(machine["store"]), source=str(source), rewire=False)
    assert result["counts"]["written"] == 1
    run = machine["store"] / "_migrate" / result["run_id"]
    manifest = json.loads((run / "MANIFEST.json").read_text())
    assert manifest["sources"] == [] and manifest["skipped"] == [{"path": str(source), "skipped": "secret"}]
    assert not list(run.rglob("credentials.json"))


def test_bad_lines_are_scrubbed_outside_the_private_snapshot(machine, capsys):
    store = machine["store"]
    assert cli(["migrate", "--from", "server-memory", "--store", str(store), "--json"]) is None
    printed = capsys.readouterr().out
    run = store / "_migrate" / json.loads(printed)["run_id"]
    assert "{not json [REDACTED]" in printed and SECRET not in printed
    for name in ("report.md", "MANIFEST.json"):
        assert SECRET not in (run / name).read_text()
    assert all(SECRET not in s["query"] for s in json.loads(printed)["verified"])


def test_letta_secrets_include_harbor_env_and_letta_stays_on(machine):
    result = _run(machine, "letta")
    manifest = json.loads((machine["store"] / "_migrate" / result["run_id"] / "MANIFEST.json").read_text())
    skipped = {Path(e["path"]).name for e in manifest["skipped"]}
    assert {"auth.json", "harbor.env"} <= skipped
    assert any("Letta itself was left switched on" in n for n in result["notices"]) and result["configs"] == []


def test_matching_ignores_env_values_and_other_server_memory_files(machine):
    claude = machine["home"] / ".claude.json"
    before = json.loads(claude.read_text())
    for tool in ("claude-mem", "mem0"):
        _run(machine, tool)
    after = json.loads(claude.read_text())
    assert after["mcpServers"].pop("coldmemory") and after == before
    _run(machine, "server-memory")
    servers = json.loads(claude.read_text())["mcpServers"]
    assert "work-memory" in servers and "memory" not in servers and "github" in servers


def test_rerun_removes_notes_deleted_upstream_and_reindexes(machine):
    store = machine["store"]
    _run(machine, "mem0")
    note = store / "_migrated" / "imported" / "mem0" / "alice" / "m4.md"
    assert note.is_file()
    assert any("m4.md" in q["ref"] for q in recall("Runs tests with pytest", store=str(store), max_words=400)["quotes"])
    with sqlite3.connect(machine["sources"]["mem0"]) as db:
        db.execute("INSERT INTO history VALUES ('h7','m4','Runs tests with pytest',NULL,'DELETE',"
                   "'2026-10-09T08:00:00',NULL,1,NULL,'user')")
    db.close()
    result = _run(machine, "mem0")
    assert result["counts"]["notes_removed"] == 1 and result["counts"]["deleted"] == 3 and result["reconciled"]
    assert not note.exists() and "migrated (compiled)" in result["bundles"]
    quotes = recall("Runs tests with pytest", store=str(store), max_words=400)["quotes"]
    assert not any("m4.md" in q["ref"] for q in quotes)


def test_server_memory_entity_with_a_later_deletion_record_is_left_out(machine):
    path = machine["sources"]["server-memory"]
    with path.open("a") as out:
        out.write(json.dumps({"type": "entity", "name": "Analytical Engine", "entityType": "machine",
                              "deleted": True}) + "\n")
    result = _run(machine, "server-memory")
    assert result["reconciled"] and result["counts"]["written"] == 1
    assert not list((machine["store"] / "_migrated").rglob("Analytical Engine.md"))


def test_purge_keeps_notes_edited_since_or_not_created_by_that_run(machine):
    store = machine["store"]
    first = _run(machine, "claude-mem")
    second = _run(machine, "claude-mem")
    notes = sorted((store / "_migrated" / "imported" / "claude-mem").rglob("*.md"))
    assert json.loads((store / "_migrate" / second["run_id"] / "MANIFEST.json").read_text())["notes"] == []
    assert migrate_cmd.undo(second["run_id"], store=str(store), purge=True)["purged"] == 0
    assert all(p.exists() for p in notes)
    notes[0].write_text(notes[0].read_text() + "\nmy own edit\n")
    out = migrate_cmd.undo(first["run_id"], store=str(store), purge=True)
    assert out["purged"] == 3 and out["kept_edited"] == 1
    assert [p for p in notes if p.exists()] == [notes[0]] and "my own edit" in notes[0].read_text()


def test_purging_every_note_retires_the_bundle_instead_of_deleting_it(machine):
    store = machine["store"]
    result = _run(machine, "claude-mem", rewire=False)
    revisions = sorted(p.name for p in (store / migrate_cmd.NOTES_BUNDLE).iterdir())
    out = migrate_cmd.undo(result["run_id"], store=str(store), purge=True)
    assert out["purged"] == 4 and not (store / migrate_cmd.NOTES_BUNDLE).exists()
    retired = next((store / "_migrate" / result["run_id"]).glob("retired-bundle-*"))
    assert sorted(p.name for p in retired.iterdir()) == revisions


def test_undo_records_only_edited_configs_and_refuses_after_a_later_edit(machine):
    store = machine["store"]
    result = _run(machine, "claude-mem")
    manifest = json.loads((store / "_migrate" / result["run_id"] / "MANIFEST.json").read_text())
    edited = {Path(e["path"]).name for e in manifest["configs"]}
    assert edited == {"settings.json", "hooks.json", ".claude.json", "config.toml"}
    assert all(e["after_sha256"] == hashlib.sha256(Path(e["path"]).read_bytes()).hexdigest() for e in manifest["configs"])
    settings = machine["home"] / ".claude" / "settings.json"
    settings.write_text(settings.read_text().replace('"dark"', '"light"'))
    hooks = machine["home"] / ".codex" / "hooks.json"
    hooks_after = hooks.read_bytes()
    with pytest.raises(ValueError, match="edited after the migration"):
        migrate_cmd.undo(result["run_id"], store=str(store))
    assert '"light"' in settings.read_text() and hooks.read_bytes() == hooks_after


def test_undo_refuses_a_tampered_source_snapshot(machine):
    result = _run(machine, "mem0")
    snapshot = next((machine["store"] / "_migrate" / result["run_id"] / "source").rglob("history.db"))
    snapshot.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="does not match"):
        migrate_cmd.undo(result["run_id"], store=str(machine["store"]))


def test_toml_that_cannot_be_edited_cleanly_fails_closed(machine):
    config = machine["home"] / ".codex" / "config.toml"
    config.write_text('[mcp_servers]\nmemory = { command = "npx", args = ["@modelcontextprotocol/server-memory"], '
                      'env = { MEMORY_FILE_PATH = "~/data/memory.jsonl" } }\n')
    before = _tree(machine["home"])
    with pytest.raises(ValueError, match="could not cleanly remove memory"):
        _run(machine, "server-memory")
    assert _tree(machine["home"]) == before and not machine["store"].exists()


def test_failed_search_check_keeps_the_old_tool_switched_on(machine, monkeypatch, capsys):
    before = _tree(machine["home"])
    monkeypatch.setattr(migrate_cmd, "_verify", lambda store, samples, run_id: [
        {"note": rel, "query": "", "cited": False} for rel, _, _ in samples[:2]])
    with pytest.raises(SystemExit) as stopped:
        cli(["migrate", "--from", "claude-mem", "--store", str(machine["store"]), "--json"])
    assert stopped.value.code == 1
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"] and result["configs"] == []
    assert any("left switched on" in n for n in result["notices"])
    assert _tree(machine["home"]) == before


def test_failed_index_build_keeps_the_old_tool_switched_on(machine, monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("disk full")

    monkeypatch.setattr(migrate_cmd, "_compile", broken)
    before = _tree(machine["home"])
    result = _run(machine, "mem0")
    assert not result["ok"] and result["configs"] == [] and result["verified"] == []
    assert _tree(machine["home"]) == before


def test_basic_memory_is_snapshotted_and_verified_before_rewiring(machine):
    result = _run(machine, "basic-memory")
    run = machine["store"] / "_migrate" / result["run_id"]
    assert {p.name for p in (run / "source").rglob("*.md")} == {"greenhouse.md", "books.md"}
    assert {s["note"] for s in result["verified"]} == {"greenhouse.md", "notes/books.md"}
    assert result["configs"] and result["ok"]


def test_since_is_validated_and_applies_to_model_rules(machine):
    with pytest.raises(ValueError, match="--since must be a date"):
        _run(machine, "claude-mem", since="last tuesday")
    with pytest.raises(ValueError, match="does not apply to basic-memory"):
        _run(machine, "basic-memory", since="2026-01-01")
    store = machine["store"]
    migrate_cmd.migrate("claude-mem", store=str(store), since="2026-11-03", ledger_from_observations=True,
                        rewire=False)
    quotes = [d.quote for d in ledger.load(ledger.book(store, "private"))]
    assert not any("Redis" in q or "linter" in q or "Tuesdays" in q for q in quotes)


def test_detect_reports_installed_tools_with_no_data(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    for name in ("CLAUDE_MEM_DATA_DIR", "MEM0_DIR", "LETTA_CONFIG_DIR", "BASIC_MEMORY_CONFIG_DIR", "BASIC_MEMORY_HOME",
                 "NPM_CONFIG_PREFIX"):
        monkeypatch.delenv(name, raising=False)
    _db(home / ".claude-mem" / "claude-mem.db", "CREATE TABLE observations (id INTEGER PRIMARY KEY, title TEXT);", [])
    (home / ".hindsight").mkdir(parents=True)
    found = {row["tool"]: row for row in migrate_cmd.detect()}
    assert set(found) == {"claude-mem", "hindsight"}
    assert found["claude-mem"]["items"] == 0 and found["claude-mem"]["data"][0].endswith("claude-mem.db")
    assert found["hindsight"]["data"] == [str(home / ".hindsight")] and "export" in found["hindsight"]["note"]


def _files(*roots):
    return {p: p.read_bytes() for root in roots for p in sorted(Path(root).rglob("*")) if p.is_file()}


def test_migrating_switches_coldmemory_on_and_undo_switches_it_back_off(machine):
    home, store = machine["home"], machine["store"]
    _write(home / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"mem0": {"command": "python3",
                                                                              "args": ["mem0_mcp.py"]}}}))
    before = _files(home)
    result = _run(machine, "mem0")
    assert result["ok"] and set(result["wired"]) == {"claude", "codex", "cursor"}
    for name in (".claude.json", ".cursor/mcp.json"):
        servers = json.loads((home / name).read_text())["mcpServers"]
        assert "coldmemory" in servers and "mem0" not in servers
    assert "[mcp_servers.coldmemory]" in (home / ".codex" / "config.toml").read_text()
    assert (home / ".cursor" / "hooks.json").is_file()
    manifest = json.loads((store / "_migrate" / result["run_id"] / "MANIFEST.json").read_text())
    created = [e for e in manifest["configs"] if e["copy"] is None]
    assert [Path(e["path"]).name for e in created] == ["hooks.json"]
    migrate_cmd.undo(result["run_id"], store=str(store))
    assert _files(home) == before


def test_every_sample_must_be_cited_by_its_exact_path(machine, monkeypatch):
    from coldmemory import recall_cmd

    notes = machine["store"] / "_migrated"
    monkeypatch.setattr(recall_cmd, "recall", lambda query, **kw: {"quotes": [
        {"ref": f"{p.resolve()}{'.old' if p.name == 'm4.md' else ''}:1"} for p in notes.rglob("*.md")]})
    before = _tree(machine["home"])
    result = _run(machine, "mem0")
    assert sorted(s["cited"] for s in result["verified"]) == [False, True]
    assert not result["ok"] and result["configs"] == [] and result["wired"] == []
    assert _tree(machine["home"]) == before


def test_nothing_imported_keeps_the_old_tool_switched_on(machine):
    with sqlite3.connect(machine["sources"]["mem0"]) as db:
        db.execute("DELETE FROM history WHERE memory_id IN ('m1', 'm4')")
    db.close()
    before = _tree(machine["home"])
    result = _run(machine, "mem0")
    assert result["counts"]["written"] == 0 and not result["ok"] and result["configs"] == []
    assert any("nothing was imported" in n for n in result["notices"])
    assert _tree(machine["home"]) == before


def test_a_conflict_on_a_later_config_leaves_every_config_untouched(machine, monkeypatch):
    home = machine["home"]
    late = home / ".codex" / "hooks.json"
    real = migrate_cmd._verify

    def verify_then_edit(*args):
        late.write_text(late.read_text() + "\n")
        return real(*args)

    monkeypatch.setattr(migrate_cmd, "_verify", verify_then_edit)
    before = _files(home)
    with pytest.raises(ValueError, match="changed during the migration"):
        _run(machine, "claude-mem")
    after = _files(home)
    assert after.pop(late) == before.pop(late) + b"\n" and after == before


def test_another_notes_folder_never_takes_over_the_bundle(machine):
    store = machine["store"]
    _run(machine, "mem0")
    bundle = _tree(store / migrate_cmd.NOTES_BUNDLE)
    other = machine["tmp"] / "other-notes"
    with pytest.raises(ValueError, match="already indexes"):
        migrate_cmd.migrate("claude-mem", store=str(store), notes=str(other))
    assert _tree(store / migrate_cmd.NOTES_BUNDLE) == bundle and not other.exists()


def test_server_memory_rerun_stays_on_the_file_it_first_read(machine):
    home, store = machine["home"], machine["store"]
    _run(machine, "server-memory")
    _write(home / "work" / "memory.jsonl", json.dumps({"type": "entity", "name": "Work Item", "entityType": "task",
                                                       "observations": ["work file"]}) + "\n")
    second = _run(machine, "server-memory")
    manifest = json.loads((store / "_migrate" / second["run_id"] / "MANIFEST.json").read_text())
    assert [Path(s["path"]) for s in manifest["sources"]] == [home / "data" / "memory.jsonl"]
    assert "work-memory" in json.loads((home / ".claude.json").read_text())["mcpServers"]
    assert not (store / "_migrated" / "imported" / "server-memory" / "task").exists()


def test_a_renamed_claude_mem_observation_replaces_its_old_note(machine):
    folder = machine["store"] / "_migrated" / "imported" / "claude-mem" / "billing"
    _run(machine, "claude-mem")
    old = next(folder.glob("*-1-*.md"))
    with sqlite3.connect(machine["sources"]["claude-mem"]) as db:
        db.execute("UPDATE observations SET title = 'Pool sizing' WHERE id = 1")
    db.close()
    result = _run(machine, "claude-mem")
    assert result["counts"]["notes_removed"] == 1 and not old.exists()
    assert [p.name for p in folder.glob("*-1-*.md")] == ["2026-11-01-1-pool-sizing.md"]


def test_a_deleted_user_prompt_never_reaches_the_ledger(machine):
    with sqlite3.connect(machine["sources"]["claude-mem"]) as db:
        db.execute("ALTER TABLE user_prompts ADD COLUMN is_deleted INTEGER DEFAULT 0")
        db.execute("UPDATE user_prompts SET is_deleted = 1 WHERE id = 2")
    db.close()
    _run(machine, "claude-mem")
    keys = {d.key for d in ledger.load(ledger.book(machine["store"], "private"))}
    assert "deploy-window" not in keys and keys


def test_letta_agents_with_the_same_name_get_separate_notes(machine):
    root = machine["home"] / ".letta" / "agents"
    _write(root / "agent-2" / "memory" / "system" / "persona.md",
           "---\nname: persona\ndescription: who I am\n---\nI am a strict reviewer.\n")
    _write(root / "agent-2.json", json.dumps({"name": "helper"}))
    result = _run(machine, "letta")
    notes = machine["store"] / "_migrated" / "imported" / "letta" / "helper"
    assert result["ok"] and result["counts"]["written"] == 3
    assert "strict reviewer" in (notes / "agent-2" / "system" / "persona.md").read_text()
    assert "patient tutor" in (notes / "agent-1" / "system" / "persona.md").read_text()


def test_two_memories_for_one_note_path_are_refused(machine, monkeypatch):
    def twins(plan, source):
        for memory_id in ("a", "b"):
            migrate_cmd._note(plan, "imported/mem0/x/same.md", memory_id, "ref", "", "x", "text", {})
            plan.read += 1

    monkeypatch.setitem(migrate_cmd.READERS, "mem0", twins)
    with pytest.raises(ValueError, match="same note"):
        _run(machine, "mem0")
    assert not machine["store"].exists()


def test_undo_command_quotes_a_store_path_with_spaces(machine, capsys):
    store = machine["tmp"] / "my store"
    cli(["migrate", "--from", "mem0", "--store", str(store), "--no-rewire"])
    out = capsys.readouterr().out
    run_id = next((store / "_migrate").iterdir()).name
    command = f"coldmemory migrate --undo {run_id} --store '{store}'"
    assert command in out and command in (store / "_migrate" / run_id / "report.md").read_text()
