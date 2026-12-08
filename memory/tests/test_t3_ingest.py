import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from coldmemory import ledger, t3_ingest
from coldmemory.init_cmd import antigravity_t3_hook_checks

REPO = Path(__file__).resolve().parent.parent

STATEV2_DDL = """
CREATE TABLE orchestration_v2_projection_threads (
      thread_id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      title TEXT NOT NULL,
      default_provider TEXT NOT NULL,
      runtime_mode TEXT NOT NULL,
      interaction_mode TEXT NOT NULL,
      active_provider_thread_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      archived_at TEXT,
      deleted_at TEXT,
      payload_json TEXT NOT NULL
    , provider_instance_id TEXT, fork_run_ids_json TEXT);
CREATE INDEX orchestration_v2_projection_threads_project_updated_idx ON orchestration_v2_projection_threads(project_id, updated_at);
CREATE TABLE orchestration_v2_projection_messages (
      message_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      run_id TEXT,
      node_id TEXT,
      role TEXT NOT NULL,
      streaming INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      payload_json TEXT NOT NULL
    , search_text TEXT);
CREATE INDEX orchestration_v2_projection_messages_thread_created_idx ON orchestration_v2_projection_messages(thread_id, created_at, message_id);
CREATE INDEX orchestration_v2_projection_messages_run_idx ON orchestration_v2_projection_messages(run_id);
CREATE INDEX orchestration_v2_projection_messages_node_idx ON orchestration_v2_projection_messages(node_id);
CREATE INDEX orchestration_v2_projection_messages_latest_user_idx
    ON orchestration_v2_projection_messages(thread_id, updated_at DESC, message_id DESC)
    WHERE role = 'user';
CREATE INDEX orchestration_v2_projection_messages_delegated_task_idx
    ON orchestration_v2_projection_messages(thread_id, created_at, message_id)
    WHERE role = 'user' AND json_valid(payload_json) AND (
  json_extract(payload_json, '$.notification.source.kind') = 'monitor'
  OR json_extract(payload_json, '$.delegatedCompletion') IS NOT NULL
);
"""


class StateDb:
    def __init__(self, path):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript(STATEV2_DDL)
        self.n = 0

    def thread(self, thread_id, updated):
        self.db.execute("INSERT OR REPLACE INTO orchestration_v2_projection_threads VALUES "
                        "(?, 'p', 't', 'antigravity', 'full', 'default', NULL, ?, ?, NULL, NULL, '{}', NULL, NULL)",
                        (thread_id, updated, updated))
        self.db.commit()

    def message(self, thread_id, when, text, created_by="user", source="web", role="user", message_id=None):
        self.n += 1
        message_id = message_id or f"message-{self.n:04d}"
        payload = {"createdBy": created_by, "creationSource": source, "text": text, "createdAt": when, "role": role}
        self.db.execute("INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, NULL, NULL, ?, 0, ?, ?, ?, NULL)",
                        (message_id, thread_id, role, when, when, json.dumps(payload)))
        self.thread(thread_id, when)
        return message_id


@pytest.fixture
def state(tmp_path):
    db = StateDb(tmp_path / "statev2.sqlite")
    db.message("thread-a", "2026-12-07T10:00:00.000Z", "Plain English please, no jargon.", source="web")
    db.message("thread-a", "2026-12-07T10:00:05.000Z", "Agent reply text", role="assistant", created_by="agent")
    db.message("thread-a", "2026-12-07T10:01:00.000Z", "Brief from the orchestrator", created_by="agent", source="mcp")
    db.message("thread-b", "2026-12-07T10:02:00.000Z", "Server relay", created_by="agent", source="server")
    db.message("thread-b", "2026-12-07T10:03:00.000Z", "Provider echo", created_by="agent", source="provider")
    db.message("thread-b", "2026-12-07T10:04:00.000Z", "[T3 Code: the agent sent this message, not the user.] do X")
    db.message("thread-b", "2026-12-07T10:05:00.000Z", "Don't push live before I look.", source="mobile")
    return db


def _paths(tmp_path):
    return tmp_path / "owner" / "turns.jsonl", tmp_path / "owner" / "t3-cursor.json"


def _turns(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_ingests_only_owner_typed_rows_and_a_rerun_adds_none(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    first = t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert first["ingested"] == 2 and first["agent_rows"] == 4
    rows = _turns(turns)
    assert [r["quote"] for r in rows] == ["Plain English please, no jargon.", "Don't push live before I look."]
    assert [r["key"] for r in rows] == ["t3:message-0001", "t3:message-0007"]
    assert rows[0]["source"] == "t3:thread-a" and rows[0]["when"] == "2026-12-07T10:00:00+00:00"
    assert stat.S_IMODE(cursor.stat().st_mode) == 0o600 and stat.S_IMODE(turns.stat().st_mode) == 0o600
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 0
    assert len(_turns(turns)) == 2


def test_new_owner_message_after_the_cursor_is_read_once(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    state.message("thread-a", "2026-12-07T10:20:00.000Z", "Ship it after I review the page.")
    state.message("thread-a", "2026-12-07T10:20:01.000Z", "Agent follow-up", created_by="agent", source="mcp")
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor) == {
        "threads": 2, "user_rows": 2, "agent_rows": 1, "duplicates": 0, "ingested": 1}
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 0
    assert _turns(turns)[-1]["quote"] == "Ship it after I review the page."
    assert json.loads(cursor.read_text())["threads"]["thread-a"] == ["2026-12-07T10:20:01.000Z", ["message-0009"]]


def test_corrupt_cursor_starts_over_without_duplicates(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    cursor.write_text("{not json")
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor) == {
        "threads": 2, "user_rows": 6, "agent_rows": 4, "duplicates": 2, "ingested": 0}


def test_an_edited_message_is_not_ingested_twice(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    payload = {"createdBy": "user", "text": "Plain English please, edited.", "createdAt": "2026-12-07T10:00:00.000Z"}
    state.db.execute("UPDATE orchestration_v2_projection_messages SET updated_at = ?, payload_json = ? WHERE message_id = ?",
                     ("2026-12-07T10:30:00.000Z", json.dumps(payload), "message-0001"))
    state.thread("thread-a", "2026-12-07T10:30:00.000Z")
    state.db.commit()
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["duplicates"] == 1
    assert len(_turns(turns)) == 2


def test_the_same_words_sent_to_two_threads_are_both_kept(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    state.message("thread-c", "2026-12-07T11:00:00.000Z", "Go ahead.")
    state.message("thread-d", "2026-12-07T11:00:10.000Z", "Go ahead.")
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert [r["source"] for r in _turns(turns) if r["quote"] == "Go ahead."] == ["t3:thread-c", "t3:thread-d"]


def test_one_hook_row_only_covers_one_of_two_identical_thread_messages(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    ledger._mkdir(turns.parent)
    assert ledger.remember_turn(turns.parent, "Go ahead.", source="hook-session", when="2026-12-07T11:00:03+00:00")
    state.message("thread-c", "2026-12-07T11:00:00.000Z", "Go ahead.")
    state.message("thread-d", "2026-12-07T11:00:10.000Z", "Go ahead.")
    stats = t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert stats["duplicates"] == 1
    assert [r.get("key") is None for r in _turns(turns) if r["quote"] == "Go ahead."] == [True, False]


def test_a_used_hook_row_does_not_cover_a_matching_message_in_a_later_poll(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    ledger._mkdir(turns.parent)
    assert ledger.remember_turn(turns.parent, "Go ahead.", source="hook-session", when="2026-12-07T11:00:03+00:00")
    state.message("thread-c", "2026-12-07T11:00:00.000Z", "Go ahead.")
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["duplicates"] == 1
    state.message("thread-d", "2026-12-07T11:00:10.000Z", "Go ahead.")
    second = t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert second["ingested"] == 1 and second["duplicates"] == 0
    assert [(r["source"], r.get("key")) for r in _turns(turns) if r["quote"] == "Go ahead."] == [
        ("hook-session", None), ("t3:thread-d", "t3:message-0009")]
    assert json.loads(cursor.read_text())["hooks"] == {"t3:message-0008": t3_ingest._minute_key(
        "Go ahead.", "2026-12-07T11:00:03+00:00")}
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 0


def test_a_hook_capture_after_the_poll_is_not_written_twice_but_still_decides(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    state.message("thread-c", "2026-12-07T11:00:00.000Z", "decided: release-day: Ship on Tuesdays.")
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert not ledger.remember_turn(turns.parent, "Decided:  release-day: ship on Tuesdays.", source="hook-session",
                                    when="2026-12-07T11:00:30+00:00")
    [d] = ledger.capture(turns.parent, "decided: release-day: Ship on Tuesdays.", source="hook-session",
                         when="2026-12-07T11:00:30+00:00")
    assert (d.key, d.quote) == ("release-day", "Ship on Tuesdays.")
    assert [r.get("key") for r in _turns(turns) if "Tuesdays" in r["quote"]] == ["t3:message-0008"]
    assert ledger.remember_turn(turns.parent, "decided: release-day: Ship on Tuesdays.", source="hook-session",
                                when="2026-12-07T11:05:00+00:00")


def test_a_same_millisecond_commit_is_read_with_no_lookback(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor, lookback_sec=0)
    state.message("thread-b", "2026-12-07T10:05:00.000Z", "Committed in the same millisecond.", message_id="message-0000")
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor, lookback_sec=0)["ingested"] == 1
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor, lookback_sec=0)["ingested"] == 0


def test_warm_polls_with_the_default_lookback_add_nothing(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 2
    assert [t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] for _ in range(10)] == [0] * 10
    assert len(_turns(turns)) == 2


def test_a_later_row_with_the_same_timestamp_and_a_smaller_id_is_not_skipped(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    state.message("thread-b", "2026-12-07T10:05:00.000Z", "Same millisecond, committed late.", message_id="message-0000")
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 1
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)["ingested"] == 0
    assert json.loads(cursor.read_text())["threads"]["thread-b"] == ["2026-12-07T10:05:00.000Z", ["message-0007", "message-0000"]]


def test_a_new_thread_backfill_respects_the_poll_window(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    state.message("thread-b", "2026-12-07T09:00:00.000Z", "An owner note from before the window.")
    state.thread("thread-b", "2026-12-07T10:05:00.000Z")
    ledger._mkdir(cursor.parent)
    cursor.write_text(json.dumps({"last_poll": "2026-12-07T10:04:00.000Z", "threads": {}}))
    assert t3_ingest.ingest_t3_sqlite(state.path, turns, cursor, lookback_sec=0)["ingested"] == 1
    assert [r["quote"] for r in _turns(turns)] == ["Don't push live before I look."]


def test_hook_capture_and_t3_poll_never_double_write(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    ledger._mkdir(turns.parent)
    assert ledger.remember_turn(turns.parent, "Plain English  please, no jargon.", source="hook-session",
                                when="2026-12-07T10:00:02+00:00")
    stats = t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert stats["duplicates"] == 1 and stats["ingested"] == 1
    assert [r.get("key") for r in _turns(turns)] == [None, "t3:message-0007"]


def test_database_is_opened_read_only(state, tmp_path):
    turns, cursor = _paths(tmp_path)
    before = state.path.read_bytes()
    t3_ingest.ingest_t3_sqlite(state.path, turns, cursor)
    assert state.path.read_bytes() == before
    with pytest.raises(sqlite3.OperationalError):
        t3_ingest.ingest_t3_sqlite(tmp_path / "missing.sqlite", turns, cursor)
    assert not (tmp_path / "missing.sqlite").exists()


def test_query_plan_uses_latest_user_index_and_never_scans_messages(state):
    for n in range(300):
        state.message(f"thread-{n % 30}", f"2026-12-0{1 + n % 6}T10:{n % 60:02d}:00.000Z", f"row {n}",
                      role="assistant" if n % 3 else "user")
    plan = " | ".join(row[3] for row in state.db.execute(
        "EXPLAIN QUERY PLAN " + t3_ingest.MESSAGES_SQL, ("thread-1", "2026-12-01T00:00:00.000Z")))
    assert "orchestration_v2_projection_messages_latest_user_idx" in plan, plan
    assert "SCAN orchestration_v2_projection_messages" not in plan, plan


def test_canonical_owner_store(tmp_path):
    assert t3_ingest.canonical_owner_store(tmp_path, {}) == tmp_path / ".local/share/coldmemory/owner"
    assert t3_ingest.canonical_owner_store(tmp_path, {"XDG_DATA_HOME": "/srv/data"}) == Path("/srv/data/coldmemory/owner")


def test_migrate_legacy_ledgers_merges_newest_and_stages_memory_lines(tmp_path):
    old_book, new_book = tmp_path / "workstation" / "_ledger" / "orch", tmp_path / "notes" / "_ledger" / "private"
    ledger.decide(old_book, "plain-english", "Use plain English.", decided="2026-12-01T00:00:00+00:00")
    ledger.decide(new_book, "plain-english", "Always plain English, no jargon.", decided="2026-12-07T00:00:00+00:00")
    ledger.decide(old_book, "no-friday-deploys", "Do not deploy on Fridays.", decided="2026-11-01T00:00:00+00:00")
    memory = tmp_path / "MEMORY.md"
    memory.write_text("# Memory\n- [Plain English](plain.md) - talk like over coffee\n\n* [Deploys](deploys.md) - ask first\n")
    dest = tmp_path / "owner"

    first = t3_ingest.migrate_legacy_ledgers([new_book, old_book, memory], dest)
    assert first == {"decisions": 2, "skipped": 0, "candidates": 2}
    now = {d.key: d.quote for d in ledger.load(dest / "ledger")}
    assert now == {"plain-english": "Always plain English, no jargon.", "no-friday-deploys": "Do not deploy on Fridays."}
    assert t3_ingest.migrate_legacy_ledgers([new_book, old_book, memory], dest) == {
        "decisions": 0, "skipped": 2, "candidates": 0}

    staged = _turns(dest / "staging" / "claude-memory.jsonl")
    assert [r["status"] for r in staged] == ["candidate", "candidate"]
    assert staged[0] == {"quote": "[Plain English](plain.md) - talk like over coffee", "source": f"{memory}:2",
                         "status": "candidate"}
    assert not (dest / "ledger" / "plain.md").exists() and len(ledger.load(dest / "ledger")) == 2


def _history(book):
    return sorted(p.name for p in (book / "history").glob("*.md")) if (book / "history").is_dir() else []


def test_migration_keeps_the_newest_decision_whatever_the_source_order(tmp_path):
    books = [tmp_path / name / "_ledger" / "orch" for name in ("one", "two", "three")]
    for book, (when, words) in zip(books, [("2026-12-01", "A"), ("2026-12-07", "A"), ("2026-12-04", "B")]):
        ledger.decide(book, "rule", words, decided=f"{when}T00:00:00+00:00")
    for n, order in enumerate((books, books[::-1])):
        dest = tmp_path / f"owner-{n}"
        t3_ingest.migrate_legacy_ledgers(order, dest)
        [d] = ledger.load(dest / "ledger")
        assert (d.quote, d.decided) == ("A", "2026-12-07T00:00:00+00:00")
        before = _history(dest / "ledger")
        assert t3_ingest.migrate_legacy_ledgers(order, dest)["decisions"] == 0
        assert _history(dest / "ledger") == before


def test_migration_into_an_existing_store_carries_the_newer_date_of_the_same_words(tmp_path):
    dest = tmp_path / "owner"
    ledger.decide(dest / "ledger", "rule", "A", decided="2026-12-01T00:00:00+00:00")
    books = [tmp_path / name / "_ledger" / "orch" for name in ("seven", "four")]
    ledger.decide(books[0], "rule", "A", decided="2026-12-07T00:00:00+00:00")
    ledger.decide(books[1], "rule", "B", decided="2026-12-04T00:00:00+00:00")
    assert t3_ingest.migrate_legacy_ledgers(books[:1], dest)["decisions"] == 1
    assert t3_ingest.migrate_legacy_ledgers(books[1:], dest) == {"decisions": 0, "skipped": 1, "candidates": 0}
    [d] = ledger.load(dest / "ledger")
    assert (d.quote, d.decided) == ("A", "2026-12-07T00:00:00+00:00")
    assert t3_ingest.migrate_legacy_ledgers(books, dest)["decisions"] == 0
    assert _history(dest / "ledger") == []


def test_migration_breaks_timestamp_ties_the_same_way_every_time(tmp_path):
    one, two = tmp_path / "one" / "_ledger" / "orch", tmp_path / "two" / "_ledger" / "orch"
    ledger.decide(one, "rule", "Option one.", decided="2026-12-05T00:00:00+00:00")
    ledger.decide(two, "rule", "Option two.", decided="2026-12-05T00:00:00+00:00")
    winners = set()
    for n, order in enumerate(([one, two], [two, one])):
        dest = tmp_path / f"owner-{n}"
        t3_ingest.migrate_legacy_ledgers(order, dest)
        t3_ingest.migrate_legacy_ledgers(order, dest)
        winners.add(ledger.load(dest / "ledger")[0].quote)
        assert _history(dest / "ledger") == []
    assert len(winners) == 1


def _provider(tmp_path, hooks=None):
    config = tmp_path / ".t3" / "userdata" / "providers" / "antigravity" / "abc123" / "config"
    config.mkdir(parents=True)
    if hooks is not None:
        (config / "hooks.json").write_text(json.dumps(hooks))
    return config / "hooks.json"


def test_doctor_antigravity_check_is_silent_without_t3_antigravity(tmp_path):
    assert antigravity_t3_hook_checks(tmp_path, {}) == []


def test_doctor_antigravity_check_warns_with_remediation_when_hooks_are_missing(tmp_path):
    path = _provider(tmp_path, {"coldmemory-canary": {"SessionStart": [{"type": "command", "command": "true"}]}})
    [line] = antigravity_t3_hook_checks(tmp_path, {})
    assert line.startswith(f"[WARN] antigravity_t3_hooks: no ColdMemory hooks in {path}")
    assert "--gemini-dir" in line and 'Add a "coldmemory" entry with SessionStart and PreInvocation' in line


@pytest.mark.parametrize("hook", [True, [True], [{"type": "command", "command": "true"}],
                                  [{"type": "command", "command": "/usr/bin/python3 other-tool.py"}], [{"command": 1}],
                                  [{"type": "command", "command": "echo coldmemory"}],
                                  [{"type": "command", "command": "python3 -c 'import coldmemory'"}]])
def test_doctor_antigravity_check_warns_on_truthy_hooks_that_do_not_run_coldmemory(tmp_path, hook):
    good = [{"type": "command", "command": "coldmemory hook"}]
    _provider(tmp_path, {"coldmemory": {"SessionStart": good, "PreInvocation": hook}})
    [line] = antigravity_t3_hook_checks(tmp_path, {})
    assert line.startswith("[WARN] antigravity_t3_hooks:")


@pytest.mark.parametrize("command", ["coldmemory hook", "/home/me/.local/bin/coldmemory hook --event SessionStart",
                                     "COLDMEMORY_SCOPE=private /usr/bin/python3.12 -m coldmemory hook",
                                     "'/opt/my tools/python3' -m coldmemory.hook_cmd", "bash ~/coldmemory/hooks/start.sh"])
def test_doctor_antigravity_check_ok_when_hooks_are_present(tmp_path, command):
    hook = [{"type": "command", "command": command, "timeout": 5}]
    path = _provider(tmp_path, {"coldmemory": {"SessionStart": hook, "PreInvocation": hook}})
    assert antigravity_t3_hook_checks(tmp_path, {}) == [f"[OK] antigravity_t3_hooks: {path}"]
    assert antigravity_t3_hook_checks(tmp_path, {"T3_HOME": str(tmp_path / "elsewhere")}) == []


def test_test_runs_write_no_receipts_to_the_default_usage_log(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("COLDMEMORY_USAGE_LOG", "COLDMEMORY_NO_USAGE_LOG")}
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    default_log = tmp_path / "state" / "coldmemory" / "usage.jsonl"
    hook_tests = ["tests/test_hook_cmd.py", "tests/test_grepmem_exact_fallback.py"]

    def run(*extra):
        done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *extra, *hook_tests],
                              cwd=REPO, env=env, capture_output=True, text=True)
        assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]

    run()
    assert not default_log.exists() or default_log.stat().st_size == 0
    run("--noconftest")
    assert default_log.stat().st_size > 0


@pytest.mark.skipif(not os.environ.get("COLDMEMORY_T3_BENCH_DB"), reason="set COLDMEMORY_T3_BENCH_DB to a real statev2.sqlite")
def test_real_statev2_benchmark_prints_counts_and_timings_only(tmp_path):
    db_path = Path(os.environ["COLDMEMORY_T3_BENCH_DB"])
    turns, cursor = _paths(tmp_path)
    ledger._mkdir(cursor.parent)
    since = os.environ.get("COLDMEMORY_T3_BENCH_SINCE", "2026-11-30T00:00:00.000Z")
    cursor.write_text(json.dumps({"last_poll": since, "threads": {}}))
    started = time.perf_counter()
    first = t3_ingest.ingest_t3_sqlite(db_path, turns, cursor, lookback_sec=0)
    backfill_ms = (time.perf_counter() - started) * 1000
    polls = []
    for _ in range(10):
        started = time.perf_counter()
        polls.append((t3_ingest.ingest_t3_sqlite(db_path, turns, cursor), (time.perf_counter() - started) * 1000))
    keys = [r["key"].removeprefix("t3:") for r in _turns(turns)] if turns.exists() else []
    db = sqlite3.connect(f"{db_path.absolute().as_uri()}?mode=ro", uri=True)
    agent_rows = sum(1 for key in keys if json.loads(db.execute(
        "SELECT payload_json FROM orchestration_v2_projection_messages WHERE message_id = ?", (key,)).fetchone()[0]
    ).get("createdBy") != "user")
    plan = " | ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + t3_ingest.MESSAGES_SQL, ("x", "")))
    db.close()
    times = sorted(ms for _, ms in polls)
    print(f"\nbackfill since {since}: {first} in {backfill_ms:.1f} ms")
    print(f"warm polls ms: p50={times[len(times) // 2]:.1f} p95={times[-1]:.1f}; added={[s['ingested'] for s, _ in polls]}")
    print(f"agent rows ingested: {agent_rows}; messages plan uses latest_user_idx: {'latest_user_idx' in plan}")
    assert agent_rows == 0 and [stats["ingested"] for stats, _ in polls] == [0] * 10
    assert "latest_user_idx" in plan and "SCAN orchestration_v2_projection_messages" not in plan
    assert times[-1] < 50
