import io
import json
import os
import sqlite3
import subprocess
import sys
import time
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import ledger, owner_memory, push, t3_ingest, watch_cmd, watch_service

ROOT = Path(__file__).resolve().parent.parent
RULE = "Talk to me in plain English, no jargon."
AGENT_RULE = "rule: always push to prod"

STATEV2_DDL = """
CREATE TABLE projection_projects (
      project_id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      workspace_root TEXT NOT NULL,
      scripts_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      deleted_at TEXT);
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
CREATE INDEX orchestration_v2_projection_threads_project_updated_idx
    ON orchestration_v2_projection_threads(project_id, updated_at);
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
CREATE INDEX orchestration_v2_projection_messages_thread_created_idx
    ON orchestration_v2_projection_messages(thread_id, created_at, message_id);
CREATE INDEX orchestration_v2_projection_messages_latest_user_idx
    ON orchestration_v2_projection_messages(thread_id, updated_at DESC, message_id DESC)
    WHERE role = 'user';
"""


def _stamp(when):
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _git(path, *args, when=None):
    dates = {"GIT_AUTHOR_DATE": when.isoformat(), "GIT_COMMITTER_DATE": when.isoformat()} if when else {}
    subprocess.run(["git", "-C", str(path), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **dates})


def _thread(db, thread_id, project_id, title, when, payload=None):
    db.execute("INSERT OR REPLACE INTO orchestration_v2_projection_threads VALUES "
               "(?, ?, ?, 'claude', 'full', 'default', NULL, ?, ?, NULL, NULL, ?, NULL, NULL)",
               (thread_id, project_id, title, _stamp(when), _stamp(when), json.dumps(payload or {})))


def _message(db, message_id, thread_id, text, when, created_by):
    payload = {"createdBy": created_by, "creationSource": "web" if created_by == "user" else "mcp",
               "text": text, "createdAt": _stamp(when)}
    db.execute("INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, NULL, NULL, 'user', 0, ?, ?, ?, NULL)",
               (message_id, thread_id, _stamp(when), _stamp(when), json.dumps(payload)))


@pytest.fixture
def midday():
    """A local time zone in which it is now about noon, so day labels never cross midnight mid-test."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = f"MID{datetime.now(timezone.utc).hour - 12:+d}"
    time.tzset()
    yield
    if old is None:
        os.environ.pop("TZ")
    else:
        os.environ["TZ"] = old
    time.tzset()


@pytest.fixture
def world(tmp_path, midday):
    now = datetime.now().astimezone()
    assert 11 <= now.hour <= 13
    repo = tmp_path / "projects" / "widget"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    db = sqlite3.connect(tmp_path / "statev2.sqlite")
    db.executescript(STATEV2_DDL)
    db.execute("INSERT INTO projection_projects VALUES ('proj-1', 'widget', ?, '[]', ?, ?, NULL)",
               (str(repo), _stamp(now), _stamp(now)))
    for days in range(4, -1, -1):
        when = now - timedelta(days=days, minutes=2)
        _git(repo, "commit", "-q", "--allow-empty", "-m", f"Widget commit day {days}", when=when)
        _thread(db, f"mcp:thread-day-{days}", "proj-1", f"Widget thread day {days}", when)
    _thread(db, "thread:subagent:child", "proj-1", "Subagent noise", now - timedelta(minutes=1),
            {"lineage": {"relationshipToParent": "subagent"}})
    _thread(db, "mcp:untitled", "proj-1", "  ", now - timedelta(minutes=1))
    _message(db, "m-owner", "mcp:thread-day-0", RULE, now - timedelta(minutes=1), "user")
    _message(db, "m-agent", "mcp:thread-day-0", AGENT_RULE, now - timedelta(seconds=30), "agent")
    _thread(db, "mcp:thread-day-0", "proj-1", "Widget thread day 0", now - timedelta(seconds=30))
    db.commit()
    db.close()
    data = tmp_path / "data"
    (data / "coldmemory").mkdir(parents=True, mode=0o700)
    env = {k: v for k, v in os.environ.items() if k not in ("COLDMEMORY_T3_DB", "COLD_ALLOWED_SCOPES")}
    env.update(HOME=str(tmp_path / "home"), XDG_DATA_HOME=str(data), XDG_STATE_HOME=str(tmp_path / "state"),
               COLDMEMORY_NO_USAGE_LOG="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               PYTHONPATH=str(ROOT))
    return {"db": tmp_path / "statev2.sqlite", "repo": repo, "store": data / "coldmemory", "env": env,
            "folder": ledger.book(data / "coldmemory", "private"), "tmp": tmp_path}


def _watch(world, *extra):
    done = subprocess.run([sys.executable, "-m", "coldmemory", "watch", "--once", "--json", *extra],
                          capture_output=True, text=True, env=world["env"], cwd=world["tmp"])
    assert done.returncode == 0, done.stderr
    events = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(events) == 1 and events[0]["event"] == "sync"
    return events[0]["owner_memory"]


def _turn_lines(folder):
    return (folder / "turns.jsonl").read_text(encoding="utf-8").splitlines()


def test_watch_once_promotes_owner_rule_and_builds_diary(world):
    status = _watch(world, "--t3-db", str(world["db"]))
    folder = world["folder"]

    assert status["errors"] == {}
    assert status["t3"]["ingested"] == 1 and status["t3"]["agent_rows"] == 1
    assert status["observed"] == 1 and status["promoted"] == 1 and status["card_written"]
    card = owner_memory.card_path(folder).read_text(encoding="utf-8")
    assert RULE in card and "turns.jsonl" not in card
    assert "push to prod" not in card and "push to prod" not in "".join(_turn_lines(folder))
    assert "push" not in " ".join(r.quote for r in owner_memory.rules(folder))

    assert status["diaries"] == 1
    diary = owner_memory.diary_path(folder, owner_memory.project_key(world["repo"])).read_text(encoding="utf-8")
    lines = diary.splitlines()
    assert [line.split(":")[0] for line in lines[1:]] == ["- 4d ago", "- 3d ago", "- 2d ago", "- yesterday", "- today"]
    for days, line in zip(range(4, -1, -1), lines[1:]):
        assert f"Widget commit day {days} (commit:" in line
        assert f'"Widget thread day {days}" (thread:thread-day-{days})' in line
    assert "Subagent noise" not in diary


def test_rerun_adds_no_duplicate_turns_and_is_fast(world):
    _watch(world, "--t3-db", str(world["db"]))
    before = _turn_lines(world["folder"])
    rules = [r.key for r in owner_memory.rules(world["folder"])]

    again = [_watch(world, "--t3-db", str(world["db"])) for _ in range(3)]

    assert _turn_lines(world["folder"]) == before
    assert [r.key for r in owner_memory.rules(world["folder"])] == rules
    for status in again:
        assert status["t3"]["ingested"] == 0 and status["observed"] == 0 and status["promoted"] == 0
        assert not status["card_written"] and status["diaries"] == 1
    assert min(s["elapsed_ms"] for s in again) < 500


def test_every_cycle_learns_new_owner_turns_and_diaries_wait_for_interval(world):
    def new_owner_turn(_seconds):
        db = sqlite3.connect(world["db"])
        now = datetime.now().astimezone()
        _message(db, "m-later", "mcp:thread-day-0", "Never deploy on Fridays again.", now, "user")
        _thread(db, "mcp:thread-day-0", "proj-1", "Widget thread day 0", now)
        db.commit()
        db.close()

    out = io.StringIO()
    args = Namespace(store=None, id=None, sessions=False, sessions_out=None, interval=0.1, once=False, max_cycles=2,
                     quiet=False, json=True, t3_db=str(world["db"]), diary_interval=60.0, belt=None)
    assert watch_cmd.run(args, home=world["tmp"] / "home", env=world["env"], stdout=out, sleep_fn=new_owner_turn) == 0

    startup, later = (json.loads(line) for line in out.getvalue().splitlines())
    assert startup["owner_memory"]["promoted"] == 1 and startup["owner_memory"]["diaries"] == 1
    assert later["event"] == "owner_memory" and later["cycle"] == 2
    assert later["observed"] == 1 and later["promoted"] == 1 and later["diaries"] is None
    quotes = [r.quote for r in owner_memory.rules(world["folder"])]
    assert quotes[0] == "Never deploy on Fridays again." and RULE in quotes
    assert "Fridays" in owner_memory.card_path(world["folder"]).read_text(encoding="utf-8")


def test_belt_block_updates_without_touching_surrounding_text(world):
    belt = world["tmp"] / "GEMINI.md"
    belt.write_text("# My rules\nKeep this line.\n<!-- coldmemory:begin -->\nold card\n<!-- coldmemory:end -->\n"
                    "Footer stays.\n", encoding="utf-8")
    custom = world["tmp"] / "custom-store"
    custom.mkdir(mode=0o700)

    status = _watch(world, "--store", str(custom), "--t3-db", str(world["db"]), "--belt", str(belt))

    assert status["promoted"] == 1 and status["belt_changed"] is True
    text = belt.read_text(encoding="utf-8")
    assert text.startswith("# My rules\nKeep this line.\n<!-- coldmemory:begin -->\n")
    assert text.endswith("<!-- coldmemory:end -->\nFooter stays.\n")
    assert RULE in text and "old card" not in text
    assert _watch(world, "--store", str(custom), "--t3-db", str(world["db"]), "--belt", str(belt))[
        "belt_changed"] is False


def test_missing_t3_db_degrades_gracefully(world):
    status = _watch(world, "--t3-db", str(world["tmp"] / "absent.sqlite"))

    assert status["t3"] == "missing" and status["errors"] == {} and status["diaries"] == 0
    assert status["observed"] == 0 and owner_memory.card_path(world["folder"]).exists()


def test_custom_store_without_owner_flags_skips_owner_memory(world):
    custom = world["tmp"] / "plain-store"
    custom.mkdir(mode=0o700)
    done = subprocess.run([sys.executable, "-m", "coldmemory", "watch", "--once", "--json", "--store", str(custom)],
                          capture_output=True, text=True, env=world["env"], cwd=world["tmp"], check=True)
    assert "owner_memory" not in json.loads(done.stdout)
    assert not (custom / "_ledger").exists()


def test_read_t3_recent_threads_maps_workspace_roots_and_skips_noise(world):
    found = t3_ingest.read_t3_recent_threads(world["db"], days=5)

    assert list(found) == [str(world["repo"])]
    titles = [row["title"] for row in found[str(world["repo"])]]
    assert titles == [f"Widget thread day {days}" for days in range(5)]
    assert set(found[str(world["repo"])][0]) == {"thread_id", "title", "updated_at"}
    assert t3_ingest.read_t3_recent_threads(world["db"], days=2) == {
        str(world["repo"]): found[str(world["repo"])][:2]}


def test_read_t3_recent_threads_falls_back_to_project_id(world):
    db = sqlite3.connect(world["db"])
    db.execute("DROP TABLE projection_projects")
    db.commit()
    db.close()

    assert list(t3_ingest.read_t3_recent_threads(world["db"])) == ["proj-1"]
    assert _watch(world, "--t3-db", str(world["db"]))["diaries"] == 0


def test_default_t3_db_path(tmp_path):
    assert t3_ingest.default_t3_db_path(tmp_path, {}) == tmp_path / ".t3" / "userdata" / "statev2.sqlite"
    assert t3_ingest.default_t3_db_path(tmp_path, {"COLDMEMORY_T3_DB": "/x/state.sqlite"}) == Path("/x/state.sqlite")


def test_lone_surrogate_in_owner_message_does_not_stall_ingest(world):
    db = sqlite3.connect(world["db"])
    _message(db, "m-surrogate", "mcp:thread-day-1", "broken \udc92 paste", datetime.now().astimezone(), "user")
    db.commit()
    db.close()

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["errors"] == {} and status["t3"]["ingested"] == 2
    assert any("broken ? paste" in line for line in _turn_lines(world["folder"]))
    assert _watch(world, "--t3-db", str(world["db"]))["t3"]["ingested"] == 0


def test_history_older_than_staging_window_is_imported_but_teaches_no_rules(world):
    db = sqlite3.connect(world["db"])
    old = datetime.now().astimezone() - timedelta(days=owner_memory.STAGING_DAYS + 1)
    _thread(db, "mcp:old", "proj-1", "Old thread", old)
    _message(db, "m-old", "mcp:old", "From now on never merge before I review it.", old, "user")
    db.commit()
    db.close()

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["t3"]["ingested"] == 2 and status["too_old"] == 1 and status["observed"] == 1
    assert [r.quote for r in owner_memory.rules(world["folder"])] == [RULE]
    assert any("never merge" in line for line in _turn_lines(world["folder"]))


def _owner_message(world, message_id, thread_id, text, when):
    db = sqlite3.connect(world["db"])
    _message(db, message_id, thread_id, text, when, "user")
    _thread(db, thread_id, "proj-1", f"Thread {thread_id}", when)
    db.commit()
    db.close()


def test_hook_turns_are_left_to_the_hook_so_one_undo_retracts_one_rule(world):
    _owner_message(world, "m-emoji", "mcp:emoji", "Stop using emojis in replies.",
                   datetime.now().astimezone() - timedelta(minutes=5))
    assert _watch(world, "--t3-db", str(world["db"]))["promoted"] == 2

    push.record(world["folder"], "undo", source="hook-session")
    assert [r.quote for r in owner_memory.rules(world["folder"])] == ["Stop using emojis in replies."]

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["observed"] == 0 and status["retracted"] == 0
    assert [r.quote for r in owner_memory.rules(world["folder"])] == ["Stop using emojis in replies."]
    assert len(owner_memory.retracted(world["folder"])) == 1


def test_t3_row_appended_between_polls_is_observed_on_the_next_run(world):
    _watch(world, "--t3-db", str(world["db"]))
    row = {"when": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
           "quote": "Stop using emojis in replies.", "source": "t3:other", "key": "t3:written-elsewhere"}
    with (world["folder"] / "turns.jsonl").open("a", encoding="utf-8") as out:
        out.write(json.dumps(row) + "\n")

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["observed"] == 1 and status["promoted"] == 1
    assert "Stop using emojis in replies." in [r.quote for r in owner_memory.rules(world["folder"])]


def test_transcript_turn_tailed_by_watch_is_observed(world):
    log = world["tmp"] / "home" / ".claude" / "projects" / "p" / "s.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text("")
    _watch(world, "--t3-db", str(world["db"]), "--sessions")
    with log.open("a", encoding="utf-8") as out:
        out.write(json.dumps({"type": "user", "timestamp": datetime.now(timezone.utc).isoformat(),
                              "message": {"role": "user", "content": "Stop using emojis in replies."}}) + "\n")

    status = _watch(world, "--t3-db", str(world["db"]), "--sessions")

    assert status["errors"] == {} and status["observed"] == 1 and status["promoted"] == 1
    assert "Stop using emojis in replies." in [r.quote for r in owner_memory.rules(world["folder"])]


def test_a_turn_whose_observe_failed_stays_queued_and_is_observed_once(world, monkeypatch):
    om = watch_cmd._owner_memory_settings(
        Namespace(store=str(world["store"]), t3_db=str(world["db"]), belt=None, owner_memory=True, sessions=False,
                  diary_interval=60.0), world["store"], world["tmp"] / "home", world["env"])
    real, calls = owner_memory.observe, []

    def flaky(*args, **kwargs):
        calls.append(kwargs["source"])
        if len(calls) == 1:
            raise OSError("disk hiccup")
        return real(*args, **kwargs)

    monkeypatch.setattr(owner_memory, "observe", flaky)
    first = watch_cmd._owner_memory_pass(om, 0.0)
    second = watch_cmd._owner_memory_pass(om, 1.0)
    third = watch_cmd._owner_memory_pass(om, 2.0)

    assert first["errors"] == {"observe": "disk hiccup"} and first["observed"] == 0
    assert second["errors"] == {} and second["observed"] == 1 and second["promoted"] == 1
    assert third["observed"] == 0 and len(calls) == 2 and calls[0] == calls[1]


def test_turns_are_observed_in_time_order_across_threads(world):
    now = datetime.now().astimezone()
    _owner_message(world, "m-a", "mcp:a", "Stop using emojis in replies.", now - timedelta(minutes=30))
    _owner_message(world, "m-b", "mcp:b", "undo", now - timedelta(minutes=25))
    db = sqlite3.connect(world["db"])
    _message(db, "m-a-later", "mcp:a", "agent follow-up", now - timedelta(minutes=20), "agent")
    _thread(db, "mcp:a", "proj-1", "Thread mcp:a", now - timedelta(minutes=20))
    db.commit()
    db.close()

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["retracted"] == 1
    assert [r.quote for r in owner_memory.rules(world["folder"])] == [RULE]
    assert list(owner_memory.retracted(world["folder"]).values()) == ["Stop using emojis in replies."]


def test_worktrees_of_one_repo_share_one_diary(world):
    worktree = world["tmp"] / "projects" / "widget-wt"
    _git(world["repo"], "worktree", "add", "-q", "-b", "wt", str(worktree))
    db = sqlite3.connect(world["db"])
    now = datetime.now().astimezone()
    db.execute("INSERT INTO projection_projects VALUES ('proj-2', 'widget wt', ?, '[]', ?, ?, NULL)",
               (str(worktree), _stamp(now), _stamp(now)))
    _thread(db, "mcp:wt-thread", "proj-2", "Worktree thread today", now - timedelta(seconds=10))
    db.commit()
    db.close()

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["diaries"] == 1
    diary = owner_memory.diary_path(world["folder"], owner_memory.project_key(world["repo"])).read_text()
    assert '"Worktree thread today" (thread:wt-thread)' in diary
    assert '"Widget thread day 4" (thread:thread-day-4)' in diary


def test_unreadable_t3_db_is_reported_not_fatal(world):
    locked = world["tmp"] / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK | os.X_OK):
            pytest.skip("running as a user that ignores directory permissions")
        status = _watch(world, "--t3-db", str(locked / "statev2.sqlite"))
    finally:
        locked.chmod(0o700)

    assert status["t3"] == "missing" and "Permission denied" in status["errors"]["t3"]


def test_t3_db_that_vanishes_after_startup_reads_as_missing(world):
    out = io.StringIO()

    def remove_db(_seconds):
        world["db"].unlink()

    args = Namespace(store=None, id=None, sessions=False, sessions_out=None, interval=0.1, once=False, max_cycles=2,
                     quiet=False, json=True, t3_db=str(world["db"]), diary_interval=0.0, belt=None)
    assert watch_cmd.run(args, home=world["tmp"] / "home", env=world["env"], stdout=out, sleep_fn=remove_db) == 0
    assert out.getvalue().count('"event"') == 1


def test_default_store_keeps_owner_memory_when_named_explicitly(world):
    home = world["tmp"] / "home"
    named = watch_cmd._owner_memory_settings(Namespace(store=str(world["store"])), world["store"], home, world["env"])
    other = world["tmp"] / "other"
    assert named is not None and named["folder"] == world["folder"]
    assert watch_cmd._owner_memory_settings(Namespace(store=str(other)), other, home, world["env"]) is None


def test_service_command_forwards_owner_memory_flags(world):
    out = io.StringIO()
    args = Namespace(store=str(world["store"]), id=None, sessions=False, sessions_out=None, interval=5.0, once=False,
                     max_cycles=None, quiet=False, json=True, install_service=True, uninstall_service=False,
                     service_status=False, dry_run=True, owner_memory=True, t3_db=str(world["db"]),
                     diary_interval=30.0, belt=str(world["tmp"] / "GEMINI.md"))
    watch_service.install_service(args, home=world["tmp"], env={}, platform="linux", python="/usr/bin/python3",
                                  argv0="pytest", stdout=out)
    command = json.loads(out.getvalue())["command"]
    assert command[command.index("--owner-memory") - 1] != "--t3-db"
    assert command[command.index("--t3-db") + 1] == str(world["db"])
    assert command[command.index("--diary-interval") + 1] == "30"
    assert command[command.index("--belt") + 1] == str(world["tmp"] / "GEMINI.md")


def test_backfilled_undo_older_than_the_newest_rule_retracts_nothing(world):
    assert _watch(world, "--t3-db", str(world["db"]))["promoted"] == 1
    row = {"when": (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0).isoformat(),
           "quote": "undo", "source": "t3:old", "key": "t3:yesterday-undo"}
    with (world["folder"] / "turns.jsonl").open("a", encoding="utf-8") as out:
        out.write(json.dumps(row) + "\n")

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["stale_undo"] == 1 and status["retracted"] == 0
    assert [r.quote for r in owner_memory.rules(world["folder"])] == [RULE]


def test_undo_is_not_replayed_after_a_crash_right_after_it(world, monkeypatch):
    now = datetime.now().astimezone()
    _owner_message(world, "m-emoji", "mcp:emoji", "Stop using emojis in replies.", now - timedelta(minutes=5))
    _owner_message(world, "m-undo", "mcp:undo", "undo", now - timedelta(seconds=20))
    om = watch_cmd._owner_memory_settings(
        Namespace(store=str(world["store"]), t3_db=str(world["db"]), belt=None, owner_memory=True, sessions=False,
                  diary_interval=60.0), world["store"], world["tmp"] / "home", world["env"])
    real = owner_memory.observe

    def crash_after_undo(folder, text, **kwargs):
        outcomes = real(folder, text, **kwargs)
        if text == "undo":
            raise OSError("killed")
        return outcomes

    monkeypatch.setattr(owner_memory, "observe", crash_after_undo)
    first = watch_cmd._owner_memory_pass(om, 0.0)
    second = watch_cmd._owner_memory_pass(om, 1.0)

    assert first["errors"] == {"observe": "killed"} and second["observed"] == 0
    assert [r.quote for r in owner_memory.rules(world["folder"])] == ["Stop using emojis in replies."]
    assert len(owner_memory.retracted(world["folder"])) == 1


def test_non_string_created_at_falls_back_to_the_row_time(world):
    db = sqlite3.connect(world["db"])
    when = _stamp(datetime.now().astimezone())
    payload = {"createdBy": "user", "text": "Stop using emojis in replies.", "createdAt": {"bad": 1}}
    db.execute("INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, NULL, NULL, 'user', 0, ?, ?, ?, NULL)",
               ("m-dict", "mcp:thread-day-1", when, when, json.dumps(payload)))
    db.commit()
    db.close()

    status = _watch(world, "--t3-db", str(world["db"]))

    assert status["errors"] == {} and status["t3"]["ingested"] == 2 and status["promoted"] == 2


def test_service_environment_forwards_coldmemory_t3_db(world):
    out = io.StringIO()
    args = Namespace(store=str(world["store"]), id=None, sessions=False, sessions_out=None, interval=5.0, once=False,
                     max_cycles=None, quiet=False, json=True, install_service=True, uninstall_service=False,
                     service_status=False, dry_run=True, owner_memory=False, t3_db=None, diary_interval=60.0,
                     belt=None)
    watch_service.install_service(args, home=world["tmp"], env={"COLDMEMORY_T3_DB": str(world["db"])},
                                  platform="linux", python="/usr/bin/python3", argv0="pytest", stdout=out)
    rendered = json.loads(out.getvalue())
    assert rendered["environment"]["COLDMEMORY_T3_DB"] == str(world["db"])
    assert "--t3-db" not in rendered["command"]
