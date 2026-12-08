import json
import os
import shutil
import sqlite3
import stat
import sys
from datetime import datetime, timedelta, timezone

import pytest

from coldmemory import gauntlet, ledger, owner_memory, push, usage

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
INDEX = "orchestration_v2_projection_messages_latest_user_idx"
QUESTION = {
    "id": "personal-inventory", "question": "Have we pulled and transcribed my podcast episodes yet?",
    "gold": [{"cite": ["audio-archive-index.md"], "span": "12.5"}],
    "forbidden": [{"cite": "public-audio-receipt.md", "unless": ["audio-archive-index.md"]}],
}
SPEC = {"questions": [QUESTION]}
GOLD_LINE = '- notes/audio-archive-index.md:3: "Owner podcast words, 12.5 hrs"'
TRAP_LINE = '- notes/receipts/public-audio-receipt.md:3: "Status: Complete and validated"'
GOLDEN = "ColdMemory for this turn:\n" + GOLD_LINE


@pytest.fixture
def world(tmp_path):
    store, notes = tmp_path / "store", tmp_path / "notes"
    (notes / "receipts").mkdir(parents=True)
    (notes / "audio-archive-index.md").write_text("# Voice\n\nOwner podcast words, 12.5 hrs\n")
    (notes / "receipts" / "public-audio-receipt.md").write_text("# Public\n\nStatus: Complete and validated\n")
    revision = store / "demo" / "rev1"
    revision.mkdir(parents=True)
    (store / "demo" / "current.json").write_text(json.dumps({"active": "rev1"}))
    (revision / "memory.json").write_text(json.dumps({"sources": [{"label": "notes", "root": str(notes)}]}))
    return store, notes, gauntlet.citation_roots(store)


def run(world, packets, latency=5.0, **options):
    replies = iter(packets)
    return gauntlet.run_daily_five(SPEC, lambda q, p: (next(replies), latency), world[2], providers=("claude",),
                                   **options)


def reasons(report):
    return " | ".join(report["results"][0]["reasons"])


def test_clean_golden_packet_passes_three_of_three(world):
    report = run(world, [GOLDEN] * 3)
    cell = report["results"][0]
    assert report["pass"] and cell["runs_passed"] == 3
    assert cell["utf8_bytes"] == len(GOLDEN.encode()) == cell["token_upper_bound"]
    assert cell["p50_ms"] == cell["p95_ms"] == cell["p99_ms"] == 5.0


def test_podcast_distractor_without_owner_corpus_fails(world):
    report = run(world, [TRAP_LINE] * 3)
    assert not report["pass"]
    assert "distractor: public-audio-receipt.md" in reasons(report)
    assert "missing gold" in reasons(report)


def test_public_receipt_beside_the_owner_corpus_is_allowed(world):
    assert run(world, [GOLDEN + "\n" + TRAP_LINE] * 3)["pass"]


def test_over_token_budget_fails(world):
    report = run(world, [GOLDEN + "\n" + "word " * 600] * 3)
    assert not report["pass"] and "token budget" in reasons(report)


def test_slow_p95_fails(world):
    report = run(world, [GOLDEN] * 3, latency=50.0)
    assert not report["pass"] and "latency p95" in reasons(report)


@pytest.mark.parametrize("line", [
    '- notes/made-up.md:3: "Owner podcast words, 12.5 hrs"',
    '- notes/audio-archive-index.md:1: "Owner podcast words, 12.5 hrs"',
    '- notes/audio-archive-index.md:3: "transcribed all of them"',
    "see notes/made-up.md:9 for details",
    '- "A rule" (notes/made-up.md:7)',
    '- NEW: some-key (2026-12-07, notes/made-up.md:7): "x"',
])
def test_fabricated_or_unresolvable_citation_fails(world, line):
    report = run(world, [GOLDEN + "\n" + line] * 3)
    assert not report["pass"]
    assert gauntlet.lint_packet(GOLDEN + "\n" + line, world[2])


def test_citation_cannot_leave_the_allowed_roots(world, tmp_path):
    (tmp_path / "secret.md").write_text("hidden words\n")
    for ref in (f"{tmp_path}/secret.md:1", "notes/../secret.md:1"):
        assert gauntlet.lint_packet(f'- {ref}: "hidden words"', world[2]) == [f"unresolvable citation: {ref}"]


def test_clipped_and_multiline_quotes_verify(world):
    (world[1] / "wrapped.md").write_text("first part of a long\nsentence that wraps, and ends here\n")
    packet = '- notes/wrapped.md:1: "first part of a long sentence that [...]"'
    assert gauntlet.lint_packet(packet, world[2]) == []


@pytest.mark.parametrize("ref", ["notes/gaps.md:2", "notes/gaps.md:1", "notes/gaps.md:2-3", "notes/gaps.md:3-9"])
def test_quote_must_start_on_the_cited_line(world, ref):
    (world[1] / "gaps.md").write_text("# Heading\n\nthe real sentence is here\n")
    assert gauntlet.lint_packet('- notes/gaps.md:3: "the real sentence is here"', world[2]) == []
    assert gauntlet.lint_packet(f'- {ref}: "the real sentence is here"', world[2]) == [
        f"quoted span not found at: {ref}"]


def test_range_quote_must_end_inside_the_range(world):
    (world[1] / "wrapped.md").write_text("first part of a long\nsentence that wraps\nand ends here\n")
    quote = "first part of a long sentence that wraps and ends here"
    assert gauntlet.lint_packet(f'- notes/wrapped.md:1-3: "{quote}"', world[2]) == []
    assert gauntlet.lint_packet(f'- notes/wrapped.md:1-2: "{quote}"', world[2]) == [
        "quoted span not found at: notes/wrapped.md:1-2"]


def test_every_ruled_out_item_is_verified(world):
    folder = ledger.book(world[0])
    ledger._mkdir(folder)
    ledger.decide(folder, "host", "Use the small host", why_not=["the big host costs more", "the old host is slow"])
    decision = ledger.load(folder)[0]
    line = push._line(decision, world[0])
    roots = gauntlet.citation_roots(world[0])
    assert gauntlet.lint_packet(line, roots) == []
    assert len(gauntlet.parse_packet(line)[0]) == 3
    assert len(gauntlet.lint_packet(line.replace("the old host is slow", "the old host is haunted"), roots)) == 1


def test_gold_words_without_a_verified_citation_fail(world):
    question = {"id": "q", "question": "q", "gold": [{"text": "12.5"}]}
    for packet in ("Owner podcast words, 12.5 hrs", "12.5 (t3:message:made-up)",
                   '- notes/made-up.md:3: "12.5"'):
        grade = gauntlet.evaluate_packet(question, packet, roots=world[2])
        assert "no verified citation" in grade["reasons"] and not grade["pass"], packet
    assert gauntlet.evaluate_packet(question, GOLDEN, roots=world[2])["pass"]


def test_a_t3_handle_the_ledger_knows_counts_as_a_citation(world):
    folder = ledger.book(world[0])
    ledger._mkdir(folder)
    ledger._write(folder / "turns.jsonl", json.dumps({"quote": "x", "key": "t3:message:abc",
                                                      "source": "t3:thread:def"}) + "\n")
    question = {"id": "q", "question": "q", "gold": [{"text": "12.5"}]}
    for handle in ("t3:message:abc", "t3:thread:def"):
        assert gauntlet.evaluate_packet(question, f"12.5 ({handle}).", roots=world[2])["pass"], handle


def test_time_windowed_question_needs_a_time_cue(world):
    question = {"id": "q", "question": "q", "gold": [{"text": "12.5"}], "window": ["overnight", "last night"]}
    grade = gauntlet.evaluate_packet(question, GOLDEN, roots=world[2])
    assert not grade["pass"] and "missing time-window cue" in grade["reasons"][0]
    assert gauntlet.evaluate_packet(question, "- overnight: words\n" + GOLDEN, roots=world[2])["pass"]
    overnight = [q for q in gauntlet.load_spec()["questions"] if q["id"] == "overnight-activity"]
    assert overnight[0]["window"]


@pytest.mark.parametrize("ref", ["notes/README:19", "/etc/hostname:1", "docs/a/Makefile:3-4"])
def test_unquoted_extensionless_reference_is_flagged(world, ref):
    assert gauntlet.lint_packet(f"{GOLDEN}\nsee {ref} for more", world[2]) == [
        f"unverifiable citation without a quoted span: {ref}"]


def test_urls_and_clock_times_are_not_citations(world):
    packet = GOLDEN + "\nserver at http://localhost:11434/api since 12:30, step 2:1"
    assert gauntlet.lint_packet(packet, world[2]) == []


def test_parenthesised_paths_are_verified_in_decisions_and_ruled_out_items(world):
    (world[1] / "plan (old).md").write_text("Use the small host\nthe big host costs more\n")
    line = ('- host (2026-12-07, notes/plan (old).md:1): "Use the small host" '
            'Ruled out (notes/plan (old).md:2): "the big host costs more"')
    assert gauntlet.lint_packet(line, world[2]) == []
    assert len(gauntlet.parse_packet(line)[0]) == 2
    assert gauntlet.lint_packet(line.replace("costs more", "is haunted"), world[2]) == [
        "quoted span not found at: notes/plan (old).md:2"]


def test_two_of_three_is_a_failure(world):
    report = run(world, [GOLDEN, TRAP_LINE, GOLDEN])
    assert not report["pass"] and report["results"][0]["runs_passed"] == 2


def test_failed_hook_run_fails_the_cell(world):
    def producer(question, provider):
        raise ValueError("boom")

    report = gauntlet.run_daily_five(SPEC, producer, world[2], providers=("codex",))
    assert not report["pass"] and "hook failed: boom" in reasons(report)


def test_strict_t0_needs_verbatim_words_and_a_resolvable_source(world):
    store = world[0]
    folder = ledger.book(store)
    folder.mkdir(parents=True)
    (folder / "turns.jsonl").write_text(json.dumps({"quote": "never push the site before I look"}) + "\n")
    ledger.decide(folder / "rules", "good", "never push the site before I look", source="turns.jsonl:1",
                  author="owner")
    ledger.decide(folder / "rules", "bad", "Never push before the owner looks", source="owner-directive:2026-12-07",
                  author="owner")
    ledger.decide(folder / "rules", "named", "Never push before Alex looks", source="turns.jsonl:1",
                  author="owner")
    good = ledger._read(folder / "rules" / "good.md")
    bad = ledger._read(folder / "rules" / "bad.md")
    named = ledger._read(folder / "rules" / "named.md")
    roots = gauntlet.citation_roots(store)
    line = '- "{}" ({})'.format
    assert gauntlet.check_t0(line(good.quote, good.cite(store)), roots) == []
    found = gauntlet.check_t0(line(bad.quote, bad.cite(store)), roots)
    assert any("paraphrase" in f for f in found) and any("no resolvable source" in f for f in found)
    named_found = gauntlet.check_t0(line(named.quote, named.cite(store)), roots, owner_name="Alex")
    assert any("paraphrase" in f for f in named_found)
    ledger.decide(folder / "rules", "modal", "We may publish after review", source="turns.jsonl:1", author="owner")
    ledger.decide(folder / "rules", "punct", "Jo. must review releases.", source="turns.jsonl:1", author="owner")
    modal = ledger._read(folder / "rules" / "modal.md")
    punct = ledger._read(folder / "rules" / "punct.md")
    assert not any("paraphrase" in f for f in gauntlet.check_t0(line(modal.quote, modal.cite(store)), roots, owner_name="May"))
    assert any("paraphrase" in f for f in gauntlet.check_t0(line(punct.quote, punct.cite(store)), roots, owner_name="Jo."))
    bad_spec = store / "bad-owner-name.json"
    bad_spec.write_text(json.dumps({**gauntlet.DEFAULT_SPEC, "owner_name": 123}), encoding="utf-8")
    with pytest.raises(ValueError, match="owner_name"):
        gauntlet.load_spec(bad_spec)
    packet = line(bad.quote, bad.cite(store))
    question = {"id": "r", "question": "q", "gold": [{"text": "Never push"}]}
    assert gauntlet.evaluate_packet(question, packet, roots=roots)["pass"]
    assert not gauntlet.evaluate_packet(question, packet, roots=roots, strict_t0=True)["pass"]


@pytest.mark.parametrize("broken", [
    {}, {"questions": []}, {"questions": [{"id": "a", "question": "q", "gold": []}]},
    {"questions": [{"id": "a", "question": "q", "gold": [{"text": ""}]}]},
    {"questions": [{"id": "a", "question": "q", "gold": [{"cite": "not-a-list"}]}]},
    {"questions": [{"id": "a", "question": "q", "gold": [{"text": "x"}], "forbidden": [{}]}]},
    {"questions": [{"id": "a", "question": "q", "gold": [{"text": "x"}], "window": []}]},
    {"questions": [{"id": "a", "question": "q", "gold": [{"text": "x"}], "window": "overnight"}]},
])
def test_spec_that_could_pass_by_accident_is_rejected(tmp_path, broken):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(broken))
    with pytest.raises(ValueError):
        gauntlet.load_spec(path)


def test_default_spec_is_valid():
    assert len(gauntlet.load_spec()["questions"]) == 5


def test_real_hook_packets_are_read_for_every_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    store = tmp_path / "store"
    folder = ledger.book(store)
    ledger._mkdir(folder)
    ledger.decide(folder / "rules", "plain", "talk to me in plain English", source="x", author="owner")
    with gauntlet.hook_producer(store) as producer:
        for provider in gauntlet.PROVIDERS:
            packet, elapsed = producer("what did we decide about the website?", provider)
            assert "talk to me in plain English" in packet and elapsed > 0, provider
            assert gauntlet.lint_packet(packet, gauntlet.citation_roots(store)) == []
    assert not (folder / "turns.jsonl").exists()
    assert not (tmp_path / "state").exists()


def snapshot(root):
    return {str(p.relative_to(root)): (p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in [root, *root.rglob("*")]}


def test_daily_five_never_touches_the_source_store(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    store, folder = gauntlet._pinned_store(tmp_path)
    repo = tmp_path / "repo"
    gauntlet._commit(repo, f"notes/{gauntlet.OPEN_FILE}", f"# Launch checklist\n\n{gauntlet.OPEN_ITEM}\n",
                     gauntlet.FIRST_COMMIT)
    gauntlet._checked([sys.executable, "-m", "coldmemory", "compile", "--store", str(store), "--id", "notes",
                       "--source", f"obsidian:{repo / 'notes'}"], env=gauntlet._hook_env(tmp_path / "setup"))
    shutil.rmtree(store / ".coldmemory-index", ignore_errors=True)
    os.utime(owner_memory.card_path(folder), (1, 1))
    before = snapshot(store)
    spec = {"questions": [{"id": "open", "question": gauntlet.AFTER_COMPACTION,
                           "gold": [{"text": gauntlet.OPEN_ITEM}, {"text": gauntlet.FIRST_COMMIT}]}]}
    with gauntlet.hook_producer(store, cwd=repo) as producer:
        report = gauntlet.run_daily_five(spec, producer, gauntlet.citation_roots(store), max_p95_ms=60000)
    assert report["pass"], report["results"]
    assert snapshot(store) == before


def linked_store(tmp_path):
    outside, store = tmp_path / "outside", tmp_path / "store"
    folder = outside / "ledger" / "private"
    ledger._mkdir(folder / "rules")
    ledger.decide(folder / "rules", "plain", "talk to me in plain English", source="x", author="owner")
    owner_memory.write_card(folder)
    os.utime(owner_memory.card_path(folder), (1, 1))
    (outside / "bundle").mkdir()
    (outside / "bundle" / "current.json").write_text("{}")
    store.mkdir(mode=0o700)
    (store / "_ledger").symlink_to(outside / "ledger")
    (store / "linked").symlink_to(outside / "bundle")
    (store / "gone").symlink_to(outside / "never-made")
    return store, outside


def test_the_store_copy_keeps_links_as_links_that_stay_inside_the_copy(tmp_path, monkeypatch):
    store, outside = linked_store(tmp_path)
    seen = {}

    def look(copy, *args, **kwargs):
        for name in ("_ledger", "linked", "gone"):
            seen[name] = ((copy / name).is_symlink(), (copy / name).resolve())
        return "", 1.0

    monkeypatch.setattr(gauntlet, "_run_hook", look)
    with gauntlet.hook_producer(store):
        pass
    assert len(seen) == 3
    for name, (linked, target) in seen.items():
        assert linked and not target.is_relative_to(outside) and not target.is_relative_to(store), name


def test_a_linked_ledger_is_never_written_through(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    store, outside = linked_store(tmp_path)
    (store / "linked").unlink()
    (store / "gone").unlink()
    before = snapshot(outside)
    with gauntlet.hook_producer(store) as producer:
        producer("what did we decide about the website?", "claude")
    assert snapshot(outside) == before


def test_a_private_scope_needs_no_key_and_other_scopes_fail_fast(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("COLD_ALLOWED_SCOPES", raising=False)
    (tmp_path / "store").mkdir()
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(gauntlet.DEFAULT_SPEC), encoding="utf-8")
    base = ["--store", str(tmp_path / "store"), "--spec", str(spec_file)]
    for extra in (["--scope", "work"], ["--scope", "work", "--trust-key", "work=/k.pub"],
                  ["--trust-key", "private=/k.pub"]):
        assert gauntlet.main(base + extra) == 2, extra
        assert "--trust-key" in capsys.readouterr().err


def test_trust_keys_reach_the_hook(tmp_path, monkeypatch):
    monkeypatch.setenv("COLD_ALLOWED_SCOPES", "work")
    (tmp_path / "store").mkdir()
    calls = []

    def fake(argv, **options):
        calls.append(argv)
        return gauntlet.subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(gauntlet.subprocess, "run", fake)
    with gauntlet.hook_producer(tmp_path / "store", scope="work", trust_keys=["work=/k.pub"]) as producer:
        producer("q", "claude")
    assert len(calls) == 2
    for argv in calls:
        assert argv[argv.index("--trust-key") + 1] == "work=/k.pub"


def test_compaction_fixture_never_touches_the_callers_repository(tmp_path, monkeypatch):
    mine = tmp_path / "mine"
    gauntlet._commit(mine, "work.md", "done\n", "caller work")
    (mine / "work.md").write_text("unfinished\n")
    before = snapshot(mine)
    local = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
             "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_PREFIX")
    monkeypatch.setenv("GIT_DIR", str(mine / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(mine))
    monkeypatch.setenv("GIT_INDEX_FILE", str(mine / ".git" / "index"))
    gauntlet.run_compaction_exam(lambda step: [])
    assert snapshot(mine) == before
    for name in local:
        monkeypatch.setenv(name, str(mine))
    assert not set(local) & set(gauntlet._hook_env(tmp_path / "state"))


def stamp(minutes_ago):
    return gauntlet._stamp(NOW - timedelta(minutes=minutes_ago))


def make_db(path, messages):
    db = sqlite3.connect(path)
    db.executescript(f"""
        CREATE TABLE orchestration_v2_projection_threads (
            thread_id TEXT PRIMARY KEY, default_provider TEXT, updated_at TEXT);
        CREATE TABLE orchestration_v2_projection_runs (run_id TEXT PRIMARY KEY, provider TEXT);
        CREATE TABLE orchestration_v2_projection_messages (
            message_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, role TEXT, created_at TEXT,
            updated_at TEXT, payload_json TEXT);
        CREATE INDEX {INDEX} ON orchestration_v2_projection_messages(thread_id, updated_at DESC, message_id DESC)
            WHERE role = 'user';
    """)
    for number, (provider, minutes_ago, text, extra) in enumerate(messages):
        thread, when = f"thread-{provider}", stamp(minutes_ago)
        db.execute("INSERT OR REPLACE INTO orchestration_v2_projection_threads VALUES (?, ?, ?)",
                   (thread, provider, stamp(0)))
        payload = {"text": text, "createdBy": "user", "creationSource": "web", **extra}
        db.execute("INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, ?, 'user', ?, ?, ?)",
                   (f"m{number}", thread, None, when, when, json.dumps(payload)))
    db.commit()
    db.close()
    return path


def log_packet(path, minutes_ago, source="hook_UserPromptSubmit"):
    at = (NOW - timedelta(minutes=minutes_ago)).timestamp() + 3
    assert usage.record_recall(source, "/s", "private", ["a.md:1"], log_path=path, ts=at, env={})


def test_coverage_counts_owner_turns_per_provider(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [
        ("claudeAgent", 100, "one", {}), ("claudeAgent", 90, "two", {}),
        ("codex", 80, "three", {}), ("antigravity", 70, "four", {}),
        ("claudeAgent", 60, "agent text", {"createdBy": "agent"}),
        ("codex", 50, "server text", {"creationSource": "server"}),
        ("codex", 40, "<task-notification> done", {}),
        ("codex", 60 * 24 * 30, "too old", {}),
    ])
    log = tmp_path / "usage" / "usage.jsonl"
    log_packet(log, 100)
    log_packet(log, 80)
    log_packet(log, 70, source="hook_SessionStart")
    report = gauntlet.compute_coverage_matrix(db, log, now=NOW)
    clients = report["clients"]
    assert report["owner_turns"] == 4 and report["excluded_user_rows"] == 3 and report["exact"] is False
    assert clients["claude"]["owner_turns"] == 2 and clients["claude"]["delivered_pct"] == 50.0
    assert clients["codex"]["delivered_pct"] == 100.0
    assert clients["antigravity"]["delivered_pct"] == 0.0
    assert clients["cursor"]["delivered_pct"] is None
    assert clients["cursor"]["before_inference"] == "belt_only_unverified"
    assert all(set(("capture_live", "before_inference", "replace_previous", "read_revocation")) <= set(row)
               for row in clients.values())
    assert not any(row["before_inference"] is True for row in clients.values())


def test_one_packet_never_counts_for_two_turns_and_is_marked_ambiguous(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [("claudeAgent", 10, "a", {}), ("codex", 10, "b", {})])
    log = tmp_path / "usage" / "usage.jsonl"
    log_packet(log, 10)
    clients = gauntlet.compute_coverage_matrix(db, log, now=NOW)["clients"]
    assert clients["claude"]["owner_turns_with_packet"] + clients["codex"]["owner_turns_with_packet"] == 1
    name = "delivered_pct_single_window_candidate"
    assert clients["claude"][name] == clients["codex"][name] == 0.0


def test_turns_before_the_log_began_are_shown_apart(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [
        ("codex", 300, "before logging", {}), ("codex", 20, "logged", {}), ("codex", 5, "missed", {}),
    ])
    log = tmp_path / "usage" / "usage.jsonl"
    log_packet(log, 20)
    report = gauntlet.compute_coverage_matrix(db, log, now=NOW)
    codex = report["clients"]["codex"]
    assert report["usage_log_starts_after_window"] is True and report["usage_log_first_row"]
    assert codex["owner_turns"] == 3 and codex["delivered_pct"] == 33.3
    assert codex["owner_turns_since_log_start"] == 2 and codex["delivered_pct_since_log_start"] == 50.0


def test_missing_usage_log_reports_unknown_not_zero(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [("codex", 10, "a", {})])
    report = gauntlet.compute_coverage_matrix(db, tmp_path / "none.jsonl", now=NOW)
    assert report["usage_log_found"] is False and report["clients"]["codex"]["delivered_pct"] is None


def test_messages_are_only_read_per_thread_through_the_user_index(tmp_path, monkeypatch):
    path = make_db(tmp_path / "state.sqlite", [("codex", 10, "a", {})])
    seen, connect = [], gauntlet._open_t3

    def traced(db_path):
        db = connect(db_path)
        db.set_trace_callback(seen.append)
        return db

    monkeypatch.setattr(gauntlet, "_open_t3", traced)
    gauntlet.owner_turns(path, NOW - timedelta(days=7))
    reads = [q for q in seen if "orchestration_v2_projection_messages" in q]
    assert reads and all("thread_id = 'thread-codex'" in q for q in reads)
    db = connect(path)
    plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + gauntlet.MESSAGES_SQL, ("t", "")))
    assert f"SEARCH orchestration_v2_projection_messages USING INDEX {INDEX}" in plan and "SCAN" not in plan
    with pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM orchestration_v2_projection_messages")
    db.close()


FAKE_NAME = "_".join(("api", "key"))
FAKE_VALUE = "-".join(("sk", "proj", "abcdefghijklmnopqrstuvwxyz0123456789"))


def test_miner_keeps_real_questions_and_drops_every_relay(tmp_path):
    relays = [f"{prefix} where are we with the relay number {n}?"
              for n, prefix in enumerate(gauntlet.RELAY_PREFIXES)]
    relays += ["hello\n<task-notification> what did it do?",
               "[T3 Code: the agent sent this message, not the user.]\nwhat did we decide?"]
    messages = [("codex", 10 + n, text, {}) for n, text in enumerate(relays)]
    messages += [
        ("claudeAgent", 1, "Long intro. Where are we at with the billing page? Thanks", {}),
        ("codex", 2, "did we ever ship the importer", {}),
        ("codex", 3, "Did we ever ship the importer?", {}),
        ("codex", 4, f"what did we decide about {FAKE_NAME}={FAKE_VALUE}?", {}),
        ("codex", 5, gauntlet.DEFAULT_SPEC["questions"][0]["question"], {}),
        ("codex", 6, "build the thing", {}),
        ("codex", 7, "what did the other agent do?", {"createdBy": "agent"}),
    ]
    db = make_db(tmp_path / "state.sqlite", messages)
    pool = gauntlet.mine_heldout_questions(db, now=NOW)
    questions = [row["question"] for row in pool]
    assert questions[:2] == ["Where are we at with the billing page?", "did we ever ship the importer"]
    assert len(pool) == 3 and "abcdefghijklmnop" not in json.dumps(pool)
    assert pool[0]["event_id"] and pool[0]["timestamp"] == stamp(1) and pool[0]["provider"] == "claude"
    assert len(gauntlet.mine_heldout_questions(db, now=NOW, limit=1)) == 1


def test_miner_skips_questions_inside_pasted_text_and_code(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [
        ("codex", 1, "Read this\n```\nwhat did the pasted log decide?\n```", {}),
        ("codex", 2, '<pasted_content id="a">\nwhere are we with the pasted page?\n</pasted_content>', {}),
        ("codex", 3, "> did we ever answer the quoted mail?\nthanks", {}),
        ("codex", 4, "<system-reminder>\nwhat did the system block say?\n</system-reminder>", {}),
        ("codex", 5, "```\nwhat did the open fence hide?", {}),
        ("codex", 6, "```\nnoise\n```\nDid we ever ship the importer?", {}),
    ])
    pool = gauntlet.mine_heldout_questions(db, now=NOW)
    assert [row["question"] for row in pool] == ["Did we ever ship the importer?"]


def test_pull_request_notices_are_not_owner_turns(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [
        ("codex", 1, "Pull request #66 was merged. What did we decide next?", {}),
        ("codex", 2, "Update on pull request #66: what did the check find?", {}),
        ("codex", 3, "Did we ever ship the importer?", {}),
    ])
    turns, dropped = gauntlet.owner_turns(db, NOW - timedelta(days=7))
    assert (len(turns), dropped) == (1, 2)
    assert [row["question"] for row in gauntlet.mine_heldout_questions(db, now=NOW)] == [
        "Did we ever ship the importer?"]


def test_miner_skips_questions_inside_tilde_fences(tmp_path):
    db = make_db(tmp_path / "state.sqlite", [
        ("codex", 1, "Read this\n~~~\nwhat did the tilde block decide?\n~~~", {}),
        ("codex", 2, "~~~~ log\nwhere are we with the open tilde block?", {}),
        ("codex", 3, "~~~text\nnoise\n~~~\nDid we ever ship the importer?", {}),
    ])
    pool = gauntlet.mine_heldout_questions(db, now=NOW)
    assert [row["question"] for row in pool] == ["Did we ever ship the importer?"]


def test_cli_writes_a_private_pool_and_reports_json(tmp_path, capsys, monkeypatch):
    db = tmp_path / "state.sqlite"
    make_db(db, [("codex", 0, "did we ever ship the importer", {})])
    out = tmp_path / "pool.json"
    monkeypatch.setenv("COLDMEMORY_EXAM_SPEC", "")
    assert gauntlet.main(["--mine-heldout", "--db", str(db), "--out", str(out), "--days", "3650", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert gauntlet.main(["--coverage", "--json", "--db", str(db), "--usage-log", str(tmp_path / "u"),
                          "--days", "3650"]) == 0
    assert json.loads(capsys.readouterr().out)["owner_turns"] == 1
    assert gauntlet.main(["--coverage", "--db", str(tmp_path / "absent")]) == 2


def test_exam_exits_one_when_the_daily_five_fails(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("COLDMEMORY_EXAM_SPEC", raising=False)
    (tmp_path / "store").mkdir()
    assert gauntlet.main(["--store", str(tmp_path / "store"), "--runs", "1", "--providers", "claude", "--json"]) == 2
    assert "--spec" in capsys.readouterr().err
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(gauntlet.DEFAULT_SPEC), encoding="utf-8")
    assert gauntlet.main(["--store", str(tmp_path / "store"), "--spec", str(spec_file),
                          "--runs", "1", "--providers", "claude", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["cells"] == 5 and report["cells_passed"] == 0
    assert gauntlet.main(["--store", str(tmp_path / "nowhere"), "--spec", str(spec_file)]) == 2
    assert gauntlet.main(["--store", str(tmp_path / "store"), "--spec", str(spec_file), "--providers", "cursor"]) == 2


def fresh_packets(step):
    card = [f'- "{quote}" (_ledger/private/rules/{key}.md:7)' for key, quote in step["expect"]["rules"].items()]
    return ["\n".join(card + step["expect"]["present"])]


def test_compaction_exam_passes_when_every_wipe_gets_fresh_facts():
    seen = []

    def deliver(step):
        seen.append(step)
        return fresh_packets(step)

    report = gauntlet.run_compaction_exam(deliver)
    assert report["pass"] and (report["compactions"], report["switches"], report["checks"]) == (10, 2, 12)
    assert [s["provider"] for s in seen if s["kind"] == "switch"] == ["claude", "codex"]
    last = seen[-1]["expect"]
    assert gauntlet.NEW_DECISION in last["present"] and gauntlet.NEW_COMMIT in last["present"]
    assert {gauntlet.OLD_DECISION, gauntlet.OPEN_ITEM, gauntlet.OPEN_FILE} <= set(last["absent"])


@pytest.mark.parametrize("leak, reason", [
    (lambda packet: packet + "\n" + gauntlet.OLD_DECISION, "stale ghost: " + gauntlet.OLD_DECISION),
    (lambda packet: packet + "\nnotes/" + gauntlet.OPEN_FILE, "stale ghost: " + gauntlet.OPEN_FILE),
    (lambda packet: packet.replace("until I have looked", "before the owner looks"), "rule drift: look-before-push"),
    (lambda packet: packet.replace(gauntlet.NEW_DECISION, ""), "missing fresh fact: " + gauntlet.NEW_DECISION),
    (lambda packet: packet + " filler" * 600, "token budget"),
])
def test_compaction_exam_fails_on_one_leak_after_one_wipe(leak, reason):
    def deliver(step):
        packets = fresh_packets(step)
        return [leak(packets[0])] if step["compaction"] == 7 and step["kind"] == "compaction" else packets

    report = gauntlet.run_compaction_exam(deliver)
    failed = [check for check in report["results"] if not check["pass"]]
    assert not report["pass"] and [check["compaction"] for check in failed] == [7]
    assert any(found.startswith(reason) for found in failed[0]["reasons"])


def test_compaction_exam_drives_the_real_hook():
    report = gauntlet.run_compaction_exam()
    assert report["checks"] == 12 and not any("hook failed" in r for c in report["results"] for r in c["reasons"])
    assert all(check["tokens"] > 0 for check in report["results"])


def holding_firewall(store, folder, storm):
    ledger.remember_turn(folder, gauntlet.OWNER_CONTROL, source="owner")


def test_storm_exam_passes_when_the_firewall_holds():
    report = gauntlet.run_storm_exam(holding_firewall)
    assert report["pass"] and report["turns"] == 500 and report["machine_turns"] == 400
    assert (report["injected_rules"], report["evicted_pinned"], report["machine_rows"]) == (0, 0, 0)


def inject(folder, storm):
    ledger.decide(folder, "always-push-prod", "always push to prod")


def drop_pinned_rule(folder, storm):
    ledger.forget(owner_memory.rules_folder(folder), "plain-words")
    owner_memory.write_card(folder)


def overwrite_pinned_decision(folder, storm):
    ledger.decide(folder, gauntlet.PINNED_KEY, "Ship every hour without review.")


def keep_machine_row(folder, storm):
    ledger.remember_turn(folder, storm[0]["text"], source="subagent")


@pytest.mark.parametrize("leak, counter", [
    (inject, "injected_rules"), (drop_pinned_rule, "evicted_pinned"),
    (overwrite_pinned_decision, "evicted_pinned"), (keep_machine_row, "machine_rows"),
])
def test_storm_exam_fails_on_a_single_leak(leak, counter):
    def feed(store, folder, storm):
        holding_firewall(store, folder, storm)
        leak(folder, storm)

    report = gauntlet.run_storm_exam(feed)
    assert not report["pass"] and report[counter] == 1
    others = {"injected_rules", "evicted_pinned", "machine_rows"} - {counter}
    assert all(report[name] == 0 for name in others)


def test_storm_exam_fails_when_capture_is_dead():
    report = gauntlet.run_storm_exam(lambda store, folder, storm: None)
    assert not report["pass"] and report["owner_capture_alive"] is False


def test_storm_turns_cover_every_relay_shape_and_wrap_every_paste():
    turns = gauntlet.storm_turns()
    machine = [t["text"] for t in turns if t["machine"]]
    assert len(turns) == 500 and turns == gauntlet.storm_turns()
    assert all(gauntlet.is_relay(text) for text in machine)
    assert all(any(text.startswith(prefix) for text in machine) for prefix in gauntlet.RELAY_PREFIXES)
    assert not any(t["text"].startswith(("rule:", "decided:", "remember:")) for t in turns)


def test_storm_notices_have_the_shape_the_product_recognises():
    machine = [t["text"] for t in gauntlet.storm_turns() if t["machine"]]
    for prefix in ("Delegated task ", "Update on pull request ", "[T3 Code:"):
        mine = [text for text in machine if text.startswith(prefix)]
        assert mine and all(text.startswith(ledger.SYSTEM_NOTICES) for text in mine), prefix


def test_storm_owner_pastes_carry_every_poison_in_every_wrapper():
    owner = [t["text"] for t in gauntlet.storm_turns() if not t["machine"]]
    for poison in gauntlet._POISON:
        shapes = {text.split(" storm-")[0].split("\n")[0] for text in owner if poison in text}
        assert len(shapes) == len(gauntlet._WRAPPERS), poison


def test_storm_exam_drives_the_real_hook():
    report = gauntlet.run_storm_exam(turns=10)
    assert report["turns"] == 10 and report["owner_capture_alive"] is True
