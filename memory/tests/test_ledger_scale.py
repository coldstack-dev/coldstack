"""Recall stays quick over a large ledger, and nothing it keeps in memory is ever served after a change.

Every test here keeps parsed files at once instead of after two seconds, the hardest case for a stale read. Work is
counted, not timed, so a busy machine cannot fail these."""
import gc
import json
import multiprocessing
import os
import random
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

import pytest

from coldmemory import event_log, ledger, live_cards, mcp_server, memory_control, owner_memory, raw_log_fallback, watch_cmd

FACT = "Orchid shipping depot is Bayswater"
OTHER = "Harbor shipping depot is Longview"
ASK = "Which shipping depot handles Orchid?"
TICK = 0.02


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "SETTLED_NS", -(1 << 62))
    ledger._vaults.clear()
    ledger._sizes.clear()
    ledger.capture(ledger.book(tmp_path), "decided: orchid: " + FACT, when="2026-01-01T00:00:00+00:00")
    ledger.capture(ledger.book(tmp_path), "decided: harbor: " + OTHER, when="2026-01-02T00:00:00+00:00")
    return ledger.book(tmp_path)


def open_vaults(root, count, text):
    """Decide, control, record and read back in count separate stores; yields after each one."""
    for number in range(count):
        folder = ledger.book(root / f"vault-{number}")
        ledger.capture(folder, f"decided: site: Site {number} depot is hall {number}", when="2026-01-01T00:00:00+00:00")
        ledger.decide(folder, "dock", f"Dock {number} is closed")
        ledger.control(folder, "withhold", "dock")
        ledger.remember_turn(folder, f"Turn of vault {number}. {text}")
        for _ in range(2):
            assert [d.key for d in ledger.load(folder)] == ["site"] and len(ledger.search_turns(folder, "turn vault")) == 1
        yield number


def held_vaults():
    """The numbers of the vaults with an owner message still in memory."""
    gc.collect()
    return {row["quote"].split(".")[0].split()[-1] for row in gc.get_objects()
            if type(row) is ledger._Turn and row["quote"].startswith("Turn of vault")}


def surfaces(folder):
    return {"load": str(ledger.load(folder)), "turns": str(ledger.search_turns(folder, "shipping depot")),
            "all": str(ledger._turns(folder)),
            "answer": mcp_server.ledger_answer(ledger.store_of(folder), ["private"], ASK, mcp_server.NO_MATCH)}


def swap(path, old, new):
    """Change a file in place, keeping its size, inode and modified time."""
    assert len(old) == len(new)
    before = path.stat()
    time.sleep(TICK)
    with path.open("r+b") as out:
        data = out.read()
        assert old.encode() in data
        out.seek(0)
        out.write(data.replace(old.encode(), new.encode()))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert (after.st_size, after.st_ino, after.st_mtime_ns) == (before.st_size, before.st_ino, before.st_mtime_ns)


def test_an_edit_that_keeps_size_inode_and_modified_time_shows_at_once(folder):
    assert all("Bayswater" in text for text in surfaces(folder).values())
    swap(folder / "orchid.md", "Bayswater", "Newmarket")
    swap(folder / "turns.jsonl", "Bayswater", "Newmarket")
    for text in surfaces(folder).values():
        assert "Bayswater" not in text and "Newmarket" in text


@pytest.mark.parametrize("action", ["withhold", "forget"])
def test_a_control_and_its_release_reach_every_warm_surface_at_once(folder, action):
    for _ in range(2):
        assert all("Bayswater" in text for text in surfaces(folder).values())
    assert not ledger.out_of_force(folder, controlled=True)(FACT)
    ledger.control(folder, action, "orchid")
    assert ledger.out_of_force(folder, controlled=True)(FACT)
    for text in surfaces(folder).values():
        assert "Bayswater" not in text and "Longview" in text
    if action == "withhold":
        ledger.control(folder, "release", "orchid")
        assert all("Bayswater" in text for text in surfaces(folder).values())


def test_forgetting_in_another_process_is_seen_by_a_warm_one(folder):
    assert not ledger.out_of_force(folder)(FACT) and "Bayswater" in surfaces(folder)["load"]
    subprocess.run([sys.executable, "-m", "coldmemory", "forget", "orchid", "--store", str(ledger.store_of(folder))],
                   check=True, capture_output=True, env=dict(os.environ, PYTHONPATH=str(Path(ledger.__file__).parents[1])))
    shown = surfaces(folder)
    assert "Bayswater" not in shown["load"] and ledger.out_of_force(folder)(FACT)
    assert "historical only" in shown["answer"]


def test_replacing_and_restoring_a_decision_flips_what_is_out_of_force(folder):
    for current, old in (("Newmarket", "Bayswater"), ("Bayswater", "Newmarket"), ("Newmarket", "Bayswater")):
        ledger.decide(folder, "orchid", f"Orchid shipping depot is {current}")
        outdated = ledger.out_of_force(folder)
        assert outdated(f"Orchid shipping depot is {old}") and not outdated(f"Orchid shipping depot is {current}")
        assert [d.quote for d in ledger.load(folder) if d.key == "orchid"] == [f"Orchid shipping depot is {current}"]


def test_a_kept_file_is_still_refused_once_it_is_not_private(folder):
    path = folder / "orchid.md"
    assert ledger._read(path) and ledger._read(path)
    path.chmod(0o644)
    assert ledger._read(path) is None and "Bayswater" not in str(ledger.load(folder))
    path.chmod(0o600)
    assert ledger._read(path)
    path.rename(folder / "elsewhere")
    path.symlink_to(folder / "elsewhere")
    assert ledger._read(path) is None and "Bayswater" not in str(ledger.load(folder))
    turns = folder / "turns.jsonl"
    assert ledger._turns(folder)
    turns.chmod(0o644)
    assert ledger._turns(folder) == [] and ledger.search_turns(folder, "shipping depot") == []


def test_controls_that_stop_being_private_or_valid_never_fail_open(folder):
    ledger.control(folder, "withhold", "orchid")
    assert "Bayswater" not in str(ledger.load(folder))
    state = folder / memory_control.STATE
    state.chmod(0o644)
    with pytest.raises(ValueError):
        ledger.load(folder)
    state.chmod(0o600)
    state.write_text("[]")
    with pytest.raises(ValueError):
        ledger.load(folder)


def test_a_file_written_moments_ago_is_read_again(folder, monkeypatch):
    monkeypatch.setattr(ledger, "SETTLED_NS", 2_000_000_000)
    ledger._vaults.clear()
    ledger._sizes.clear()
    path = folder / "orchid.md"
    for name in ("Newmarket", "Bayswater") * 100:
        path.write_text(path.read_text().replace("Bayswater" if name == "Newmarket" else "Newmarket", name))
        assert name in ledger._read(path).quote
    assert ledger._held(str(path)) is None


def test_turns_read_after_an_append_a_torn_line_a_cut_and_a_rewrite_match_a_fresh_read(folder):
    path = folder / "turns.jsonl"

    def same(expected):
        warm = ledger._turns(folder)
        ledger._vaults.clear()
        ledger._sizes.clear()
        assert warm == ledger._turns(folder) and [(row["line"], row["quote"]) for row in warm] == expected

    first = [(1, "decided: orchid: " + FACT), (2, "decided: harbor: " + OTHER)]
    same(first)
    ledger.remember_turn(folder, "The third turn.")
    same([*first, (3, "The third turn.")])
    whole = path.read_bytes()
    with path.open("ab") as out:
        out.write(b'{"quote": "half a li')
    same([*first, (3, "The third turn.")])
    with path.open("ab") as out:
        out.write(b'ne"}\n\nnot json\n{"quote": "last"}\n')
    same([*first, (3, "The third turn."), (4, "half a line"), (7, "last")])
    path.write_bytes(whole[:whole.index(b"\n") + 1])
    same(first[:1])
    path.write_bytes(whole.replace(b"third", b"other"))
    same([*first, (3, "The other turn.")])


def test_callers_cannot_change_the_kept_turns(folder):
    ledger._turns(folder)[0]["quote"] = "changed"
    ledger.search_turns(folder, "shipping depot")[0].clear()
    assert "changed" not in str(ledger._turns(folder)) and len(ledger.search_turns(folder, "shipping depot")) == 2


def test_reading_the_turns_file_as_a_decision_does_not_hide_the_turns(folder):
    """memory_ask looks up every cited ledger path as a decision, turns.jsonl too."""
    for _ in range(2):
        assert ledger._read(folder / "turns.jsonl") is None
        assert len(ledger._turns(folder)) == len(ledger.search_turns(folder, "shipping depot")) == 2


def test_a_warm_answer_parses_only_what_changed_and_lists_each_folder_a_fixed_number_of_times(folder, monkeypatch):
    rules = owner_memory.rules_folder(folder)
    parsed, listed, judged = [], [], []
    for name, log in (("_parse", parsed), ("_names", listed)):
        real = getattr(ledger, name)
        monkeypatch.setattr(ledger, name, lambda path, *text, real=real, log=log: log.append(str(path)) or real(path, *text))
    real_blocked = memory_control.blocked
    monkeypatch.setattr(memory_control, "blocked", lambda rules, text, *rest: judged.append(text) or real_blocked(rules, text, *rest))

    def work():
        for log in (parsed, listed, judged):
            log.clear()
        surfaces(folder)
        return len(parsed), len(listed), len(judged)

    def grow(start, count):
        for number in range(start, start + count):
            where = rules if number % 4 == 0 else folder
            for version in range(2):
                ledger.decide(where, f"site-{number}", f"Site {number} shipping depot is hall {number + version}",
                              decided=f"2026-02-0{version + 1}T00:00:00+00:00")
            ledger.remember_turn(folder, f"Site {number} shipping depot is hall {number}", source=str(number))

    grow(0, 5)
    ledger.control(folder, "withhold", "orchid")
    work()
    few = work()
    assert few[0] == 0
    grow(5, 60)
    work()
    many = work()
    assert many[0] == 0 and many[1] == few[1]
    assert many[2] <= few[2] + 2, "turns already judged against the same controls were judged again"
    ledger.decide(folder, "site-9", "Site 9 shipping depot is the annex")
    work_after = work()
    assert set(parsed) <= {str(folder / "site-9.md"), *map(str, (folder / "history").glob("site-9@*.md"))}
    assert work_after[1] == few[1]


def test_filing_phrases_by_their_rarest_word_finds_what_a_full_scan_finds():
    rng, words = random.Random(7), "use blue labels deploy on fridays never port gateway do it".split()

    def phrase(size):
        return ledger._phrase(" ".join(rng.choice(words) for _ in range(size)))
    for _ in range(300):
        phrases = {phrase(rng.randint(0, 5)) for _ in range(40)}
        find = ledger._finder(phrases)
        for said in (phrase(rng.randint(0, 12)) for _ in range(20)):
            assert sorted(find(said)) == sorted(p for p in phrases if p.strip() and p in said)


@pytest.mark.parametrize("block", [1, 7, 64, 1 << 18])
def test_raw_log_blocks_give_the_same_lines_at_any_block_size_and_byte_limit(tmp_path, monkeypatch, block):
    events, line = tmp_path / "_events", "walrus gateway port is {}\n"
    events.mkdir()
    edge = "walrus gateway port ".ljust(raw_log_fallback.MAX_LINE - 1, "x")
    text = [line.format(1), "\n", edge + "\n", edge + "y\n", "é walrus \u2028 gateway port\n", line.format(2).rstrip("\n")]
    (events / "a.log").write_text("".join(text), encoding="utf-8")
    monkeypatch.setattr(raw_log_fallback, "BLOCK", block)

    def refs(max_bytes):
        found = raw_log_fallback.search(tmp_path, "walrus gateway port", limit=9, budget_ms=60000, max_bytes=max_bytes)
        return [int(hit["ref"].rpartition(":")[2]) for hit in found]
    sizes = [len(part.encode()) for part in text]
    assert refs(sum(sizes)) == [1, 3, 5, 6]
    assert refs(sum(sizes) - 1) == [1, 3, 5]
    assert refs(sum(sizes[:3])) == [1, 3] and refs(sum(sizes[:3]) - 1) == [1]


def test_raw_log_tests_only_lines_that_could_be_returned(folder, monkeypatch):
    events = ledger.store_of(folder) / "_events"
    events.mkdir()
    (events / "a.log").write_text("shipping depot lunch\n" * 500 + "the orchid shipping depot is open\n" + FACT + "\n")
    tested, real = [], raw_log_fallback._repeats
    monkeypatch.setattr(raw_log_fallback, "_repeats", lambda test, text: tested.append(text) or real(test, text))

    def found():
        return [hit["quote"] for hit in raw_log_fallback.search(ledger.store_of(folder), "orchid shipping depot", limit=2)]
    assert found() == ["the orchid shipping depot is open", FACT] and len(tested) == 4
    ledger.forget(folder, "orchid")
    assert found() == ["the orchid shipping depot is open", "shipping depot lunch"]


def test_the_watcher_stores_each_witness_once_and_reads_only_one_rules_events(folder, monkeypatch):
    store = event_log.EventStore(ledger.store_of(folder))
    stored, real = [], event_log.EventStore.checkpoint
    monkeypatch.setattr(event_log.EventStore, "checkpoint", lambda self, *args, **more: stored.append(args) or real(self, *args, **more))
    try:
        watch_cmd._sync_ledger_decisions(store, folder)
        assert len(stored) == 2
        ledger.decide(folder, "orchid", "Orchid shipping depot is Newmarket")
        watch_cmd._sync_ledger_decisions(store, folder)
        assert len(stored) == 3
        ledger.forget(folder, "harbor")
        watch_cmd._sync_ledger_decisions(store, folder)
        assert len(stored) == 3
        for key in ("owner-ledger:orchid", "owner-ledger:harbor"):
            some, every = (live_cards._rule_revisions(store, events, key) for events in
                           (live_cards._events(store, rule_key=key), live_cards._events(store)))
            assert some == every and len(some) == 2
        shown = str(live_cards.resolve_streams(store))
        assert "Newmarket" in shown and "Longview" not in shown
        assert {event["ref"]["stream_id"] for event in live_cards._events(store, rule_key="owner-ledger:orchid")} == {"orchid"}
    finally:
        store.close()


def test_opening_hundreds_of_vaults_keeps_only_the_latest_few(folder, tmp_path):
    for number in open_vaults(tmp_path, 300, "Short."):
        if number % 50 == 49:
            assert len(held_vaults()) <= 32
    assert held_vaults() == {str(number) for number in range(268, 300)}
    assert len(ledger._vaults) == len(ledger._sizes) == ledger.KEPT_VAULTS == 32
    assert sum(ledger._sizes.values()) <= ledger.KEPT_BYTES == 64 << 20
    for vault, entries in ledger._vaults.items():
        assert {Path(path).name for path in entries} == {
            "site.md", "dock.md", "turns.jsonl#turns", "turns.jsonl#basis", memory_control.STATE}
        assert ledger._sizes[vault] == sum(size for _, size in entries.values())
    assert "Bayswater" in surfaces(folder)["answer"] and str(folder) in ledger._vaults
    assert len(ledger._vaults) == 32


def test_the_bytes_kept_for_all_vaults_together_stay_under_one_limit(folder, tmp_path):
    # Interning vault paths can resize the entire test process's string table during tracing.
    process = multiprocessing.get_context("spawn").Process(target=_check_vault_memory, args=(tmp_path, ledger.SETTLED_NS))
    process.start()
    try:
        process.join(timeout=60)
        assert not process.is_alive(), "Vault memory check timed out after 60 seconds"
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            if process.is_alive():
                process.kill()
                process.join(timeout=5)


def _check_vault_memory(tmp_path, settled_ns):
    ledger.SETTLED_NS = settled_ns
    ledger.KEPT_BYTES = 1 << 19
    tracemalloc.start()
    try:
        for number in open_vaults(tmp_path, 120, "word " * 2_000):
            if number == 0:
                gc.collect()
                start = tracemalloc.get_traced_memory()[0]
        gc.collect()
        grown = tracemalloc.get_traced_memory()[0] - start
    finally:
        tracemalloc.stop()
    assert grown < 3 << 18, f"{grown >> 10} KiB kept"
    assert 1 < len(ledger._vaults) < 32 and sum(ledger._sizes.values()) <= 1 << 19


def test_what_is_kept_is_counted_at_no_less_than_it_takes(folder, tmp_path):
    for number in range(400):
        ledger.decide(folder, f"site-{number}", f"Site {number} depot is hall {number}", why_not=["too far"])
        ledger.remember_turn(folder, f"Site {number} depot, \u00e9t\u00e9 \U0001f600, is hall {number}", source=str(number))
    ledger.control(folder, "withhold", "site-7")

    def read():
        ledger.load(folder)
        ledger.search_turns(folder, "depot hall")
        gc.collect()
    read()
    ledger._vaults.clear()
    ledger._sizes.clear()
    gc.collect()
    tracemalloc.start()
    try:
        read()
        taken = tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()
    assert taken <= sum(ledger._sizes.values()) <= 3 * taken


def test_a_log_over_the_limit_is_read_right_and_not_kept(folder, monkeypatch):
    monkeypatch.setattr(ledger, "KEPT_BYTES", 40_000)
    assert len(ledger._turns(folder)) == 2 and str(folder / "turns.jsonl#turns") in ledger._vaults[str(folder)]
    ledger.remember_turn(folder, "word " * 10_000)
    for _ in range(2):
        assert [row["line"] for row in ledger._turns(folder)] == [1, 2, 3]
        assert str(folder / "turns.jsonl#turns") not in ledger._vaults[str(folder)]
        assert sum(ledger._sizes.values()) <= 40_000
    assert "Bayswater" in surfaces(folder)["answer"]


@pytest.mark.parametrize("limit", [0, -1])
def test_raw_log_search_with_no_room_for_a_hit_returns_none(tmp_path, limit):
    (tmp_path / "_events").mkdir()
    (tmp_path / "_events" / "a.log").write_text("walrus gateway port is 1\n" * 2)
    assert raw_log_fallback.search(tmp_path, "walrus gateway port", limit=limit) == []
    assert len(raw_log_fallback.search(tmp_path, "walrus gateway port", limit=1)) == 1


def test_the_benchmark_says_same_answers_only_where_it_compared_them(tmp_path, monkeypatch):
    memory, out = Path(ledger.__file__).parents[1], tmp_path / "results.json"
    monkeypatch.syspath_prepend(str(memory / "tools"))
    monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", "1")
    import bench_ledger_scale as bench

    monkeypatch.setattr(bench.time, "sleep", lambda _: None)
    monkeypatch.setattr(sys, "argv", [
        "bench", "--baseline", str(memory), "--out", str(out), "--only", "search_turns", "--only", "remember_turn",
        *"--notes 5 --turns 20 --live 10 --retired 10 --logs 1 --rounds 2 --cold 1".split()])
    bench.main()
    results = json.loads(out.read_text())["results"]
    assert results["search_turns"]["same_answers"] is True and results["search_turns"]["after"]["answers"]
    assert results["remember_turn"]["same_answers"] == "unverified"
    assert results["remember_turn"]["before"]["answers"] is results["remember_turn"]["after"]["answers"] is None
