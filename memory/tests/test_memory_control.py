import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from coldmemory import card_router, event_log, ledger, live_cards, owner_memory, watch_cmd

FACT = "Orchid shipping depot is Bayswater"
OTHER = "Harbor shipping depot is Longview"
TURN = "decided: orchid: " + FACT


def publish(folder):
    db = event_log.EventStore(ledger.store_of(folder))
    try:
        watch_cmd._sync_ledger_decisions(db, folder)
        watch_cmd._sync_owner_rules(db, folder)
        live_cards.materialize_views(db, folder / "views")
    finally:
        db.close()


def layers(folder):
    root = folder / "views"
    return [
        (root / "owner-card-global.txt").read_text(),
        (root / "streams.json").read_text(),
        " ".join(p.read_text() for p in (root / "cards").glob("*.txt")),
        str(ledger.search_turns(folder, "shipping depot")),
        str(ledger.load(folder)),
    ]


@pytest.fixture
def short_store():
    # The pinned card includes two absolute citations in its 120-token budget.
    ram = Path("/dev/shm")
    with TemporaryDirectory(dir=ram if ram.is_dir() and os.access(ram, os.W_OK) else None) as store:
        yield Path(store)


@pytest.mark.parametrize("action", ["incognito", "forget", "withhold"])
def test_control_across_rebuilt_layers_and_replay(short_store, action):
    tmp_path = short_store
    folder = ledger.book(tmp_path)
    ledger.capture(folder, "decided: harbor: " + OTHER)
    if action != "incognito":
        ledger.capture(folder, TURN)
    publish(folder)
    old = card_router.load_views(folder / "views")
    if action != "incognito":
        assert all(FACT in layer for layer in layers(folder))
    ledger.main(["control", action, "orchid", "--store", str(tmp_path)])
    assert not ledger.capture(folder, TURN, source="transcript replay")
    assert not ledger.remember_turn(folder, TURN, source="hook")
    assert FACT not in str(card_router.route_snapshot(old, "orchid shipping depot"))
    for _ in range(2):
        for layer in layers(folder):
            assert FACT not in layer
            assert OTHER in layer
        publish(folder)
    if action == "withhold":
        ledger.main(["control", "release", "orchid", "--store", str(tmp_path)])
        assert all(FACT in layer and OTHER in layer for layer in layers(folder))
    else:
        assert FACT not in (folder / "turns.jsonl").read_text()
        with pytest.raises(ValueError):
            ledger.control(folder, "release", "orchid")


@pytest.mark.parametrize("rule", [False, True], ids=["decision", "standing-rule"])
@pytest.mark.parametrize("operation", ["watch", "withhold"])
def test_legacy_invisible_text_preserves_witness_and_control(short_store, rule, operation):
    folder = ledger.book(short_store)
    ledger.capture(folder, TURN)
    publish(folder)
    old = card_router.load_views(folder / "views")
    assert FACT in (folder / "views/streams.json").read_text()
    target = owner_memory.rules_folder(folder) if rule else folder
    path = ledger.decide(target, "harbor", OTHER, source="owner").path
    legacy = OTHER.replace("Harbor", "Har\u200bbor")
    path.write_text(path.read_text().replace(OTHER, legacy))
    if operation == "watch":
        watch_cmd._live_views_pass(dict(folder=folder, db=short_store / "absent.sqlite", roots=()), 0)
    else:
        ledger.control(folder, "withhold", "orchid")
        assert FACT not in str(layers(folder))
        assert FACT not in str(card_router.route_snapshot(old, "orchid shipping depot"))
    assert legacy in path.read_text()
    assert OTHER in (folder / "views/owner-card-global.txt").read_text()
    streams = json.loads((folder / "views/streams.json").read_text())
    item = next(row for row in streams["decisions:global"]["slot_a"] if row["quote"] == OTHER)
    assert live_cards._live_quote(item) == OTHER
    path.write_text(path.read_text().replace(legacy, OTHER))
    assert live_cards._live_quote(item) is None


def test_rule_from_turn_history_and_unrelated_store(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    ledger.decide(owner_memory.rules_folder(folder), "learned", FACT, source="turns.jsonl:1")
    ledger.decide(folder, "orchid", "Orchid shipping depot is Portland")
    other = ledger.book(tmp_path / "second")
    ledger.capture(other, TURN)
    publish(folder)
    ledger.control(folder, "withhold", "orchid")
    assert not ledger.history(folder, "orchid")
    assert not owner_memory.rules(folder)
    assert FACT not in owner_memory.card(folder)[0]
    assert FACT not in str(layers(folder))
    assert ledger.search_turns(other, "shipping depot")
    ledger.control(folder, "release", "orchid")
    assert ledger.history(folder, "orchid")[0].quote == FACT
    assert owner_memory.rules(folder)[0].quote == FACT


def test_incognito_blocks_event_checkpoint(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.control(folder, "incognito", "orchid")
    db = event_log.EventStore(tmp_path)
    try:
        db.checkpoint(dict(fid="chat"), [dict(eid="turn", fid="chat", tier=2, text=TURN)])
        assert db.db.execute("select count(*) from event").fetchone()[0] == 0
    finally:
        db.close()
    assert not ledger.capture(folder, TURN)
    assert not (folder / "turns.jsonl").exists()
    assert FACT not in json.dumps([p.read_text() for p in folder.glob("*.json")])


def test_no_release_or_rewrite_of_forgotten_key(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    ledger.control(folder, "forget", "orchid")
    for operation in ("release", "withhold", "incognito"):
        with pytest.raises(ValueError):
            ledger.control(folder, operation, "orchid")
    with pytest.raises(ValueError):
        ledger.decide(folder, "orchid", FACT)
    assert not ledger.load(folder)


def test_warm_archive_turn_tail_and_mcp_hold_and_recover(tmp_path):
    import sqlite3
    from coldmemory import cold_archive, mcp_server, tap_shoulder

    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    publish(folder)
    db = event_log.EventStore(tmp_path)
    archive = folder / "archive.sqlite"
    cold_archive.build_cold_archive(db, archive)
    db.close()

    def results():
        with sqlite3.connect(archive) as con:
            rows = con.execute("SELECT card_json FROM archive_card").fetchall()
        prompt = "Which shipping depot handles Orchid?"
        return [str(rows), str(tap_shoulder.said(folder, prompt)),
                mcp_server.ledger_answer(tmp_path, ["private"], prompt, mcp_server.NO_MATCH)]

    assert all(FACT in text for text in results())
    ledger.control(folder, "withhold", "orchid")
    assert all(FACT not in text for text in results())
    ledger.control(folder, "release", "orchid")
    assert all(FACT in text for text in results())


def test_forget_preserves_unrelated_witness_offsets_and_blocks_replay(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    ledger.capture(folder, "decided: harbor: " + OTHER)
    before = (folder / "turns.jsonl").read_bytes()
    ledger.control(folder, "forget", "orchid")
    after = (folder / "turns.jsonl").read_bytes()
    assert after.index(OTHER.encode()) == before.index(OTHER.encode())
    assert ledger.search_turns(folder, OTHER)[0]["line"] == 2
    assert not ledger.remember_turn(folder, FACT, source="replay")
    assert FACT.encode() not in after


def test_hold_does_not_restore_source_deleted_events(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    db = event_log.EventStore(tmp_path)
    try:
        db.checkpoint(dict(fid="chat"), [dict(eid="original", fid="chat", tier=2, text=TURN),
                                         dict(eid="gone", fid="chat", tier=2, text=TURN, deleted=1)])
        ledger.control(folder, "withhold", "orchid")
        assert not db.db.execute("SELECT * FROM event WHERE deleted=0 AND text=?", (TURN,)).fetchall()
        ledger.control(folder, "release", "orchid")
        assert [r[0] for r in db.db.execute("SELECT eid FROM event WHERE deleted=0 AND text=?", (TURN,))] == ["original"]
    finally:
        db.close()


def test_controlling_a_promoted_rule_hides_its_unmarked_source_turn(tmp_path):
    folder = ledger.book(tmp_path)
    text = "Please remember this. " + FACT
    ledger.remember_turn(folder, text)
    ledger.decide(owner_memory.rules_folder(folder), "learned", FACT, source="turns.jsonl:1")
    publish(folder)
    ledger.control(folder, "withhold", "learned")
    assert not ledger.search_turns(folder, "shipping depot")
    assert not ledger.remember_turn(folder, text, source="earlier session")
    ledger.control(folder, "release", "learned")
    assert ledger.search_turns(folder, "shipping depot")[0]["quote"] == text


@pytest.mark.parametrize("action", ["withhold", "forget"])
def test_control_legacy_rule_with_invisible_source_turn(short_store, action):
    folder = ledger.book(short_store)
    legacy = FACT.replace("Orchid", "Or\u00adchid")
    text = "Please remember this. " + legacy
    assert ledger.remember_turn(folder, text)
    path = ledger.decide(owner_memory.rules_folder(folder), "learned", FACT, source="turns.jsonl:1").path
    path.write_text(path.read_text().replace(FACT, legacy))
    assert ledger.search_turns(folder, "shipping depot")[0]["quote"] == text
    db = event_log.EventStore(short_store)
    try:
        db.checkpoint(dict(fid="chat"), [dict(eid="original", fid="chat", tier=2, text=text)])
        assert db.db.execute("SELECT deleted FROM event WHERE eid='original'").fetchone()[0] == 0
        ledger.control(folder, action, "learned")
        assert not ledger.search_turns(folder, "shipping depot")
        assert not db.db.execute("SELECT eid FROM event WHERE eid='original' AND deleted=0").fetchall()
        assert not ledger.remember_turn(folder, text, source="replay")
        assert not ledger.remember_turn(folder, text.replace(legacy, FACT), source="replay")
        if action == "forget":
            assert "Bayswater" not in (folder / "turns.jsonl").read_text()
        else:
            ledger.control(folder, "release", "learned")
            assert ledger.search_turns(folder, "shipping depot")[0]["quote"] == text
            assert db.db.execute("SELECT deleted FROM event WHERE eid='original'").fetchone()[0] == 0
    finally:
        db.close()


def test_stale_source_reference_does_not_delete_a_different_turn(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.remember_turn(folder, OTHER)
    ledger.decide(folder, "orchid", FACT, source="turns.jsonl:1")
    ledger.control(folder, "forget", "orchid")
    assert ledger.search_turns(folder, OTHER)[0]["quote"] == OTHER


@pytest.mark.parametrize("action", ["forget", "withhold"])
def test_controlled_rule_does_not_stall_observation(tmp_path, action):
    folder = ledger.book(tmp_path)
    first = "From now on, don't deploy on Fridays."
    outcome, key = owner_memory.observe(folder, first)[0]
    assert outcome == "promoted"
    ledger.control(folder, action, key)
    result = owner_memory.observe(folder, first + " From now on, don't merge without approval.")
    assert result[0] == ("rejected", key)
    assert result[1][0] == "promoted"
    assert [r.key for r in owner_memory.rules(folder)] == [result[1][1]]


def test_release_restores_long_citations_with_the_original_overflow_pointer(tmp_path):
    folder = ledger.book(tmp_path / ("deep" * 16))
    ledger.capture(folder, "decided: harbor: " + OTHER)
    ledger.capture(folder, TURN)
    publish(folder)
    original = layers(folder)
    assert "more pinned -> streams.json#decisions:global" in original[2]
    assert FACT in original[1] and OTHER in original[1]
    ledger.control(folder, "withhold", "orchid")
    assert all(FACT not in layer for layer in layers(folder))
    ledger.control(folder, "release", "orchid")
    restored = layers(folder)
    assert restored[2] == original[2]
    assert FACT in restored[1] and OTHER in restored[1]


def test_retained_snapshot_only_forces_reload_for_control_publications(tmp_path, monkeypatch):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    publish(folder)
    ledger.control(folder, "incognito", "other")
    old = card_router.load_views(folder / "views", with_seen_links=False)
    assert FACT in str(card_router.route_snapshot(old, "orchid shipping depot"))
    loads = []
    real = card_router.load_views

    def load(root, with_seen_links=True):
        loads.append(with_seen_links)
        return real(root, with_seen_links=with_seen_links)

    monkeypatch.setattr(card_router, "load_views", load)
    publish(folder)
    assert FACT in str(card_router.route_snapshot(old, "orchid shipping depot"))
    assert loads == []
    ledger.control(folder, "withhold", "orchid")
    assert FACT not in str(card_router.route_snapshot(old, "orchid shipping depot"))
    assert loads == [False]
    ledger.control(folder, "release", "orchid")
    assert FACT in str(card_router.route_snapshot(old, "orchid shipping depot"))
    assert loads == [False, False]


def test_warm_socket_uses_stream_identity_until_first_control(tmp_path, monkeypatch):
    from coldmemory.watch_socket import WatchSocket

    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    publish(folder)
    socket = WatchSocket(tmp_path)
    def ask():
        return socket.route(dict(prompt="orchid shipping depot", max_tokens=150))
    assert FACT in ask()
    calls = []
    real = card_router._control_version
    monkeypatch.setattr(card_router, "_control_version", lambda root: calls.append(root) or real(root))
    assert FACT in ask()
    assert calls == []
    stamp = (folder / "views/streams.json").stat().st_mtime_ns
    ledger.control(folder, "withhold", "orchid")
    os.utime(folder / "views/streams.json", ns=(stamp, stamp))
    with socket._load_lock:
        assert FACT not in ask()
    assert calls
    assert FACT not in ask()
    ledger.control(folder, "release", "orchid")
    assert FACT in ask()


def test_a_later_event_that_repeats_a_forgotten_fact_is_not_stored(tmp_path):
    folder = ledger.book(tmp_path)
    ledger.capture(folder, TURN)
    db = event_log.EventStore(tmp_path)
    try:
        db.checkpoint(dict(fid="chat"), [dict(eid="before", fid="chat", tier=2, text="Agent note: " + FACT + " as agreed.")])
        ledger.control(folder, "forget", "orchid")
        db.checkpoint(dict(fid="chat"), [dict(eid="after", fid="chat", tier=2, text="Once more: " + FACT + "."),
                                         dict(eid="other", fid="chat", tier=2, text="Once more: " + OTHER + ".")])
        assert [r[0] for r in db.db.execute("SELECT eid FROM event WHERE deleted=0 AND fid='chat'")] == ["other"]
    finally:
        db.close()
