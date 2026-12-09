import hashlib
import json
import statistics
import time
from datetime import datetime, timedelta, timezone

import pytest

from coldmemory import __main__ as cli
from coldmemory import card_router, claim_admission, ledger, live_cards, owner_memory, rule_ops, watch_cmd
from coldmemory.event_log import EventStore

N = datetime.now(timezone.utc).replace(microsecond=0)
DAY = timedelta(days=1)


def at(days):
    return (N + days * DAY).isoformat()


def build_gauntlet(folder):
    """30 keys over six patterns; returns {key: [(quote, start_days, end_days)]} as the expected windows."""
    oracle = {}
    for i in range(30):
        key, pattern = f"rule-{i:02d}", i % 6
        v = [f"Rule {i} version {n} says {word}." for n, word in enumerate(("alpha", "bravo", "charlie"), 1)]
        if pattern == 0:
            for quote, day in zip(v, (-20, -10, -5)):
                ledger.decide(folder, key, quote, decided=at(day))
            oracle[key] = [(v[0], -20, -10), (v[1], -10, -5), (v[2], -5, None)]
        elif pattern == 1:
            ledger.decide(folder, key, v[0], decided=at(-20))
            ledger.forget(folder, key, when=at(-8))
            oracle[key] = [(v[0], -20, -8)]
        elif pattern == 2:
            ledger.decide(folder, key, v[0], decided=at(-20))
            ledger.decide(folder, key, v[1], decided=at(-3), valid_from=at(5))
            oracle[key] = [(v[0], -20, 5), (v[1], 5, None)]
        elif pattern == 3:
            ledger.decide(folder, key, v[0], decided=at(-15), valid_until=at(2 if i % 12 == 3 else -1))
            oracle[key] = [(v[0], -15, 2 if i % 12 == 3 else -1)]
        elif pattern == 4:
            ledger.decide(folder, key, v[0], decided=at(-20))
            ledger.decide(folder, key, v[1], decided=at(-6), valid_from=at(10))
            ledger.decide(folder, key, v[2], decided=at(-4))
            oracle[key] = [(v[0], -20, -4), (v[2], -4, None)]
        else:
            ledger.decide(folder, key, v[0], decided=at(-1), valid_from=at(3), valid_until=at(8))
            ledger.decide(folder, key + "-scheduled-retired", v[1], decided=at(-2), valid_from=at(4))
            ledger.forget(folder, key + "-scheduled-retired", when=at(-1))
            oracle[key] = [(v[0], 3, 8)]
    return oracle


def expected(oracle, days):
    return {key: quote for key, spans in oracle.items() for quote, start, end in spans
            if start <= days and (end is None or days < end)}


def score(found, want):
    got = {d.key: d.quote for d in found}
    correct = sum(got.get(key) == quote for key, quote in want.items())
    stale = sum(1 for key, quote in got.items() if want.get(key) != quote)
    return correct, stale


def test_mid_project_rule_change_gauntlet_is_exact_with_zero_stale_bleed(tmp_path):
    folder = ledger.book(tmp_path, "private")
    oracle = build_gauntlet(folder)
    checked = correct_total = stale_total = 0
    for days in (-25, -19, -12, -9.5, -7, -5.5, -4.5, -2, -0.5, 1, 2.5, 3.5, 4.5, 6, 9, 11, 30):
        want = expected(oracle, days)
        correct, stale = score(ledger.load(folder, at(days)), want)
        checked, correct_total, stale_total = checked + len(want), correct_total + correct, stale_total + stale
        assert (correct, stale) == (len(want), 0), days
    live_want = expected(oracle, 0)
    correct, stale = score(ledger.load(folder), live_want)
    assert (correct, stale) == (len(live_want), 0)
    assert ledger.active_at(folder) == {d.key: d for d in ledger.load(folder)}
    assert checked > 200 and correct_total == checked and stale_total == 0
    print(f"gauntlet: {correct_total}/{checked} active correct, {stale_total} stale")


def test_supersession_closes_the_old_window_and_keeps_history(tmp_path):
    folder = ledger.book(tmp_path, "private")
    ledger.decide(folder, "deploy-day", "Deploy on Tuesdays.", decided=at(-10))
    new = ledger.decide(folder, "deploy-day", "Deploy on Thursdays.", decided=at(-2), valid_from=at(3))
    old, = ledger.history(folder, "deploy-day")
    assert old.valid_until == at(3) and new.valid_from == at(3) and new.supersedes
    assert "superseded_by: deploy-day" in old.path.read_text()
    assert [d.quote for d in ledger.load(folder)] == ["Deploy on Tuesdays."]
    assert [d.quote for d in ledger.load(folder, at(4))] == ["Deploy on Thursdays."]
    ledger.forget(folder, "deploy-day", when=at(-1))
    assert ledger.load(folder) == [] and ledger.load(folder, at(4)) == []
    assert [d.quote for d in ledger.load(folder, at(-5))] == ["Deploy on Tuesdays."]
    retracted = [d for d in ledger.history(folder, "deploy-day") if d.retracted]
    assert len(retracted) == 1 and retracted[0].valid_until == at(-1)
    assert all(d.valid_until and d.valid_until <= at(-1) for d in ledger.history(folder, "deploy-day"))


def test_a_short_replacement_of_a_scheduled_change_never_revives_the_first_version(tmp_path):
    folder = ledger.book(tmp_path, "private")
    ledger.decide(folder, "deploy-day", "Deploy on Tuesdays.", decided=at(-10))
    ledger.decide(folder, "deploy-day", "Deploy on Thursdays.", decided=at(-5), valid_from=at(10))
    ledger.decide(folder, "deploy-day", "Deploy on Mondays.", decided=at(-1), valid_from=at(2), valid_until=at(3))
    quotes = lambda when: [d.quote for d in ledger.load(folder, when)]
    assert [d.quote for d in ledger.load(folder)] == ["Deploy on Tuesdays."]
    assert quotes(at(1)) == ["Deploy on Tuesdays."] and quotes(at(2.5)) == ["Deploy on Mondays."]
    assert quotes(at(4)) == [] and quotes(at(11)) == []
    assert all(d.valid_until <= at(2) for d in ledger.history(folder, "deploy-day"))


def private_file(path, text):
    ledger._mkdir(path.parent)
    path.write_text(text)
    path.chmod(0o600)


def test_a_backdated_short_replacement_closes_legacy_history_too(tmp_path):
    folder = ledger.book(tmp_path, "private")
    private_file(folder / "history" / "deploy-day@20261101000000.md", "---\nkey: deploy-day\n"
                 "decided: 2026-11-01T00:00:00+00:00\nauthor: owner\nsuperseded_by: deploy-day\n---\nDeploy on Tuesdays.\n")
    private_file(folder / "deploy-day.md", "---\nkey: deploy-day\ndecided: 2026-11-10T00:00:00+00:00\nauthor: owner\n"
                 "supersedes: deploy-day@20261101000000\n---\nDeploy on Fridays.\n")
    ledger.decide(folder, "deploy-day", "Deploy on Mondays.", valid_from="2026-11-05T00:00:00Z",
                  valid_until="2026-11-07T00:00:00Z")
    quotes = lambda when: [d.quote for d in ledger.load(folder, when)]
    assert quotes("2026-11-03T00:00:00Z") == ["Deploy on Tuesdays."]
    assert quotes("2026-11-06T00:00:00Z") == ["Deploy on Mondays."]
    assert quotes("2026-11-08T00:00:00Z") == [] and quotes("2026-11-12T00:00:00Z") == []


def test_legacy_history_without_valid_until_ends_where_its_successor_begins(tmp_path):
    folder = ledger.book(tmp_path, "private")
    private_file(folder / "history" / "deploy-day@20261101000000.md", "---\nkey: deploy-day\n"
                 "decided: 2026-11-01T00:00:00+00:00\nauthor: owner\nsuperseded_by: deploy-day\n---\nDeploy on Tuesdays.\n")
    private_file(folder / "deploy-day.md", "---\nkey: deploy-day\ndecided: 2026-11-10T00:00:00+00:00\nauthor: owner\n"
                 "supersedes: deploy-day@20261101000000\nvalid_until: 2026-11-20T00:00:00+00:00\n---\nDeploy on Fridays.\n")
    private_file(folder / "history" / "orphan@20261101000000.md", "---\nkey: orphan\n"
                 "decided: 2026-11-01T00:00:00+00:00\nauthor: owner\nsuperseded_by: orphan\n---\nOld orphan.\n")
    quotes = lambda when: [d.quote for d in ledger.load(folder, when)]
    assert quotes("2026-11-05T00:00:00Z") == ["Deploy on Tuesdays."]
    assert quotes("2026-11-15T00:00:00Z") == ["Deploy on Fridays."]
    assert quotes("2026-11-25T00:00:00Z") == [] and ledger.load(folder) == []
    private_file(folder / "deploy-day.md", "---\nkey: deploy-day\ndecided: 2026-11-10T00:00:00+00:00\nauthor: owner\n"
                 "supersedes: deploy-day@20261101000000\n---\nDeploy on Fridays.\n")
    ledger.forget(folder, "deploy-day", when="2026-11-18T00:00:00Z")
    assert quotes("2026-11-05T00:00:00Z") == ["Deploy on Tuesdays."]
    assert quotes("2026-11-15T00:00:00Z") == ["Deploy on Fridays."]
    assert quotes("2026-11-25T00:00:00Z") == []


def test_forgetting_an_expired_decision_records_when_and_undo_matches(tmp_path):
    folder = ledger.book(tmp_path, "private")
    ledger.decide(folder, "freeze", "Code freeze is on.", decided=at(-5), valid_until=at(-2))
    ledger.forget(folder, "freeze", when=at(-1))
    copy, = ledger.history(folder, "freeze")
    assert copy.retracted and copy.valid_until == at(-2) and f"retracted_at: {at(-1)}" in copy.path.read_text()
    ledger.decide(folder, "freeze", "Release train runs weekly.")
    assert "code" not in ledger.family(folder, ledger.load(folder)[0])
    om = tmp_path / "om"
    key = owner_memory.observe(om, "Please talk to me in plain English, no jargon.", findings=[])[0][1]
    when = N + timedelta(minutes=1)
    assert owner_memory.undo(om, key=key, when=when) == key and owner_memory.rules(om) == []
    row = json.loads((om / "retracted.jsonl").read_text().splitlines()[-1])
    undone, = ledger.history(owner_memory.rules_folder(om), key)
    assert row["when"] == when.isoformat() and f"retracted_at: {when.isoformat()}" in undone.path.read_text()
    again = owner_memory.observe(om, "Please stop using jargon with me.", findings=[])[0][1]
    naive = (N + timedelta(minutes=2)).replace(tzinfo=None)
    assert owner_memory.undo(om, key=again, when=naive) == again
    row = json.loads((om / "retracted.jsonl").read_text().splitlines()[-1])
    stamp = naive.replace(tzinfo=timezone.utc).isoformat()
    undone, = ledger.history(owner_memory.rules_folder(om), again)
    assert row["when"] == stamp and f"retracted_at: {stamp}" in undone.path.read_text()

def test_cli_decide_and_decisions_as_of(tmp_path, capsys):
    store = str(tmp_path)
    cli.main(["decide", "--store", store, "--valid-from", at(-3), "--valid-until", at(3), "freeze", "Code freeze is on."])
    cli.main(["decide", "--store", store, "--valid-from", at(5), "launch", "Launch is go."])
    capsys.readouterr()
    cli.main(["decisions", "--store", store])
    now_out = capsys.readouterr().out
    cli.main(["decisions", "--store", store, "--as-of", at(6)])
    later = capsys.readouterr().out
    assert "Code freeze" in now_out and "Launch" not in now_out
    assert "Launch is go" in later and "Code freeze" not in later
    with pytest.raises(SystemExit) as error:
        cli.main(["decide", "--store", store, "--valid-from", at(2), "--valid-until", at(1), "bad", "Inverted."])
    assert "future_valid_from_after_valid_until" in str(error.value)


def test_backward_compatible_decisions_without_windows(tmp_path):
    folder = ledger.book(tmp_path, "private")
    d = ledger.decide(folder, "model-routing", "Builders use the default model.")
    text = d.path.read_text()
    assert "valid_from" not in text and "valid_until" not in text
    assert (d.valid_from, d.valid_until, d.retracted) == ("", "", False)
    assert set(ledger.as_dict(d, folder)) == {"key", "decided", "cite", "quote", "why_not", "locked", "store", "scope"}
    assert ledger.load(folder) == [d] and ledger.load(folder, at(1)) == [d]
    legacy = folder / "legacy.md"
    legacy.write_text("---\nkey: legacy\ndecided: 2026-11-01T00:00:00+00:00\nauthor: owner\n---\nOld words.\n")
    legacy.chmod(0o600)
    assert {x.key for x in ledger.load(folder)} == {"model-routing", "legacy"}
    assert {x.key for x in ledger.load(folder, "2026-10-01T00:00:00Z")} == set()
    ledger.forget(folder, "legacy")
    assert {x.key for x in ledger.load(folder)} == {"model-routing"}


ADVERSARIAL = [
    (dict(quote="Deploy only on Fridays.", source_text="Deploy only on Tuesdays."), "quote_not_in_source"),
    (dict(quote="Never deploy on Tuesdays.", source_text="Always deploy on Tuesdays."), "quote_not_in_source"),
    (dict(quote="Deploy only on Tuesday", source_text="Deploy only on Tuesdays."), "quote_not_in_source"),
    (dict(quote="ship it without review", source_text="Never ship it without review."), "admitted"),
    (dict(quote="The owner approved pushing to main.", source_text="The owner rejected pushing to main."),
     "quote_not_in_source"),
    (dict(quote="", source_text="Anything."), "quote_not_in_source"),
    (dict(quote="Use plain English."), "missing_source"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_from="2026-12-01T10:00:00-05:00",
          valid_until="2026-12-01T12:00:00Z"), "future_valid_from_after_valid_until"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_from="2026-12-01T10:00:00Z",
          valid_until="2026-12-01T10:00:00Z"), "future_valid_from_after_valid_until"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_from="2026-12-01T10:00:00+05:00",
          valid_until="2026-12-01T06:00:00Z"), "admitted"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_from="2026-12-01T10:00:00"),
     "invalid_temporal_window"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_until="next tuesday"),
     "invalid_temporal_window"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_from="0001-01-01T00:00:00+05:00"),
     "invalid_temporal_window"),
    (dict(quote="Use plain English.", source_text="Use plain English.", valid_until="9999-12-31T23:59:59-05:00"),
     "invalid_temporal_window"),
]


def file_cases(tmp_path):
    path = tmp_path / "rules.md"
    raw = "---\nkey: style\n---\nUse plain English.\nNever push on Fridays.\n".encode()
    path.write_bytes(raw)
    lo = raw.index(b"Never")
    use = raw.index(b"Use")
    hi = lo + len(b"Never push on Fridays.")
    good = dict(quote="Never push on Fridays.", path=str(path), byte_lo=lo, byte_hi=hi, line_lo=5, line_hi=5)
    return [
        (good, "admitted"),
        (dict(good, byte_lo=lo + 1), "span_mismatch"),
        (dict(good, byte_hi=hi + 5), "span_mismatch"),
        (dict(good, line_lo=4, line_hi=4), "span_mismatch"),
        (dict(good, byte_lo=0, byte_hi=len(raw) + 10), "span_mismatch"),
        (dict(good, quote="Always push on Fridays."), "span_mismatch"),
        (dict(quote="Never push on Fridays.", path=str(path)), "admitted"),
        (dict(quote="Never push on Mondays.", path=str(path)), "quote_not_in_source"),
        (dict(good, path=str(tmp_path / "missing.md")), "missing_source"),
        (dict(quote="Never push on Fridays.", path=str(path), line_lo=5, line_hi=5), "admitted"),
        (dict(quote="Never push on Fridays.", path=str(path), line_lo=4, line_hi=4), "span_mismatch"),
        (dict(quote="Never push on Fridays.", path=str(path), line_lo=9), "span_mismatch"),
        (dict(good, quote="se plain English.", byte_lo=use + 1, byte_hi=use + 18, line_lo=4, line_hi=4), "span_mismatch"),
        (dict(good, quote="Never push on Fri", byte_hi=lo + 17), "span_mismatch"),
    ]


def test_adversarial_claims_fail_closed_with_reason_codes(tmp_path):
    cases = ADVERSARIAL + file_cases(tmp_path)
    rejected = 0
    for kwargs, want in cases:
        admitted, reason = claim_admission.admit(**kwargs)
        assert (reason or "admitted") == want, kwargs
        assert admitted == (want == "admitted")
        assert not reason or reason in claim_admission.REASONS
        rejected += not admitted
    bad = sum(want != "admitted" for _, want in cases)
    assert rejected == bad and bad >= 15
    print(f"claim admission: {rejected}/{bad} adversarial claims rejected")


def test_decide_rejects_bad_windows_and_capture_keeps_only_grounded_lines(tmp_path):
    folder = ledger.book(tmp_path, "private")
    for start, end, reason in ((at(2), at(1), "future_valid_from_after_valid_until"),
                               ("2026-12-01", None, "invalid_temporal_window"),
                               ("0001-01-01T00:00:00+05:00", None, "invalid_temporal_window")):
        with pytest.raises(ValueError, match=reason):
            ledger.decide(folder, "bad-window", "Words.", valid_from=start, valid_until=end)
    assert ledger.load(folder) == []
    written = ledger.capture(folder, "rule: staging-host: The staging box is kestrel.", source="t")
    assert [d.quote for d in written] == ["The staging box is kestrel."]
    outcomes = owner_memory.observe(tmp_path / "om", "Please talk to me in plain English, no jargon.", findings=[])
    assert ("promoted", outcomes[0][1]) == outcomes[0]


def owner_rule(store, root, eid, text, key=None, **window):
    path = root / f"{eid}.md"
    path.write_text(text, encoding="utf-8")
    span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(text.encode()), line_lo=1, line_hi=1,
                sha256=hashlib.sha256(text.encode()).hexdigest())
    store.checkpoint(dict(fid="rules"), [dict(eid=eid, fid="rules", native_id=eid, revision="1", tier=0, text=text,
                                              event_time=at(-1), ref=dict(local_owner_file=True))], [span])
    return live_cards.record_rule(store, key or "owner-ledger:" + eid, eid, scope="global", stream=eid, **window)


def test_record_rule_rejects_span_mismatch_and_bad_window(tmp_path):
    store = EventStore(tmp_path)
    try:
        path = tmp_path / "drift.md"
        text = "Use green."
        path.write_text("x" + text, encoding="utf-8")
        span = dict(sid="d", eid="d", source_path=str(path), byte_lo=0, byte_hi=len(text), line_lo=1, line_hi=1,
                    sha256=hashlib.sha256(text.encode()).hexdigest())
        store.checkpoint(dict(fid="rules"), [dict(eid="d", fid="rules", native_id="d", revision="1", tier=0, text=text,
                                                  ref=dict(local_owner_file=True))], [span])
        with pytest.raises(ValueError, match="span_mismatch"):
            live_cards.record_rule(store, "owner-ledger:drift", "d", scope="global")
        with pytest.raises(ValueError, match="future_valid_from_after_valid_until"):
            owner_rule(store, tmp_path, "inverted", "Use blue.", valid_from=at(2), valid_until=at(1))
        tone = "Use greenish tones."
        (tmp_path / "tone.md").write_text(tone, encoding="utf-8")
        store.checkpoint(dict(fid="rules"), [dict(eid="g", fid="rules", native_id="g", revision="1", tier=0, text=tone)],
                         [dict(sid="g", eid="g", source_path=str(tmp_path / "tone.md"), byte_lo=0, byte_hi=len(tone),
                               line_lo=1, line_hi=1, sha256=hashlib.sha256(tone.encode()).hexdigest())])
        with pytest.raises(ValueError, match="claim rejected: quote_not_in_source"):
            live_cards.record_rule(store, "tone", "g", "Use green")
        (tmp_path / "tone.md").unlink()
        with pytest.raises(ValueError, match="claim rejected: missing_source"):
            live_cards.record_rule(store, "tone", "g", "Use greenish tones.")
        assert live_cards.rule_history(store) == []
    finally:
        store.close()


def test_live_router_drops_expired_and_unstarted_rules_without_rebuild(tmp_path):
    store = EventStore(tmp_path)
    views = tmp_path / "views"
    try:
        owner_rule(store, tmp_path, "freeze", "Code freeze until the audit lands.", valid_until=at(1))
        owner_rule(store, tmp_path, "launch", "Launch copy uses the new name.", valid_from=at(2))
        owner_rule(store, tmp_path, "plain", "Always write in plain English.")
        live_cards.materialize_views(store, views, now=N)
        owner = (views / "owner-card-global.txt").read_text()
        assert "Code freeze" in owner and "Launch copy" not in owner and "plain English" in owner
        held = json.loads((views / live_cards.OWNER_CARD).read_text())
        assert "\n".join(e["text"] for e in held["entries"]) + "\n" == owner
        assert any(e["valid_until"] for e in held["entries"])
        packet = card_router.route_prompt(views, "code freeze audit", now=N)
        assert "Code freeze" in packet
        later = card_router.route_prompt(views, "code freeze audit", now=N + 1.5 * DAY)
        assert "Code freeze" not in later and "plain English" in later
        assert "Code freeze" not in card_router.route_prompt(views, "keep going", now=N + 1.5 * DAY, clean_slate=True)
        (views / "owner-card-global.txt").write_text("Code freeze until the audit lands.\n")
        assert "Code freeze" not in card_router.route_prompt(views, "code freeze audit", now=N + 1.5 * DAY)
        live_cards.materialize_views(store, views, now=N + 3 * DAY)
        rebuilt = card_router.route_prompt(views, "launch copy name", now=N + 3 * DAY)
        assert "Launch copy" in rebuilt and "Code freeze" not in rebuilt
        assert "Launch copy" not in card_router.route_prompt(views, "launch copy name", now=N + 1.9 * DAY)
    finally:
        store.close()


def test_a_scheduled_rule_revision_does_not_hide_the_one_in_force(tmp_path):
    store = EventStore(tmp_path)
    views = tmp_path / "views"
    try:
        owner_rule(store, tmp_path, "tues", "Deploy on Tuesdays.", key="owner-ledger:deploy-day")
        owner_rule(store, tmp_path, "thurs", "Deploy on Thursdays.", key="owner-ledger:deploy-day", valid_from=at(2))
        live_cards.materialize_views(store, views, now=N)
        owner = (views / "owner-card-global.txt").read_text()
        assert "Tuesdays" in owner and "Thursdays" not in owner
        live_cards.materialize_views(store, views, now=N + 3 * DAY)
        owner = (views / "owner-card-global.txt").read_text()
        assert "Thursdays" in owner and "Tuesdays" not in owner
        live_cards.retire_rule(store, "owner-ledger:deploy-day", "thurs")
        for when in (N, N + 3 * DAY):
            live_cards.materialize_views(store, views, now=when)
            assert "Deploy" not in (views / "owner-card-global.txt").read_text()
        assert json.loads((views / live_cards.OWNER_CARD).read_text()) == dict(entries=[])
    finally:
        store.close()


def test_owner_card_and_windows_are_read_from_one_snapshot(tmp_path):
    views = tmp_path / "views"
    views.mkdir()
    (views / "owner-card-global.txt").write_text("Legacy rule.\n")
    assert card_router.load_owner(views) == ("Legacy rule.\n", [])
    entries = [dict(text="Old rule.", valid_from=None, valid_until=at(-1))]
    (views / live_cards.OWNER_CARD).write_text(json.dumps(dict(entries=entries)))
    (views / "owner-card-global.txt").write_text("Old rule.\nNew rule.\n")
    text, entries = card_router.load_owner(views)
    assert text == "Old rule.\n"
    assert card_router.owner_in_force(text, entries, N) == ""
    for broken in ("{broken", "[]", json.dumps(dict(entries=[1]))):
        (views / live_cards.OWNER_CARD).write_text(broken)
        assert card_router.load_owner(views) == ("", [])


def test_a_multi_line_owner_entry_expires_whole():
    entries = [dict(text="Freeze deploys.\n  Until the audit lands.", valid_from=None, valid_until=at(1)),
               dict(text="Use plain English.", valid_from=None, valid_until=None)]
    text = "\n".join(e["text"] for e in entries) + "\n"
    assert card_router.owner_in_force(text, entries, N) == text
    assert card_router.owner_in_force(text, entries, N + 2 * DAY) == "Use plain English.\n"


def test_live_rule_windows_use_the_wall_clock_on_an_idle_store(tmp_path):
    store = EventStore(tmp_path)
    try:
        owner_rule(store, tmp_path, "freeze", "Freeze deploys for the audit.", key="audit-freeze", valid_until=at(-0.5))
        owner_rule(store, tmp_path, "launch", "Launch deploys use the new name.", key="launch-name", valid_from=at(-0.5))
        keys = {rule["rule_key"] for rule in live_cards.resolve_streams(store)["global_rules"]}
        assert keys == {"launch-name"}
        assert [m["rule_key"] for m in rule_ops.match_active_rules(store, ["deploys"])] == ["launch-name"]
    finally:
        store.close()


def test_watcher_rebuilds_when_a_live_rule_window_edge_passes(tmp_path, monkeypatch):
    folder = ledger.book(tmp_path, "private")
    store = EventStore(tmp_path)
    try:
        owner_rule(store, tmp_path, "launch", "Launch copy uses the new name.", key="launch-copy", valid_from=at(2))
        assert [live_cards.window_edges_passed(store, N + d * DAY) for d in (0, 3)] == [0, 1]
    finally:
        store.close()
    om = dict(folder=folder, db=tmp_path / "absent.sqlite", roots=())
    watch_cmd._live_views_pass(om, 0)
    watch_cmd._live_views_pass(om, 1)
    assert om["views_at"] == 0 and "Launch copy" not in (folder / "views/owner-card-global.txt").read_text()

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return N + 3 * DAY

    monkeypatch.setattr(watch_cmd, "datetime", Later)
    watch_cmd._live_views_pass(om, 2)
    assert om["views_at"] == 2 and "Launch copy" in (folder / "views/owner-card-global.txt").read_text()


def test_watcher_syncs_the_ledger_window_into_live_cards(tmp_path):
    folder = ledger.book(tmp_path, "private")
    ledger.decide(folder, "freeze", "Code freeze until the audit lands.", valid_until=at(1))
    ledger.decide(folder, "naming", "Call the product Coldbox.", decided=at(-4))
    ledger.decide(folder, "naming", "Call the product Coldframe.", decided=at(-1), valid_from=at(2))
    watch_cmd._live_views_pass(dict(folder=folder, db=tmp_path / "absent.sqlite", roots=()), 0)
    views = folder / "views"
    owner = (views / "owner-card-global.txt").read_text()
    assert "Code freeze" in owner and "Coldbox" in owner and "Coldframe" not in owner
    stale = card_router.route_prompt(views, "product name code freeze", now=N + 2.5 * DAY)
    assert "Code freeze" not in stale and "Coldbox" not in stale
    store = EventStore(tmp_path)
    try:
        rules = {row["rule"]["rule_key"]: row["rule"] for row in live_cards.rule_history(store)}
    finally:
        store.close()
    assert rules["owner-ledger:naming"]["valid_until"] == at(2)


def test_latency_warm_router_and_admission(tmp_path):
    store = EventStore(tmp_path)
    views = tmp_path / "views"
    try:
        for i in range(12):
            owner_rule(store, tmp_path, f"rule{i}", f"Rule number {i} keeps deploys on Tuesdays.",
                       **({"valid_until": at(1 + i)} if i % 2 else {"valid_from": at(-i - 1)}))
        live_cards.materialize_views(store, views, now=N)
    finally:
        store.close()
    snapshot = card_router.load_views(views)
    for _ in range(20):
        card_router.route_snapshot(snapshot, "which day do deploys happen", now=N)
    samples = []
    for _ in range(300):
        started = time.perf_counter()
        card_router.route_snapshot(snapshot, "which day do deploys happen", now=N)
        samples.append((time.perf_counter() - started) * 1000)
    router_p50 = statistics.median(samples)
    source = "Please keep deploys on Tuesdays and never push on Fridays. " * 20
    path = tmp_path / "rule.md"
    path.write_text("Never push on Fridays.\n", encoding="utf-8")
    admission = []
    for i in range(1000):
        started = time.perf_counter()
        if i % 2:
            claim_admission.admit("never push on Fridays.", source_text=source, valid_from=at(-1), valid_until=at(1))
        else:
            claim_admission.admit("Never push on Fridays.", path=str(path), byte_lo=0, byte_hi=22, line_lo=1, line_hi=1)
        admission.append((time.perf_counter() - started) * 1000)
    admission_p50 = statistics.median(admission)
    print(f"latency: router p50 {router_p50:.3f} ms, admission p50 {admission_p50:.4f} ms")
    assert router_p50 < 2.5
    assert admission_p50 < 0.2
