import hashlib
import io
import json
import os
import sqlite3
import time
from collections import Counter
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from coldmemory import card_router, garden_cmd, live_cards, missed_hunt, rule_ops
from coldmemory.event_log import EventStore

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / 'store')
    yield value
    value.close()


def add(store, eid, text, tier=0, stream='general', kind='message'):
    spans = []
    if tier == 0:
        spans = [dict(sid=eid, eid=eid, source_path='owner.jsonl', byte_lo=0, byte_hi=len(text.encode()),
                      line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())]
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=tier,
                                             event_time=NOW.isoformat(), kind=kind, text=text,
                                             ref=dict(stream_id=stream))], spans)
    return eid


def span_card(path, lo=0, hi=None):
    raw = path.read_bytes()[lo:hi]
    hi = lo + len(raw)
    span = dict(sid='s', eid='e', source_path=str(path), byte_lo=lo, byte_hi=hi, line_lo=1, line_hi=1,
                sha256=hashlib.sha256(raw).hexdigest())
    item = dict(eid='e', quote=raw[:40].decode(), spans=[span], timestamp=NOW.isoformat())
    return dict(sid='s', updated_at=NOW.isoformat(), spans=[span], slot_a=[], slot_b=[item], slot_c=[])


def bump_mtime(path):
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def test_stat_validated_span_cache_is_faster_and_fails_closed(tmp_path):
    source = tmp_path / 'big.md'
    source.write_bytes(b'stable owner words. ' * 200_000)
    card = span_card(source)
    live_cards._SPAN_CACHE.clear()
    start = time.perf_counter()
    assert live_cards.verify_card_spans(card, deadline_ms=10_000, now=NOW)['spans']
    cold = time.perf_counter() - start
    warm = []
    for _ in range(5):
        start = time.perf_counter()
        assert live_cards.verify_card_spans(card, deadline_ms=10_000, now=NOW)['spans']
        warm.append(time.perf_counter() - start)
    assert cold > 3 * min(warm)
    assert live_cards.render_evidence(card['slot_b'][0]).startswith('- "stable owner words.')

    data = bytearray(source.read_bytes())
    data[0:6] = b'CHANGE'
    source.write_bytes(bytes(data))
    bump_mtime(source)
    result = live_cards.verify_card_spans(card, deadline_ms=10_000, now=NOW)
    assert result['spans'] == [] and result['invalid_spans'][0]['reason'] == 'changed span'
    assert live_cards.render_evidence(card['slot_b'][0]) == ''

    source.unlink()
    result = live_cards.verify_card_spans(card, deadline_ms=10_000, now=NOW)
    assert result['spans'] == [] and result['slot_b'] == []
    assert live_cards.render_evidence(card['slot_b'][0]) == ''


def test_span_cache_misses_on_replaced_file_and_stays_bounded(tmp_path):
    source = tmp_path / 'note.md'
    source.write_text('keep this exact line\n', encoding='utf-8')
    card = span_card(source)
    live_cards._SPAN_CACHE.clear()
    assert live_cards.verify_card_spans(card, now=NOW)['spans']
    replacement = tmp_path / 'other.md'
    replacement.write_text('a different line here\n', encoding='utf-8')
    os.replace(replacement, source)
    assert live_cards.verify_card_spans(card, now=NOW)['spans'] == []
    for n in range(live_cards._SPAN_CACHE_MAX + 10):
        live_cards._SPAN_CACHE[('x', n, n, 'h')] = (0, 0, b'')
    source.write_text('keep this exact line\n', encoding='utf-8')
    live_cards._span_bytes(str(source), card['spans'][0])
    assert len(live_cards._SPAN_CACHE) <= live_cards._SPAN_CACHE_MAX
    live_cards._SPAN_CACHE.clear()


def test_links_query_verifies_each_card_at_most_once(tmp_path, monkeypatch):
    store = EventStore(tmp_path)
    try:
        index = tmp_path / 'reading-index.md'
        index.write_text('# Reading room\n- Attention paper for essays drafting\n', encoding='utf-8')
        raw = index.read_bytes().splitlines()[1]
        lo = len(index.read_bytes().splitlines(keepends=True)[0])
        span = dict(sid='room', eid='room', source_path=str(index), byte_lo=lo, byte_hi=lo + len(raw),
                    line_lo=2, line_hi=2, sha256=hashlib.sha256(raw).hexdigest())
        store.checkpoint(dict(fid='test'), [dict(eid='room', fid='test', native_id='room', revision='1', tier=1,
                                                 kind='probe', text=raw.decode(), event_time=NOW.isoformat(),
                                                 native_locator=str(index), ref=dict(stream_id='reading-room', probe=True))], [span])
        essay = tmp_path / 'essay.md'
        essay.write_text('Essays need quoted sources.', encoding='utf-8')
        store.checkpoint(dict(fid='test'), [dict(eid='essay', fid='test', native_id='essay', revision='1', tier=0,
                                                 event_time=NOW.isoformat(), kind='decision', text=essay.read_text(),
                                                 ref=dict(stream_id='essays', local_owner_file=True))],
                         [dict(sid='essay', eid='essay', source_path=str(essay), byte_lo=0, byte_hi=essay.stat().st_size,
                               line_lo=1, line_hi=1, sha256=hashlib.sha256(essay.read_bytes()).hexdigest())])
        views = tmp_path / '_ledger/private/views'
        live_cards.materialize_views(store, views, NOW)
        snapshot = card_router.load_views(views)
    finally:
        store.close()
    calls = Counter()
    real = live_cards.verify_card_spans

    def counting(card, *args, **kwargs):
        calls[card['sid']] += 1
        return real(card, *args, **kwargs)

    monkeypatch.setattr(live_cards, 'verify_card_spans', counting)
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', now=NOW)
    assert 'Attention paper for essays drafting' in packet
    assert calls['reading-room'] == 1
    assert max(calls.values()) == 1
    live_cards._SPAN_CACHE.clear()
    start = time.perf_counter()
    card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', now=NOW)
    first = time.perf_counter() - start
    best = min(_timed(lambda: card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', now=NOW))
               for _ in range(10))
    assert live_cards._SPAN_CACHE and first < 0.1 and best < 0.1


def _timed(call):
    start = time.perf_counter()
    call()
    return time.perf_counter() - start


@pytest.mark.parametrize('text', [
    "I don't care about blue headers anymore",
    'Please drop the rule about blue headers',
    'stop enforcing blue headers',
    'retire the rule on blue headers',
    'forget the rule about blue headers',
    'remove the rule about blue headers',
    'I no longer need the rule about blue headers',
])
def test_detect_retirement_intent(text):
    intent = rule_ops.detect_retirement_intent(text)
    assert intent['matched'] and {'blue', 'headers'} <= set(intent['topic_terms'])


def test_detect_retirement_intent_ignores_ordinary_text():
    assert rule_ops.detect_retirement_intent('Use blue headers for every page.') == {'matched': False, 'topic_terms': []}


def seed_rules(store):
    add(store, 'blue', 'Always use blue headers.')
    add(store, 'tabs', 'Indent code with tabs.')
    live_cards.record_rule(store, 'color', 'blue', stream='design')
    live_cards.record_rule(store, 'indent', 'tabs', scope='global', stream='style')


def active_keys(store):
    views = live_cards.resolve_streams(store)
    keys = {rule['rule_key'] for rule in views['global_rules']}
    return keys | {rule['rule_key'] for card in views['streams'].values() for rule in card['slot_a']}


def test_match_active_rules_ranks_global_and_topic_rules(store):
    seed_rules(store)
    assert rule_ops.match_active_rules(store, ['blue', 'headers'])[0]['rule_key'] == 'color'
    top = rule_ops.match_active_rules(store, ['tabs'])[0]
    assert (top['rule_key'], top['scope'], top['stream']) == ('indent', 'global', 'style')
    assert rule_ops.match_active_rules(store, ['unrelated']) == []


def test_plain_english_retirement_needs_t0_and_undo_restores(store):
    seed_rules(store)
    ask = 'Please drop the rule about blue headers.'
    for eid, tier in (('agent2', 2), ('agent3', 3)):
        add(store, eid, ask, tier=tier)
        with pytest.raises(ValueError):
            rule_ops.retire_rule_plain_english(store, eid, ask)
    add(store, 'owner-ask', ask)
    with pytest.raises(ValueError):
        rule_ops.retire_rule_plain_english(store, 'owner-ask', 'drop the rule about tabs')
    assert len(live_cards.rule_history(store)) == 2

    preview = rule_ops.retire_rule_plain_english(store, 'owner-ask', ask, dry_run=True)
    assert preview['rule_key'] == 'color' and 'color' in active_keys(store)
    receipt = rule_ops.retire_rule_plain_english(store, 'owner-ask', ask)
    assert receipt['rule_key'] == 'color' and receipt['retired_quote'] == 'Always use blue headers.'
    assert receipt['witness_eid'] == 'owner-ask' and receipt['undo_possible'] is True
    assert active_keys(store) == {'indent'}
    edge = store.db.execute("SELECT * FROM edge WHERE relation='retracts'").fetchone()
    assert edge['right_id'] == 'rule:color:blue'

    with pytest.raises(ValueError):
        rule_ops.undo_rule_retirement(store, 'color', 'agent2')
    add(store, 'owner-undo', 'Bring back the blue headers rule.')
    rule_ops.undo_rule_retirement(store, 'color', 'owner-undo')
    assert active_keys(store) == {'color', 'indent'}
    assert [row['action'] for row in live_cards.rule_history(store, 'color')] == ['record', 'retire', 'restore']
    with pytest.raises(ValueError):
        rule_ops.undo_rule_retirement(store, 'color', 'owner-undo')
    with pytest.raises(sqlite3.IntegrityError):
        store.db.execute('DELETE FROM rule_audit')
    store.db.rollback()


def test_plain_english_retirement_refuses_ties_and_misses(store):
    add(store, 'a', 'Blue buttons only.')
    add(store, 'b', 'Blue links only.')
    live_cards.record_rule(store, 'buttons', 'a')
    live_cards.record_rule(store, 'links', 'b')
    add(store, 'tie', 'stop enforcing blue')
    with pytest.raises(ValueError, match='ambiguous'):
        rule_ops.retire_rule_plain_english(store, 'tie', 'stop enforcing blue')
    add(store, 'miss', 'stop enforcing purple')
    assert 'error' in rule_ops.retire_rule_plain_english(store, 'miss', 'stop enforcing purple', dry_run=True)
    with pytest.raises(ValueError, match='no active rule'):
        rule_ops.retire_rule_plain_english(store, 'miss', 'stop enforcing purple')
    assert {row['action'] for row in live_cards.rule_history(store)} == {'record'}


def test_missed_hunt_learns_recalls_and_fails_closed(tmp_path):
    store_root = tmp_path / 'store'
    notes = tmp_path / 'notes'
    notes.mkdir()
    target = notes / 'deploy.md'
    target.write_text('# Deploy\nRun the release checklist before shipping.\n', encoding='utf-8')
    missed_hunt.record_missed_hunt(store_root, 'private', 'Where is the release checklist?', target, line_lo=2,
                                   snippet='Run the release checklist before shipping.')
    missed_hunt.record_missed_hunt(store_root, 'private', 'where is the release checklist', target, line_lo=2)
    db_path = store_root / '_ledger/private/missed_hunts.sqlite'
    assert db_path.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(db_path) as db:
        rows = db.execute('SELECT topic_terms_json, resolved_path, hits FROM hunt').fetchall()
    assert rows == [(json.dumps(['checklist', 'release']), str(target.resolve()), 2)]

    found = missed_hunt.lookup_missed_hunts(store_root, 'private', 'what was on our release checklist again?')
    assert found == [dict(path=str(target.resolve()), line_lo=2, hits=2, score=1.0)]
    assert missed_hunt.lookup_missed_hunts(store_root, 'private', 'favorite pizza toppings') == []
    best = min(_timed(lambda: missed_hunt.lookup_missed_hunts(store_root, 'private', 'release checklist'))
               for _ in range(20))
    assert best < 0.1

    link = notes / 'link.md'
    link.symlink_to(target)
    with pytest.raises(ValueError):
        missed_hunt.record_missed_hunt(store_root, 'private', 'release checklist link', link)
    with pytest.raises(ValueError):
        missed_hunt.record_missed_hunt(store_root, 'private', 'release checklist', notes / 'missing.md')
    with pytest.raises(ValueError):
        missed_hunt.record_missed_hunt(store_root, 'public', 'release checklist', target)

    target.unlink()
    assert missed_hunt.lookup_missed_hunts(store_root, 'private', 'release checklist') == []


def garden_args(store, **extra):
    base = dict(path=[str(store)], store=str(store), scope='private', quarantine=False, quarantine_all=False,
                include_active=False, usage_log=str(store.parent / 'usage.jsonl'), no_usage=False, cold_days=30, dry_run=False, strict=False,
                markdown=False, json=True, stage='report', undo_quarantine=None, min_age_days=14)
    base.update(extra)
    return SimpleNamespace(**base)


def tree_digest(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob('*')) if p.is_file()}


def run_json(args):
    out = io.StringIO()
    assert garden_cmd.run(args, out=out) == 0
    return json.loads(out.getvalue())


def test_garden_three_stages_are_reversible_and_never_touch_ledger_or_rules(tmp_path):
    store = tmp_path / 'store'
    (store / 'notes').mkdir(parents=True)
    store.chmod(0o700)
    (store / 'rules').mkdir()
    (store / '_ledger/private/rules').mkdir(parents=True)
    stale = store / 'notes/stale.md'
    stale.write_text('# Old plan\nSee `gone.py:3` for details.\n', encoding='utf-8')
    (store / 'notes/pinned.md').write_text('---\npinned: true\n---\n# Pinned\nSee `gone.py:4`.\n', encoding='utf-8')
    (store / 'notes/fine.md').write_text('# Fine\nNothing stale here.\n', encoding='utf-8')
    (store / 'rules/owner.md').write_text('# Rule\nSee `gone.py:5`.\n', encoding='utf-8')
    (store / '_ledger/private/decision.md').write_text('# Decision\nSee `gone.py:6`.\n', encoding='utf-8')
    (store / '_ledger/private/rules/plain.md').write_text('# Plain\nSee `gone.py:7`.\n', encoding='utf-8')
    protected = {name: digest for name, digest in tree_digest(store).items()
                 if name.startswith(('_ledger', 'rules', 'notes/pinned', 'notes/fine'))}
    before = tree_digest(store)
    stale_bytes = stale.read_bytes()

    report = run_json(garden_args(store))
    assert {f['file'] for f in report['findings'] if f['category'] == 'stale_citation'} >= {'notes/stale.md', '_ledger/private/decision.md'}
    assert tree_digest(store) == before

    preview = run_json(garden_args(store, stage='quarantine', dry_run=True))
    assert [entry['original'] for entry in preview['moved']] == [str(stale)]
    assert tree_digest(store) == before

    moved = run_json(garden_args(store, stage='quarantine'))
    batch = moved['batch_id']
    assert [entry['original'] for entry in moved['moved']] == [str(stale)]
    reasons = {item['file']: item['reason'] for item in moved['skipped']}
    assert reasons['notes/pinned.md'] == 'pinned owner note'
    assert reasons['rules/owner.md'] == reasons['_ledger/private/decision.md'] == 'protected ledger or rules file'
    assert not stale.exists()
    batch_dir = store / '_ledger/private/quarantine' / batch
    manifest = json.loads((batch_dir / 'manifest.json').read_text())
    assert manifest['files'][0]['sha256'] == hashlib.sha256(stale_bytes).hexdigest()
    assert {k: v for k, v in tree_digest(store).items() if k in protected} == protected

    out = io.StringIO()
    assert garden_cmd.run(garden_args(store, json=False, undo_quarantine=batch), out=out) == 0
    assert stale.read_bytes() == stale_bytes and not batch_dir.exists()
    assert tree_digest(store) == before

    second = run_json(garden_args(store, stage='quarantine'))['batch_id']
    assert run_json(garden_args(store, stage='clean'))['kept'] == [second]
    created = json.loads((store / '_ledger/private/quarantine' / second / 'manifest.json').read_text())['created_at']
    early = garden_cmd.clean_stage(store, 'private', min_age_days=14, now_ts=created + 13 * 86400)
    assert early['deleted'] == [] and (store / '_ledger/private/quarantine' / second).is_dir()
    late = garden_cmd.clean_stage(store, 'private', min_age_days=14, now_ts=created + 14 * 86400)
    assert late['deleted'] == [second] and not (store / '_ledger/private/quarantine' / second).exists()
    assert {k: v for k, v in tree_digest(store).items() if k in protected} == protected
    with pytest.raises(ValueError):
        garden_cmd.clean_stage(store, 'private', min_age_days=-1)
    with pytest.raises(ValueError):
        garden_cmd.undo_quarantine(store, 'private', '../escape')


def test_garden_undo_refuses_to_overwrite_a_recreated_note(tmp_path):
    store = tmp_path / 'store'
    (store / 'notes').mkdir(parents=True)
    store.chmod(0o700)
    stale = store / 'notes/stale.md'
    stale.write_text('# Old\nSee `gone.py:1`.\n', encoding='utf-8')
    batch = run_json(garden_args(store, stage='quarantine'))['batch_id']
    stale.write_text('new owner text\n', encoding='utf-8')
    with pytest.raises(ValueError, match='refusing to overwrite'):
        garden_cmd.undo_quarantine(store, 'private', batch)
    assert stale.read_text() == 'new owner text\n'
    assert (store / '_ledger/private/quarantine' / batch / 'manifest.json').is_file()


def test_span_cache_misses_on_same_size_rewrite_with_preserved_mtime(tmp_path):
    source = tmp_path / 'note.md'
    source.write_text('owner says ship on friday\n', encoding='utf-8')
    card = span_card(source)
    live_cards._SPAN_CACHE.clear()
    assert live_cards.verify_card_spans(card, now=NOW)['spans']
    kept = source.stat()

    swap = tmp_path / 'swap.md'
    swap.write_text('owner says ship on monday\n', encoding='utf-8')
    os.utime(swap, ns=(kept.st_atime_ns, kept.st_mtime_ns))
    os.replace(swap, source)
    assert source.stat().st_size == kept.st_size and source.stat().st_mtime_ns == kept.st_mtime_ns
    assert live_cards.verify_card_spans(card, now=NOW)['spans'] == []

    source.write_text('owner says ship on friday\n', encoding='utf-8')
    card = span_card(source)
    assert live_cards.verify_card_spans(card, now=NOW)['spans']
    kept = source.stat()
    time.sleep(0.05)
    with open(source, 'r+b') as handle:
        handle.write(b'OWNER')
    os.utime(source, ns=(kept.st_atime_ns, kept.st_mtime_ns))
    assert source.stat().st_mtime_ns == kept.st_mtime_ns
    assert live_cards.verify_card_spans(card, now=NOW)['spans'] == []
    live_cards._SPAN_CACHE.clear()


@pytest.mark.parametrize('text', [
    'Do not drop the rule about blue headers',
    "don't remove the rule about blue headers",
    'never retire the rule on blue headers',
    'Keep the rule about blue headers, do not stop enforcing it',
])
def test_negated_retirement_is_not_intent(text):
    assert rule_ops.detect_retirement_intent(text)['matched'] is False


def test_partial_topic_overlap_cannot_retire_a_different_rule(store):
    seed_rules(store)
    assert rule_ops.match_active_rules(store, ['blue', 'footers']) == []
    assert [m['rule_key'] for m in rule_ops.match_active_rules(store, ['blue', 'headers'])] == ['color']
    add(store, 'footers', 'Drop the rule about blue footers.')
    with pytest.raises(ValueError, match='no active rule'):
        rule_ops.retire_rule_plain_english(store, 'footers', 'Drop the rule about blue footers.')
    assert active_keys(store) == {'color', 'indent'}


def test_undo_needs_an_owner_message_asking_to_restore_that_rule(store):
    seed_rules(store)
    add(store, 'ask', 'Drop the rule about blue headers.')
    rule_ops.retire_rule_plain_english(store, 'ask', 'Drop the rule about blue headers.')
    add(store, 'lunch', 'Lunch is at noon on Fridays.')
    add(store, 'other', 'Restore the tabs rule.')
    for eid in ('lunch', 'other'):
        with pytest.raises(ValueError, match='does not ask to restore'):
            rule_ops.undo_rule_retirement(store, 'color', eid)
    assert active_keys(store) == {'indent'}
    add(store, 'back', 'Please bring back blue headers.')
    rule_ops.undo_rule_retirement(store, 'color', 'back')
    assert active_keys(store) == {'color', 'indent'}


def test_missed_hunt_rejects_linked_folders_and_handles_uri_characters(tmp_path):
    store_root = tmp_path / 'odd #name?' / 'store'
    real = tmp_path / 'real'
    real.mkdir()
    target = real / 'plan.md'
    target.write_text('Release checklist lives here.\n', encoding='utf-8')
    linked = tmp_path / 'linked'
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(ValueError):
        missed_hunt.record_missed_hunt(store_root, 'private', 'release checklist', linked / 'plan.md')
    missed_hunt.record_missed_hunt(store_root, 'private', 'release checklist', target)
    assert missed_hunt.lookup_missed_hunts(store_root, 'private', 'release checklist')[0]['path'] == str(target)
    target.unlink()
    target.symlink_to(tmp_path / 'elsewhere.md')
    (tmp_path / 'elsewhere.md').write_text('swapped\n', encoding='utf-8')
    assert missed_hunt.lookup_missed_hunts(store_root, 'private', 'release checklist') == []


def stale_store(tmp_path):
    store = tmp_path / 'store'
    (store / 'notes').mkdir(parents=True)
    store.chmod(0o700)
    for name in ('one', 'two'):
        (store / f'notes/{name}.md').write_text(f'# {name}\nSee `gone.py:1`.\n', encoding='utf-8')
    return store


def test_garden_quarantine_rejects_bypass_flags_and_negative_age(tmp_path):
    store = stale_store(tmp_path)
    before = tree_digest(store)
    for flag in ('quarantine', 'quarantine_all', 'include_active', 'no_usage'):
        with pytest.raises(ValueError, match='cannot be combined'):
            garden_cmd.run(garden_args(store, stage='quarantine', **{flag: True}), out=io.StringIO())
    for stage in garden_cmd.STAGES:
        with pytest.raises(ValueError, match='min-age-days'):
            garden_cmd.run(garden_args(store, stage=stage, min_age_days=-1), out=io.StringIO())
    with pytest.raises(ValueError, match='explicit notes folder'):
        garden_cmd.run(garden_args(store, stage='quarantine', path=[]), out=io.StringIO())
    assert tree_digest(store) == before


def test_garden_quarantine_skips_contradictions_and_unlisted_roots(tmp_path):
    store = stale_store(tmp_path)
    (store / 'notes/a.md').write_text('---\ntopic: deploy\n---\n# A\nSee `gone.py:2`.\n', encoding='utf-8')
    (store / 'notes/b.md').write_text('---\ntopic: deploy\n---\n# B\n', encoding='utf-8')
    report = garden_cmd.garden_vaults([store], use_usage=False)
    assert any(f['category'] == 'contradiction' for f in report['findings'])
    other = tmp_path / 'elsewhere'
    result = garden_cmd.quarantine_stage(report, store=store, notes_roots=[other], dry_run=True)
    assert result['moved'] == []
    result = garden_cmd.quarantine_stage(report, store=store, notes_roots=[store], dry_run=True)
    moved = {entry['file'] for entry in result['moved']}
    assert moved == {'notes/one.md', 'notes/two.md'}
    contested = [f for f in report['findings'] if f['category'] == 'contradiction'][0]['file']
    assert {'file': contested, 'reason': 'has other findings to review first'}.items() <= next(
        item for item in result['skipped'] if item['file'] == contested).items()


def test_garden_manifest_is_written_before_moves_and_recovers_after_a_crash(tmp_path, monkeypatch):
    store = stale_store(tmp_path)
    before = tree_digest(store)
    real_move = garden_cmd._move_no_clobber
    seen = []

    def crash_on_second(src, dst):
        manifest = json.loads((dst.parent.parent / 'manifest.json').read_text())
        seen.append([entry['status'] for entry in manifest['files']])
        if len(seen) == 2:
            raise OSError('simulated crash')
        real_move(src, dst)

    monkeypatch.setattr(garden_cmd, '_move_no_clobber', crash_on_second)
    report = garden_cmd.garden_vaults([store], use_usage=False)
    with pytest.raises(OSError, match='simulated crash'):
        garden_cmd.quarantine_stage(report, store=store, notes_roots=[store])
    assert seen == [['pending', 'pending'], ['quarantined', 'pending']]
    monkeypatch.setattr(garden_cmd, '_move_no_clobber', real_move)
    batch = next((store / '_ledger/private/quarantine').iterdir()).name
    garden_cmd.undo_quarantine(store, 'private', batch)
    assert tree_digest(store) == before


def test_garden_undo_refuses_a_symlinked_parent_folder(tmp_path):
    store = tmp_path / 'store'
    (store / 'notes/deep').mkdir(parents=True)
    store.chmod(0o700)
    note = store / 'notes/deep/old.md'
    note.write_text('# Old\nSee `gone.py:1`.\n', encoding='utf-8')
    batch = run_json(garden_args(store, stage='quarantine'))['batch_id']
    (store / 'notes/deep').rmdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (store / 'notes/deep').symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match='unsafe restore destination'):
        garden_cmd.undo_quarantine(store, 'private', batch)
    assert list(outside.iterdir()) == []
    assert (store / '_ledger/private/quarantine' / batch / 'manifest.json').is_file()


def test_span_cache_survives_concurrent_readers(tmp_path):
    import threading
    sources = []
    for n in range(40):
        source = tmp_path / f'n{n}.md'
        source.write_text(f'note number {n}\n', encoding='utf-8')
        sources.append(span_card(source)['spans'][0])
    errors = []
    old_max = live_cards._SPAN_CACHE_MAX
    live_cards._SPAN_CACHE_MAX = 8

    def hammer():
        try:
            for _ in range(200):
                for span in sources:
                    assert live_cards._span_bytes(span['source_path'], span) is not None
        except Exception as error:
            errors.append(error)

    try:
        threads = [threading.Thread(target=hammer) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        live_cards._SPAN_CACHE_MAX = old_max
        live_cards._SPAN_CACHE.clear()
    assert errors == [] and isinstance(live_cards._SPAN_CACHE_LOCK, type(__import__('threading').Lock()))


def test_retirement_reads_the_full_stored_owner_message(store):
    seed_rules(store)
    add(store, 'negated', 'Do not drop the rule about blue headers')
    with pytest.raises(ValueError, match='no active rule'):
        rule_ops.retire_rule_plain_english(store, 'negated', 'drop the rule about blue headers')
    assert active_keys(store) == {'color', 'indent'}


def test_undo_rejects_negated_or_imprecise_restore_messages(store):
    seed_rules(store)
    add(store, 'ask', 'Drop the rule about blue headers.')
    rule_ops.retire_rule_plain_english(store, 'ask', 'Drop the rule about blue headers.')
    for eid, text in (('no1', 'Do not restore the blue headers rule.'),
                      ('no2', "don't bring back blue headers"),
                      ('no3', 'never reinstate blue headers'),
                      ('foot', 'Restore the blue footers rule.')):
        add(store, eid, text)
        with pytest.raises(ValueError, match='does not ask to restore'):
            rule_ops.undo_rule_retirement(store, 'color', eid)
    assert active_keys(store) == {'indent'}


def test_action_rules_can_be_matched_and_retired(store):
    add(store, 'guard', 'Never push to the deploy branch.')
    live_cards.record_rule(store, 'deploy-guard', 'guard', scope='action', tool_pattern='git*', target_pattern='deploy')
    assert [m['rule_key'] for m in rule_ops.match_active_rules(store, ['deploy', 'branch'])] == ['deploy-guard']
    add(store, 'stop', 'stop enforcing the deploy branch push rule')
    assert rule_ops.retire_rule_plain_english(store, 'stop', 'stop enforcing the deploy branch push rule')['rule_key'] == 'deploy-guard'
    assert live_cards.resolve_streams(store)['action_rules'] == []


def test_undo_keeps_unrelated_file_and_resumes_after_early_move_back(tmp_path):
    store = stale_store(tmp_path)
    one = store / 'notes/one.md'
    one_bytes = one.read_bytes()
    batch = run_json(garden_args(store, stage='quarantine'))['batch_id']
    batch_dir = store / '_ledger/private/quarantine' / batch
    manifest = json.loads((batch_dir / 'manifest.json').read_text())
    entry = next(e for e in manifest['files'] if e['file'] == 'notes/one.md')
    entry['status'] = 'pending'
    (batch_dir / 'manifest.json').write_text(json.dumps(manifest))
    one.write_text('an unrelated replacement\n', encoding='utf-8')
    with pytest.raises(ValueError, match='refusing to overwrite'):
        garden_cmd.undo_quarantine(store, 'private', batch)
    assert one.read_text() == 'an unrelated replacement\n'
    assert (batch_dir / entry['stored']).read_bytes() == one_bytes

    one.unlink()
    os.link(batch_dir / entry['stored'], one)
    garden_cmd.undo_quarantine(store, 'private', batch)
    assert one.read_bytes() == one_bytes and (store / 'notes/two.md').is_file() and not batch_dir.exists()


def test_quarantine_excludes_every_contradiction_participant(tmp_path):
    store = tmp_path / 'store'
    (store / 'notes').mkdir(parents=True)
    store.chmod(0o700)
    for name in ('a', 'b', 'c', 'd'):
        (store / f'notes/{name}.md').write_text(
            f'---\ntopic: deploy\n---\n# {name}\n- Owner: {name}\nSee `gone.py:1`.\n', encoding='utf-8')
    report = garden_cmd.garden_vaults([store], use_usage=False)
    result = garden_cmd.quarantine_stage(report, store=store, notes_roots=[store], dry_run=True)
    assert result['moved'] == []
    assert {item['file'] for item in result['skipped']} == {f'notes/{n}.md' for n in 'abcd'}


def test_quarantine_protects_explicit_roots_inside_ledger_or_rules(tmp_path):
    store = tmp_path / 'store'
    rules = store / 'rules'
    rules.mkdir(parents=True)
    store.chmod(0o700)
    (rules / 'old.md').write_text('# Old\nSee `gone.py:1`.\n', encoding='utf-8')
    result = run_json(garden_args(store, path=[str(rules)], stage='quarantine'))
    assert result['moved'] == [] and result['skipped'][0]['reason'] == 'protected ledger or rules file'
    assert (rules / 'old.md').is_file()


def test_dry_run_undo_and_clean_change_nothing(tmp_path):
    store = stale_store(tmp_path)
    batch = run_json(garden_args(store, stage='quarantine'))['batch_id']
    after = tree_digest(store)
    preview = run_json(garden_args(store, undo_quarantine=batch, dry_run=True))
    assert preview['dry_run'] is True and preview['restored'] == [] and len(preview['would_restore']) == 2
    assert tree_digest(store) == after
    cleaned = run_json(garden_args(store, stage='clean', min_age_days=0, dry_run=True))
    assert cleaned['deleted'] == [] and cleaned['would_delete'] == [batch]
    assert tree_digest(store) == after


def test_missed_hunt_rejects_parent_traversal_through_a_link(tmp_path):
    real = tmp_path / 'real'
    (real / 'inner').mkdir(parents=True)
    target = real / 'plan.md'
    target.write_text('release checklist\n', encoding='utf-8')
    (tmp_path / 'hop').symlink_to(real / 'inner', target_is_directory=True)
    for path in (f'{tmp_path}/hop/../plan.md', f'{real}/inner/../plan.md'):
        with pytest.raises(ValueError):
            missed_hunt.record_missed_hunt(tmp_path / 'store', 'private', 'release checklist', path)
