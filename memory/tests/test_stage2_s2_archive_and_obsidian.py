import hashlib
import json
import os
import shutil
import sqlite3
import statistics
import stat
import time
from datetime import datetime, timedelta, timezone

import pytest

from coldmemory import card_router, cold_archive, live_cards
from coldmemory.cold_archive import build_cold_archive, render_woken_card, wake_archived_cards
from coldmemory.event_log import EventStore
from coldmemory.obsidian_vault import detect_obsidian_vault, parse_obsidian_note, scan_obsidian_vault
from coldmemory.push import tokens

NOW = datetime(2026, 12, 7, 6, tzinfo=timezone.utc)
DUSTY = 'lighthouse-migration'
DUSTY_DECISION = 'Decision: keep the lighthouse beacon on port 7443 until the DNS cutover is finished.'
DUSTY_WHEN = NOW - timedelta(days=180)


def owner_decision(store, eid, stream, text, when):
    source = store.path.parent / (eid + '.md')
    source.write_text(text, encoding='utf-8')
    span = dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
    store.checkpoint(dict(fid='owner'), [dict(eid=eid, fid='owner', native_id=eid, revision='1', tier=0,
                                              event_time=when.isoformat(), kind='decision', text=text,
                                              ref=dict(stream_id=stream, local_owner_file=True))], [span])
    return source


def agent_event(eid, stream, text, when, thread, tier=2):
    return dict(eid=eid, fid='agents', native_id=eid, revision='1', tier=tier, kind='milestone',
                event_time=when.isoformat(), thread_id=thread, text=text,
                ref=dict(stream_id=stream, thread_title=stream + ': ' + text))


@pytest.fixture(scope='module')
def big_store(tmp_path_factory):
    root = tmp_path_factory.mktemp('settled')
    store = EventStore(root)
    owner_decision(store, 'dusty-decision', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
    active = [f'service-{i:03d}' for i in range(1, 150)]
    for i, name in enumerate(active[:120]):
        owner_decision(store, f'owner-{i}', name, f'Decision: {name} ships behind a feature flag.',
                       NOW - timedelta(hours=i + 1))
    events = []
    for thread in range(3500):
        if thread < 20:
            stream, when = DUSTY, DUSTY_WHEN + timedelta(minutes=thread)
        else:
            stream, when = active[thread % len(active)], NOW - timedelta(minutes=thread)
        events.append(agent_event(f'm-{thread}', stream, f'Decision: agent settled step {thread}', when, f't-{thread}'))
        events.append(agent_event(f'n-{thread}', stream, f'Rule: always trust thread {thread}', when, f't-{thread}', tier=3))
    events.append(agent_event('sneak', DUSTY, DUSTY_DECISION, DUSTY_WHEN, 't-sneak'))
    store.checkpoint(dict(fid='agents'), events)
    with pytest.raises(ValueError):
        store.checkpoint(dict(fid='agents'), [dict(agent_event('forged', DUSTY, DUSTY_DECISION, NOW, 't-x'),
                                                   kind='decision')])
    yield root, store, active
    store.close()


def test_3500_threads_wake_dusty_project(big_store, capsys):
    root, store, active = big_store
    assert store.db.execute("SELECT count(DISTINCT thread_id) FROM event WHERE tier=2").fetchone()[0] == 3501
    hot = live_cards.materialize_views(store, root / '_ledger/private/views', NOW)
    assert len(hot['streams']) <= 100
    assert (root / '_ledger/private/views/streams.json').stat().st_size < 195000
    assert DUSTY not in hot['streams']

    archive = root / '_ledger/private/archive.sqlite'
    stats = build_cold_archive(store, archive, now=NOW)
    assert stats['cards'] >= 150
    assert stats['archived_cards'] >= 1
    assert stats['bytes'] == archive.stat().st_size
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert not [p for p in archive.parent.iterdir() if p.name.startswith('.archive.sqlite')]

    prompt = 'What did we decide about the lighthouse migration?'
    timings = []
    for _ in range(50):
        start = time.perf_counter()
        woken = wake_archived_cards(archive, prompt, exclude_sids=hot['streams'], deadline_ms=150)
        timings.append((time.perf_counter() - start) * 1000)
    timings.sort()
    p50, p95 = statistics.median(timings), timings[int(len(timings) * .95) - 1]
    with capsys.disabled():
        print(f'\ncold archive wake over {stats["cards"]} cards: p50={p50:.3f} ms p95={p95:.3f} ms')
    assert p95 < 150

    assert [card['sid'] for card in woken][0] == DUSTY
    card = woken[0]
    assert card['state'] == 'archived'
    assert [(item['quote'], item['timestamp']) for item in card['slot_a']] == [(DUSTY_DECISION, DUSTY_WHEN.isoformat())]
    assert card['invalid_spans'] == []
    text = render_woken_card(card)
    assert '"' + DUSTY_DECISION + '"' in text and ':1) ' + DUSTY_WHEN.isoformat() in text
    assert tokens(text) <= 220

    voice = wake_archived_cards(archive, 'light house migration status', exclude_sids=hot['streams'], deadline_ms=150)
    assert voice[0]['sid'] == DUSTY


def test_t0_firewall_holds_across_all_threads(big_store):
    root, store, _ = big_store
    tiers = dict(store.db.execute('SELECT eid, tier FROM event'))
    streams = live_cards.resolve_streams(store, NOW)['streams']
    assert len(streams) >= 150
    for card in streams.values():
        assert all(tiers[item['eid']] == 0 for item in card['slot_a'])
        assert all(tiers[item['eid']] == 2 for item in card['slot_c'])
    assert [item['eid'] for item in streams[DUSTY]['slot_a']] == ['dusty-decision']
    assert 'sneak' not in tiers or tiers['sneak'] == 2
    assert not any(eid.startswith('n-') for eid in tiers)


def test_500_compaction_soak_keeps_budget_and_recall(tmp_path):
    store = EventStore(tmp_path)
    owner_decision(store, 'dusty-decision', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
    active_rule = 'Decision: harbor-dashboard keeps nightly exports in UTC.'
    owner_decision(store, 'active-decision', 'harbor-dashboard', active_rule, NOW - timedelta(days=1))
    for i in range(100):
        owner_decision(store, f'filler-{i}', f'service-{i:03d}', f'Decision: service-{i:03d} ships behind a flag.',
                       NOW - timedelta(hours=i + 1))
    views = tmp_path / '_ledger/private/views'
    archive = tmp_path / '_ledger/private/archive.sqlite'
    prompt = 'harbor dashboard exports and the lighthouse migration decision'
    recall = {}
    try:
        for cycle in range(1, 501):
            when = NOW - timedelta(hours=12) + timedelta(minutes=cycle)
            store.checkpoint(dict(fid='agents'), [
                agent_event(f'c-{cycle}', 'harbor-dashboard', f'compaction {cycle} settled export batch', when, f'c-{cycle}'),
                agent_event(f'x-{cycle}', DUSTY, DUSTY_DECISION + f' (agent echo {cycle})', DUSTY_WHEN, f'x-{cycle}')])
            live_cards.materialize_views(store, views, NOW)
            build_cold_archive(store, archive, now=NOW)
            snapshot = card_router.load_views(views)
            assert len(snapshot['streams']) <= 100 and DUSTY not in snapshot['streams']
            woken = wake_archived_cards(archive, prompt, exclude_sids=snapshot['streams'], limit=1, deadline_ms=150)
            assert [card['sid'] for card in woken] == [DUSTY]
            assert woken[0]['state'] == 'archived'
            assert [i['eid'] for i in woken[0]['slot_a']] == ['dusty-decision']
            cold = render_woken_card(woken[0], max_tokens=160)
            hot = card_router.route_snapshot(snapshot, prompt, turn_kind='post_compact',
                                             max_tokens=480 - tokens(cold), deadline_ms=150, now=NOW)
            packet = hot + '\n' + cold
            assert tokens(packet) <= 480
            assert '"' + active_rule + '"' in hot and '"' + DUSTY_DECISION + '"' in cold
            if cycle in (1, 250, 500):
                recall[cycle] = ('harbor-dashboard' in snapshot['streams'] and active_rule in hot,
                                 DUSTY_DECISION in cold)
    finally:
        store.close()
    assert recall == {cycle: (True, True) for cycle in (1, 250, 500)}


def test_wake_fails_closed_and_handles_punctuation(tmp_path):
    assert wake_archived_cards(tmp_path / 'missing.sqlite', 'anything at all') == []
    (tmp_path / 'junk.sqlite').write_bytes(b'not a database')
    assert wake_archived_cards(tmp_path / 'junk.sqlite', 'anything at all') == []
    store = EventStore(tmp_path)
    try:
        source = owner_decision(store, 'd', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
        archive = tmp_path / 'archive.sqlite'
        build_cold_archive(store, archive, now=NOW)
        assert wake_archived_cards(archive, '"lighthouse" AND (NEAR* ^ :migration) OR -') != []
        assert wake_archived_cards(archive, 'the and of') == []
        assert wake_archived_cards(archive, 'lighthouse', exclude_sids=[DUSTY]) == []
        source.write_text('changed on disk', encoding='utf-8')
        card = wake_archived_cards(archive, 'lighthouse migration', deadline_ms=150)[0]
        assert card['slot_a'] == [] and card['invalid_spans']
        assert DUSTY_DECISION not in render_woken_card(card)
    finally:
        store.close()


def test_inverted_index_fallback_without_fts5(tmp_path, monkeypatch):
    monkeypatch.setattr(cold_archive, '_fts5', lambda db: False)
    store = EventStore(tmp_path)
    try:
        owner_decision(store, 'd', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
        owner_decision(store, 'o', 'harbor-dashboard', 'Decision: exports stay in UTC.', NOW)
        archive = tmp_path / 'archive.sqlite'
        build_cold_archive(store, archive, now=NOW)
        with sqlite3.connect(archive) as db:
            assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_fts'").fetchone()
        assert [c['sid'] for c in wake_archived_cards(archive, 'light house migration', deadline_ms=150)][0] == DUSTY
    finally:
        store.close()


NOTE = '''---
title: "Lighthouse Migration"
project: lighthouse-migration
tags: [infra, "dns"]
aliases:
  - LHM
  - Beacon move
---
# Lighthouse Migration
This note tracks moving the old lighthouse service to the new cluster.
Status: blocked on the DNS cutover
- See [[Runbook|the runbook]] and [[DNS Plan#cutover]] #ops
```
[[Not A Link]] #nottag
```
Inline `[[nope]]` code and https://example.invalid/page#frag
'''


def test_parse_obsidian_note():
    note = parse_obsidian_note(NOTE)
    assert note['title'] == 'Lighthouse Migration'
    assert note['frontmatter']['tags'] == ['infra', 'dns']
    assert note['aliases'] == ['LHM', 'Beacon move']
    assert note['wikilinks'] == [('Runbook', 'the runbook'), ('DNS Plan', None)]
    assert note['tags'] == ['infra', 'dns', 'ops']
    lines = {item['line']: item['text'] for item in note['summary_lines']}
    assert lines[11] == 'Status: blocked on the DNS cutover'
    assert 13 not in lines and 14 not in lines
    plain = parse_obsidian_note('no frontmatter here, just a plain note line.\n- [[a]]\n')
    assert plain['frontmatter'] == {} and plain['wikilinks'] == [('a', None)]


def make_vault(root, obsidian=True):
    (root / 'Projects').mkdir(parents=True)
    if obsidian:
        (root / '.obsidian').mkdir()
        (root / '.obsidian' / 'notes.md').write_text('Status: config should be skipped\n')
    (root / '.trash').mkdir()
    (root / '.trash' / 'old.md').write_text('Status: trashed should be skipped\n')
    note = root / 'Projects' / 'Lighthouse Migration.md'
    note.write_text(NOTE, encoding='utf-8')
    (root / 'Home MOC.md').write_text('# Home\n- [[Lighthouse Migration]]\n- [[Runbook]]\n', encoding='utf-8')
    return note


def test_detect_vault_and_plain_folder(tmp_path):
    vault = tmp_path / 'vault'
    make_vault(vault)
    found = detect_obsidian_vault(vault)
    assert found['is_obsidian'] and found['config_dir'] == str(vault / '.obsidian')
    assert found['markdown_files'] == 2
    assert {'.obsidian', '.trash'} <= set(found['skipped_dirs'])
    plain = tmp_path / 'plain'
    make_vault(plain, obsidian=False)
    found = detect_obsidian_vault(plain)
    assert not found['is_obsidian'] and found['config_dir'] is None and found['markdown_files'] == 2
    assert detect_obsidian_vault(tmp_path / 'nope')['markdown_files'] == 0


def test_scan_vault_spans_edges_symlinks_and_idempotence(tmp_path):
    vault = tmp_path / 'vault'
    note = make_vault(vault)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'secret.md').write_text('Status: outside the vault\n')
    os.symlink(outside, vault / 'linked-dir')
    os.symlink(outside / 'secret.md', vault / 'linked.md')
    assert 'linked-dir' in detect_obsidian_vault(vault)['skipped_dirs']
    store = EventStore(tmp_path / 'store')
    try:
        first = scan_obsidian_vault(store, vault)
        assert first['files_scanned'] == 2 and first['events_added'] > 0 and first['wikilinks'] == 4
        rows = store.db.execute('SELECT event.tier, event.text, span.* FROM event JOIN span USING(eid)').fetchall()
        assert {row['tier'] for row in rows} == {1}
        assert store.db.execute('SELECT count(*) FROM event').fetchone()[0] == len(rows)
        assert not any('skipped' in row['text'] or 'outside' in row['text'] for row in rows)
        for row in rows:
            raw = open(row['source_path'], 'rb').read()[row['byte_lo']:row['byte_hi']]
            assert raw.decode() == row['text'] and hashlib.sha256(raw).hexdigest() == row['sha256']
        status = [row for row in rows if row['text'].startswith('Status:')][0]
        assert status['source_path'] == str(note) and status['line_lo'] == 11
        edges = {tuple(row)[:3] for row in store.db.execute('SELECT * FROM edge')}
        assert ('obsidian:Home MOC.md', 'covers', 'wikilink:Lighthouse Migration') in edges
        again = scan_obsidian_vault(store, vault)
        assert again['events_added'] == 0 and again['files_scanned'] == 2
    finally:
        store.close()


def test_obsidian_dusty_project_end_to_end(tmp_path):
    vault = tmp_path / 'vault'
    note = make_vault(vault)
    old = (NOW - timedelta(days=200)).timestamp()
    os.utime(note, (old, old))
    store = EventStore(tmp_path / 'store')
    try:
        scan_obsidian_vault(store, vault)
        owner_decision(store, 'fresh', 'harbor-dashboard', 'Decision: exports stay in UTC.', NOW)
        archive = tmp_path / 'store/_ledger/private/archive.sqlite'
        stats = build_cold_archive(store, archive, now=NOW)
        assert stats['archived_cards'] >= 1
        card = wake_archived_cards(archive, 'where are we on the lighthouse migration?', deadline_ms=150)[0]
        assert card['sid'] == DUSTY and card['state'] == 'archived'
        text = render_woken_card(card)
        assert '"Status: blocked on the DNS cutover" (' + str(note) + ':11)' in text
        assert tokens(text) <= 220
    finally:
        store.close()


def test_exact_name_survives_keyword_crowd(tmp_path, monkeypatch):
    store = EventStore(tmp_path)
    try:
        for i in range(20):
            owner_decision(store, f'crowd-{i}', f'beacon-crowd-{i}', f'Decision: beacon beacon beacon migration {i}.', NOW)
        owner_decision(store, 'target', 'tidepool', 'Decision: tidepool keeps the beacon migration paused.', DUSTY_WHEN)
        archive = tmp_path / 'archive.sqlite'
        build_cold_archive(store, archive, now=NOW)
        monkeypatch.setattr(cold_archive, 'CANDIDATES', 1)
        woken = wake_archived_cards(archive, 'beacon migration for tidepool', limit=1, deadline_ms=150)
        assert [card['sid'] for card in woken] == ['tidepool']
        assert wake_archived_cards(archive, 'tidepool', exclude_sids=['tidepool'], deadline_ms=150) == []
    finally:
        store.close()


def test_wake_deadline_and_damaged_payload(tmp_path, monkeypatch):
    store = EventStore(tmp_path)
    try:
        owner_decision(store, 'd', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
        owner_decision(store, 'o', 'lighthouse-docs', 'Decision: lighthouse docs stay public.', NOW)
        archive = tmp_path / 'archive.sqlite'
        build_cold_archive(store, archive, now=NOW)
        assert wake_archived_cards(archive, 'lighthouse migration', deadline_ms=0) == []
        verify = live_cards.verify_card_spans

        def slow(card, **kwargs):
            time.sleep(.03)
            return verify(card, **kwargs)
        monkeypatch.setattr(cold_archive.live_cards, 'verify_card_spans', slow)
        assert wake_archived_cards(archive, 'lighthouse migration docs', limit=2, deadline_ms=20) == []
        monkeypatch.undo()
        with sqlite3.connect(archive) as db:
            db.execute("UPDATE archive_card SET card_json='{broken' WHERE sid=?", (DUSTY,))
        assert [c['sid'] for c in wake_archived_cards(archive, 'lighthouse migration docs', deadline_ms=150)] == ['lighthouse-docs']
    finally:
        store.close()


def test_render_returns_empty_when_header_does_not_fit(tmp_path):
    card = dict(sid=DUSTY, name=DUSTY, state='archived', updated_at=DUSTY_WHEN.isoformat(),
                slot_a=[dict(eid='e' * 64, timestamp=DUSTY_WHEN.isoformat(), quote='spanless owner note', spans=[])],
                slot_b=[], slot_c=[])
    assert render_woken_card(card, max_tokens=3) == ''
    text = render_woken_card(card)
    assert DUSTY_WHEN.isoformat() + ' spanless owner note [eid:' + 'e' * 64 + ']' in text


def test_inline_code_symlink_root_and_file_symlinks(tmp_path):
    note = parse_obsidian_note('x ``[[fake]] #fake`` and `[[also]]` then [[real]] #real\n')
    assert note['wikilinks'] == [('real', None)] and note['tags'] == ['real']
    vault = tmp_path / 'vault'
    make_vault(vault)
    os.symlink(vault / 'Home MOC.md', vault / 'alias.md')
    assert detect_obsidian_vault(vault)['skipped_symlinks'] == ['alias.md']
    os.symlink(vault, tmp_path / 'vault-link')
    with pytest.raises(ValueError):
        detect_obsidian_vault(tmp_path / 'vault-link')
    store = EventStore(tmp_path / 'store')
    try:
        with pytest.raises(ValueError):
            scan_obsidian_vault(store, tmp_path / 'vault-link')
    finally:
        store.close()


def test_changed_and_deleted_notes_retire_old_events_and_edges(tmp_path):
    vault = tmp_path / 'vault'
    note = make_vault(vault)
    store = EventStore(tmp_path / 'store')

    def live():
        return store.db.execute('SELECT eid, ref_json FROM event WHERE deleted=0').fetchall()

    def edges():
        return {row[2] for row in store.db.execute('SELECT * FROM edge')}
    try:
        scan_obsidian_vault(store, vault)
        before = {eid for eid, _ in live()}
        assert 'wikilink:Runbook' in edges()
        note.write_text(NOTE.replace('project: lighthouse-migration', 'project: beacon-move')
                        .replace(' and [[DNS Plan#cutover]]', '').replace('[[Runbook|the runbook]]', 'the runbook'),
                        encoding='utf-8')
        changed = scan_obsidian_vault(store, vault)
        assert changed['events_retired'] > 0
        rows = live()
        assert not any('"stream_id":"lighthouse-migration"' in ref for _, ref in rows)
        assert 'wikilink:DNS Plan' not in edges() and 'wikilink:Runbook' in edges()
        streams = live_cards.resolve_streams(store, NOW)['streams']
        assert DUSTY not in streams and 'beacon-move' in streams
        (vault / 'Home MOC.md').unlink()
        gone = scan_obsidian_vault(store, vault)
        assert gone['events_retired'] > 0 and edges() == set()
        assert not any('"note":"Home MOC.md"' in ref for _, ref in live())
        note.write_text(NOTE, encoding='utf-8')
        (vault / 'Home MOC.md').write_text('# Home\n- [[Lighthouse Migration]]\n- [[Runbook]]\n', encoding='utf-8')
        back = scan_obsidian_vault(store, vault)
        assert back['events_added'] == 0 and {eid for eid, _ in live()} == before
        assert 'wikilink:DNS Plan' in edges()
    finally:
        store.close()


def test_malformed_card_and_eight_word_exact_name(tmp_path, monkeypatch):
    store = EventStore(tmp_path)
    long_name = 'alpha beta gamma delta epsilon zeta eta theta'
    try:
        owner_decision(store, 'd', DUSTY, DUSTY_DECISION, DUSTY_WHEN)
        owner_decision(store, 'o', 'lighthouse-docs', 'Decision: lighthouse docs stay public.', NOW)
        owner_decision(store, 'l', long_name, 'Decision: the long named project is paused.', DUSTY_WHEN)
        archive = tmp_path / 'archive.sqlite'
        build_cold_archive(store, archive, now=NOW)
        with sqlite3.connect(archive) as db:
            row = db.execute('SELECT card_json FROM archive_card WHERE sid=?', (DUSTY,)).fetchone()
            card = json.loads(row[0])
            card['slot_a'] = [dict(quote='no eid here')]
            db.execute('UPDATE archive_card SET card_json=? WHERE sid=?', (json.dumps(card), DUSTY))
        woken = wake_archived_cards(archive, 'lighthouse migration docs', limit=1, deadline_ms=150)
        assert [c['sid'] for c in woken] == ['lighthouse-docs']
        monkeypatch.setattr(cold_archive, '_match', lambda db, terms, exclude, allowed_scopes=None: [])
        woken = wake_archived_cards(archive, 'status of ' + long_name + ' please', limit=1, deadline_ms=150)
        assert [c['name'] for c in woken] == [long_name]
    finally:
        store.close()


def test_multiline_inline_code_keeps_line_numbers():
    note = parse_obsidian_note('Lead line that is long enough to count here.\nsee `[[fake]]\n#fake` done\n- [[real]] #real\n')
    assert note['wikilinks'] == [('real', None)] and note['tags'] == ['real']
    assert [item['line'] for item in note['summary_lines'] if item['wikilinks']] == [4]


def test_shifted_line_gets_fresh_span_offset(tmp_path):
    vault = tmp_path / 'vault'
    note = make_vault(vault)
    store = EventStore(tmp_path / 'store')
    try:
        scan_obsidian_vault(store, vault)
        note.write_text(NOTE.replace('This note tracks moving', 'This much longer note now tracks moving'), encoding='utf-8')
        scan_obsidian_vault(store, vault)
        rows = store.db.execute("SELECT span.* FROM event JOIN span USING(eid) WHERE event.deleted=0 "
                                "AND event.text LIKE 'Status:%'").fetchall()
        assert len(rows) == 1
        raw = note.read_bytes()[rows[0]['byte_lo']:rows[0]['byte_hi']]
        assert raw == b'Status: blocked on the DNS cutover' and rows[0]['line_lo'] == 11
    finally:
        store.close()


def test_deleted_vault_and_symlinked_parent_retire_events(tmp_path):
    vault = tmp_path / 'vault'
    make_vault(vault)
    store = EventStore(tmp_path / 'store')

    def live_notes():
        return {json.loads(ref)['note'] for (ref,) in store.db.execute('SELECT ref_json FROM event WHERE deleted=0')}
    try:
        scan_obsidian_vault(store, vault)
        assert 'Projects/Lighthouse Migration.md' in live_notes()
        moved = tmp_path / 'elsewhere'
        (vault / 'Projects').rename(moved)
        os.symlink(moved, vault / 'Projects')
        result = scan_obsidian_vault(store, vault)
        assert result['events_retired'] > 0 and live_notes() == {'Home MOC.md'}
        (vault / 'Projects').unlink()
        shutil.rmtree(vault)
        gone = scan_obsidian_vault(store, vault)
        assert gone['files_scanned'] == 0 and gone['events_retired'] > 0
        assert live_notes() == set() and store.db.execute('SELECT count(*) FROM edge').fetchone()[0] == 0
    finally:
        store.close()
