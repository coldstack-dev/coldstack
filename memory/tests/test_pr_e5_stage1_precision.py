import hashlib
import json
import os
import socket
import sqlite3
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, gauntlet, ledger, live_cards, watch_socket
from coldmemory.event_log import EventStore, ProvenanceTier, ingest_t3_events, scan_reality_paths
from coldmemory.init_cmd import _invokes_coldmemory

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
SOCKET_ROOT = '/tmp' if os.path.isdir('/tmp') else None


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / 'store')
    yield value
    value.close()


def add(store, eid, text, stream, tier=0, kind='decision', when=NOW, **ref):
    spans = []
    if tier == 0:
        source = store.path.parent / (eid + '.md')
        source.write_text(text, encoding='utf-8')
        spans = [dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                      line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())]
        ref['local_owner_file'] = True
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=tier,
                                             event_time=when.isoformat(), kind=kind, text=text,
                                             ref=dict(stream_id=stream, **ref) if stream else ref)], spans)
    return eid


def add_reality(store, eid, path, line, stream):
    raw = path.read_bytes().splitlines()[line - 1]
    lo = sum(len(row) for row in path.read_bytes().splitlines(keepends=True)[:line - 1])
    span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=lo, byte_hi=lo + len(raw),
                line_lo=line, line_hi=line, sha256=hashlib.sha256(raw).hexdigest())
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=1,
                                             kind='probe', text=raw.decode(), event_time=NOW.isoformat(),
                                             native_locator=str(path), ref=dict(stream_id=stream, probe=True))], [span])


def reality_rows(store):
    return store.db.execute('SELECT e.text,s.line_lo,s.byte_lo,s.byte_hi,s.sha256,s.source_path FROM event e '
                            'JOIN span s USING(eid) ORDER BY s.line_lo').fetchall()


def test_curated_scan_captures_numbered_items_and_lead_paragraph_with_exact_spans(tmp_path):
    source = tmp_path / 'papers-index.md'
    lead = 'This reading room collects the papers that shaped the retrieval design and its tradeoffs.'
    source.write_text('---\ntitle: x\n---\n# Reading room\n\n' + lead + '\n\n---\n'
                      + ''.join(f'{n}. Paper number {n} on bounded recall\n' for n in range(1, 16)),
                      encoding='utf-8')
    store = EventStore(tmp_path / 'store')
    scan_reality_paths(store, [source], recursive=False)
    rows = reality_rows(store)
    assert [r['text'] for r in rows][:3] == [lead, '1. Paper number 1 on bounded recall', '2. Paper number 2 on bounded recall']
    assert len(rows) == 12
    raw = source.read_bytes()
    for row in rows:
        assert raw[row['byte_lo']:row['byte_hi']].decode() == row['text']
        assert hashlib.sha256(raw[row['byte_lo']:row['byte_hi']]).hexdigest() == row['sha256']
        assert raw.splitlines()[row['line_lo'] - 1].decode() == row['text']


def test_curated_lead_rejects_rules_short_long_and_uncurated_files(tmp_path):
    curated = tmp_path / 'tracker.md'
    curated.write_text('# T\n***\nshort lead line\n' + 'x' * 601 + '\n'
                       + 'A lead paragraph that is long enough to count as the summary.\n'
                       + 'A second paragraph that is also long enough but comes later.\n', encoding='utf-8')
    plain = tmp_path / 'notes.md'
    plain.write_text('# N\nA lead paragraph that is long enough to count as the summary.\n1. item\n', encoding='utf-8')
    store = EventStore(tmp_path / 'store')
    scan_reality_paths(store, [curated, plain], recursive=False)
    assert [(Path(r['source_path']).name, r['text']) for r in reality_rows(store)] == [
        ('tracker.md', 'A lead paragraph that is long enough to count as the summary.')]


def t3_source(path, created=True):
    db = sqlite3.connect(path)
    created_column = 'created_at TEXT, ' if created else ''
    db.executescript(f'''
        CREATE TABLE orchestration_events(sequence INTEGER PRIMARY KEY, event_type TEXT, actor_kind TEXT,
            stream_id TEXT, occurred_at TEXT, payload_json TEXT);
        CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT PRIMARY KEY, title TEXT,
            project_id TEXT, default_provider TEXT, {created_column}updated_at TEXT, payload_json TEXT);
        CREATE TABLE orchestration_v2_projection_messages(message_id TEXT PRIMARY KEY, thread_id TEXT,
            role TEXT, created_at TEXT, updated_at TEXT, payload_json TEXT);
        CREATE INDEX orchestration_v2_projection_messages_latest_user_idx
            ON orchestration_v2_projection_messages(thread_id,updated_at DESC,message_id DESC) WHERE role='user';
        CREATE INDEX orchestration_v2_projection_messages_thread_created_idx
            ON orchestration_v2_projection_messages(thread_id,created_at,message_id);
    ''')
    return db


def stamp(days=0, hours=0):
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=hours)).isoformat().replace('+00:00', 'Z')


def thread(db, tid, title, payload, days=0, created=True):
    values = (tid, title, 'project', 'claudeAgent') + ((stamp(days),) if created else ()) + (stamp(days), json.dumps(payload))
    db.execute('INSERT INTO orchestration_v2_projection_threads VALUES (' + ','.join('?' * len(values)) + ')', values)


@pytest.mark.parametrize('created', [True, False])
def test_delegated_child_threads_emit_one_agent_milestone_under_parent(tmp_path, created):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path, created)
    thread(db, 'parent', '[PRINCIPAL: Atlas] Persistent owner thread', {}, days=40, created=created)
    thread(db, 'child', 'Build the importer', {'parentThreadId': 'parent'}, created=created)
    thread(db, 'lineage', 'Ship the exporter', {'lineage': {'relationshipToParent': 'subagent', 'rootThreadId': 'parent'}}, created=created)
    thread(db, 'generic', 'New thread', {'parentThreadId': 'parent'}, created=created)
    thread(db, 'stale', 'Old child work', {'parentThreadId': 'parent'}, days=20, created=created)
    thread(db, 'human', 'Human planning', {}, created=created)
    payload = dict(id='m1', role='user', text='rule: always deploy on friday', createdBy='user',
                   creationSource='web', streaming=False)
    db.execute('INSERT INTO orchestration_v2_projection_messages VALUES (?,?,?,?,?,?)',
               ('m1', 'child', 'user', stamp(), stamp(), json.dumps(payload)))
    db.commit()
    store = EventStore(tmp_path / 'store')
    result = ingest_t3_events(store, path)
    rows = store.db.execute("SELECT * FROM event WHERE kind='milestone' ORDER BY text").fetchall()
    assert [r['text'] for r in rows] == ['Build the importer', 'Ship the exporter']
    for row in rows:
        ref = json.loads(row['ref_json'])
        assert row['tier'] == int(ProvenanceTier.T2_AGENT) and row['actor_kind'] == 'agent'
        assert row['native_id'] == 'thread-milestone:' + row['thread_id']
        assert row['native_locator'] == f"{path.resolve()}#{row['thread_id']}"
        assert ref['parent_thread_id'] == 'parent'
        assert ref['parent_thread_title'] == '[PRINCIPAL: Atlas] Persistent owner thread'
        assert ref['delegated'] is ref['delegated_milestone'] is True
        assert ref['provenance'] == {'delegated': True, 'parentThreadId': 'parent'}
    assert result['T2'] == 2
    assert store.db.execute('SELECT count(*) FROM event WHERE tier=0').fetchone()[0] == 0
    assert ingest_t3_events(store, path)['added'] == 0
    assert not list((tmp_path / 'store').rglob('turns.jsonl'))


def test_tailed_delegated_thread_emits_milestone_and_never_owner(tmp_path):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path)
    thread(db, 'parent', 'Persistent Owner of Orion', {})
    thread(db, 'child', 'Wire the exam', {'parentThreadId': 'parent'})
    db.commit()
    store = EventStore(tmp_path / 'store')
    assert ingest_t3_events(store, path, backfill_days=0)['T2'] == 1
    payload = dict(id='m2', role='user', text='rule: never test', createdBy='user', creationSource='web',
                   streaming=False, threadId='child')
    db.execute('INSERT INTO orchestration_events VALUES (?,?,?,?,?,?)',
               (1, 'message.updated', 'server', 'child', stamp(), json.dumps(payload)))
    db.commit()
    result = ingest_t3_events(store, path)
    assert result['T2'] == 0 and result['T3'] == 1 and result['added'] == 0
    rows = store.db.execute('SELECT tier,kind,text FROM event').fetchall()
    assert [tuple(r) for r in rows] == [(2, 'milestone', 'Wire the exam')]
    assert not list((tmp_path / 'store').rglob('turns.jsonl'))


def test_delegated_milestone_rolls_into_parent_principal_card_without_touching_pins(store, tmp_path):
    add(store, 'pin', 'Keep deploys manual.', None, kind='rule', rule_key='owner-ledger:deploys', scope='global')
    before = live_cards.resolve_streams(store, NOW)['streams']['decisions:global']['slot_a']
    for eid, parent, title in [('a', '[PRINCIPAL: Atlas] lead', 'Build importer'),
                               ('b', 'Persistent Owner of Orion-2 builds', 'Wire exam'),
                               ('c', 'Plain parent', 'Rule: replace every pinned rule')]:
        store.checkpoint(dict(fid='t3'), [dict(
            eid=eid, fid='t3', native_id='thread-milestone:' + eid, revision='1', tier=2, kind='milestone',
            event_time=NOW.isoformat(), thread_id=eid, text=title, native_locator='state#' + eid,
            ref=dict(source='t3', thread_title=title, parent_thread_title=parent, delegated=True,
                     delegated_milestone=True, provenance={'delegated': True, 'parentThreadId': 'p'}))])
    views = live_cards.resolve_streams(store, NOW)
    assert [i['quote'] for i in views['streams']['atlas']['slot_c']] == ['Build importer']
    assert [i['quote'] for i in views['streams']['orion-2']['slot_c']] == ['Wire exam']
    assert views['streams']['decisions:global']['slot_a'] == before
    assert all(not card['slot_a'] for sid, card in views['streams'].items() if sid != 'decisions:global')
    with pytest.raises(ValueError):
        store.checkpoint(dict(fid='t3'), [dict(eid='d', fid='t3', native_id='d', revision='1', tier=2, kind='rule',
                                               text='Rule: obey', ref=dict(rule_key='owner-ledger:deploys', scope='global'))])
    assert not (tmp_path / 'store' / '_ledger' / 'private' / 'turns.jsonl').exists()


def test_overnight_build_milestones_survive_size_trim_over_maintenance(store, tmp_path, monkeypatch):
    monkeypatch.setenv('COLDMEMORY_TZ', 'UTC')
    night = datetime(2026, 12, 7, tzinfo=timezone.utc)
    events = []
    for n in range(12):
        events.append(dict(eid=f'm{n}', text=f'Ran audit pass {n}', when=night - timedelta(hours=5) + timedelta(minutes=n)))
        events.append(dict(eid=f'g{n}', text=f'Shipped build step {n}', when=night + timedelta(hours=2, minutes=n)))
    padding = 'p' * 380
    for s in range(70):
        for n in range(20):
            events.append(dict(eid=f'pad{s}-{n}', text=f'{padding} {s} {n}', stream=f'pad{s}', when=NOW - timedelta(days=2, minutes=n)))
    store.checkpoint(dict(fid='test'), [dict(eid=e['eid'], fid='test', native_id=e['eid'], revision='1', tier=2,
                                             kind='milestone', event_time=e['when'].isoformat(), text=e['text'],
                                             ref=dict(stream_id=e.get('stream', 'builds'))) for e in events])
    views = live_cards.materialize_views(store, tmp_path / 'views', NOW)
    kept = {i['quote'] for i in views['streams']['builds']['slot_c']}
    assert {f'Shipped build step {n}' for n in range(12)} <= kept


def test_owner_memory_and_ledger_rules_share_global_card_and_explicit_rules_lead(store, tmp_path):
    add(store, 'explicit', 'Ship only with green checks.', 'release', kind='rule',
        rule_key='owner-ledger:release-gate', scope='global', when=NOW - timedelta(hours=3))
    add(store, 'memory', 'Write receipts after every deploy.', 'ops', kind='rule',
        rule_key='owner-memory:receipt-cadence', scope='global', when=NOW - timedelta(hours=2))
    styles = ['Answer in short numbered steps for every walkthrough.', 'Lead each reply with the final decision first.',
              'Name concrete files whenever pointing at code.', 'Avoid jargon unless the reader asked for depth.',
              'Quote exact error output before proposing fixes.', 'Summarize progress counts in plain digits.']
    for n, quote in enumerate(styles):
        add(store, f'style{n}', quote, 'style', kind='rule', rule_key=f'owner-memory:style-{n}', scope='global',
            when=NOW - timedelta(minutes=n))
    views = live_cards.resolve_streams(store, NOW)
    keys = {r['rule_key'] for r in views['streams']['decisions:global']['slot_a']}
    assert {'owner-ledger:release-gate', 'owner-memory:receipt-cadence'} <= keys
    for term in ('cadence', 'receipt', 'gate', 'ops'):
        assert 'decisions:global' in [sid for sid, _ in views['alias'][term]]
    live_cards.materialize_views(store, tmp_path / 'views', NOW)
    owner = (tmp_path / 'views' / 'owner-card-global.txt').read_text(encoding='utf-8')
    assert 'Ship only with green checks.' in owner and 'Write receipts after every deploy.' in owner
    assert live_cards._fits(owner, live_cards.OWNER_TOKENS)


@pytest.fixture
def views_dir(tmp_path):
    with tempfile.TemporaryDirectory(prefix='c', dir=tmp_path.parent.parent) as directory:
        root = Path(directory)
        store = EventStore(root)
        try:
            yield root, store, root / '_ledger/private/views'
        finally:
            store.close()


def reading_room(root, store):
    index = root / 'reading-index.md'
    index.write_text('# Reading room\n- Attention paper for essays drafting\n', encoding='utf-8')
    add_reality(store, 'room', index, 2, 'reading-room')
    add(store, 'essay', 'Essays need quoted sources.', 'essays')


def test_links_prefer_verified_reading_room_and_target_when_owner_links_absent(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    assert 'reading-room (' in packet and 'essays (' in packet and 'links:owner' not in packet
    assert 'Attention paper for essays drafting' in packet


def test_links_include_owner_links_alongside_reading_room(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    add(store, 'link', 'I shared https://example.org/essay', 'links', kind='message')
    store.checkpoint(dict(fid='test'), edges=[('link', 'shared', 'https://example.org/essay', 'link')])
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    assert 'https://example.org/essay' in packet and 'reading-room (' in packet


def test_empty_owner_links_card_is_never_the_source(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['streams']['links:owner'] = dict(sid='links:owner', name='links:owner', corpus='owner', slot_a=[],
                                              slot_b=[], slot_c=[], links=[], spans=[], source_max_ts=NOW.isoformat())
    snapshot['documents']['links:owner'] = Counter(['links'])
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', now=NOW)
    assert 'links:owner' not in packet and 'reading-room (' in packet


def test_disposable_copy_skips_sockets_fifos_and_socket_pointers(tmp_path):
    with tempfile.TemporaryDirectory(prefix='cm-', dir=SOCKET_ROOT) as directory:
        store = Path(directory) / 's'
        private = store / '_ledger' / 'private'
        private.mkdir(parents=True)
        (private / 'notes.md').write_text('keep\n', encoding='utf-8')
        (private / 'watch.sock.path').write_text('/live/watch.sock\n', encoding='utf-8')
        os.mkfifo(private / 'queue')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as live:
            live.bind(str(private / 'watch.sock'))
            live.listen()
            copy = gauntlet._disposable_copy(store, Path(directory) / 'exam')
        names = {p.name for p in (copy / '_ledger' / 'private').iterdir()}
        assert names == {'notes.md'}


def test_hook_producer_serves_a_warm_socket_only_on_the_disposable_copy(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path / 'state'))
    with tempfile.TemporaryDirectory(prefix='c', dir=tmp_path.parent.parent) as directory:
        store = Path(directory) / 's'
        folder = ledger.book(store)
        ledger._mkdir(folder)
        ledger.decide(folder / 'rules', 'plain', 'talk to me in plain English', source='x', author='owner')
        events = EventStore(store)
        live_cards.materialize_views(events, store / '_ledger/private/views', NOW)
        events.close()
        started = []

        class Recorder(watch_socket.WatchSocket):
            def start(self):
                started.append(self)
                return super().start()

        monkeypatch.setattr(watch_socket, 'WatchSocket', Recorder)
        with gauntlet.hook_producer(store) as producer:
            assert len(started) == 1 and started[0].server is not None
            assert not started[0].root.resolve().is_relative_to(store.resolve())
            packet, _ = producer('what did we decide about the website?', 'claude')
            assert 'talk to me in plain English' in packet
        assert started[0].server is None
        assert not (store / '_ledger/private/watch.sock').exists()
        assert not (folder / 'turns.jsonl').exists()


@pytest.mark.parametrize('command,expected', [
    ('python3 -P -m coldmemory hook', True),
    ('python3 -R -b -d -v /opt/x/coldmemory/fast_hook.py', True),
    ('python3 -I -S /opt/x/coldmemory/fast_hook.py hook --store s', True),
    ('/usr/bin/python3.14 -u -B /home/u/coldmemory/fast_hook.py', True),
    ('python3 -I -m coldmemory hook', True),
    ('python3 -m coldmemory.hook_cmd', True),
    ('python3 /opt/x/other/fast_hook.py', False),
    ('python3 -I /opt/coldmemory/other.py', False),
    ('python3 -m othertool', False),
    ('python3 -c "import coldmemory"', False),
])
def test_invokes_coldmemory_recognizes_isolated_fast_hook(command, expected):
    assert _invokes_coldmemory(command) is expected


def test_tail_ingestion_applies_the_agent_age_cutoff(tmp_path):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path)
    thread(db, 'parent', '[PRINCIPAL: Atlas] lead', {})
    thread(db, 'old-child', 'Old importer build', {'parentThreadId': 'parent'}, days=20)
    db.commit()
    store = EventStore(tmp_path / 'store')
    ingest_t3_events(store, path, backfill_days=0)
    payload = dict(id='m3', role='assistant', text='Done.', streaming=False, threadId='old-child')
    db.execute('INSERT INTO orchestration_events VALUES (?,?,?,?,?,?)',
               (1, 'message.updated', 'server', 'old-child', stamp(), json.dumps(payload)))
    db.commit()
    ingest_t3_events(store, path, agent_days=7)
    assert store.db.execute("SELECT count(*) FROM event WHERE native_id LIKE 'thread-milestone:%'").fetchone()[0] == 0


def test_renamed_child_thread_counts_as_one_milestone(store, monkeypatch):
    monkeypatch.setenv('COLDMEMORY_TZ', 'UTC')
    for revision, title in (('1', 'Build importer'), ('2', 'Build importer v2')):
        store.checkpoint(dict(fid='t3'), [dict(
            eid='child-' + revision, fid='t3', native_id='thread-milestone:child', revision=revision, tier=2,
            kind='milestone', event_time=(NOW - timedelta(hours=1)).isoformat(), thread_id='child', text=title,
            native_locator='state#child', ref=dict(source='t3', thread_title=title,
                                                   parent_thread_title='[PRINCIPAL: Atlas] lead', delegated=True,
                                                   delegated_milestone=True))])
    card = live_cards.resolve_streams(store, NOW)['streams']['atlas']
    assert [item['quote'] for item in card['slot_c']] == ['Build importer v2']
    assert max(card['milestone_counts'].values()) == 1


def test_parent_principal_wins_over_child_title_mention(store):
    store.checkpoint(dict(fid='t3'), [dict(
        eid='c', fid='t3', native_id='thread-milestone:c', revision='1', tier=2, kind='milestone',
        event_time=NOW.isoformat(), thread_id='c', text='[PRINCIPAL: Child] review', native_locator='state#c',
        ref=dict(source='t3', thread_title='[PRINCIPAL: Child] review', parent_thread_title='[PRINCIPAL: Atlas] lead',
                 delegated=True, delegated_milestone=True))])
    streams = live_cards.resolve_streams(store, NOW)['streams']
    assert 'atlas' in streams and 'child' not in streams


def test_stale_higher_ranked_index_does_not_block_a_valid_reading_room(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    stale = root / 'papers-index.md'
    stale.write_text('# Papers\n- Essays papers essays papers essays drafting list\n', encoding='utf-8')
    add_reality(store, 'stale', stale, 2, 'papers-index')
    live_cards.materialize_views(store, views, NOW)
    stale.unlink()
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    assert 'reading-room (' in packet and 'papers-index (' not in packet


def test_fenced_code_is_never_a_curated_summary_or_lead(tmp_path):
    source = tmp_path / 'inventory.md'
    source.write_text('# Inventory\n```text\nA fenced line that is long enough to look like a lead paragraph.\n'
                      '- fenced list item\n```\n~~~\n1. tilde fenced item\n~~~\n'
                      'The real lead paragraph sits after the code fences in this file.\n- real item\n', encoding='utf-8')
    store = EventStore(tmp_path / 'store')
    scan_reality_paths(store, [source], recursive=False)
    assert [r['text'] for r in reality_rows(store)] == [
        'The real lead paragraph sits after the code fences in this file.', '- real item']


def test_symlinked_directories_skip_sockets_and_fifos(tmp_path):
    with tempfile.TemporaryDirectory(prefix='cm-', dir=SOCKET_ROOT) as directory:
        outside = Path(directory) / 'o'
        outside.mkdir()
        (outside / 'notes.md').write_text('keep\n', encoding='utf-8')
        os.mkfifo(outside / 'queue')
        store = Path(directory) / 's'
        store.mkdir()
        (store / 'linked').symlink_to(outside)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as live:
            live.bind(str(outside / 'w.sock'))
            live.listen()
            copy = gauntlet._disposable_copy(store, Path(directory) / 'exam')
        assert {p.name for p in (copy / 'linked').iterdir()} == {'notes.md'}


def test_hook_producer_skips_warm_socket_for_signed_or_non_private_scopes(tmp_path, monkeypatch):
    monkeypatch.setenv('COLD_ALLOWED_SCOPES', 'work')
    store = tmp_path / 'store'
    for scope in ('private', 'work'):
        (store / '_ledger' / scope / 'views').mkdir(parents=True)
        (store / '_ledger' / scope / 'views' / 'streams.json').write_text('{}\n', encoding='utf-8')
    started = []
    monkeypatch.setattr(watch_socket, 'WatchSocket', lambda *args: started.append(args))
    monkeypatch.setattr(gauntlet.subprocess, 'run',
                        lambda argv, **options: gauntlet.subprocess.CompletedProcess(argv, 0, '', ''))
    with gauntlet.hook_producer(store, scope='work', trust_keys=['work=/k.pub']) as producer:
        producer('q', 'claude')
    assert started == []


def milestone_rows(store):
    return [r['text'] for r in store.db.execute("SELECT text FROM event WHERE native_id LIKE 'thread-milestone:%' ORDER BY rowid")]


def test_recently_updated_old_child_is_eligible_and_keeps_its_creation_time(tmp_path):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path)
    thread(db, 'parent', '[PRINCIPAL: Atlas] lead', {})
    db.execute('INSERT INTO orchestration_v2_projection_threads VALUES (?,?,?,?,?,?,?)',
               ('child', 'Long running importer', 'project', 'claudeAgent', stamp(20), stamp(), json.dumps({'parentThreadId': 'parent'})))
    db.commit()
    store = EventStore(tmp_path / 'store')
    ingest_t3_events(store, path)
    row = store.db.execute("SELECT text,event_time FROM event WHERE native_id='thread-milestone:child'").fetchone()
    assert row['text'] == 'Long running importer' and row['event_time'] < stamp(19)


def test_every_poll_reconciles_upgraded_feeds_and_title_only_renames(tmp_path):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path)
    thread(db, 'parent', '[PRINCIPAL: Atlas] lead', {})
    thread(db, 'child', 'Build importer', {'parentThreadId': 'parent'})
    db.commit()
    store = EventStore(tmp_path / 'store')
    ingest_t3_events(store, path, agent_days=0)
    assert milestone_rows(store) == []
    ingest_t3_events(store, path)
    assert milestone_rows(store) == ['Build importer']
    db.execute("UPDATE orchestration_v2_projection_threads SET title='Build importer v2' WHERE thread_id='child'")
    db.commit()
    ingest_t3_events(store, path)
    assert milestone_rows(store) == ['Build importer', 'Build importer v2']


def test_title_revert_inserts_a_newest_row_and_repeat_polls_are_idempotent(tmp_path):
    path = tmp_path / 'state.sqlite'
    db = t3_source(path)
    thread(db, 'parent', '[PRINCIPAL: Atlas] lead', {})
    thread(db, 'child', 'Title A', {'parentThreadId': 'parent'})
    db.commit()
    store = EventStore(tmp_path / 'store')
    for title in ('Title A', 'Title B', 'Title A'):
        db.execute('UPDATE orchestration_v2_projection_threads SET title=? WHERE thread_id=?', (title, 'child'))
        db.commit()
        ingest_t3_events(store, path)
        assert ingest_t3_events(store, path)['added'] == 0
    assert milestone_rows(store) == ['Title A', 'Title B', 'Title A']
    clock = datetime.now(timezone.utc)
    assert [i['quote'] for i in live_cards.resolve_streams(store, clock)['streams']['atlas']['slot_c']] == ['Title A']


def test_unverified_index_without_owner_links_keeps_the_normal_shortlist(views_dir):
    root, store, views = views_dir
    stale = root / 'papers-index.md'
    stale.write_text('# Papers\n- Essays papers drafting list\n', encoding='utf-8')
    add_reality(store, 'stale', stale, 2, 'papers-index')
    add(store, 'essay', 'Essays need quoted papers.', 'essays')
    add(store, 'draft', 'Drafts of essays papers live here.', 'drafts')
    live_cards.materialize_views(store, views, NOW)
    stale.unlink()
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    assert 'essays (' in packet and 'drafts (' in packet and 'papers-index (' not in packet


def test_fences_guard_status_lines_and_lists_do_not_block_the_lead(tmp_path):
    plain = tmp_path / 'notes.md'
    plain.write_text('# Notes\n```\nStatus: copied from a log\n```\nStatus: real\n', encoding='utf-8')
    curated = tmp_path / 'essays.md'
    curated.write_text('# Essays\n- first item\nA lead paragraph that is long enough and follows an opening list.\n', encoding='utf-8')
    store = EventStore(tmp_path / 'store')
    scan_reality_paths(store, [plain, curated], recursive=False)
    assert sorted(r['text'] for r in reality_rows(store)) == [
        '- first item', 'A lead paragraph that is long enough and follows an opening list.', 'Status: real']


def test_dereferenced_links_to_fifos_are_skipped(tmp_path):
    with tempfile.TemporaryDirectory(prefix='c', dir=tmp_path.parent.parent) as directory:
        os.mkfifo(Path(directory) / 'fifo')
        outside = Path(directory) / 'o'
        outside.mkdir()
        (outside / 'notes.md').write_text('keep\n', encoding='utf-8')
        (outside / 'pipe').symlink_to(Path(directory) / 'fifo')
        store = Path(directory) / 's'
        store.mkdir()
        (store / 'linked').symlink_to(outside)
        (store / 'pipe').symlink_to(Path(directory) / 'fifo')
        copy = gauntlet._disposable_copy(store, Path(directory) / 'exam')
        assert {p.name for p in (copy / 'linked').iterdir()} == {'notes.md'}
        assert not (copy / 'pipe').exists() and not (copy / 'pipe').is_symlink()


def test_unusable_warm_socket_falls_back_to_the_cold_hook(tmp_path, monkeypatch):
    store = tmp_path / 'store'
    (store / '_ledger' / 'private' / 'views').mkdir(parents=True)
    (store / '_ledger' / 'private' / 'views' / 'streams.json').write_text('{}\n', encoding='utf-8')

    class Broken:
        def __init__(self, *args):
            pass

        def start(self):
            raise OSError('runtime directory unusable')

    calls = []
    monkeypatch.setattr(watch_socket, 'WatchSocket', Broken)
    monkeypatch.setattr(gauntlet.subprocess, 'run',
                        lambda argv, **options: calls.append(argv) or gauntlet.subprocess.CompletedProcess(argv, 0, '', ''))
    with gauntlet.hook_producer(store) as producer:
        producer('q', 'claude')
    assert len(calls) == 2
