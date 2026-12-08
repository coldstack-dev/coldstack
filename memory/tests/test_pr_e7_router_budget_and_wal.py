import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, gauntlet, live_cards
from coldmemory.event_log import EventStore
from coldmemory.push import tokens

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
RECEIPT = tokens('[ColdMemory: 495 tok | L0:8 rules | L1:99 streams | L2:3 cards | verified 99/99]') + 1


@pytest.fixture
def views_dir(tmp_path):
    store = EventStore(tmp_path)
    yield tmp_path, store, tmp_path / '_ledger/private/views'
    store.close()


def add(store, eid, text, stream, kind='decision', when=NOW):
    source = store.path.parent / (eid + '.md')
    source.write_text(text, encoding='utf-8')
    spans = [dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                  line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())]
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=0,
                                             event_time=when.isoformat(), kind=kind, text=text,
                                             ref=dict(stream_id=stream, local_owner_file=True))], spans)


def milestone(store, eid, text, stream, when=NOW):
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=2,
                                             event_time=when.isoformat(), kind='milestone', text=text,
                                             ref=dict(stream_id=stream))])


def thread(store, thread_id, title, parent):
    eid = hashlib.sha256(thread_id.encode()).hexdigest()
    ref = dict(source='t3', thread_title=title, parent_thread_title=parent, delegated=True, delegated_milestone=True)
    store.checkpoint(dict(fid='t3'), [dict(
        eid=eid, fid='t3', native_id='thread-milestone:' + eid, revision='1', tier=2, kind='milestone',
        event_time=NOW.isoformat(), thread_id=thread_id, text=title, native_locator='state#' + eid, ref=ref)])
    return eid


def card_lines(packet, sid):
    lines = packet.splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith(sid + ' ('))
    end = next((n for n in range(start + 1, len(lines)) if ' (owner, ' in lines[n] or lines[n].startswith('[ColdMemory')), len(lines))
    return lines[start:end]


def test_stream_name_match_outranks_an_incidental_alias(views_dir):
    root, store, views = views_dir
    add(store, 'a1', 'Release checklist owner is the platform team for this quarter.', 'atlas')
    add(store, 'n1', 'quote: atlas', 'notes')
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    snapshot['alias'] = {'atlas': [('notes', 1.0)]}
    packet = card_router.route_snapshot(snapshot, 'what is the status of atlas?', now=NOW)
    assert packet.index('atlas (') < packet.index('notes (')


def world_snapshot(views_dir, with_card):
    root, store, views = views_dir
    if with_card:
        add(store, 'a1', 'Atlas importer ships behind the review gate.', 'atlas')
    else:
        add(store, 'a1', 'Unrelated note.', 'misc')
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    snapshot['world'] = '\n'.join(f'project-{n}' for n in range(30))
    return snapshot


def test_world_line_yields_to_verified_card_evidence_on_a_tight_budget(views_dir):
    snapshot = world_snapshot(views_dir, with_card=True)
    packet = card_router.route_snapshot(snapshot, 'what is the atlas importer status?', turn_kind='session_start',
                                        max_tokens=RECEIPT + 250, now=NOW)
    assert 'World:' not in packet
    assert 'Atlas importer ships behind the review gate.' in packet


def test_world_line_stays_when_the_card_budget_is_roomy(views_dir):
    snapshot = world_snapshot(views_dir, with_card=True)
    packet = card_router.route_snapshot(snapshot, 'what is the atlas importer status?', turn_kind='session_start',
                                        max_tokens=480, now=NOW)
    assert 'World:' in packet and 'Atlas importer ships behind the review gate.' in packet


def test_world_line_stays_when_no_card_is_selected(views_dir):
    snapshot = world_snapshot(views_dir, with_card=False)
    packet = card_router.route_snapshot(snapshot, 'hello there', turn_kind='session_start',
                                        max_tokens=RECEIPT + 250, now=NOW)
    assert 'World:' in packet


def test_long_thread_ids_cite_a_short_event_id(views_dir):
    root, store, views = views_dir
    long_id = 'mcp%3A' + 'abcdef0123456789' * 8
    short_id = 'mcp:short-thread'
    long_eid = thread(store, long_id, 'Build importer', '[PRINCIPAL: Foo -> ORCHESTRATOR] kickoff')
    thread(store, short_id, 'Wire exam', '[PRINCIPAL: Foo -> ORCHESTRATOR] kickoff')
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'what is foo doing?', now=NOW)
    assert long_id not in packet
    assert f'Build importer [eid:{long_eid[:12]}]' in packet
    assert f'Wire exam [t3:{short_id}]' in packet


def test_links_first_line_is_kept_when_it_fits_the_card_budget(views_dir):
    root, store, views = views_dir
    url = 'https://example.org/' + '-'.join(f'segment{n}' for n in range(28))
    add(store, 'link0', 'I shared ' + url, 'chat', kind='message')
    store.checkpoint(dict(fid='test'), edges=[('link0', 'shared', url, 'link0')])
    add(store, 'essay', 'Essays need quoted sources.', 'essays')
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    budget = 200
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?',
                                        max_tokens=budget + RECEIPT + 1, now=NOW)
    links = card_lines(packet, 'links:owner')
    assert tokens('\n'.join(links)) > budget // 2
    assert any(url in line for line in links[1:])


def live_wal_store(store):
    store.mkdir()
    (store / 'note.md').write_text('hello\n', encoding='utf-8')
    live = sqlite3.connect(store / 'events.sqlite')
    live.execute('PRAGMA journal_mode=WAL')
    live.execute('PRAGMA wal_autocheckpoint=0')
    live.execute('CREATE TABLE events (text TEXT)')
    live.execute("INSERT INTO events VALUES ('checkpointed')")
    live.commit()
    live.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    live.execute("INSERT INTO events VALUES ('pending')")
    live.commit()
    return live


def test_disposable_copy_snapshots_a_live_wal_database(tmp_path):
    store = tmp_path / 'live'
    live = live_wal_store(store)
    (store / 'other.sqlite-journal').write_text('', encoding='utf-8')
    (store / 'broken.sqlite').write_text('not a database\n', encoding='utf-8')
    assert (store / 'events.sqlite-wal').stat().st_size > 0
    try:
        copy = gauntlet._disposable_copy(store, tmp_path / 'root')
    finally:
        live.close()
    assert sorted(p.name for p in copy.iterdir()) == ['broken.sqlite', 'events.sqlite', 'note.md']
    assert (copy / 'broken.sqlite').read_text(encoding='utf-8') == 'not a database\n'
    reader = sqlite3.connect(copy / 'events.sqlite')
    try:
        assert sorted(reader.execute('SELECT text FROM events').fetchall()) == [('checkpointed',), ('pending',)]
    finally:
        reader.close()


def test_sidecar_filter_skips_only_sqlite_sidecar_files(tmp_path):
    store = tmp_path / 'live'
    (store / 'project-journal').mkdir(parents=True)
    (store / 'project-journal' / 'day.md').write_text('notes\n', encoding='utf-8')
    (store / 'cache.db-wal').mkdir()
    for name in ('events.sqlite-wal', 'events.sqlite-shm', 'events.sqlite-journal', 'index.db-wal',
                 'index.db-shm', 'index.db-journal', 'travel-journal', 'notes-wal.md'):
        (store / name).write_text('x', encoding='utf-8')
    copy = gauntlet._disposable_copy(store, tmp_path / 'root')
    assert sorted(p.name for p in copy.iterdir()) == ['cache.db-wal', 'notes-wal.md', 'project-journal', 'travel-journal']
    assert (copy / 'project-journal' / 'day.md').read_text(encoding='utf-8') == 'notes\n'


def links_snapshot(views_dir, url, when=NOW, essay='Essays need quoted sources.'):
    root, store, views = views_dir
    add(store, 'link0', 'I shared ' + url, 'chat', kind='message', when=when)
    store.checkpoint(dict(fid='test'), edges=[('link0', 'shared', url, 'link0')])
    add(store, 'essay', essay, 'essays', when=when)
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    return snapshot


def test_links_first_line_still_leaves_room_for_the_second_card(views_dir):
    url = 'https://example.org/' + '-'.join(f'segment{n}' for n in range(22))
    snapshot = links_snapshot(views_dir, url)
    budget = 100
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?',
                                        max_tokens=budget + RECEIPT + 1, now=NOW)
    assert url not in packet
    assert 'Essays need quoted sources.' in packet


def test_links_first_line_counts_evidence_not_the_window_label(views_dir, monkeypatch):
    monkeypatch.setenv('COLDMEMORY_TZ', 'UTC')
    url = 'https://example.org/' + '-'.join(f'segment{n}' for n in range(22))
    snapshot = links_snapshot(views_dir, url, when=NOW - timedelta(hours=1))
    budget = 200
    packet = card_router.route_snapshot(snapshot, 'What links did I share for essays today?',
                                        max_tokens=budget + RECEIPT + 1, now=NOW)
    links = card_lines(packet, 'links:owner')
    assert links[1] == 'today'
    assert tokens('\n'.join(links)) > budget // 2
    assert any(url in line for line in links[2:])


def test_world_line_returns_when_no_selected_card_renders(views_dir):
    snapshot = world_snapshot(views_dir, with_card=True)
    source = Path(snapshot['streams']['atlas']['spans'][0]['source_path'])
    source.write_text('Edited after indexing.', encoding='utf-8')
    packet = card_router.route_snapshot(snapshot, 'what is the atlas importer status?', turn_kind='session_start',
                                        max_tokens=RECEIPT + 250, now=NOW)
    assert 'World:' in packet
    assert 'atlas (' not in packet


def test_tight_links_budget_keeps_card_one_within_its_share(views_dir):
    url = 'https://example.org/' + '-'.join(f'segment{n}' for n in range(14))
    snapshot = links_snapshot(views_dir, url)
    budget = 100
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?',
                                        max_tokens=budget + RECEIPT + 1, now=NOW)
    assert url not in packet
    assert 'Essays need quoted sources.' in packet


def test_world_line_returns_when_cards_show_only_window_counts(views_dir, monkeypatch):
    monkeypatch.setenv('COLDMEMORY_TZ', 'UTC')
    root, store, views = views_dir
    milestone(store, 'old', 'Build importer', 'atlas', when=NOW - timedelta(days=3))
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    snapshot['world'] = '\n'.join(f'project-{n}' for n in range(30))
    packet = card_router.route_snapshot(snapshot, 'what did atlas do today?', turn_kind='session_start',
                                        max_tokens=RECEIPT + 250, now=NOW)
    assert '0 milestones in window' in packet
    assert 'World:' in packet


def test_disposable_copy_byte_copies_non_databases_and_fails_loud_on_broken_ones(tmp_path):
    store = tmp_path / 'live'
    store.mkdir()
    (store / 'empty.db').write_bytes(b'')
    (store / 'notes.sqlite').write_text('plain text\n', encoding='utf-8')
    copy = gauntlet._disposable_copy(store, tmp_path / 'root')
    assert (copy / 'empty.db').read_bytes() == b''
    assert (copy / 'notes.sqlite').read_text(encoding='utf-8') == 'plain text\n'
    (store / 'broken.sqlite').write_bytes(b'SQLite format 3\x00' + b'garbage' * 50)
    with pytest.raises(sqlite3.DatabaseError):
        gauntlet._disposable_copy(store, tmp_path / 'again')
