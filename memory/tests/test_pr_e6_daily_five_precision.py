import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from coldmemory import card_router, live_cards
from coldmemory.event_log import EventStore
from coldmemory.push import tokens

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
NIGHT = NOW - timedelta(hours=6)


@pytest.fixture
def views_dir(tmp_path):
    store = EventStore(tmp_path)
    yield tmp_path, store, tmp_path / '_ledger/private/views'
    store.close()


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv('COLDMEMORY_TZ', 'UTC')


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


def milestone(store, eid, text, stream, when):
    add(store, eid, text, stream, tier=2, kind='milestone', when=when)


def thread(store, eid, title, parent=None):
    ref = dict(source='t3', thread_title=title)
    if parent:
        ref.update(parent_thread_title=parent, delegated=True, delegated_milestone=True)
    store.checkpoint(dict(fid='t3'), [dict(
        eid=eid, fid='t3', native_id='thread-milestone:' + eid, revision='1', tier=2, kind='milestone',
        event_time=NOW.isoformat(), thread_id=eid, text=title, native_locator='state#' + eid, ref=ref)])


def section(packet, sid):
    lines = packet.splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith(sid + ' ('))
    end = next((n for n in range(start + 1, len(lines)) if ' (owner, ' in lines[n] or lines[n].startswith('[ColdMemory')), len(lines))
    return lines[start + 1:end]


def test_owner_memory_rule_streams_fold_into_the_global_card(views_dir):
    root, store, views = views_dir
    add(store, 'focus', 'Keep memory work focused on recall.', 'memory-focus', kind='rule',
        rule_key='owner-memory:memory-focus', scope='global')
    add(store, 'landing', 'Lead with the landing page.', 'landing-page', kind='rule',
        rule_key='owner-memory:landing-page', scope='global')
    milestone(store, 'work', 'Build the landing page', 'landing-page', NOW)
    assert 'memory-focus' in live_cards.resolve_streams(store, NOW)['streams']
    streams = live_cards.materialize_views(store, views, NOW)['streams']
    assert 'memory-focus' not in streams
    assert 'landing-page' in streams
    keys = {rule['rule_key'] for rule in streams['decisions:global']['slot_a']}
    assert {'owner-memory:memory-focus', 'owner-memory:landing-page'} <= keys


@pytest.mark.parametrize('header', ['[PRINCIPAL: Foo -> ORCHESTRATOR]', '[PRINCIPAL: Foo \u2014 Persistent Owner of Foo]',
                                    '[PRINCIPAL: Foo -- lead]', '[PRINCIPAL: Foo - lead]', '[PRINCIPAL: Foo: lead]'])
def test_principal_subtitles_map_to_one_card(views_dir, header):
    root, store, views = views_dir
    thread(store, 'child', 'Build importer', parent=header + ' kickoff')
    thread(store, 'own', header + ' status')
    streams = live_cards.resolve_streams(store, NOW)['streams']
    foo = [sid for sid in streams if sid.startswith('foo')]
    assert foo == ['foo']
    assert {item['quote'] for item in streams['foo']['slot_c']} >= {'Build importer'}


def test_window_milestones_dedupe_and_rank_deliverables_first(views_dir, utc):
    root, store, views = views_dir
    for n, (text, hours) in enumerate([('Wire exam', 5), ('Build importer', 4), ('Build importer', 3),
                                       ('Run audit pass', 2), ('Persistent Owner of Foo', 1)]):
        milestone(store, f'm{n}', text, 'foo', NIGHT - timedelta(hours=hours))
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'what did foo do last night?', now=NOW)
    quotes = [line for line in section(packet, 'foo') if line.startswith('agent says')]
    assert sum('Build importer' in line for line in quotes) == 1
    order = [next(q for q in ('Build importer', 'Wire exam', 'Run audit pass', 'Persistent Owner of Foo') if q in line) for line in quotes]
    assert order == ['Build importer', 'Wire exam', 'Run audit pass', 'Persistent Owner of Foo']


def test_window_drops_cards_without_work_in_the_window(views_dir, utc):
    root, store, views = views_dir
    milestone(store, 'a', 'Build importer', 'atlas', NIGHT)
    milestone(store, 'o', 'Wire exam', 'orion', NOW - timedelta(days=3))
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'what did atlas and orion do last night?', now=NOW)
    assert 'atlas (' in packet and 'Build importer' in packet
    assert 'orion (' not in packet
    quiet = card_router.route_prompt(views, 'what did orion do last night?', now=NOW)
    assert 'orion (' in quiet and '0 milestones in window' in quiet


def test_rule_query_covers_every_topic_with_verbatim_rules_first(views_dir):
    root, store, views = views_dir
    add(store, 'old', 'Deploys stay manual for every release.', 'ops', kind='rule',
        rule_key='owner-ledger:deploys-manual', scope='global', when=NOW - timedelta(days=2))
    add(store, 'new', 'Deploys need a release receipt.', 'ops', kind='rule',
        rule_key='owner-memory:deploys-receipt', scope='global', when=NOW - timedelta(days=1))
    add(store, 'tests', 'Benchmarks run only on builder machines.', 'ops', kind='rule',
        rule_key='owner-memory:benchmarks-builder', scope='global', when=NOW - timedelta(days=3))
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    packet = card_router.route_snapshot(snapshot, 'What did I decide about release deploys and benchmarks?', now=NOW)
    rules = [line for line in section(packet, 'decisions:global') if 'T0' in line or '"' in line]
    order = [next(q for q in ('a release receipt', 'Benchmarks run', 'stay manual') if q in line) for line in rules]
    assert order == ['a release receipt', 'Benchmarks run', 'stay manual']


def test_cover_query_picks_uncovered_terms_before_repeats():
    items = [dict(quote='alpha beta', rule_key='owner-ledger:x', timestamp='2'),
             dict(quote='alpha beta', rule_key='owner-memory:y', timestamp='1'),
             dict(quote='gamma', rule_key='owner-ledger:z', timestamp='0')]
    ordered = card_router._cover_query(items, {'alpha', 'beta', 'gamma'})
    assert [i['rule_key'] for i in ordered] == ['owner-memory:y', 'owner-ledger:z', 'owner-ledger:x']


def reading_room(root, store):
    index = root / 'reading-index.md'
    index.write_text('# Reading room\n- Attention paper for essays drafting\n', encoding='utf-8')
    raw = index.read_bytes().splitlines()[1]
    lo = len(index.read_bytes().splitlines(keepends=True)[0])
    span = dict(sid='room', eid='room', source_path=str(index), byte_lo=lo, byte_hi=lo + len(raw),
                line_lo=2, line_hi=2, sha256=hashlib.sha256(raw).hexdigest())
    store.checkpoint(dict(fid='test'), [dict(eid='room', fid='test', native_id='room', revision='1', tier=1,
                                             kind='probe', text=raw.decode(), event_time=NOW.isoformat(),
                                             native_locator=str(index), ref=dict(stream_id='reading-room', probe=True))], [span])
    add(store, 'essay', 'Essays need quoted sources.', 'essays')


def shared_links(store, count):
    for n in range(count):
        url = f'https://example.org/essay-{n}-' + 'x' * 40
        add(store, f'link{n}', 'I shared ' + url, 'chat', kind='message')
        store.checkpoint(dict(fid='test'), edges=[(f'link{n}', 'shared', url, f'link{n}')])


def test_links_put_curated_index_and_target_before_owner_links(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    shared_links(store, 12)
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    order = [line.split(' (')[0] for line in packet.splitlines() if line.split(' (')[0] in ('reading-room', 'essays', 'links:owner')]
    assert order[:2] == ['reading-room', 'essays']
    assert 'Attention paper for essays drafting' in packet and 'Essays need quoted sources.' in packet
    assert order[2:] == ['links:owner'] and 'https://example.org/essay-' in packet


def test_links_without_curated_index_use_owner_links_and_target(views_dir):
    root, store, views = views_dir
    add(store, 'essay', 'Essays need quoted sources.', 'essays')
    shared_links(store, 1)
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'Which papers did I share for essays?', now=NOW)
    assert packet.index('links:owner (') < packet.index('essays (')
    assert 'https://example.org/essay-0-' in packet


def test_window_never_drops_link_sources(views_dir, utc):
    root, store, views = views_dir
    milestone(store, 'a', 'Build importer', 'atlas', NOW - timedelta(hours=1))
    for n, url in enumerate(['https://example.org/one', 'https://example.org/two']):
        add(store, f'link{n}', 'I shared ' + url, 'chat', kind='message', when=NOW - timedelta(days=2))
        store.checkpoint(dict(fid='test'), edges=[(f'link{n}', 'shared', url, f'link{n}')])
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'What links did I share for atlas today?', now=NOW)
    assert 'links:owner (' in packet and 'https://example.org/one' in packet
    assert 'atlas (' in packet


def test_window_keeps_cards_with_counted_but_trimmed_milestones(views_dir, utc):
    root, store, views = views_dir
    milestone(store, 'a', 'Build importer', 'atlas', NIGHT)
    milestone(store, 'o', 'Wire exam', 'orion', NOW - timedelta(days=3))
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    window = card_router.parse_time_window('last night', NOW)
    key = live_cards._stamp(window[0]) + '/' + live_cards._stamp(window[1])
    snapshot['streams']['orion']['milestone_counts'][key] = 2
    packet = card_router.route_snapshot(snapshot, 'what did atlas and orion do last night?', now=NOW)
    assert 'atlas (' in packet and 'orion (' in packet and '2 milestones in window' in packet


def test_repeated_milestone_titles_never_evict_distinct_deliverables(store):
    milestone(store, 'first', 'Build importer', 'foo', NOW - timedelta(days=2, hours=1))
    for n in range(30):
        milestone(store, f'r{n}', 'Ship build step', 'foo', NOW - timedelta(days=2) + timedelta(minutes=n))
    quotes = [item['quote'] for item in live_cards.resolve_streams(store, NOW)['streams']['foo']['slot_c']]
    assert quotes == ['Build importer', 'Ship build step']


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / 'store')
    yield value
    value.close()


def test_links_split_a_tight_budget_evenly_between_the_first_two_cards(views_dir):
    root, store, views = views_dir
    shared_links(store, 12)
    for n in range(8):
        milestone(store, f'essay{n}', f'Drafted essays section {n} with quoted sources', 'essays', NOW - timedelta(minutes=n))
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    receipt = tokens('[ColdMemory: 495 tok | L0:8 rules | L1:99 streams | L2:3 cards | verified 99/99]') + 1
    budget = 120
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', max_tokens=budget + receipt + 1, now=NOW)
    for sid in ('links:owner', 'essays'):
        chunk = [line for line in packet.splitlines() if line.startswith(sid + ' (')] + section(packet, sid)
        assert len(chunk) > 1 and tokens('\n'.join(chunk)) <= budget // 2


def test_daytime_repeat_keeps_the_overnight_copy_of_a_title(views_dir, utc):
    root, store, views = views_dir
    milestone(store, 'night', 'Build importer', 'foo', NIGHT)
    milestone(store, 'day', 'Build importer', 'foo', NOW - timedelta(hours=1))
    live_cards.materialize_views(store, views, NOW)
    packet = card_router.route_prompt(views, 'what did foo do last night?', now=NOW)
    assert '1 milestones in window' in packet
    assert [line for line in section(packet, 'foo') if 'Build importer' in line]


def test_retention_keeps_deliverables_over_parent_echoes_and_maintenance(store):
    milestone(store, 'first', 'Build importer', 'foo', NOW - timedelta(days=2, hours=1))
    for n in range(15):
        milestone(store, f'echo{n}', f'Persistent owner of foo session {n}', 'foo', NOW - timedelta(days=2) + timedelta(minutes=n))
        milestone(store, f'scan{n}', f'Run law-2 secret-scan pass {n}', 'foo', NOW - timedelta(days=2) + timedelta(minutes=30 + n))
    quotes = [item['quote'] for item in live_cards.resolve_streams(store, NOW)['streams']['foo']['slot_c']]
    assert 'Build importer' in quotes and len(quotes) == 24


def test_third_links_card_may_use_the_remaining_budget(views_dir):
    root, store, views = views_dir
    reading_room(root, store)
    shared_links(store, 12)
    live_cards.materialize_views(store, views, NOW)
    snapshot = card_router.load_views(views)
    snapshot['owner'] = ''
    receipt = tokens('[ColdMemory: 495 tok | L0:8 rules | L1:99 streams | L2:3 cards | verified 99/99]') + 1
    budget = 400
    packet = card_router.route_snapshot(snapshot, 'Which papers did I share for essays?', max_tokens=budget + receipt + 1, now=NOW)
    chunks = {sid: [line for line in packet.splitlines() if line.startswith(sid + ' (')] + section(packet, sid)
              for sid in ('reading-room', 'essays', 'links:owner')}
    assert all(len(chunk) > 1 for chunk in chunks.values())
    assert tokens('\n'.join(chunks['links:owner'])) > budget // 2
    assert sum(tokens('\n'.join(chunk)) for chunk in chunks.values()) <= budget
