import hashlib
import json
import os
import random
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from coldmemory import __main__ as cli
from coldmemory import card_router, cold_archive, hook_cmd, live_cards, missed_hunt, watch_socket
from coldmemory.event_log import EventStore
from coldmemory.hub_client import HubClient
from coldmemory.push import tokens
from coldmemory.watch_socket import WatchSocket

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 8, 6, tzinfo=timezone.utc)
AGENT_TOKEN = 'agent-token-' + 'a' * 24
OWNER_TOKEN = 'owner-token-' + 'o' * 24
WRONG_TOKEN = 'wrong-token-' + 'w' * 24
DRAFT_DECISION = 'Decision: Add Draft Studio saves every draft as a local Markdown file first.'
OWNER_RULES = '- "talk to me in plain English" (owner.md:1)'


def owner_file_event(store, eid, stream, text, when):
    source = store.path.parent / (eid + '.md')
    source.write_text(text, encoding='utf-8')
    span = dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
    store.checkpoint(dict(fid='owner'), [dict(eid=eid, fid='owner', native_id=eid, revision='1', tier=0,
                                              event_time=when.isoformat(), kind='decision', text=text,
                                              ref=dict(stream_id=stream, local_owner_file=True))], [span])


def write_views(views, streams, owner=''):
    views.mkdir(parents=True, exist_ok=True)
    (views / 'streams.json').write_text(json.dumps(streams), encoding='utf-8')
    (views / 'alias.json').write_text('{}', encoding='utf-8')
    (views / 'owner-card-global.txt').write_text(owner, encoding='utf-8')
    (views / 'world-map.txt').write_text('\n'.join(streams), encoding='utf-8')


def links_card(count):
    links = [dict(url=f'https://example.org/reading/{n:03d}-{"x" * (n % 17)}', eid=f'{n:064d}') for n in range(count)]
    return dict(sid='links:owner', name='links:owner', corpus='owner', source_max_ts=NOW.isoformat(),
                updated_at=NOW.isoformat(), state='active', slot_a=[], slot_b=[], slot_c=[], spans=[], links=links,
                milestone_counts={}, search_terms=['links', 'shared'])


def links_snapshot(tmp_path, count=100):
    views = tmp_path / 'views'
    write_views(views, {'links:owner': links_card(count)}, OWNER_RULES)
    return card_router.load_views(views)


def joined_reference(monkeypatch):
    monkeypatch.setattr(card_router, '_size', lambda *lines: lines)
    monkeypatch.setattr(card_router, '_add', lambda *sizes: tuple(line for size in sizes for line in size))
    monkeypatch.setattr(card_router, '_joined_tokens', lambda *sizes: tokens('\n'.join(card_router._add(*sizes))))


def test_line_sizes_add_up_to_exactly_the_joined_token_count():
    rng = random.Random(20261208)
    alphabet = ['word', 'x', '', ' ', '  ', '.', '...', '!?', 'https://e.org/a?b=1', 'café', '中文', '\t', '_', '\n',
                '"quoted"', '- "x" (a.md:1)', 'a' * 50]
    for _ in range(3000):
        lines = [''.join(rng.choice(alphabet) for _ in range(rng.randrange(0, 6))) for _ in range(rng.randrange(0, 8))]
        expected = tokens('\n'.join(lines))
        assert card_router._joined_tokens(card_router._size(*lines)) == expected
        split = rng.randrange(0, len(lines) + 1)
        assert card_router._joined_tokens(card_router._size(*lines[:split]), card_router._size(*lines[split:])) == expected
        running = card_router._size()
        for line in lines:
            running = card_router._add(running, card_router._size(line))
        assert card_router._joined_tokens(running) == expected
    assert card_router._joined_tokens(card_router._size()) == tokens('') == 0
    assert card_router._joined_tokens(card_router._size('', '')) == tokens('\n') == 1


@pytest.mark.parametrize('limit', [60, 120, 240, 480, 495])
def test_links_packet_is_identical_to_the_joined_string_reference(tmp_path, monkeypatch, limit):
    snapshot = links_snapshot(tmp_path)
    prompts = ('what links did I share?', 'give me the articles I shared', 'my links please')
    fast = [card_router.route_snapshot(snapshot, prompt, max_tokens=limit, now=NOW, deadline_ms=1000)
            for prompt in prompts]
    joined_reference(monkeypatch)
    slow = [card_router.route_snapshot(snapshot, prompt, max_tokens=limit, now=NOW, deadline_ms=1000)
            for prompt in prompts]
    assert fast == slow
    assert all(tokens(packet) <= limit for packet in fast)
    assert 'https://example.org/reading/' in fast[0] or limit < 120


def test_links_routing_counts_tokens_linearly_and_stays_fast(tmp_path, monkeypatch, capsys):
    calls = {'tokens': 0, 'size': 0}
    real_tokens, real_size = card_router.tokens, card_router._size

    def counted_tokens(text):
        calls['tokens'] += 1
        return real_tokens(text)

    def counted_size(*lines):
        calls['size'] += 1
        return real_size(*lines)

    monkeypatch.setattr(card_router, 'tokens', counted_tokens)
    monkeypatch.setattr(card_router, '_size', counted_size)
    for count in (100, 200):
        calls.update(tokens=0, size=0)
        card_router.route_snapshot(links_snapshot(tmp_path / str(count), count), 'what links did I share?',
                                   now=NOW, deadline_ms=1000)
        assert calls['tokens'] < 20, calls
        assert calls['size'] <= count + 5, calls
    monkeypatch.undo()

    snapshot = links_snapshot(tmp_path / 'timed')
    timings = []
    for _ in range(30):
        start = time.perf_counter()
        card_router.route_snapshot(snapshot, 'what links did I share?', now=NOW, deadline_ms=1000)
        timings.append((time.perf_counter() - start) * 1000)
    with capsys.disabled():
        print(f'\nwarm 100-link route: median={statistics.median(timings):.3f} ms')
    assert statistics.median(timings) < 15


def test_watch_socket_loads_the_snapshot_before_the_first_request(tmp_path):
    write_views(tmp_path / '_ledger/private/views', {'links:owner': links_card(3)}, OWNER_RULES)
    server = WatchSocket(tmp_path).start()
    try:
        assert server.snapshot is not None and 'links:owner' in server.snapshot['streams']
    finally:
        server.close()
    empty = tmp_path / 'empty'
    empty.mkdir()
    server = WatchSocket(empty).start()
    try:
        assert server.snapshot is None
    finally:
        server.close()


@pytest.fixture(scope='module')
def studio_store(tmp_path_factory):
    root = tmp_path_factory.mktemp('studio')
    store = EventStore(root)
    owner_file_event(store, 'draft-decision', 'add-draft-studio', DRAFT_DECISION, NOW - timedelta(days=120))
    owner_file_event(store, 'draft-only', 'draft-studio', 'Decision: Draft Studio keeps a plain text editor.',
                     NOW - timedelta(days=130))
    owner_file_event(store, 'studio-check', 'build-studio-check',
                     'Decision: the build studio check runs the studio smoke test before every release.',
                     NOW - timedelta(hours=2))
    owner_file_event(store, 'coldmemory-now', 'coldmemory',
                     'Decision: ColdMemory ships the hub CLI in the next release.', NOW - timedelta(hours=1))
    for i in range(110):
        owner_file_event(store, f'hot-{i}', f'service-{i:03d}', f'Decision: service {i:03d} ships behind a flag.',
                         NOW - timedelta(hours=i + 3))
    views = root / '_ledger/private/views'
    hot = live_cards.materialize_views(store, views, NOW)
    archive = root / '_ledger/private/archive.sqlite'
    cold_archive.build_cold_archive(store, archive, now=NOW)
    yield root, hot, archive
    store.close()


def count_archive_calls(monkeypatch):
    calls = []
    for name in ('warm_reader', 'wake_archived_cards'):
        real = getattr(cold_archive, name)

        def counted(*args, _real=real, _name=name, **kwargs):
            calls.append(_name)
            return _real(*args, **kwargs)
        monkeypatch.setattr(cold_archive, name, counted)
    return calls


def headers(packet, sids):
    return [line.split(' (', 1)[0] for line in packet.splitlines() if line.split(' (', 1)[0] in sids]


def test_dusty_card_wakes_first_when_hot_cards_only_share_a_generic_word(studio_store):
    root, hot, archive = studio_store
    assert 'add-draft-studio' not in hot['streams'] and 'build-studio-check' in hot['streams']
    snapshot = card_router.load_views(root / '_ledger/private/views')
    prompt = 'what did we do on Add Draft Studio?'
    plain = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000)
    assert headers(plain, {'build-studio-check'}) == ['build-studio-check']
    for limit in (300, 480, 495):
        packet = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000, archive_path=archive,
                                            max_tokens=limit)
        assert headers(packet, {'add-draft-studio', 'build-studio-check', 'coldmemory'})[0] == 'add-draft-studio'
        assert '"' + DRAFT_DECISION + '"' in packet
        assert tokens(packet) <= min(limit, 495)


@pytest.mark.parametrize('flip', [False, True])
def test_strongest_named_archive_card_wins_whatever_order_the_archive_returns(studio_store, monkeypatch, flip):
    root, _, archive = studio_store
    snapshot = card_router.load_views(root / '_ledger/private/views')
    prompt = 'what did we do on Add Draft Studio?'
    real = cold_archive.wake_archived_cards
    seen = []

    def ordered(*args, **kwargs):
        cards = real(*args, **kwargs)
        seen.append([card['sid'] for card in cards])
        return list(reversed(cards)) if flip else cards
    monkeypatch.setattr(cold_archive, 'wake_archived_cards', ordered)
    packet = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000, archive_path=archive)
    assert {'add-draft-studio', 'draft-studio'} <= set(seen[0])
    assert headers(packet, {'add-draft-studio', 'draft-studio', 'build-studio-check'})[0] == 'add-draft-studio'


def test_strong_hot_match_never_touches_the_archive(studio_store, monkeypatch):
    root, _, archive = studio_store
    snapshot = card_router.load_views(root / '_ledger/private/views')
    calls = count_archive_calls(monkeypatch)
    packet = card_router.route_snapshot(snapshot, 'where are we on ColdMemory?', now=NOW, deadline_ms=1000,
                                        archive_path=archive)
    assert calls == []
    assert headers(packet, {'coldmemory'}) == ['coldmemory']


@pytest.mark.parametrize('prompt, lookups', [('what is the status of things?', ['warm_reader', 'wake_archived_cards']),
                                             ('what did we do today?', []),
                                             ('thanks, looks good', ['warm_reader', 'wake_archived_cards'])])
def test_generic_prompt_wakes_nothing(studio_store, monkeypatch, prompt, lookups):
    root, _, archive = studio_store
    snapshot = card_router.load_views(root / '_ledger/private/views')
    calls = count_archive_calls(monkeypatch)
    woken = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000, archive_path=archive)
    assert calls == lookups
    monkeypatch.undo()
    plain = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000)
    assert woken == plain and tokens(woken) == tokens(plain)
    assert 'add-draft-studio' not in woken and 'draft-studio (' not in woken


@pytest.fixture
def hunt_store(tmp_path):
    root = tmp_path / 'store'
    write_views(root / '_ledger/private/views', {'links:owner': links_card(2)}, OWNER_RULES)
    notes = tmp_path / 'notes'
    notes.mkdir()
    target = notes / 'deploy.md'
    target.write_text('# Deploy\nRun the release checklist from ops/checklist.md before shipping.\n', encoding='utf-8')
    return root, target


def learn(root, target, capsys):
    cli.main(['learn-miss', '--store', str(root), '--prompt', 'where is the release checklist?',
              '--path', str(target), '--line', '2', '--json'])
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('folder', ['', 'deeply-nested-runner-workspace/' * 6])
def test_learn_miss_points_live_routing_at_the_verified_line(hunt_store, capsys, folder):
    root, target = hunt_store
    if folder:
        moved = target.parent / folder / target.name
        moved.parent.mkdir(parents=True)
        target = target.rename(moved)
        assert len(str(target)) > 150
    receipt = learn(root, target, capsys)
    assert receipt['path'] == str(target) and receipt['line_lo'] == 2
    db = root / '_ledger/private/missed_hunts.sqlite'
    snapshot = card_router.load_views(root / '_ledger/private/views')
    prompt = 'what was on our release checklist again?'
    hint = f'"Run the release checklist from ops/checklist.md before shipping." ({target}:2)'
    body = '\n'.join([OWNER_RULES, 'missed before, look here: ' + hint])
    tight = tokens(body) + tokens('[ColdMemory: 495 tok | L0:8 rules | L1:99 streams | L2:3 cards | verified 99/99]') + 3
    for limit in (tight, 480, 495):
        packet = card_router.route_snapshot(snapshot, prompt, max_tokens=limit, now=NOW, missed_hunt_path=db)
        assert hint in packet and packet.startswith(OWNER_RULES)
        assert tokens(packet) <= limit
    assert hint not in card_router.route_snapshot(snapshot, prompt, now=NOW)
    assert hint not in card_router.route_snapshot(snapshot, 'clean slate: ' + prompt, missed_hunt_path=db)
    assert hint not in card_router.route_snapshot(snapshot, 'favorite pizza toppings', now=NOW, missed_hunt_path=db)

    server = WatchSocket(root)
    assert hint in server.route(dict(prompt=prompt, deadline_ms=1000))
    assert hint in card_router.route_prompt(root / '_ledger/private/views', prompt, missed_hunt_path=db)

    target.write_text('# Deploy\nRun the new release checklist before shipping.\n', encoding='utf-8')
    assert 'missed before' not in server.route(dict(prompt=prompt, deadline_ms=1000))
    target.unlink()
    assert 'missed before' not in server.route(dict(prompt=prompt, deadline_ms=1000))


def test_learned_pointer_fails_closed_when_the_file_becomes_a_symlink(hunt_store, capsys, tmp_path):
    root, target = hunt_store
    learn(root, target, capsys)
    db = root / '_ledger/private/missed_hunts.sqlite'
    prompt = 'where is the release checklist?'
    assert len(missed_hunt.verified_hints(db, prompt)) == 1
    outside = tmp_path / 'outside.md'
    outside.write_text(target.read_text(encoding='utf-8'), encoding='utf-8')
    target.unlink()
    target.symlink_to(outside)
    assert missed_hunt.verified_hints(db, prompt) == []


def test_pointer_is_refused_through_a_swapped_parent_folder_or_a_fifo(hunt_store, capsys, tmp_path):
    root, target = hunt_store
    learn(root, target, capsys)
    db = root / '_ledger/private/missed_hunts.sqlite'
    moved = tmp_path / 'moved'
    target.parent.rename(moved)
    target.parent.symlink_to(moved)
    with pytest.raises(OSError):
        missed_hunt._read_line(str(target), 2)
    assert missed_hunt.verified_hints(db, 'where is the release checklist?') == []
    pipe = tmp_path / 'pipe'
    os.mkfifo(pipe)
    start = time.monotonic()
    assert missed_hunt._read_line(str(pipe), 1) is None
    assert time.monotonic() - start < 1


def test_limit_counts_only_hints_that_still_verify(tmp_path, capsys):
    root = tmp_path / 'store'
    notes = tmp_path / 'notes'
    notes.mkdir()
    for name in ('a.md', 'b.md', 'c.md'):
        (notes / name).write_text(f'# {name}\nThe release checklist lives in {name}.\n', encoding='utf-8')
        learn(root, notes / name, capsys)
    db = root / '_ledger/private/missed_hunts.sqlite'
    prompt = 'where is the release checklist?'
    ranked = [match['path'] for match in missed_hunt.lookup_hints(db, prompt)]
    assert ranked == [str(notes / name) for name in ('a.md', 'b.md', 'c.md')]
    for name in ('a.md', 'b.md'):
        (notes / name).write_text('# moved\nnothing here now\n', encoding='utf-8')
    hints = missed_hunt.verified_hints(db, prompt, limit=2)
    assert len(hints) == 1 and f'({notes / "c.md"}:2)' in hints[0]


def test_locked_or_late_pointer_lookup_returns_the_normal_packet_fast(hunt_store, capsys):
    root, target = hunt_store
    learn(root, target, capsys)
    db = root / '_ledger/private/missed_hunts.sqlite'
    snapshot = card_router.load_views(root / '_ledger/private/views')
    prompt = 'what was on our release checklist again?'
    plain = card_router.route_snapshot(snapshot, prompt, now=NOW)
    assert missed_hunt.verified_hints(db, prompt, deadline=time.monotonic()) == []
    lock = sqlite3.connect(db)
    try:
        lock.execute('BEGIN EXCLUSIVE')
        start = time.monotonic()
        packet = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=25, missed_hunt_path=db)
        assert time.monotonic() - start < .1
        assert packet == plain
    finally:
        lock.rollback()
        lock.close()
    assert 'missed before' in card_router.route_snapshot(snapshot, prompt, now=NOW, missed_hunt_path=db)


def test_pointer_only_store_routes_through_the_warm_socket_and_the_cold_hook(tmp_path, capsys, monkeypatch):
    root = tmp_path / 'store'
    target = tmp_path / 'deploy.md'
    target.write_text('# Deploy\nRun the release checklist from ops/checklist.md before shipping.\n', encoding='utf-8')
    learn(root, target, capsys)
    assert sorted(path.name for path in (root / '_ledger/private').iterdir()) == ['missed_hunts.sqlite']
    asked = dict(prompt='what was on our release checklist again?', hook_event_name='UserPromptSubmit')
    unrelated = dict(asked, prompt='please fix the flaky login test')
    server = WatchSocket(root)
    output = server.raw_hook(['--store', str(root)], json.dumps(dict(asked, session_id='warm')))
    assert output is not None and 'ops/checklist.md' in output[0].decode()
    assert server.raw_hook(['--store', str(root)], json.dumps(dict(unrelated, session_id='warm2'))) is None

    monkeypatch.setattr(watch_socket, 'query_watch_socket', lambda *a, **k: None)
    config = hook_cmd._fast_parse_exec_args(['--store', str(root), '--format', 'claude', '--local-unsigned',
                                             '--no-capture'])
    config.packet_tokens = None
    config.explicit_deadline = False
    assert 'ops/checklist.md' in hook_cmd._metered_hook(config, json.dumps(dict(asked, session_id='cold')))[1]
    assert config.card_handled is True
    routed = []
    monkeypatch.setattr(card_router, 'route_prompt', lambda *a, **k: routed.append(k) or '')
    hook_cmd._metered_hook(config, json.dumps(dict(unrelated, session_id='cold2')))
    assert routed and routed[0]['missed_hunt_path'] and config.card_handled is False


def test_archive_only_store_warms_the_archive_reader_at_startup(tmp_path):
    store = EventStore(tmp_path)
    owner_file_event(store, 'draft-decision', 'add-draft-studio', DRAFT_DECISION, NOW - timedelta(days=120))
    archive = tmp_path / '_ledger/private/archive.sqlite'
    cold_archive.build_cold_archive(store, archive, now=NOW)
    store.close()
    assert not (tmp_path / '_ledger/private/views/streams.json').exists()
    with cold_archive._READERS_LOCK:
        cold_archive._READERS.pop(str(archive), None)
    server = WatchSocket(tmp_path).start()
    try:
        with cold_archive._READERS_LOCK:
            assert str(archive) in cold_archive._READERS
    finally:
        server.close()


def test_pointer_table_keeps_the_newest_pointers_and_reads_them_first(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(missed_hunt, 'MAX_ROWS', 3)
    root = tmp_path / 'store'
    notes = tmp_path / 'notes'
    notes.mkdir()
    names = [f'n{index}.md' for index in range(5)]
    for name in names:
        (notes / name).write_text(f'# {name}\nThe release checklist lives in {name}.\n', encoding='utf-8')
        learn(root, notes / name, capsys)
    db = root / '_ledger/private/missed_hunts.sqlite'
    with sqlite3.connect(db) as reader:
        kept = [row[0] for row in reader.execute('SELECT resolved_path FROM hunt ORDER BY rowid')]
    reader.close()
    assert kept == [str(notes / name) for name in names[2:]]
    found = {match['path'] for match in missed_hunt.lookup_hints(db, 'where is the release checklist?')}
    assert found == set(kept)


def test_learn_miss_rejects_a_missing_line(hunt_store):
    root, target = hunt_store
    with pytest.raises(SystemExit, match='no line 9'):
        cli.main(['learn-miss', '--store', str(root), '--prompt', 'release checklist', '--path', str(target),
                  '--line', '9'])


def run_cli(*args, env=None):
    base = {key: value for key, value in os.environ.items() if not key.startswith('COLDMEMORY_HUB_')}
    return subprocess.run([sys.executable, '-m', 'coldmemory', 'hub', *args], capture_output=True, text=True,
                          env=dict(base, **(env or {})), cwd=ROOT, timeout=60)


def no_tokens(*outputs):
    return not any(secret in text for secret in (AGENT_TOKEN, OWNER_TOKEN, WRONG_TOKEN) for text in outputs)


def test_hub_serve_fails_closed_without_tokens(tmp_path):
    done = run_cli('serve', '--store', str(tmp_path / 'store'), '--port', '0')
    assert done.returncode == 2 and 'COLDMEMORY_HUB_OWNER_TOKEN' in done.stderr and done.stdout == ''
    done = run_cli('serve', '--store', str(tmp_path / 'store'), '--port', '0',
                   env={'COLDMEMORY_HUB_OWNER_TOKEN': OWNER_TOKEN})
    assert done.returncode == 2 and 'COLDMEMORY_HUB_AGENT_TOKEN' in done.stderr
    done = run_cli('serve', '--store', str(tmp_path / 'store'), '--port', '0', '--host', '0.0.0.0',
                   env={'COLDMEMORY_HUB_OWNER_TOKEN': 'short-owner', 'COLDMEMORY_HUB_AGENT_TOKEN': 'short-agent'})
    assert done.returncode == 2 and 'at least' in done.stderr
    assert 'short-owner' not in done.stderr + done.stdout and 'short-agent' not in done.stderr + done.stdout
    done = run_cli('status', '--url', 'http://127.0.0.1:9')
    assert done.returncode == 2 and 'COLDMEMORY_HUB_TOKEN' in done.stderr


def test_hub_cli_round_trip_on_loopback_never_prints_tokens(tmp_path):
    store_dir = tmp_path / 'store'
    store = EventStore(store_dir)
    owner_file_event(store, 'draft-decision', 'add-draft-studio', DRAFT_DECISION, datetime.now(timezone.utc))
    store.close()
    base = {key: value for key, value in os.environ.items() if not key.startswith('COLDMEMORY_HUB_')}
    server = subprocess.Popen([sys.executable, '-m', 'coldmemory', 'hub', 'serve', '--store', str(store_dir),
                               '--port', '0', '--json'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              cwd=ROOT, env=dict(base, COLDMEMORY_HUB_OWNER_TOKEN=OWNER_TOKEN,
                                                 COLDMEMORY_HUB_AGENT_TOKEN=AGENT_TOKEN))
    outputs = []
    try:
        first_line = server.stdout.readline()
        outputs.append(first_line)
        started = json.loads(first_line)
        url = started['url']
        assert url.startswith('http://127.0.0.1:')
        env = {'COLDMEMORY_HUB_TOKEN': AGENT_TOKEN}

        done = run_cli('status', '--url', url, '--json', env=env)
        outputs += [done.stdout, done.stderr]
        assert done.returncode == 0 and json.loads(done.stdout)['ok'] is True

        cache = tmp_path / 'phone'
        done = run_cli('route', '--url', url, '--prompt', 'what did we decide about add draft studio?',
                       '--cache-dir', str(cache), '--json', env=env)
        outputs += [done.stdout, done.stderr]
        routed = json.loads(done.stdout)
        assert done.returncode == 0 and routed['source'] == 'hub' and DRAFT_DECISION in routed['packet']
        assert (cache / 'hub_route_cache.json').is_file()

        done = run_cli('route', '--url', url, '--prompt', 'add draft studio', env={'COLDMEMORY_HUB_TOKEN': WRONG_TOKEN})
        outputs += [done.stdout, done.stderr]
        assert done.returncode == 1 and 'HTTP 401' in done.stderr

        offline = HubClient('http://127.0.0.1:9', AGENT_TOKEN, 'phone', cache)

        def queue(native):
            event = dict(native_id=native, tier='T2_AGENT', kind='milestone', text='Shipped draft export ' + native,
                         thread_id='t-1', timestamp=datetime.now(timezone.utc).isoformat(),
                         ref=dict(stream_id='add-draft-studio'))
            assert offline.send_events([event], timeout_ms=200)['online'] is False

        queue('m-1')
        done = run_cli('flush', '--url', 'http://127.0.0.1:9', '--cache-dir', str(cache), '--json', env=env)
        outputs += [done.stdout, done.stderr]
        assert done.returncode == 1 and json.loads(done.stdout)['remaining'] == 1

        done = run_cli('flush', '--url', url, '--cache-dir', str(cache), '--json',
                       env={'COLDMEMORY_HUB_TOKEN': WRONG_TOKEN})
        outputs += [done.stdout, done.stderr]
        refused = json.loads(done.stdout)
        assert done.returncode == 1 and refused['remaining'] == 0 and refused['rejected'][0]['status'] == 401

        queue('m-2')
        done = run_cli('flush', '--url', url, '--cache-dir', str(cache), '--json', env=env)
        outputs += [done.stdout, done.stderr]
        flushed = json.loads(done.stdout)
        assert done.returncode == 0 and flushed['flushed'] == 1 and flushed['added'] == 1 and flushed['remaining'] == 0
        done = run_cli('flush', '--url', url, '--cache-dir', str(cache), env=env)
        outputs += [done.stdout, done.stderr]
        assert done.returncode == 0 and done.stdout.startswith('flushed 0 batches')
    finally:
        server.terminate()
        rest, errors = server.communicate(timeout=30)
    outputs += [rest, errors]
    assert server.returncode == 0
    assert no_tokens(*outputs)


def test_hub_flush_never_prints_a_token_the_hub_echoes_back(tmp_path):
    class EchoingHub(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length', 0)))
            body = json.dumps(dict(error='bad token: ' + self.headers.get('Authorization', ''))).encode()
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    hub = ThreadingHTTPServer(('127.0.0.1', 0), EchoingHub)
    threading.Thread(target=hub.serve_forever, daemon=True).start()
    try:
        cache = tmp_path / 'phone'
        event = dict(native_id='m-1', tier='T2_AGENT', kind='milestone', text='Shipped the draft export.',
                     thread_id='t-1', timestamp=datetime.now(timezone.utc).isoformat(),
                     ref=dict(stream_id='add-draft-studio'))
        assert HubClient('http://127.0.0.1:9', AGENT_TOKEN, 'phone', cache).send_events([event])['online'] is False
        url = f'http://127.0.0.1:{hub.server_address[1]}'
        done = run_cli('flush', '--url', url, '--cache-dir', str(cache), '--json',
                       env={'COLDMEMORY_HUB_TOKEN': AGENT_TOKEN})
    finally:
        hub.shutdown()
        hub.server_close()
    refused = json.loads(done.stdout)
    assert done.returncode == 1 and refused['rejected'][0]['status'] == 401
    assert refused['rejected'][0]['error'] == 'the hub refused this batch (HTTP 401)'
    assert no_tokens(done.stdout, done.stderr)


def test_route_and_flush_have_no_device_id_flag():
    for command in ('route', 'flush'):
        done = run_cli(command, '--help')
        assert done.returncode == 0 and '--device-id' not in done.stdout


def test_owner_links_is_gone_and_notice_ships_beside_the_license():
    assert not (ROOT / 'coldmemory/owner_links.py').exists()
    notice = (ROOT / 'NOTICE').read_text(encoding='utf-8')
    assert (ROOT / 'LICENSE').is_file() and 'Apache-2.0' in notice and 'ColdStack' in notice
    assert chr(0x2014) not in notice
    sums = dict(reversed(line.split('  ', 1)) for line in (ROOT / 'SHA256SUMS').read_text(encoding='utf-8').splitlines())
    assert 'coldmemory/owner_links.py' not in sums
    for name in ('NOTICE', 'LICENSE'):
        assert sums[name] == hashlib.sha256((ROOT / name).read_bytes()).hexdigest()


def test_built_wheel_and_sdist_ship_notice_beside_the_license(tmp_path):
    import coldmemory
    pytest.importorskip('setuptools')
    ver = coldmemory.__version__
    source, out = tmp_path / 'src', tmp_path / 'dist'
    shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns('.git', '.worktrees', 'build', 'dist', '*.egg-info',
                                                                '__pycache__', '.pytest_cache', '.venv'))
    for hook in ('build_wheel', 'build_sdist'):
        script = f'import sys\nfrom setuptools import build_meta\nbuild_meta.{hook}(sys.argv[1])\n'
        done = subprocess.run([sys.executable, '-c', script, str(out)], cwd=source, capture_output=True, text=True,
                              timeout=300)
        assert done.returncode == 0, done.stderr[-2000:]
    wheel = zipfile.ZipFile(next(out.glob(f'coldmemory-{ver}-*.whl'))).namelist()
    info = f'coldmemory-{ver}.dist-info/'
    assert any({folder + 'NOTICE', folder + 'LICENSE'} <= set(wheel) for folder in (info + 'licenses/', info))
    assert 'coldmemory/owner_links.py' not in wheel and 'coldmemory/hub_cmd.py' in wheel
    with tarfile.open(next(out.glob(f'coldmemory-{ver}.tar.gz'))) as sdist:
        assert {f'coldmemory-{ver}/NOTICE', f'coldmemory-{ver}/LICENSE'} <= set(sdist.getnames())
