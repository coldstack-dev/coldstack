import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, ledger, owner_memory, seen_links
from coldmemory.event_log import EventStore
from coldmemory.live_cards import materialize_views, record_rule

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
LEAK = ("okay so i wannt get you to a dedicated project in t3, probably stop using neon, probably sw2itch to like a "
        "claude sonnet or something and then i wanna get that fan shroud printed, need to know what measurements i "
        "need to take")
STANDING = ("in plain english no jargon please", "stop using em dashes", "never push until I've looked",
            "Never push live site before I look", "Always talk to me like a founder, no jargon")


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / 'store')
    yield value
    value.close()


def add(store, eid, text, tier=0, when=NOW, stream='essays', thread=''):
    event = dict(eid=eid, fid='test', native_id=eid, revision='1', tier=tier, event_time=when.isoformat(),
                 kind='message' if tier == 0 else 'agent_turn', text=text, thread_id=thread,
                 ref=dict(stream_id=stream))
    spans = [dict(sid=eid, eid=eid, source_path='owner.jsonl', byte_lo=0, byte_hi=len(text.encode()), line_lo=1,
                  line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())] if tier == 0 else []
    store.checkpoint(dict(fid='test', scope='private'), [event], spans)


@pytest.mark.parametrize('raw, expected', [
    ('https://twitter.com/croudgoat/status/1?s=20&t=abc', 'https://x.com/croudgoat/status/1'),
    ('http://www.twitter.com/a/', 'http://x.com/a'),
    ('https://mobile.twitter.com/a', 'https://x.com/a'),
    ('https://mobile.x.com/a', 'https://x.com/a'),
    ('HTTPS://WWW.X.COM:443/a/b/#frag', 'https://x.com/a/b'),
    ('http://Example.com:80/', 'http://example.com/'),
    ('https://example.com:8443/x', 'https://example.com:8443/x'),
    ('https://example.com/p?utm_source=x&b=2&a=1&fbclid=1&gclid=2&si=3&feature=4&igsh=5&mc_cid=6&mc_eid=7'
     '&ref_src=8&ref_url=9&UTM_medium=z&z=1', 'https://example.com/p?b=2&z=1'),
    ('https://example.com/p?z=1&b=2', 'https://example.com/p?b=2&z=1'),
    ('https://example.com', 'https://example.com/'),
])
def test_canonicalize(raw, expected):
    assert seen_links.canonicalize_url(raw) == expected


@pytest.mark.parametrize('raw', [
    'ftp://example.com/a', 'javascript:alert(1)', 'example.com/a', 'https://' + 'user' + ':' + 'pass@example.com/a',
    'https://' + 'token' + '@example.com/', 'http://localhost:8000/a', 'http://127.0.0.1/a', 'http://10.0.0.5/a',
    'http://192.168.1.2/', 'http://172.16.0.1/', 'http://[::1]/', 'http://169.254.169.254/latest',
    'https://intranet/a', 'https://db.internal/a', 'https://printer.local/', 'https://host.corp/x',
    'https://example.com:99999/', 'http:///nohost',
])
def test_canonicalize_rejects(raw):
    assert seen_links.canonicalize_url(raw) is None


def test_extract_strips_prose_punctuation():
    text = ('see (https://x.com/a/status/1). also https://example.com/a, https://example.com/b; '
            '[https://example.com/c] and https://en.wikipedia.org/wiki/Foo_(bar).')
    assert seen_links.extract_urls(text) == [
        'https://x.com/a/status/1', 'https://example.com/a', 'https://example.com/b', 'https://example.com/c',
        'https://en.wikipedia.org/wiki/Foo_(bar)']


def test_full_history_index_keeps_earliest_sighting(store, tmp_path):
    for n in range(15):
        add(store, f'o{n}', f'read https://example.com/post/{n}?utm_source=t', when=NOW - timedelta(days=30 - n))
    add(store, 'agent-first', 'agent found https://twitter.com/x/status/9?s=1', tier=2, stream='research',
        when=NOW - timedelta(days=40), thread='thread-1')
    add(store, 'owner-later', 'look at https://x.com/x/status/9', when=NOW - timedelta(days=1))
    add(store, 'secret', 'https://' + 'user' + ':' + 'pw@example.com/a and http://127.0.0.1:9222/json')
    views = tmp_path / 'views'
    materialize_views(store, views, now=NOW)
    path = views / 'seen_links.json'
    assert oct(path.stat().st_mode & 0o777) == '0o600'
    index = json.loads(path.read_text())
    assert len(index) == 16
    assert index['https://example.com/post/0']['private']['first_seen_date'] == (
        NOW - timedelta(days=30)).date().isoformat()
    tweet = index['https://x.com/x/status/9']['private']
    assert (tweet['actor'], tweet['stream_id'], tweet['thread_id'], tweet['eid'], tweet['count']) == (
        'agent', 'research', 'thread-1', 'agent-first', 2)
    assert not any('user' in url or '127.0.0.1' in url for url in index)
    snapshot = card_router.load_views(views)
    assert snapshot['seen_links'] == index


def test_lookup_latency_on_10000_urls():
    index = {f'https://example.com/post/{n}': {'private': dict(first_seen_date='2026-12-01', actor='owner',
                                                                stream_id='s', thread_id='', eid=str(n),
                                                                scope='private', count=1)}
             for n in range(10000)}
    prompt = 'did I already send https://example.com/post/9876?utm_source=x, worth a read'
    assert seen_links.lookup(index, prompt)
    samples = []
    for _ in range(100):
        start = time.perf_counter()
        found = seen_links.lookup(index, prompt)
        samples.append((time.perf_counter() - start) * 1000)
    assert found[0][0] == 'https://example.com/post/9876'
    assert statistics.median(samples) < 0.2


def _snapshot(index, owner='- "keep it plain" (rules/plain.md:7)\n'):
    return dict(card_router.empty_snapshot(), owner=owner, seen_links=index)


def _index(count=5):
    return {f'https://example.com/{n}': {'private': dict(first_seen_date='2026-11-0' + str(n + 1), actor='owner',
                                                         stream_id='essays', thread_id='t', eid='e',
                                                         scope='private', count=1)}
            for n in range(count)}


def test_router_injects_already_seen_after_owner_rules():
    prompt = ('again https://example.com/1. and https://www.example.com/zzz and https://example.com/1/ '
              'https://example.com/2 https://example.com/3 https://example.com/4')
    text = card_router.route_snapshot(_snapshot(_index()), prompt)
    lines = text.splitlines()
    assert lines[0].startswith('- "keep it plain"')
    assert lines[1:4] == ['[ALREADY SEEN: https://example.com/1 | first shared 2026-11-02 by owner in essays]',
                          '[ALREADY SEEN: https://example.com/2 | first shared 2026-11-03 by owner in essays]',
                          '[ALREADY SEEN: https://example.com/3 | first shared 2026-11-04 by owner in essays]']
    assert '\u2014' not in text
    assert card_router.route_snapshot(_snapshot(_index(), owner=''), 'see https://example.com/0').startswith(
        '[ALREADY SEEN: https://example.com/0 |')
    assert 'ALREADY SEEN' not in card_router.route_snapshot(_snapshot(_index()), 'see https://example.com/9')
    assert 'ALREADY SEEN' not in card_router.route_snapshot(_snapshot(_index()), 'see https://example.com/0',
                                                            allowed_scopes={'public'})


def test_router_clean_slate_and_ceiling():
    from coldmemory.push import tokens

    text = card_router.route_snapshot(_snapshot(_index()), 'clean slate: https://example.com/1', clean_slate=True)
    assert 'ALREADY SEEN' not in text and 'keep it plain' in text
    owner = ''.join(f'- "owner rule number {n} stays in force every time" (rules/r{n}.md:7)\n' for n in range(12))
    text = card_router.route_snapshot(_snapshot(_index(), owner=owner), 'https://example.com/1 https://example.com/2',
                                      max_tokens=495)
    assert tokens(text) <= 495
    assert all(f'owner rule number {n} ' in text for n in range(12))


def test_router_with_urls_stays_fast():
    snapshot = _snapshot({**_index(), **{f'https://example.com/p/{n}': _index()['https://example.com/1']
                                         for n in range(10000)}})
    prompt = 'saw https://example.com/p/42 and https://example.com/1 again'
    card_router.route_snapshot(snapshot, prompt)
    samples = []
    for _ in range(50):
        start = time.perf_counter()
        card_router.route_snapshot(snapshot, prompt)
        samples.append((time.perf_counter() - start) * 1000)
    assert statistics.median(samples) < 2.5


def _cli(store, *args, stdin=''):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    return subprocess.run([sys.executable, '-m', 'coldmemory', 'seen-links', '--store', str(store), *args],
                          input=stdin, capture_output=True, text=True, env=env, cwd=ROOT)


def test_cli_reads_view_then_falls_back_to_event_log(store, tmp_path):
    add(store, 'o1', 'shared https://twitter.com/a/status/1?s=20 today', when=NOW - timedelta(days=2))
    root = tmp_path / 'store'
    done = _cli(root, '--json', 'https://x.com/a/status/1', 'https://example.com/new',
                'https://' + 'u' + ':' + 'p@example.com/')
    assert done.returncode == 0, done.stderr
    rows = json.loads(done.stdout)
    assert [(r['url'], r['seen']) for r in rows] == [('https://x.com/a/status/1', True),
                                                      ('https://example.com/new', False), (None, False)]
    assert rows[0]['first_seen_date'] == '2026-12-05' and rows[0]['actor'] == 'owner'
    assert 'u' + ':' + 'p' not in done.stdout
    materialize_views(store, root / '_ledger' / 'private' / 'views', now=NOW)
    done = _cli(root, '--stdin', stdin='look (https://mobile.twitter.com/a/status/1). and https://example.com/z')
    assert done.returncode == 0
    assert done.stdout.splitlines() == ['seen https://x.com/a/status/1 | first shared 2026-12-05 by owner in essays',
                                        'new https://example.com/z']
    assert _cli(root, '--exit-if-seen', 'https://x.com/a/status/1').returncode == 1
    assert _cli(root, '--exit-if-seen', 'https://example.com/z').returncode == 0


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(owner_memory, 'scan', lambda text: [])
    return tmp_path / '_ledger' / 'private'


def test_leaked_project_sentence_never_becomes_a_global_rule(folder, tmp_path):
    assert owner_memory.classify(LEAK) is None
    for day in range(3):
        when = (NOW + timedelta(days=day)).isoformat()
        outcomes = owner_memory.observe(folder, LEAK, when=when)
        assert all(outcome != 'promoted' for outcome, _ in outcomes)
    assert owner_memory.rules(folder) == []
    assert not (folder / 'rules').exists() or not list((folder / 'rules').glob('*.md'))
    outcomes = owner_memory.observe(folder, LEAK, when=NOW.isoformat(), project='printer-abc')
    assert [o for o, _ in outcomes] == ['scoped']
    staged = json.loads((folder / 'staging' / f'{outcomes[0][1]}.json').read_text())
    assert staged['hits'][-1]['project'] == 'printer-abc'
    assert owner_memory.rules(folder) == []


def test_leaked_rule_already_in_rules_leaves_decisions_global(folder, tmp_path):
    store = EventStore(tmp_path / 'store')
    try:
        add(store, 'leak', LEAK)
        add(store, 'plain', STANDING[0])
        for eid, quote in (('leak', LEAK), ('plain', STANDING[0])):
            found = owner_memory.classify(quote)
            record_rule(store, f'owner-memory:{eid}', eid, quote,
                        scope='global' if found and found[0] == 'style' else 'topic', stream='essays')
        views = materialize_views(store, tmp_path / 'views', now=NOW)
    finally:
        store.close()
    quotes = [rule['quote'] for rule in views['streams']['decisions:global']['slot_a']]
    assert quotes == [STANDING[0]]


@pytest.mark.parametrize('sentence', STANDING)
def test_standing_rules_still_promote(folder, sentence):
    outcomes = owner_memory.observe(folder, sentence, when=NOW.isoformat(), project='any-project')
    assert [o for o, _ in outcomes] == ['promoted']
    assert [r.quote for r in owner_memory.rules(folder)] == [sentence]


@pytest.mark.parametrize('sentence', [
    'probably stop using neon', 'maybe stop using em dashes', 'stop using bullet points for now',
    'in this thread, stop using jargon please', 'could we stop using tables', 'stop using neon',
    'we might never push until I look, or something',
])
def test_hedged_temporary_and_tool_requests_are_not_global(folder, sentence):
    assert owner_memory.classify(sentence) is None
    owner_memory.observe(folder, sentence, when=NOW.isoformat())
    owner_memory.observe(folder, sentence, when=(NOW + timedelta(days=1)).isoformat())
    assert owner_memory.rules(folder) == []


def test_standing_marker_makes_stop_using_a_style_rule():
    assert owner_memory.classify('always stop using neon please') == ('style', True)
    assert owner_memory.classify('Never push to main, it might break prod') == ('gate', False)


def test_project_boundary_stays_scoped(folder):
    for day in range(2):
        outcomes = owner_memory.observe(folder, 'only work on the docs folder', project='repo-1',
                                        when=(NOW + timedelta(days=day)).isoformat())
        assert [o for o, _ in outcomes] == ['scoped']
    assert owner_memory.rules(folder) == []
    for day in range(2):
        outcomes = owner_memory.observe(folder, 'only work on the docs folder',
                                        when=(NOW + timedelta(days=day)).isoformat())
    assert [o for o, _ in outcomes] == ['promoted']


def test_push_record_passes_project(folder, monkeypatch):
    from coldmemory import push

    monkeypatch.setattr(push.owner_memory, 'scan', lambda text: [])
    push.record(folder, LEAK, source='t3', project='printer-abc')
    push.record(folder, 'stop using em dashes', source='t3', project='printer-abc')
    assert [r.quote for r in owner_memory.rules(folder)] == ['stop using em dashes']
    assert not any('neon' in d.quote for d in ledger.load(folder))


def test_extract_keeps_balanced_ipv6_and_brace_brackets():
    assert seen_links.extract_urls('see https://[2001:4860:4860::8888]/ and https://[2001:4860:4860::8888].') == [
        'https://[2001:4860:4860::8888]/', 'https://[2001:4860:4860::8888]']
    assert seen_links.extract_urls('{https://example.com/a{b}}') == ['https://example.com/a{b}']
    assert seen_links.canonicalize_url('https://[2001:4860:4860::8888]') == 'https://[2001:4860:4860::8888]/'


def _scoped_add(store, fid, scope, eid, text, when):
    span = dict(sid=eid, eid=eid, source_path='owner.jsonl', byte_lo=0, byte_hi=len(text.encode()), line_lo=1,
                line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
    store.checkpoint(dict(fid=fid, scope=scope), [dict(eid=eid, fid=fid, native_id=eid, revision='1', tier=0,
                                                       event_time=when, kind='message', text=text,
                                                       ref=dict(stream_id='s'))], [span])


def test_earliest_sighting_uses_utc_across_offsets(store):
    _scoped_add(store, 'test', 'private', 'late-utc', 'https://example.com/t', '2026-12-01T03:00:00+00:00')
    _scoped_add(store, 'test', 'private', 'early-offset', 'again https://example.com/t', '2026-12-01T09:00:00+08:00')
    entry = seen_links.build_index(store.db)['https://example.com/t']['private']
    assert (entry['eid'], entry['first_seen_date'], entry['count']) == ('early-offset', '2026-12-01', 2)


def test_scoped_sightings_never_leak_private(store):
    _scoped_add(store, 'priv', 'private', 'priv-first', 'https://example.com/both', '2026-11-01T00:00:00Z')
    _scoped_add(store, 'pub', 'public', 'pub-later', 'https://example.com/both', '2026-12-01T00:00:00Z')
    index = seen_links.build_index(store.db)
    assert set(index['https://example.com/both']) == {'private', 'public'}
    [(url, entry)] = seen_links.lookup(index, 'https://example.com/both', allowed_scopes={'public'})
    assert (entry['eid'], entry['first_seen_date']) == ('pub-later', '2026-12-01')
    assert seen_links.lookup(index, 'https://example.com/both')[0][1]['eid'] == 'priv-first'
    text = card_router.route_snapshot(_snapshot(index, owner=''), 'https://example.com/both',
                                      allowed_scopes={'public'})
    assert '2026-12-01' in text and '2026-11-01' not in text


def test_cli_relative_store_falls_back_to_event_log(store, tmp_path):
    add(store, 'o1', 'shared https://example.com/rel', when=NOW)
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    done = subprocess.run([sys.executable, '-m', 'coldmemory', 'seen-links', '--store', './store', '--json',
                           'https://example.com/rel'], capture_output=True, text=True, env=env, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)[0]['seen'] is True
    assert not (tmp_path / 'store' / '_ledger' / 'private' / 'views' / 'seen_links.json').exists()


def test_route_prompt_reads_seen_links_only_for_url_prompts(store, tmp_path, monkeypatch):
    add(store, 'o1', 'shared https://example.com/lazy', when=NOW)
    views = tmp_path / 'views'
    materialize_views(store, views, now=NOW)
    calls = []
    real = seen_links.load_index
    monkeypatch.setattr(seen_links, 'load_index', lambda root: calls.append(root) or real(root))
    card_router.route_prompt(views, 'what is new in essays', now=NOW)
    assert calls == []
    assert '[ALREADY SEEN: https://example.com/lazy |' in card_router.route_prompt(views, 'https://example.com/lazy',
                                                                                    now=NOW)
    assert len(calls) == 1


@pytest.mark.parametrize('sentence', ['Stop using Neon again', 'Please use plain English for the printer project'])
def test_repeat_and_named_project_do_not_promote(folder, sentence):
    for day in range(3):
        owner_memory.observe(folder, sentence, when=(NOW + timedelta(days=day)).isoformat())
    assert owner_memory.rules(folder) == []


def test_named_project_style_is_scoped_to_that_project(folder):
    outcomes = owner_memory.observe(folder, 'Please use plain English for the printer project', when=NOW.isoformat())
    assert [o for o, _ in outcomes] == ['scoped']
    hit = json.loads((folder / 'staging' / f'{outcomes[0][1]}.json').read_text())['hits'][-1]
    assert hit['project'] == 'printer'


def test_standing_rule_survives_task_clause(folder):
    sentence = 'Always use plain English, I need to know what changed.'
    assert owner_memory.classify(sentence) == ('style', True)
    assert [o for o, _ in owner_memory.observe(folder, sentence, when=NOW.isoformat())] == ['promoted']


def _t3_db(path, threads, projects):
    import sqlite3

    db = sqlite3.connect(path)
    db.execute('CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT, project_id TEXT, title TEXT, '
               'updated_at TEXT, deleted_at TEXT, payload_json TEXT)')
    db.execute('CREATE TABLE orchestration_v2_projection_projects (project_id TEXT, workspace_root TEXT, '
               'deleted_at TEXT)')
    db.executemany('INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, ?, ?, NULL, ?)',
                   [(t, p, title, '2020-01-01T00:00:00Z', '{}') for t, p, title in threads])
    db.executemany('INSERT INTO orchestration_v2_projection_projects VALUES (?, ?, NULL)', projects)
    db.commit()
    db.close()
    return path


def _learn_rows(folder, tmp_path, db, sources):
    from coldmemory import watch_cmd

    folder.mkdir(parents=True, exist_ok=True)
    when = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    rows = [dict(when=when, quote='only work on the docs folder', source=source, key=f't3:{source}:m{n}')
            for source in sources for n in range(2)]
    (folder / 'turns.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))
    status = dict(observed=0, promoted=0, retracted=0, too_old=0, stale_undo=0)
    watch_cmd._learn(dict(folder=folder, db=db), status, (0, 0))
    staged = [json.loads(p.read_text()) for p in sorted((folder / 'staging').glob('project-*.json'))]
    return status, {hit['project'] for row in staged for hit in row['hits']}


def test_watcher_passes_thread_project_to_observe(folder, tmp_path):
    repo = tmp_path / 'printer-repo'
    repo.mkdir()
    db = _t3_db(tmp_path / 't3.sqlite', [('thread-1', 'proj-1', 'Printer')], [('proj-1', str(repo))])
    status, projects = _learn_rows(folder, tmp_path, db, ['t3:thread-1'])
    assert status['observed'] == 2 and status['promoted'] == 0
    assert owner_memory.rules(folder) == []
    assert projects == {owner_memory.project_key(repo)}


def test_watcher_scopes_untitled_threads_and_missing_workspaces(folder, tmp_path):
    db = _t3_db(tmp_path / 't3.sqlite', [('untitled', 'proj-gone', ''), ('orphan', None, None)],
                [('proj-gone', str(tmp_path / 'deleted-repo'))])
    status, projects = _learn_rows(folder, tmp_path, db, ['t3:untitled', 't3:orphan', 't3:unknown'])
    assert status['observed'] == 6 and status['promoted'] == 0
    assert owner_memory.rules(folder) == []
    assert projects == {'proj-gone', 't3:orphan', 't3:unknown'}


def test_watcher_scopes_t3_rows_when_t3_db_is_missing(folder, tmp_path):
    status, projects = _learn_rows(folder, tmp_path, tmp_path / 'absent.sqlite', ['t3:thread-9'])
    assert status['observed'] == 2 and owner_memory.rules(folder) == []
    assert projects == {'t3:thread-9'}


def test_watch_sync_moves_leaked_rule_out_of_decisions_global(folder, tmp_path, monkeypatch):
    from coldmemory import live_cards, watch_cmd

    owner_memory.promote(folder, 'style-leak', LEAK, source='owner', when=NOW)
    owner_memory.promote(folder, 'style-plain', STANDING[0], source='owner', when=NOW)
    store = EventStore(tmp_path / 'sync-store')
    try:
        real = owner_memory.classify
        monkeypatch.setattr(owner_memory, 'classify', lambda s: ('style', True))
        watch_cmd._sync_owner_rules(store, folder)
        before = live_cards.resolve_streams(store, NOW)['streams']['decisions:global']['slot_a']
        assert len(before) == 2
        monkeypatch.setattr(owner_memory, 'classify', real)
        watch_cmd._sync_owner_rules(store, folder)
        after = live_cards.resolve_streams(store, NOW)['streams']['decisions:global']['slot_a']
        assert [rule['quote'] for rule in after] == [STANDING[0]]
        history = len(live_cards.rule_history(store))
        watch_cmd._sync_owner_rules(store, folder)
        assert len(live_cards.rule_history(store)) == history
    finally:
        store.close()


def test_watch_sync_retires_leaked_provisional_rule_from_rules_and_card(folder, tmp_path):
    from coldmemory import live_cards, watch_cmd

    owner_memory.promote(folder, 'style-leak', LEAK, source='owner', when=NOW)
    owner_memory.promote(folder, 'style-neon', 'probably stop using neon', source='owner', when=NOW)
    owner_memory.promote(folder, 'style-plain', STANDING[0], source='owner', when=NOW)
    assert 'neon' in owner_memory.render_card(folder)
    store = EventStore(tmp_path / 'sync-store')
    try:
        watch_cmd._sync_owner_rules(store, folder)
        streams = live_cards.resolve_streams(store, NOW)['streams']
    finally:
        store.close()
    assert [r.quote for r in owner_memory.rules(folder)] == [STANDING[0]]
    assert 'neon' not in owner_memory.render_card(folder)
    assert 'neon' not in (folder / 'owner-card.txt').read_text()
    assert [rule['quote'] for rule in streams['decisions:global']['slot_a']] == [STANDING[0]]


def test_watch_sync_keeps_plain_standing_provisional_rules(folder, tmp_path):
    from coldmemory import live_cards, watch_cmd

    plain = ['Always dogfood ColdVoice for every voice reply before you ship anything.',
             'Never use em dashes in anything you write for me.', 'Never put links in the first tweet of an X thread.',
             'Never print secrets or tokens in logs.', 'Never browse or post on X with an agent browser.']
    for i, sentence in enumerate(plain):
        owner_memory.promote(folder, f'rule-{i}', sentence, source='owner', when=NOW)
    owner_memory.promote(folder, 'style-neon', 'probably stop using neon', source='owner', when=NOW)
    store = EventStore(tmp_path / 'sync-store')
    try:
        watch_cmd._sync_owner_rules(store, folder)
        live_cards.materialize_views(store, tmp_path / 'views', now=NOW)
    finally:
        store.close()
    assert sorted(r.quote for r in owner_memory.rules(folder)) == sorted(plain)
    card = (tmp_path / 'views/owner-card-global.txt').read_text(encoding='utf-8')
    assert all(sentence in card for sentence in plain), card


@pytest.mark.parametrize('sentence', [
    'Stop using corporate hosting', 'Maybe, please stop using em dashes', 'Probably, stop using em dashes',
    'Please use plain English for the large format printer project',
])
def test_round_two_phrases_do_not_promote(folder, sentence):
    assert owner_memory.classify(sentence) is None
    for day in range(3):
        owner_memory.observe(folder, sentence, when=(NOW + timedelta(days=day)).isoformat())
    assert owner_memory.rules(folder) == []


def test_multi_word_project_name_is_scoped(folder):
    sentence = 'Please use plain English for the large format printer project'
    outcomes = owner_memory.observe(folder, sentence, when=NOW.isoformat())
    assert [o for o, _ in outcomes] == ['scoped']
    hit = json.loads((folder / 'staging' / f'{outcomes[0][1]}.json').read_text())['hits'][-1]
    assert hit['project'] == 'large-format-printer'


def test_reality_sighting_is_not_labelled_as_a_share(store, tmp_path):
    add(store, 'fs', 'notes.md mentions https://example.com/r', tier=1, when=NOW - timedelta(days=3))
    store.db.execute("UPDATE event SET actor_kind='filesystem' WHERE eid='fs'")
    store.db.commit()
    add(store, 'own', 'owner shared https://example.com/o', when=NOW - timedelta(days=2))
    add(store, 'agt', 'agent shared https://example.com/a', tier=2, when=NOW - timedelta(days=1))
    index = seen_links.build_index(store.db)
    actors = {url: seen_links.earliest(scopes)['actor'] for url, scopes in index.items()}
    assert actors == {'https://example.com/r': 'files', 'https://example.com/o': 'owner',
                      'https://example.com/a': 'agent'}
    lines = {url: seen_links.header(url, seen_links.earliest(scopes)) for url, scopes in index.items()}
    assert lines['https://example.com/r'] == '[ALREADY SEEN: https://example.com/r | first seen 2026-12-04 in files: essays]'
    assert 'by owner' in lines['https://example.com/o'] and 'by agent' in lines['https://example.com/a']
    assert all('shared' not in line or 'files' not in line for line in lines.values())


def test_cli_never_prints_sensitive_query_values(store, tmp_path):
    secret = 'abc' + '123SECRETVALUE'
    add(store, 'o1', 'shared https://example.com/doc?id=7', when=NOW - timedelta(days=2))
    root = tmp_path / 'store'
    url = 'https://example.com/doc?id=7&' + 'api_key=' + secret + '&token=' + secret + '&sig=' + secret
    for args in (('--json', url), (url,)):
        done = _cli(root, *args)
        assert done.returncode == 0, done.stderr
        assert secret not in done.stdout and 'api_key' not in done.stdout
        assert 'https://example.com/doc?id=7' in done.stdout
    assert seen_links.canonicalize_url(url) == 'https://example.com/doc?id=7'
