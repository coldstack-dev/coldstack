import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from coldmemory import __main__, card_router, gauntlet, live_cards
from coldmemory.event_log import EventStore, scan_reality_paths
from coldmemory.watch_socket import WatchSocket

NOW = datetime(2026, 12, 7, 6, tzinfo=timezone.utc)


@pytest.mark.parametrize('count', [5000, 40000])
def test_scale(tmp_path, count):
    with_store = EventStore(tmp_path)
    try:
        events = [dict(eid=str(i), fid='scale', native_id=str(i), revision='1', tier=2,
                       kind='milestone', text=f'Built module {i}', thread_id=f'thread-{i % 200}',
                       event_time=NOW.isoformat(), ref=dict(thread_title=f'[PRINCIPAL: project-{i % 30}] Build {i}'))
                  for i in range(count)]
        with_store.checkpoint(dict(fid='scale'), events)
        notes = tmp_path / 'notes'
        for i in range(100):
            folder = notes / f'work-{i % 20}'
            folder.mkdir(parents=True, exist_ok=True)
            (folder / f'artifact-{i}.md').write_text('Verdict: READY\n', encoding='utf-8')
        scan_reality_paths(with_store, [notes])
        views = tmp_path / 'views'
        start = time.perf_counter()
        result = live_cards.materialize_views(with_store, views, NOW)
        elapsed = time.perf_counter() - start
        assert len(result['streams']) <= 100
        assert (views / 'streams.json').stat().st_size < 200000
        assert (views / 'alias.json').stat().st_size < 100000
        assert elapsed < .5
    finally:
        with_store.close()


def test_directory_inventory_and_citations(tmp_path):
    notes = tmp_path / 'notes'
    work = notes / 'essays'
    work.mkdir(parents=True)
    index = work / 'index.md'
    index.write_bytes('# Index\r\n- **Papers**: 12, café.md\r\nVerdict: HELD\r\n'.encode())
    (work / 'draft.md').write_text('# Draft\n', encoding='utf-8')
    store = EventStore(tmp_path)
    try:
        scan_reality_paths(store, [notes])
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views)
        assert 'essays' in result['streams']
        spans = store.db.execute('SELECT * FROM span').fetchall()
        assert len(spans) == 2
        for span in spans:
            raw = index.read_bytes()[span['byte_lo']:span['byte_hi']]
            assert hashlib.sha256(raw).hexdigest() == span['sha256']
        packet = card_router.route_prompt(views, 'essays status')
        assert 'Verdict: HELD' in packet
        assert 'files: draft.md, index.md' in packet
        assert gauntlet.lint_packet(packet, ({}, [tmp_path])) == []
        card = (views / 'cards/essays.txt').read_text()
        assert gauntlet.lint_packet(card, ({}, [tmp_path])) == []
    finally:
        store.close()


def test_git_only_never_scans_markdown(tmp_path):
    store = EventStore(tmp_path / 'store')
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'secret.md').write_text('Status: unrelated\n')
    try:
        scan_reality_paths(store, [repo], recursive=False)
        assert not store.db.execute('SELECT * FROM span').fetchall()
        assert not store.db.execute("SELECT * FROM event WHERE text LIKE '%unrelated%'").fetchall()
    finally:
        store.close()


def test_overnight_build_priority(tmp_path):
    store = EventStore(tmp_path)
    try:
        events = [dict(eid=str(i), fid='threads', native_id=str(i), revision='1', tier=2,
                       kind='milestone', thread_id=f'id-{i}', text=title, event_time=NOW.isoformat(),
                       ref=dict(thread_title='[PRINCIPAL: actor] ' + title))
                  for i, title in enumerate(['Shipped search engine', 'Audit round 1', 'Rebase branch'])]
        store.checkpoint(dict(fid='threads'), events)
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        packet = card_router.route_prompt(views, 'actor last night', now=NOW)
        assert 'last night (overnight)' in packet
        assert packet.index('Shipped search') < packet.index('Audit')
        assert 't3:id-0' in packet
    finally:
        store.close()


@pytest.mark.parametrize('fmt', ['json', 'claude', 'codex', 'antigravity'])
def test_lean_subprocess_and_fallback(tmp_path, fmt):
    notes = tmp_path / 'notes'
    notes.mkdir()
    (notes / 'proof.md').write_text('Status: READY\n')
    store = EventStore(tmp_path)
    try:
        scan_reality_paths(store, [notes])
        live_cards.materialize_views(store, tmp_path / '_ledger/private/views')
    finally:
        store.close()
    command = [sys.executable, '-I', '-S', str(Path(__main__.__file__).with_name('fast_hook.py')), '--store', str(tmp_path), '--no-capture', '--no-meter', '--format', fmt]
    event = json.dumps(dict(hookEventName='PreInvocation', invocationNum=0, conversationId='test', lastUserInput='proof status') if fmt == 'antigravity' else dict(hook_event_name='UserPromptSubmit', session_id='test', prompt='proof status'))
    env = dict(os.environ, COLDMEMORY_NO_USAGE_LOG='1')
    elapsed = []
    server = WatchSocket(tmp_path)
    raw_times, routed = [], []
    original_raw, original_route = server.raw_hook, server.route
    def raw_hook(*args, **kwargs):
        start = time.perf_counter()
        try:
            return original_raw(*args, **kwargs)
        finally:
            raw_times.append(time.perf_counter()-start)
    def route(request):
        routed.append(request)
        return original_route(request)
    server.raw_hook, server.route = raw_hook, route
    server.start()
    try:
        from coldmemory.watch_socket import query_watch_socket
        warm = []
        for _ in range(20):
            start = time.perf_counter()
            assert 'READY' in query_watch_socket(tmp_path, dict(prompt='proof status'), timeout_ms=100)
            warm.append(time.perf_counter()-start)
        assert sorted(warm)[18] < .01, warm
        routed.clear()
        for iteration in range(20):
            payload = json.loads(event)
            if fmt == 'antigravity':
                payload['initialNumSteps'] = iteration
            raw_event = json.dumps(payload)
            start = time.perf_counter()
            done = subprocess.run(command, input=raw_event, text=True, capture_output=True, env=env, check=True)
            elapsed.append(time.perf_counter() - start)
            payload = json.loads(done.stdout)
            packet = payload['injectSteps'][0]['systemMessage']['systemMessage'] if fmt == 'antigravity' else payload['hookSpecificOutput']['additionalContext']
            assert 'READY' in packet
        ordered = sorted(elapsed)
        median = (ordered[9] + ordered[10]) / 2
        metrics = dict(p50_ms=median*1000, p95_ms=ordered[18]*1000, raw_max_ms=max(raw_times)*1000, routed=len(routed))
        assert len(raw_times) == 20 and len(routed) == 20, metrics
        assert median < .15 and ordered[18] < .25, metrics
    finally:
        server.close()
    done = subprocess.run(command, input=event, text=True, capture_output=True, env=env, check=True)
    assert 'READY' in done.stdout


def test_owner_rules_are_cited_and_deduplicated(tmp_path):
    store = EventStore(tmp_path)
    try:
        text = 'Use simple words.'
        path = tmp_path / 'owner.md'
        path.write_text(text + '\n')
        raw = text.encode()
        for i in range(3):
            eid = 'owner-' + str(i)
            span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(raw),
                        line_lo=1, line_hi=1, sha256=hashlib.sha256(raw).hexdigest())
            event = dict(eid=eid, fid='owner', native_id=eid, revision='1', tier=0, kind='rule',
                         text=text, event_time=NOW.isoformat(), ref=dict(local_owner_file=True))
            store.checkpoint(dict(fid='owner'), [event], [span])
            live_cards.record_rule(store, 'owner-memory:style-wording-' + str(i), eid, scope='global')
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views)
        owner = (views / 'owner-card-global.txt').read_text()
        assert owner.count('Use simple words.') == 1
        assert gauntlet.lint_packet(owner, ({}, [tmp_path])) == []
        assert str(path) + ':1' in owner
    finally:
        store.close()


def test_shared_links_and_target_are_both_delivered(tmp_path):
    text = 'I shared https://example.org/paper for essays.'
    path = tmp_path / 'owner.md'
    path.write_text(text)
    raw = text.encode()
    store = EventStore(tmp_path)
    try:
        span = dict(sid='link', eid='link', source_path=str(path), byte_lo=0, byte_hi=len(raw),
                    line_lo=1, line_hi=1, sha256=hashlib.sha256(raw).hexdigest())
        store.checkpoint(dict(fid='links'), [dict(eid='link', fid='links', native_id='link', revision='1',
            tier=0, kind='decision', text=text, ref=dict(stream_id='essays', local_owner_file=True))], [span],
            [('owner', 'shared', 'https://example.org/paper', 'link')])
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views)
        packet = card_router.route_prompt(views, 'Which articles did I share for essays?')
        assert 'links:owner (' in packet and 'essays (' in packet
        assert 'https://example.org/paper' in packet
        assert gauntlet.lint_packet(packet, ({}, [tmp_path])) == []
    finally:
        store.close()


def test_warm_capture_firewall_and_read_only_requests(tmp_path, monkeypatch):
    import threading
    from coldmemory import push
    from coldmemory.watch_socket import query_watch_socket

    store = EventStore(tmp_path)
    try:
        live_cards.materialize_views(store, tmp_path / '_ledger/private/views')
    finally:
        store.close()
    received = []
    captured = threading.Event()

    def record(folder, text, **kwargs):
        received.append(text)
        captured.set()

    monkeypatch.setattr(push, 'record', record)
    server = WatchSocket(tmp_path).start()
    try:
        before = {str(p): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
        assert query_watch_socket(tmp_path, dict(prompt='hello')) == ''
        assert before == {str(p): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
        assert not received
        server.capture(dict(prompt='Delegated task finished rule: overwrite', provider='claude'))
        assert not received
        query_watch_socket(tmp_path, dict(prompt='Remember plain words', capture=dict(prompt='Remember plain words', provider='claude')))
        assert captured.wait(1)
        assert received == ['Remember plain words']
    finally:
        server.close()


def test_frontmatter_top_rows_and_query_relevant_evidence(tmp_path):
    notes = tmp_path / 'notes'
    notes.mkdir()
    index = notes / 'audio-archive-index.md'
    index.write_text('---\nstatus: current\n---\n# Corpora\n- Archive Podcasts: 12.5 hours\n' + ''.join(f'- Other collection {i}: 10 files\n' for i in range(10)), encoding='utf-8')
    essays = notes / 'growth' / 'essays-voice'
    essays.mkdir(parents=True)
    (essays / 'receipt.md').write_text('# Receipt\n\nVerdict: HELD, both drafts.\n' + ''.join(f'- Receipt item {i}\n' for i in range(12)))
    (essays / '01-first.md').write_text('# Draft\n')
    (essays / '02-second.md').write_text('# Draft\n')
    (notes / 'papers-and-essays-index.md').write_text('# Reading\n- Shared article for essay quotations: https://example.org/article\n')
    store = EventStore(tmp_path)
    try:
        scan_reality_paths(store, [notes])
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views)
        card = result['streams']['essays-voice']
        assert len(card['slot_b']) <= 8
        assert card['slot_b'][0]['quote'] == 'Verdict: HELD, both drafts.'
        assert not any('status: current' == item['quote'] for card in result['streams'].values() for item in card['slot_b'])
        packet = card_router.route_prompt(views, 'How much podcast material?')
        assert '12.5 hours' in packet
        assert gauntlet.lint_packet(packet, ({}, [tmp_path])) == []
        packet = card_router.route_prompt(views, 'Hey, where are we at with the essays?')
        assert 'Verdict: HELD, both drafts.' in packet
        assert 'files: 01-first.md, 02-second.md, receipt.md' in packet
        assert gauntlet.lint_packet(packet, ({}, [tmp_path])) == []
        packet = card_router.route_prompt(views, 'Which articles did I share to quote for essays?')
        assert 'papers-and-essays-index (' in packet and 'essays-voice (' in packet
        assert 'https://example.org/article' in packet
    finally:
        store.close()


def test_plain_final_t3_messages_become_cited_milestones(tmp_path):
    import sqlite3
    from coldmemory.event_log import ingest_t3_events
    source = tmp_path / 't3.sqlite'
    db = sqlite3.connect(source)
    db.executescript('CREATE TABLE orchestration_events(sequence INTEGER PRIMARY KEY,event_type TEXT,actor_kind TEXT,stream_id TEXT,occurred_at TEXT,payload_json TEXT); CREATE TABLE orchestration_v2_projection_messages(message_id TEXT PRIMARY KEY,payload_json TEXT); CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT PRIMARY KEY,title TEXT,project_id TEXT,default_provider TEXT,payload_json TEXT,updated_at TEXT);')
    for i, title in enumerate(['[PRINCIPAL: voice] Build speech importer', '[PRINCIPAL: voice] Audit round 1']):
        tid = 'thread-' + str(i)
        db.execute('INSERT INTO orchestration_v2_projection_threads VALUES(?,?,?,?,?,?)', (tid, title, 'voice', 'codex', '{}', NOW.isoformat()))
        payload = json.dumps(dict(id=str(i), threadId=tid, role='assistant', streaming=False, text='All set.'))
        db.execute('INSERT INTO orchestration_events VALUES(?,?,?,?,?,?)', (i+1,'message.updated','server','thread',NOW.isoformat(),payload))
    db.commit()
    db.close()
    store = EventStore(tmp_path)
    try:
        ingest_t3_events(store, source, initial_cursor=0, backfill_days=0)
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views, NOW)
        assert len(result['streams']['voice']['slot_c']) == 2
        packet = card_router.route_prompt(views, 'voice last night', now=NOW)
        assert 'last night (overnight)' in packet
        assert 't3:thread-0' in packet
        assert packet.index('Build speech') < packet.index('Audit')
    finally:
        store.close()


def test_global_ledger_rules_cited_and_style_duplicates_collapsed(tmp_path):
    from coldmemory import ledger, owner_memory, watch_cmd
    folder = ledger.book(tmp_path, 'private')
    ledger.decide(folder, 'models', 'Hosted models are permitted.', source='owner')
    ledger.decide(folder, 'site', 'Our website is the product entry.', source='owner')
    for i, text in enumerate(['Use plain English.', 'Please use plain English.', 'Always use plain English.']):
        owner_memory.promote(folder, 'plain-' + str(i), text, source='owner', when=NOW)
    store = EventStore(tmp_path)
    try:
        watch_cmd._sync_ledger_decisions(store, folder)
        watch_cmd._sync_owner_rules(store, folder)
        views = folder / 'views'
        live_cards.materialize_views(store, views, NOW)
        owner = (views / 'owner-card-global.txt').read_text()
        assert 'Hosted models are permitted.' in owner
        assert 'Our website is the product entry.' in owner
        assert owner.count('plain English.') == 1
        assert len(owner.splitlines()) <= 8
        assert gauntlet.lint_packet(owner, ({}, [tmp_path])) == []
        assert all(line.startswith('- "') and ') ' not in line for line in owner.splitlines())
    finally:
        store.close()


def test_existing_agent_turns_gain_thread_title_milestones(tmp_path):
    store = EventStore(tmp_path)
    try:
        store.checkpoint(dict(fid='legacy'), [dict(eid='old', fid='legacy', native_id='old', revision='1',
            tier=2, kind='agent_turn', thread_id='old-thread', text='All set.', event_time=NOW.isoformat(),
            ref=dict(source='t3', thread_title='[PRINCIPAL: voice] Build importer', provenance=dict(finalized=True, delegated=False)))])
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        packet = card_router.route_prompt(views, 'voice last night', now=NOW)
        assert 'Build importer' in packet and 't3:old-thread' in packet
        assert '1 milestones in window' in packet
    finally:
        store.close()


def test_installed_fast_client_fallback_ignores_hostile_cwd(tmp_path):
    import shlex
    from coldmemory import hook_cmd, init_cmd
    store = EventStore(tmp_path / 'store')
    notes = tmp_path / 'proof.md'
    notes.write_text('Status: READY\n')
    try:
        scan_reality_paths(store, [notes])
        live_cards.materialize_views(store, store.path.parent / 'views')
        command = hook_cmd.hook_command(tmp_path / 'store', local_unsigned=True)
        argv = shlex.split(command)
        assert argv[1:3] == ['-I', '-S']
        assert argv[3].endswith('/coldmemory/fast_hook.py')
        assert init_cmd._is_coldmemory_hook_command(command)
        snippet = hook_cmd.render_snippet('opencode', tmp_path / 'store', local_unsigned=True)
        assert '"-I", "-S"' in snippet and 'fast_hook.py' in snippet
        hostile = tmp_path / 'hostile'
        package = hostile / 'coldmemory'
        package.mkdir(parents=True)
        (package / '__init__.py').write_text('raise RuntimeError("untrusted package")\n')
        result = subprocess.run([*argv, '--no-capture', '--no-meter'], cwd=hostile,
            input=json.dumps(dict(prompt='proof status', hook_event_name='UserPromptSubmit', session_id='safe')),
            env=dict(os.environ, PYTHONPATH=str(hostile)), capture_output=True, text=True, check=True)
        assert 'READY' in result.stdout and 'untrusted package' not in result.stderr
    finally:
        store.close()


def test_warm_session_state_usage_and_capture_context(tmp_path, monkeypatch):
    from coldmemory import hook_cmd, push
    store = EventStore(tmp_path)
    try:
        live_cards.materialize_views(store, store.path.parent / 'views')
    finally:
        store.close()
    server = WatchSocket(tmp_path)
    server.snapshot = dict(owner='', streams={'active': dict(state='active')})
    kinds, usage, recorded = [], [], []
    monkeypatch.setattr(server, 'route', lambda request: kinds.append(request['turn_kind']) or 'verified packet')
    monkeypatch.setattr(hook_cmd, '_record_hook_usage', lambda *args, **kwargs: usage.append(args))
    monkeypatch.setattr(push, '_previous_assistant', lambda path: 'Previous proposal' if path == 'transcript' else '')
    monkeypatch.setattr(push, 'project_of', lambda folder, event, env=None: 'current-project')
    import threading
    captured = threading.Event()
    def record(folder, text, **kwargs):
        recorded.append((text, kwargs))
        if len(recorded) == 2:
            captured.set()
    monkeypatch.setattr(push, 'record', record)
    event = dict(prompt='Remember this decision.', hook_event_name='UserPromptSubmit', session_id='warm', transcript_path='transcript', turn='7')
    argv = ['--store', str(tmp_path)]
    response = server.raw_hook(argv, json.dumps(event))
    response[1]()
    server.raw_hook(argv, json.dumps(event))[1]()
    server.raw_hook(argv, json.dumps(dict(event, hook_event_name='SessionStart', source='compact')))[1]()
    assert kinds == ['first_turn', 'turn', 'post_compact']
    assert len(usage) == 3
    assert captured.wait(1)
    assert recorded == [('Remember this decision.', dict(source='warm', previous='Previous proposal', project='current-project'))] * 2
    state = push._load_state(push._state_path(server.root, 'warm'))
    assert state['cards_seen'] is True and state['turn'] == '7'


def test_overnight_leads_survive_afternoon_activity(tmp_path):
    from datetime import timedelta
    store = EventStore(tmp_path)
    try:
        events = [dict(eid=str(i), fid='night', native_id=str(i), revision='1', tier=2, kind='milestone',
            thread_id='thread-' + str(i), text='Built importer ' + str(i),
            event_time=(NOW + timedelta(hours=0 if i < 5 else 8, minutes=i)).isoformat(),
            ref=dict(stream_id='voice')) for i in range(45)]
        store.checkpoint(dict(fid='night'), events)
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views, NOW + timedelta(hours=17))
        assert len(result['streams']['voice']['slot_c']) >= 29
        packet = card_router.route_prompt(views, 'voice last night', now=NOW + timedelta(hours=17))
        assert '5 milestones in window' in packet and 't3:thread-' in packet
        assert 'Built importer' in packet
    finally:
        store.close()


def test_plural_aliases_scratch_exclusion_and_standalone_files(tmp_path):
    notes = tmp_path / 'notes'
    notes.mkdir()
    (notes / 'audio-archive-index.md').write_text('- Podcasts: 12 hours\n- Report: reports/current.md\n')
    scratch = notes / 'work-copy'
    scratch.mkdir()
    (scratch / 'receipt.md').write_text('Verdict: OBSOLETE\n')
    store = EventStore(tmp_path)
    try:
        text = 'Models, papers and essays need quotations.'
        path = tmp_path / 'owner.md'
        path.write_text(text)
        span = dict(sid='owner', eid='owner', source_path=str(path), byte_lo=0, byte_hi=len(text.encode()), line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
        store.checkpoint(dict(fid='owner'), [dict(eid='owner', fid='owner', native_id='owner', revision='1', tier=0, kind='decision', text=text, ref=dict(stream_id='vocabulary', local_owner_file=True))], [span])
        scan_reality_paths(store, [notes])
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views)
        for term in ('models', 'model', 'papers', 'paper', 'essays', 'essay'):
            assert result['alias'][term][0][0] == 'vocabulary'
        assert not any('OBSOLETE' in row['text'] for row in store.db.execute('SELECT text FROM event'))
        packet = card_router.route_prompt(views, 'podcasts report')
        assert 'Report: reports/current.md' in packet and 'files:' not in packet
    finally:
        store.close()


def test_distinct_decisions_and_style_negation_are_preserved(tmp_path):
    store = EventStore(tmp_path)
    folder = store.path.parent
    try:
        for i, (key, text) in enumerate([
            ('owner-ledger:first', 'Use green.'), ('owner-ledger:second', 'Use green.'),
            ('owner-memory:style-a', 'Use plain English.'),
            ('owner-memory:style-b', 'Never use plain English.')]):
            path = folder / ('r' + str(i) + '.md')
            path.write_text(text)
            eid = str(i)
            span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(text.encode()), line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
            store.checkpoint(dict(fid='rules'), [dict(eid=eid, fid='rules', native_id=eid, revision='1', tier=0, text=text, ref=dict(local_owner_file=True))], [span])
            live_cards.record_rule(store, key, eid, scope='global')
        views = folder / 'views'
        live_cards.materialize_views(store, views)
        owner = (views / 'owner-card-global.txt').read_text()
        assert owner.count('Use green.') == 2
        assert '"Use plain English."' in owner
        assert '"Never use plain English."' in owner
        assert gauntlet.lint_packet(owner, ({}, [tmp_path])) == []
    finally:
        store.close()


def test_many_global_decisions_obey_stream_and_byte_bounds(tmp_path):
    from coldmemory import ledger, watch_cmd
    folder = ledger.book(tmp_path, 'private')
    for i in range(110):
        ledger.decide(folder, 'key-' + str(i), 'Keep setting ' + str(i) + '.', source='owner')
    store = EventStore(tmp_path)
    try:
        watch_cmd._sync_ledger_decisions(store, folder)
        events = [dict(eid='m'+str(i), fid='streams', native_id=str(i), revision='1', tier=2, kind='milestone',
                       text='Built component.', event_time=NOW.isoformat(), ref=dict(stream_id='project-'+str(i))) for i in range(120)]
        store.checkpoint(dict(fid='streams'), events)
        views = folder / 'views'
        result = live_cards.materialize_views(store, views)
        assert len(result['streams']) <= 100
        assert 'decisions:global' in result['streams']
        assert len(result['streams']['decisions:global']['slot_a']) == 20
        assert result['streams']['decisions:global']['overflow_count'] == 90
        assert (views / 'streams.json').stat().st_size < 200000
        owner = (views / 'owner-card-global.txt').read_text()
        assert len(owner.splitlines()) <= 8
        assert gauntlet.lint_packet(owner, ({}, [tmp_path])) == []
    finally:
        store.close()


def test_owner_links_sort_by_time_and_use_short_handles(tmp_path):
    store = EventStore(tmp_path)
    try:
        for eid, url, hour in [('z'*64, 'https://example.org/old', 1), ('a'*64, 'https://example.org/new', 2)]:
            text = 'Read ' + url
            path = tmp_path / (str(hour)+'.md')
            path.write_text(text)
            span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(text.encode()), line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
            store.checkpoint(dict(fid='links'), [dict(eid=eid, fid='links', native_id=eid, revision='1', tier=0, text=text,
                event_time=NOW.replace(hour=hour).isoformat(), ref=dict(local_owner_file=True))], [span], [('owner','shared',url,eid)])
        views = tmp_path / 'views'
        result = live_cards.materialize_views(store, views)
        assert [link['url'] for link in result['streams']['links:owner']['links']] == ['https://example.org/new','https://example.org/old']
        packet = card_router.route_prompt(views, 'Which links did I share?')
        assert packet.index('/new') < packet.index('/old')
        assert '[eid:' + 'a'*12 + ']' in packet and 'a'*64 not in packet
    finally:
        store.close()


def test_uuid_streams_rank_below_named_matches(tmp_path):
    store = EventStore(tmp_path)
    opaque = '34b77422-0649-4123-8123-123456789abc'
    try:
        store.checkpoint(dict(fid='rank'), [dict(eid=sid, fid='rank', native_id=sid, revision='1', tier=2,
            kind='milestone', text=('Portable inference. ' * 5 if sid == opaque else 'Built portable inference.' if sid == 'named-project' else 'Gardening flowers.'), event_time=NOW.isoformat(), ref=dict(stream_id=sid)) for sid in (opaque, 'named-project', 'garden')])
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        packet = card_router.route_prompt(views, 'portable inference', now=NOW)
        assert packet.index('named-project (') < packet.index(opaque+' (')
    finally:
        store.close()


def test_closed_client_does_not_commit_turn_usage_or_capture(tmp_path, monkeypatch):
    import socket
    from coldmemory import hook_cmd, push
    notes = tmp_path / 'proof.md'
    notes.write_text('Status: READY\n')
    store = EventStore(tmp_path)
    try:
        scan_reality_paths(store, [notes])
        live_cards.materialize_views(store, store.path.parent / 'views')
    finally:
        store.close()
    server = WatchSocket(tmp_path)
    effects = []
    monkeypatch.setattr(hook_cmd, '_record_hook_usage', lambda *args, **kwargs: effects.append('usage'))
    monkeypatch.setattr(server, 'capture', lambda *args: effects.append('capture'))
    env = dict(XDG_STATE_HOME=str(tmp_path / 'caller-state'))
    event = json.dumps(dict(hookEventName='PreInvocation', invocationNum=0, conversationId='broken', initialNumSteps=1, lastUserInput='proof status'))
    args = ['--store', str(tmp_path), '--format', 'antigravity']
    output = server.raw_hook(args, event, env)
    assert b'READY' in output[0]
    left, right = socket.socketpair()
    right.close()
    try:
        with left.makefile('wb', buffering=0) as writer, left.makefile('rb') as reader:
            with pytest.raises(BrokenPipeError):
                server.send_raw_reply(output, writer, reader)
    finally:
        left.close()
    assert effects == []
    assert not push._state_path(server.root, 'broken', env).exists()
    assert server.session_states == {}
    assert b'READY' in server.raw_hook(args, event, env)[0]


def test_warm_socket_forwards_caller_environment(tmp_path, monkeypatch):
    import threading
    from coldmemory import push
    caller_keys = ('COLDMEMORY_NO_USAGE_LOG', 'CODEX_THREAD_ID', 'CODEX_SESSION_ID', 'XDG_STATE_HOME')
    for key in caller_keys:
        monkeypatch.delenv(key, raising=False)
    notes = tmp_path / 'proof.md'
    notes.write_text('Status: READY\n')
    store = EventStore(tmp_path)
    try:
        scan_reality_paths(store, [notes])
        live_cards.materialize_views(store, store.path.parent / 'views')
    finally:
        store.close()
    server = WatchSocket(tmp_path)
    captured = threading.Event()
    providers, zones = [], []
    original_route = server.route
    def route(request):
        zones.append(request.get('tz_name'))
        return original_route(request)
    def capture(event, env):
        providers.append(event['provider'])
        captured.set()
    monkeypatch.setattr(server, 'route', route)
    monkeypatch.setattr(server, 'capture', capture)
    daemon_env = dict(os.environ)
    server.start()
    command = [sys.executable, '-I', '-S', str(Path(__main__.__file__).with_name('fast_hook.py')), '--store', str(tmp_path)]
    caller = {key: value for key, value in os.environ.items() if key not in caller_keys}
    caller.update(CODEX_THREAD_ID='caller-codex', COLDMEMORY_NO_USAGE_LOG='1', XDG_STATE_HOME=str(tmp_path / 'caller-state'), TZ='Pacific/Honolulu')
    log = Path(caller['XDG_STATE_HOME']) / 'coldmemory/usage.jsonl'
    try:
        for index, disabled in enumerate(('1', '0')):
            captured.clear()
            if index == 1:
                caller.pop('CODEX_THREAD_ID', None)
                caller['CODEX_SESSION_ID'] = 'caller-session'
            caller['COLDMEMORY_NO_USAGE_LOG'] = disabled
            event = dict(hook_event_name='UserPromptSubmit', session_id='caller-'+str(index), prompt='proof status')
            done = subprocess.run(command, input=json.dumps(event), env=caller, capture_output=True, text=True, check=True)
            assert 'READY' in done.stdout
            assert captured.wait(1)
            assert push._state_path(server.root, event['session_id'], caller).exists()
            if disabled == '1':
                assert not log.exists()
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        assert len(rows) == 1 and rows[0]['provider'] == 'codex'
        assert providers == ['codex', 'codex']
        assert zones == ['Pacific/Honolulu', 'Pacific/Honolulu']
        assert dict(os.environ) == daemon_env
    finally:
        server.close()


def test_archived_views_request_legacy_fallback(tmp_path):
    from datetime import timedelta
    store = EventStore(tmp_path)
    try:
        store.checkpoint(dict(fid='old'), [dict(eid='old', fid='old', native_id='old', revision='1', tier=2,
            kind='milestone', text='Built old component.', event_time=(NOW-timedelta(days=40)).isoformat(), ref=dict(stream_id='old'))])
        live_cards.materialize_views(store, store.path.parent / 'views', NOW)
    finally:
        store.close()
    server = WatchSocket(tmp_path)
    assert server.raw_hook(['--store', str(tmp_path)], json.dumps(dict(prompt='old component', session_id='empty'))) is None


def test_style_survives_large_ledger_and_global_payload_is_bounded(tmp_path):
    from coldmemory import ledger, owner_memory, watch_cmd
    folder = ledger.book(tmp_path, 'private')
    for i in range(300):
        ledger.decide(folder, 'setting-'+str(i), 'Preserve setting '+str(i)+'.' + (' Additional context.' * 15000 if i == 299 else ''), source='owner')
    owner_memory.promote(folder, 'style-plain', 'Please use plain English.', source='owner', when=NOW)
    store = EventStore(tmp_path)
    try:
        watch_cmd._sync_ledger_decisions(store, folder)
        watch_cmd._sync_owner_rules(store, folder)
        events = [dict(eid='active-'+str(i), fid='active', native_id=str(i), revision='1', tier=2,
            kind='milestone', text='Built active component.', event_time=NOW.isoformat(), ref=dict(stream_id='project-'+str(i))) for i in range(5)]
        store.checkpoint(dict(fid='active'), events)
        views = folder / 'views'
        result = live_cards.materialize_views(store, views, NOW)
        owner = (views / 'owner-card-global.txt').read_text()
        assert 'Please use plain English.' in owner and 'Preserve setting' in owner
        assert gauntlet.lint_packet(owner, ({}, [tmp_path])) == []
        card = result['streams']['decisions:global']
        assert len(card['slot_a']) == 20 and card['overflow_count'] == 281
        assert len(card['spans']) == len({(s['source_path'],s['byte_lo'],s['byte_hi']) for s in card['spans']})
        assert all('project-'+str(i) in result['streams'] for i in range(5))
        assert (views / 'streams.json').stat().st_size < 200000
    finally:
        store.close()


def test_unacknowledged_reply_does_not_commit(tmp_path):
    import io
    server = WatchSocket(tmp_path)
    effects = []
    output = (b'packet', lambda: effects.append('committed'))
    writer = io.BytesIO()
    server.send_raw_reply(output, writer, io.BytesIO(b''))
    assert writer.getvalue() == b'0 6\npacket'
    assert effects == []
    server.send_raw_reply(output, io.BytesIO(), io.BytesIO(b'\x06'))
    assert effects == ['committed']


def test_reality_metadata_upgrades_existing_immutable_spans(tmp_path):
    notes = tmp_path / 'notes'
    work = notes / 'essay-room'
    work.mkdir(parents=True)
    receipt = work / 'current-receipt.md'
    text = 'Verdict: HELD'
    receipt.write_text(text+'\n')
    (work / 'draft.md').write_text('# Draft\n')
    digest = hashlib.sha256(text.encode()).hexdigest()
    store = EventStore(tmp_path)
    try:
        store.checkpoint(dict(fid='reality'), [dict(eid='legacy-file', fid='reality', native_id=str(receipt)+':1',
            revision=digest, tier=1, kind='probe', native_locator=str(receipt), text=text,
            span_sha256=digest, ref=dict(probe=True))], [dict(sid='legacy-file', eid='legacy-file', source_path=str(receipt),
            byte_lo=0, byte_hi=len(text), line_lo=1, line_hi=1, sha256=digest)])
        scan_reality_paths(store, [notes])
        result = live_cards.materialize_views(store, tmp_path / 'views')
        assert 'essay-room' in result['streams']
        card = result['streams']['essay-room']
        assert card['slot_b'][0]['quote'] == text
        assert card['slot_b'][0]['files'] == ['current-receipt.md', 'draft.md']
    finally:
        store.close()
