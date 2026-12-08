import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from coldmemory import __main__, card_router, hook_cmd, ledger, live_cards, owner_memory
from coldmemory.event_log import EventStore
from coldmemory.watch_socket import WatchSocket, query_watch_socket

NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
OPAQUE = '9de8c9ea-0ece-4fd2-9381-9bfa5596fdb6'
RULE = 'Use plain English.'


def add(store, eid, text, stream, tier=0, kind='decision', **ref):
    spans = []
    if tier == 0:
        source = store.path.parent / (eid + '.md')
        source.write_text(text, encoding='utf-8')
        spans = [dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                      line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())]
        ref['local_owner_file'] = True
    store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=tier,
                                             event_time=NOW.isoformat(), kind=kind, text=text,
                                             ref=dict(stream_id=stream, **ref))], spans)


@pytest.fixture
def world(tmp_path):
    with tempfile.TemporaryDirectory(prefix='c', dir=tmp_path.parent.parent) as directory:
        root = Path(directory)
        store = EventStore(root)
        views = root / '_ledger/private/views'
        add(store, 'rule', RULE, 'general', kind='rule', scope='global', rule_key='plain')
        add(store, 'voice', 'Dictation pipeline ships Friday after the latency review.', 'coldvoice')
        add(store, 'memory', 'Hook budget stays under five hundred tokens per turn.', 'cold-memory')
        add(store, 'bot', 'Chat relay reconnects after network drops.', 'openbot')
        add(store, 'chat', 'We looked at it again, hey, still doing the thing with them, deploy notes.', 'misc')
        add(store, 'garden', 'Tomato beds need deploy of drip lines.', 'garden')
        add(store, 'mcp', 'Portable inference planning and dictation pipeline notes.', 'mcp:' + OPAQUE, tier=2, kind='milestone')
        live_cards.materialize_views(store, views, NOW)
        try:
            yield root, store, views
        finally:
            store.close()


def cards(packet):
    return [line.split(' (')[0] for line in packet.splitlines() if ' (owner, ' in line]


@pytest.mark.parametrize('value', [OPAQUE, OPAQUE.upper(), 'mcp-' + OPAQUE, 'mcp:' + OPAQUE,
                                   'thread_' + OPAQUE, 'project-' + OPAQUE, 'run:' + OPAQUE])
def test_uuid_like_ids_match_bare_and_prefixed_forms(value):
    assert live_cards.UUID_LIKE.match(value)


@pytest.mark.parametrize('value', ['coldvoice', 'mcp-coldvoice', 'other-' + OPAQUE, OPAQUE[:-1]])
def test_uuid_like_ids_reject_readable_names(value):
    assert not live_cards.UUID_LIKE.match(value)


def event(project_id, title='', actor='', locator=''):
    return dict(ref=dict(thread_title=title), text='x', project_id=project_id, actor_id=actor, native_locator=locator)


def test_stream_prefers_readable_title_over_opaque_project():
    assert live_cards._stream(event('mcp-' + OPAQUE, title='Voice pipeline'))[0] == 'voice-pipeline'
    assert live_cards._stream(event(OPAQUE, title='New thread', actor='builder'))[0] == 'builder'
    assert live_cards._stream(event('thread:' + OPAQUE, locator='/notes/plan/summary.md'))[0] == 'summary'
    assert live_cards._stream(event('mcp-' + OPAQUE, title='Untitled'))[0] == 'mcp-' + OPAQUE
    assert live_cards._stream(event('atlas', title='Voice pipeline'))[0] == 'atlas'


def test_mcp_uuid_stream_is_penalized_and_gets_no_alias_boost(world):
    root, store, views = world
    snapshot = card_router.load_views(views)
    sid = 'mcp-' + OPAQUE
    assert sid in snapshot['streams']
    packet = card_router.route_snapshot(snapshot, 'dictation pipeline', now=NOW)
    assert cards(packet).index('coldvoice') < cards(packet).index(sid)
    snapshot['alias'] = {'zebra': [(sid, 1.0)]}
    assert sid not in cards(card_router.route_snapshot(snapshot, 'zebra', now=NOW))
    snapshot['alias'] = {'zebra': [('garden', 1.0)]}
    assert 'garden' in cards(card_router.route_snapshot(snapshot, 'zebra', now=NOW))


def test_conversational_words_never_become_aliases(world):
    root, store, views = world
    alias = json.loads((views / 'alias.json').read_text(encoding='utf-8'))
    for word in ('the', 'that', 'with', 'still', 'them', 'again', 'thing', 'doing'):
        assert all(sid != 'misc' for sid, _ in alias.get(word, [])), word
    assert any(sid == 'misc' for sid, _ in alias['deploy'])
    packet = card_router.route_prompt(views, 'what are they still doing with that thing?', now=NOW)
    assert 'misc' not in cards(packet)


@pytest.mark.parametrize('prompt, sid', [('how is cold voice going', 'coldvoice'),
                                         ('cold memory budget', 'cold-memory'),
                                         ('any news on the open bots', 'openbot')])
def test_dictation_split_names_route_to_the_joined_stream(world, prompt, sid):
    root, store, views = world
    assert cards(card_router.route_prompt(views, prompt, now=NOW))[0] == sid


def test_compounds_only_join_known_names(world):
    root, store, views = world
    snapshot = card_router.load_views(views)
    assert card_router._compounds('cold voice and warm toast', snapshot) == {'coldvoice'}
    assert card_router._compounds('warm toast', snapshot) == set()
    assert card_router._compounds("it's done, don't", snapshot) == set()


@pytest.mark.parametrize('prompt', ['how do we have 3', 'are we doing?', "It's, hey, have you looked at it?",
                                    'okay so what now lol'])
def test_vague_prompts_get_owner_rules_and_no_cards(world, prompt):
    root, store, views = world
    packet = card_router.route_prompt(views, prompt, now=NOW)
    assert RULE in packet
    assert 'L2:0 cards' in packet


def test_topic_prompt_still_gets_its_card(world):
    root, store, views = world
    packet = card_router.route_prompt(views, 'what about the dictation latency review?', now=NOW)
    assert 'coldvoice' in cards(packet)


def assert_clean(packet):
    assert RULE in packet
    assert packet.endswith('| L0:1 rules | L1:0 streams | L2:0 cards | clean-slate]')
    assert 'World:' not in packet and not cards(packet)


@pytest.mark.parametrize('prompt', ['/clean-slate cold voice', '  Clean Slate: cold voice',
                                    'BRAINSTORM MODE: cold voice'])
def test_clean_slate_prompt_prefix(world, prompt):
    root, store, views = world
    assert_clean(card_router.route_prompt(views, prompt, turn_kind='session_start', now=NOW))
    assert cards(card_router.route_prompt(views, 'cold voice', now=NOW))[0] == 'coldvoice'


def test_clean_slate_flag_without_owner_rules_is_silent(world):
    root, store, views = world
    snapshot = card_router.load_views(views)
    assert_clean(card_router.route_snapshot(snapshot, 'cold voice', clean_slate=True, now=NOW))
    snapshot['owner'] = ''
    assert card_router.route_snapshot(snapshot, 'cold voice', clean_slate=True, now=NOW) == ''


def test_clean_slate_over_warm_json_socket(world):
    root, store, views = world
    server = WatchSocket(root).start()
    try:
        assert_clean(query_watch_socket(root, dict(prompt='cold voice', clean_slate=True), timeout_ms=500))
        assert 'coldvoice' in cards(query_watch_socket(root, dict(prompt='cold voice'), timeout_ms=500))
    finally:
        server.close()


def fast_hook(root, extra, env_extra):
    command = [sys.executable, '-I', '-S', str(Path(__main__.__file__).with_name('fast_hook.py')),
               '--store', str(root), '--no-capture', *extra]
    env = {key: value for key, value in os.environ.items() if key != 'COLDMEMORY_CLEAN_SLATE'}
    env.update(COLDMEMORY_NO_USAGE_LOG='1', XDG_STATE_HOME=str(root / 'state'), **env_extra)
    payload = json.dumps(dict(hook_event_name='UserPromptSubmit', session_id='s1', prompt='cold voice'))
    done = subprocess.run(command, input=payload, env=env, capture_output=True, text=True, check=True)
    return json.loads(done.stdout)['hookSpecificOutput']['additionalContext']


@pytest.mark.parametrize('extra, env_extra', [(['--clean-slate'], {}), ([], {'COLDMEMORY_CLEAN_SLATE': '1'})])
def test_clean_slate_through_warm_fast_hook(world, extra, env_extra):
    root, store, views = world
    server = WatchSocket(root)
    routed = []
    original = server.route
    server.route = lambda request: routed.append(request) or original(request)
    server.start()
    try:
        assert_clean(fast_hook(root, extra, env_extra))
        assert routed and routed[-1]['clean_slate'] is True
        assert 'coldvoice' in cards(fast_hook(root, [], {}))
    finally:
        server.close()


def cold_args(root, *extra):
    result = hook_cmd._fast_parse_exec_args(['--store', str(root), '--format', 'json', '--no-capture', *extra])
    result.packet_tokens = None
    result.explicit_deadline = False
    return result


def test_clean_slate_through_cold_hook_flag_and_env(world, monkeypatch):
    root, store, views = world
    monkeypatch.delenv('COLDMEMORY_CLEAN_SLATE', raising=False)
    monkeypatch.setenv('XDG_STATE_HOME', str(root / 'state'))
    payload = lambda session: json.dumps(dict(hook_event_name='UserPromptSubmit', session_id=session, prompt='cold voice'))
    assert_clean(hook_cmd._execute_hook(cold_args(root, '--clean-slate'), payload('flag'))[1])
    assert 'coldvoice' in cards(hook_cmd._execute_hook(cold_args(root), payload('plain'))[1])
    monkeypatch.setenv('COLDMEMORY_CLEAN_SLATE', '1')
    assert_clean(hook_cmd._execute_hook(cold_args(root), payload('env'))[1])


def test_clean_slate_cli_flag_is_accepted_by_both_parsers():
    assert hook_cmd._fast_parse_exec_args(['--clean-slate']).clean_slate is True
    assert hook_cmd.build_parser().parse_args(['--clean-slate', '--print']).clean_slate is True


def test_one_common_word_is_not_enough_but_a_rare_word_is(tmp_path):
    store = EventStore(tmp_path)
    try:
        for index in range(6):
            add(store, f'm{index}', f'Topic {index} widget{index} deploy notes.', f'stream-{index}', tier=2, kind='milestone')
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        assert card_router.route_prompt(views, 'deploy?', now=NOW) == ''
        assert cards(card_router.route_prompt(views, 'widget3?', now=NOW)) == ['stream-3']
    finally:
        store.close()


def test_clean_slate_never_falls_through_to_ordinary_recall(world, monkeypatch):
    from coldmemory import push
    root, store, views = world
    monkeypatch.delenv('COLDMEMORY_CLEAN_SLATE', raising=False)
    monkeypatch.setenv('XDG_STATE_HOME', str(root / 'state'))
    monkeypatch.setattr(push, 'handle', lambda *a, **k: pytest.fail('ordinary recall ran'))
    monkeypatch.setattr(hook_cmd, '_pending_ledger', lambda *a: True)
    owner_memory.promote(ledger.book(root, 'private'), 'plain', RULE, source='owner')
    payload = json.dumps(dict(hook_event_name='UserPromptSubmit', session_id='pending', prompt='cold voice'))
    assert_clean(hook_cmd._execute_hook(cold_args(root, '--clean-slate'), payload)[1])
    assert_clean(hook_cmd._execute_hook(cold_args(root, '--prompt', 'brainstorm mode: cold voice'), None)[1])


def test_clean_slate_without_views_or_rules_is_silent(tmp_path, monkeypatch):
    from coldmemory import push
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path / 'state'))
    monkeypatch.setenv('COLDMEMORY_CLEAN_SLATE', '1')
    monkeypatch.setattr(push, 'handle', lambda *a, **k: pytest.fail('ordinary recall ran'))
    monkeypatch.setattr(hook_cmd, '_run_stateless_prompt', lambda *a, **k: pytest.fail('stateless recall ran'))
    payload = json.dumps(dict(hook_event_name='UserPromptSubmit', session_id='bare', prompt='cold voice'))
    assert hook_cmd._execute_hook(cold_args(tmp_path), payload)[1] == ''
    assert hook_cmd._execute_hook(cold_args(tmp_path, '--prompt', 'cold voice'), None)[1] == ''


def test_stopword_pairs_never_join(tmp_path):
    store = EventStore(tmp_path)
    try:
        add(store, 'j', 'Scheduler queue drains nightly.', 'justnow', tier=2, kind='milestone')
        add(store, 'c', 'Dictation pipeline ships Friday.', 'coldvoice', tier=2, kind='milestone')
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        snapshot = card_router.load_views(views)
        assert card_router._compounds('just now', snapshot) == set()
        assert card_router._compounds('cold voice just now', snapshot) == {'coldvoice'}
    finally:
        store.close()


def test_dated_query_keeps_a_weak_match_with_work_in_the_window(tmp_path):
    from datetime import timedelta
    store = EventStore(tmp_path)
    try:
        add(store, 'old', 'Release deploy finished.', 'yesterday-work', tier=2, kind='milestone')
        store.checkpoint(dict(fid='test'), [dict(eid='y', fid='test', native_id='y', revision='1', tier=2,
                                                 event_time=(NOW - timedelta(days=1)).isoformat(), kind='milestone',
                                                 text='Staging deploy finished.', ref=dict(stream_id='yesterday-work'))])
        add(store, 'a', 'Deploy notes for the api.', 'api', tier=2, kind='milestone')
        add(store, 'b', 'Deploy notes for the web.', 'web', tier=2, kind='milestone')
        for index in range(5):
            add(store, f'o{index}', f'Unrelated topic {index}.', f'other-{index}', tier=2, kind='milestone')
        views = tmp_path / 'views'
        live_cards.materialize_views(store, views, NOW)
        assert card_router.route_prompt(views, 'deploy?', now=NOW) == ''
        packet = card_router.route_prompt(views, 'deploy yesterday', now=NOW, tz_name='UTC')
        assert cards(packet) == ['yesterday-work']
        assert '1 milestones in window' in packet
    finally:
        store.close()


def test_numeric_title_keeps_the_opaque_project_id():
    assert live_cards._stream(event('mcp-' + OPAQUE, title='12345'))[0] == 'mcp-' + OPAQUE


def test_turn_one_keeps_world_while_vague_turns_and_clean_slate_do_not(world):
    root, store, views = world
    snapshot = card_router.load_views(views)
    snapshot['world'] = 'atlas\ncoldvoice'
    first = card_router.route_snapshot(snapshot, 'are we doing?', turn_kind='first_turn', now=NOW)
    assert 'World: atlas, coldvoice' in first and '| L1:2 streams | L2:0 cards |' in first
    later = card_router.route_snapshot(snapshot, 'are we doing?', turn_kind='turn', now=NOW)
    assert 'World:' not in later and '| L1:0 streams | L2:0 cards |' in later and RULE in later
    for kind in ('first_turn', 'session_start', 'post_compact'):
        assert_clean(card_router.route_snapshot(snapshot, 'cold voice', turn_kind=kind, clean_slate=True, now=NOW))


def clean_hook(root, session, *extra):
    payload = json.dumps(dict(hook_event_name='UserPromptSubmit', session_id=session, prompt='cold voice'))
    return hook_cmd._execute_hook(cold_args(root, '--clean-slate', *extra), payload)[1]


def test_clean_slate_reads_live_rules_when_views_are_missing(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path / 'state'))
    owner_memory.promote(ledger.book(tmp_path, 'private'), 'brief', 'Keep answers brief.', source='owner')
    packet = clean_hook(tmp_path, 'missing')
    assert 'Keep answers brief.' in packet
    assert packet.endswith('| L0:1 rules | L1:0 streams | L2:0 cards | clean-slate]')


def test_clean_slate_reads_live_rules_when_views_are_stale(world, monkeypatch):
    root, store, views = world
    monkeypatch.setenv('XDG_STATE_HOME', str(root / 'state'))
    folder = ledger.book(root, 'private')
    assert RULE in clean_hook(root, 'fresh')
    owner_memory.promote(folder, 'brief', 'Keep answers brief.', source='owner')
    assert hook_cmd._pending_ledger(folder, 'stale')
    assert 'Keep answers brief.' in clean_hook(root, 'added')
    owner_memory.undo(folder, 'brief')
    assert 'Keep answers brief.' not in clean_hook(root, 'retracted')


def test_clean_slate_turn_leaves_the_next_turn_as_first_turn_on_warm_and_cold(world, monkeypatch):
    root, store, views = world
    monkeypatch.delenv('COLDMEMORY_CLEAN_SLATE', raising=False)
    monkeypatch.setenv('XDG_STATE_HOME', str(root / 'state'))
    env = dict(XDG_STATE_HOME=str(root / 'state'), COLDMEMORY_NO_USAGE_LOG='1')
    turn = lambda session: json.dumps(dict(hook_event_name='UserPromptSubmit', session_id=session, prompt='are we doing?'))
    server = WatchSocket(root)
    base = ['--store', str(root), '--no-capture', '--format', 'json', '--max-tokens', '400']
    first, commit = server.raw_hook(base + ['--clean-slate'], turn('warm'), env)
    commit()
    assert 'clean-slate]' in first.decode()
    warm_output, commit = server.raw_hook(base, turn('warm'), env)
    commit()
    warm = json.loads(warm_output)['hookSpecificOutput']['additionalContext']
    third = json.loads(server.raw_hook(base, turn('warm'), env)[0])['hookSpecificOutput']['additionalContext']
    assert 'clean-slate]' in clean_hook(root, 'cold', '--max-tokens', '400')
    cold = hook_cmd._execute_hook(cold_args(root, '--max-tokens', '400'), turn('cold'))[1]
    later = hook_cmd._execute_hook(cold_args(root, '--max-tokens', '400'), turn('cold'))[1]
    assert 'World:' in warm and 'World:' in cold
    assert 'World:' not in third and 'World:' not in later
    assert warm == cold


def test_uuid_titles_do_not_name_streams():
    assert live_cards._stream(event('mcp-' + OPAQUE, title='thread-' + OPAQUE, actor='builder'))[0] == 'builder'
    assert live_cards._stream(event('mcp-' + OPAQUE, title=OPAQUE, locator='/notes/plan/summary.md'))[0] == 'summary'


def test_dataset_uuid_streams_get_the_penalty_and_no_alias(world):
    root, store, views = world
    snapshot = card_router.load_views(views)
    sid = 'dataset:' + OPAQUE
    snapshot['streams'][sid] = dict(snapshot['streams']['coldvoice'], sid=sid, name=OPAQUE, corpus='third_party')
    snapshot['documents'][sid] = snapshot['documents']['coldvoice']
    packet = card_router.route_snapshot(snapshot, 'dictation pipeline', now=NOW)
    assert cards(packet).index('coldvoice') < packet.count('\n') and sid + ' (third_party' in packet
    assert packet.index('coldvoice (') < packet.index(sid + ' (')
    snapshot['alias'] = {'zebra': [(sid, 1.0)]}
    assert sid + ' (' not in card_router.route_snapshot(snapshot, 'zebra', now=NOW)
