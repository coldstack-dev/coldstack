import hashlib
import json
import sqlite3
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from coldmemory.event_log import EventStore, scan_reality_paths
from coldmemory.live_cards import (
    materialize_views, match_action_guardrails, poll_github_repo_status,
    record_rule, restore_rule, retire_rule, resolve_streams, rule_history,
    verify_card_spans,
)

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / 'store')
    yield value
    value.close()


def add(store, eid, text, tier=0, kind='message', stream='essays', when=NOW, **ref):
    event = dict(eid=eid, fid='test', native_id=eid, revision='1', tier=tier,
                 event_time=when.isoformat(), kind=kind, text=text,
                 ref=dict(stream_id=stream, **ref))
    spans = []
    if tier == 0:
        spans = [dict(sid=eid, eid=eid, source_path='owner.jsonl', byte_lo=0,
                      byte_hi=len(text.encode()), line_lo=1, line_hi=1,
                      sha256=hashlib.sha256(text.encode()).hexdigest())]
    store.checkpoint(dict(fid='test'), [event], spans)
    return eid


def snapshot(path):
    return {str(p.relative_to(path)): p.read_bytes() for p in path.rglob('*') if p.is_file()}


def test_deterministic_atomic_views(store, tmp_path):
    add(store, 'owner', 'Keep quotes exact.', kind='decision')
    add(store, 'reality', 'Status: saved', 1)
    add(store, 'done', 'Saved the essay.', 2, 'milestone')
    views = tmp_path / 'views'
    first = materialize_views(store, views)
    before = snapshot(views)
    materialize_views(store, views)
    assert snapshot(views) == before
    assert set(before) == {'streams.json', 'alias.json', 'world-map.txt', 'owner-card-global.txt', 'cards/essays.txt', 'seen_links.json'}
    assert first['streams']['essays']['slot_a'][0]['quote'] == 'Keep quotes exact.'
    assert views.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in views.rglob('*') if p.is_file())


def test_ten_thousand_turn_storm(store):
    add(store, 'owner', 'Keep quotes exact.', kind='decision')
    add(store, 'done', 'Saved essay.', 2, 'milestone')
    events = [dict(eid=f'n{i}', native_id=f'n{i}', revision='1', fid='test',
                   tier=1 if i % 5 == 0 else 2, kind='agent_turn', text='chatter',
                   event_time=NOW.isoformat(), ref=dict(stream_id='essays')) for i in range(10000)]
    store.checkpoint(dict(fid='test'), events)
    card = resolve_streams(store)['streams']['essays']
    assert [r['eid'] for r in card['slot_a']] == ['owner']
    assert [r['eid'] for r in card['slot_c']] == ['done']
    assert len(card['slot_b']) == 2


def test_three_scopes_150_rules(store, tmp_path):
    for i in range(5):
        eid = add(store, f'g{i}', f'Global {i}.')
        record_rule(store, f'g{i}', eid, scope='global')
    for i in range(150):
        eid = add(store, f'r{i}', f'Rule {i}.', stream=f'topic-{i//5}')
        record_rule(store, f'r{i}', eid, stream=f'topic-{i//5}')
    for i in range(10):
        eid = add(store, f'a{i}', f'Guard {i}.')
        record_rule(store, f'a{i}', eid, scope='action', tool_pattern='write*', target_pattern=f'site{i}/*')
    views = materialize_views(store, tmp_path / 'views')
    assert len(views['global_rules']) == 5
    assert sum(len(c['slot_a']) for c in views['streams'].values()) == 150
    assert len((tmp_path / 'views/owner-card-global.txt').read_text()) <= 480
    assert all(len(p.read_bytes()) <= 640 for p in (tmp_path / 'views/cards').glob('*.txt'))
    assert len(match_action_guardrails(views['action_rules'], 'write_file', 'site3/index.html')) == 1
    assert match_action_guardrails(views['action_rules'], 'read', 'unrelated') == []


def test_undo_override_and_immutable_history(store):
    for eid, text in [('one', 'Use blue.'), ('two', 'Use green.'), ('retire', 'Retire color.'), ('restore', 'Restore color.')]:
        add(store, eid, text)
    record_rule(store, 'color', 'one')
    record_rule(store, 'color', 'two')
    assert resolve_streams(store)['streams']['general']['slot_a'][0]['quote'] == 'Use green.'
    retire_rule(store, 'color', 'retire')
    assert all(not c['slot_a'] for c in resolve_streams(store)['streams'].values())
    restore_rule(store, 'color', 'restore')
    assert resolve_streams(store)['streams']['general']['slot_a'][0]['quote'] == 'Use green.'
    assert [r['action'] for r in rule_history(store, 'color')] == ['record', 'record', 'retire', 'restore']
    with pytest.raises(sqlite3.IntegrityError):
        store.db.execute('DELETE FROM rule_audit')
    store.db.rollback()


@pytest.mark.parametrize('tier', [1, 2, 3])
@pytest.mark.parametrize('operation', ['record', 'retire', 'restore'])
def test_t0_only_firewall(store, tier, operation):
    add(store, 'owner', 'Keep it.')
    record_rule(store, 'key', 'owner')
    call = {'record': record_rule, 'retire': retire_rule, 'restore': restore_rule}[operation]
    with pytest.raises(ValueError, match='T0_OWNER'):
        call(store, 'key', 'owner', tier=tier)
    assert len(rule_history(store)) == 1


def test_keyword_stuffing_and_corpus_separation(store):
    add(store, 'owner', 'My essays and podcast.', stream='podcast')
    before = resolve_streams(store)['alias']
    add(store, 'noise', 'essays ' * 1000, 3)
    add(store, 'web', 'essays ' * 1000, 1, stream='podcast', corpus='dataset')
    views = resolve_streams(store)
    assert views['alias'] == before
    assert views['streams']['podcast']['corpus'] == 'owner'
    assert views['streams']['dataset:podcast']['corpus'] == 'third_party'


def test_stale_deleted_changed_and_root_restriction(store, tmp_path):
    source = tmp_path / 'receipt.md'
    source.write_text('Status: complete\n', encoding='utf-8')
    scan_reality_paths(store, [source])
    card = next(c for c in resolve_streams(store)['streams'].values() if c['spans'])
    late = datetime.now(timezone.utc) + timedelta(hours=1)
    checked = verify_card_spans(card, [tmp_path], now=late)
    assert checked['spans']
    assert 'stale by ' in checked['freshness']
    assert not verify_card_spans(card, [], now=late)['spans']
    assert not verify_card_spans(card, [tmp_path], deadline_ms=0)['spans']
    source.write_text('Status: failed\n', encoding='utf-8')
    assert not verify_card_spans(card, [tmp_path])['spans']
    source.unlink()
    checked = verify_card_spans(card, [tmp_path])
    assert checked['invalid_spans']
    assert checked['slot_b'] == []
    assert not checked['spans']
    assert all(i['eid'] not in {s['eid'] for s in card['spans']} for i in checked['slot_b'])


def test_github_background_status(store):
    calls = []
    def runner(command, **kwargs):
        calls.append(command)
        assert kwargs['timeout'] == 3.0
        return SimpleNamespace(stdout=json.dumps([dict(number=1, mergedAt=NOW.isoformat(), reviews=[{}], comments=[{}],
                                  statusCheckRollup=[dict(conclusion='FAILURE')])]))
    assert poll_github_repo_status(store, ['team/project'], runner=runner, now=NOW) == 1
    card = resolve_streams(store)['streams']['project']
    assert card['slot_b'][0]['quote'] == 'GitHub team/project: open PRs 1, recent merges 1, reviews 2, comments 2, failing checks 1'
    assert len(calls) == 2
    assert store.db.execute("SELECT tier FROM event WHERE kind='github_status'").fetchone()[0] == 1
    def missing(*args, **kwargs):
        raise FileNotFoundError('gh')
    def offline(*args, **kwargs):
        raise subprocess.CalledProcessError(1, 'gh')
    assert poll_github_repo_status(store, ['team/project'], runner=missing) == 0
    assert poll_github_repo_status(store, ['team/project'], runner=offline) == 0
    assert poll_github_repo_status(store, ['--bad'], runner=runner) == 0


def test_archive_after_three_weeks(store, tmp_path):
    add(store, 'old', 'Old stream.', stream='quiet', when=NOW-timedelta(days=22))
    add(store, 'new', 'Current stream.', stream='busy')
    views = materialize_views(store, tmp_path / 'views', now=NOW)
    assert views['streams']['quiet']['state'] == 'archived'
    assert (tmp_path / 'views/world-map.txt').read_text() == 'busy\n'
    assert 'quiet' in json.loads((tmp_path / 'views/streams.json').read_text())


def test_50_stream_rebuild_under_100_ms(store, tmp_path):
    for i in range(50):
        add(store, str(i), 'Keep it.', stream=f'stream-{i}', kind='decision')
    durations = []
    for _ in range(5):
        start = time.perf_counter()
        views = resolve_streams(store)
        durations.append(time.perf_counter() - start)
        assert len(views['streams']) == 50
    assert max(durations) < 0.1, durations
    materialize_views(store, tmp_path / 'views')
    assert len(list((tmp_path / 'views/cards').glob('*.txt'))) == 50


def test_unwitnessed_rule_rejected_and_oversized_pins_retained(store, tmp_path):
    add(store, 'agent', 'Agent rule.', 2)
    with pytest.raises(ValueError):
        record_rule(store, 'fake', 'agent')
    add(store, 'long', 'Long rule. ' * 200, kind='decision')
    views = materialize_views(store, tmp_path / 'views')
    assert views['streams']['essays']['slot_a'][0]['quote'] == 'Long rule. ' * 200
    assert '+1 more pinned -> streams.json#essays' in (tmp_path / 'views/cards/essays.txt').read_text()


def test_owner_shared_selected_links_and_direct_override(store):
    add(store, 'shared', 'Read https://example.org/paper for essays.')
    add(store, 'choice', 'Select that paper for essays.')
    store.checkpoint(dict(fid='test'), edges=[
        ('shared', 'shared', 'https://example.org/paper', 'shared'),
        ('https://example.org/paper', 'selected_for', 'essays', 'choice')])
    views = resolve_streams(store)
    assert views['streams']['links:owner']['links'] == [dict(url='https://example.org/paper', eid='shared')]
    assert views['streams']['essays']['links'] == [dict(url='https://example.org/paper', eid='choice')]
    add(store, 'first', 'Use blue.', kind='decision')
    add(store, 'second', 'Use green.', kind='decision', when=NOW+timedelta(minutes=1))
    store.checkpoint(dict(fid='test'), edges=[('second', 'supersedes', 'first', 'second')])
    assert [r['quote'] for r in resolve_streams(store)['streams']['essays']['slot_a']] == ['Use green.']


def test_keyed_rules_ingested_without_rule_api(store):
    add(store, 'before', 'Use blue.', kind='rule', rule_key='color')
    add(store, 'after', 'Use green.', kind='rule', rule_key='color', when=NOW+timedelta(minutes=1))
    add(store, 'universal', 'Stay careful.', kind='rule', rule_key='all', scope='global')
    views = resolve_streams(store)
    assert [r['quote'] for r in views['streams']['essays']['slot_a']] == ['Use green.']
    assert [r['quote'] for r in views['global_rules']] == ['Stay careful.']


def test_plain_retirement_and_one_step_replacement_undo(store):
    add(store, 'before', 'Use blue.')
    add(store, 'after', 'Use green.')
    add(store, 'undo', 'Restore the earlier color.')
    record_rule(store, 'color', 'before')
    record_rule(store, 'color', 'after')
    restore_rule(store, 'color', 'undo')
    assert resolve_streams(store)['streams']['general']['slot_a'][0]['quote'] == 'Use blue.'


def test_github_detects_repos_and_degrades_on_bad_json(store):
    add(store, 'repo', 'Work here.', repo='org/project')
    def runner(*args, **kwargs):
        return SimpleNamespace(stdout='[]')
    assert poll_github_repo_status(store, runner=runner, now=NOW) == 1
    def bad(*args, **kwargs):
        return SimpleNamespace(stdout='not json')
    assert poll_github_repo_status(store, ['org/project'], runner=bad) == 0


def test_agent_witness_cannot_retire_or_restore(store):
    add(store, 'owner', 'Keep it.')
    add(store, 'agent', 'Retire it.', 2)
    record_rule(store, 'key', 'owner')
    for operation in (retire_rule, restore_rule):
        with pytest.raises(ValueError, match='owner witness'):
            operation(store, 'key', 'agent')
    assert len(rule_history(store, 'key')) == 1


def test_uncited_global_rules_do_not_crash_or_render(store, tmp_path):
    for i in range(9):
        add(store, f'g{i}', f'Rule {i}.')
        record_rule(store, f'g{i}', f'g{i}', scope='global')
    views = tmp_path / 'views'
    result = materialize_views(store, views)
    assert len(result['global_rules']) == 9
    assert (views / 'owner-card-global.txt').read_text() == ''


def test_same_timestamp_keyed_rule_uses_log_order(store):
    add(store, 'z-old', 'Use blue.', kind='rule', rule_key='color')
    add(store, 'a-new', 'Use green.', kind='rule', rule_key='color')
    assert resolve_streams(store)['streams']['essays']['slot_a'][0]['quote'] == 'Use green.'


def test_reality_cannot_consume_the_milestone_slot(store, tmp_path):
    add(store, 'owner', 'Keep it.', kind='decision')
    add(store, 'reality', 'Status: ' + 'details ' * 1000, 1)
    for i in range(3):
        add(store, f'done{i}', f'Saved artifact {i} ' + 'details ' * 100, 2, 'milestone')
    materialize_views(store, tmp_path / 'views')
    text = (tmp_path / 'views/cards/essays.txt').read_text()
    assert text.count('agent says') == 3
    assert 'reality' in text
    assert 'Keep it.' in text


def test_real_eids_leave_room_for_verbatim_quotes(store, tmp_path):
    eid = 'a' * 64
    add(store, eid, 'Keep every citation exact.', kind='decision')
    add(store, 'b' * 64, 'Status: saved', 1)
    add(store, 'c' * 64, 'Saved the finished artifact.', 2, 'milestone')
    views = materialize_views(store, tmp_path / 'views')
    text = (tmp_path / 'views/cards/essays.txt').read_text()
    assert 'Keep every citation exact.' in text
    assert 'Saved the finished artifact.' in text
    assert eid[:12] in text and eid not in text
    assert views['streams']['essays']['slot_a'][0]['eid'] == eid


def test_pinned_overflow_keeps_views_fresh_and_all_rules(store, tmp_path):
    for i in range(25):
        add(store, f'rule{i}', f'Keep rule {i} in full.', kind='decision')
    views = materialize_views(store, tmp_path / 'views')
    text = (tmp_path / 'views/cards/essays.txt').read_text()
    assert 'more pinned -> streams.json#essays' in text
    assert len(views['streams']['essays']['slot_a']) == 25
    add(store, 'reality', 'Status: updated', 1, stream='other')
    views = materialize_views(store, tmp_path / 'views')
    assert views['streams']['other']['slot_b'][0]['quote'] == 'Status: updated'
    assert len(text) <= 480


def test_api_overrides_and_retires_event_ingested_key(store):
    add(store, 'old', 'Use blue.', kind='rule', rule_key='color')
    add(store, 'new', 'Use green.', when=NOW+timedelta(minutes=1))
    record_rule(store, 'color', 'new', stream='essays')
    assert [r['quote'] for r in resolve_streams(store)['streams']['essays']['slot_a']] == ['Use green.']
    add(store, 'stop', 'Retire color.', when=NOW+timedelta(minutes=2))
    retire_rule(store, 'color', 'stop')
    assert not resolve_streams(store)['streams']['essays']['slot_a']


def test_api_can_retire_then_restore_an_event_ingested_rule(store):
    add(store, 'old', 'Use blue.', kind='rule', rule_key='color')
    add(store, 'stop', 'Retire color.', when=NOW+timedelta(minutes=1))
    retire_rule(store, 'color', 'stop')
    assert not resolve_streams(store)['streams']['essays']['slot_a']
    add(store, 'restore', 'Restore color.', when=NOW+timedelta(minutes=2))
    restore_rule(store, 'color', 'restore')
    assert [r['quote'] for r in resolve_streams(store)['streams']['essays']['slot_a']] == ['Use blue.']


@pytest.mark.parametrize('audited', [False, True])
def test_retracting_winning_key_never_resurrects_older_rule(store, audited):
    add(store, 'old', 'Use blue.', kind='rule', rule_key='color')
    add(store, 'new', 'Use green.', kind='rule', rule_key='color', when=NOW+timedelta(minutes=1))
    if audited:
        record_rule(store, 'color', 'new', stream='essays')
    add(store, 'stop', 'Retract green.', when=NOW+timedelta(minutes=2))
    store.checkpoint(dict(fid='test'), edges=[('stop', 'retracts', 'new', 'stop')])
    assert not resolve_streams(store)['streams']['essays']['slot_a']


def test_unrecognized_ingested_scope_falls_back_to_topic(store):
    add(store, 'rule', 'Keep it.', kind='rule', rule_key='key', scope='private')
    assert resolve_streams(store)['streams']['essays']['slot_a'][0]['quote'] == 'Keep it.'


def test_thread_title_unifies_owner_and_agent_streams(store):
    add(store, 'owner', 'Keep it.', kind='decision', stream=None)
    add(store, 'agent', 'Finished it.', 2, 'milestone', stream=None, thread_title='[PRINCIPAL: Voice]')
    with store.db:
        store.db.execute("UPDATE event SET thread_id='same-thread'")
    views = resolve_streams(store)
    assert set(views['streams']) == {'voice'}
    assert views['streams']['voice']['slot_a'][0]['eid'] == 'owner'
    assert views['streams']['voice']['slot_c'][0]['eid'] == 'agent'


def test_portable_bounded_distinct_slugs(store, tmp_path):
    names = ['東京', '上海', 'x' * 300, 'x' * 299 + 'y']
    for i, name in enumerate(names):
        add(store, str(i), 'Keep it.', stream=name)
    views = materialize_views(store, tmp_path / 'views')
    assert len(views['streams']) == 4
    assert all(len(sid) <= 48 for sid in views['streams'])
    assert 'general' not in views['streams']
    assert len(list((tmp_path / 'views/cards').glob('*.txt'))) == 4


def test_obsolete_card_files_are_removed(store, tmp_path):
    add(store, 'owner', 'Keep it.', stream='old')
    root = tmp_path / 'views'
    materialize_views(store, root)
    with store.db:
        store.db.execute("UPDATE event SET deleted=1 WHERE eid='owner'")
    materialize_views(store, root)
    assert not (root / 'cards/old.txt').exists()
    assert json.loads((root / 'streams.json').read_text()) == {}


def test_selected_for_target_uses_owner_witness_time(store):
    add(store, 'shared', 'Read https://example.org/paper')
    add(store, 'chosen', 'Use it for website.')
    store.checkpoint(dict(fid='test'), edges=[
        ('shared', 'shared', 'https://example.org/paper', 'shared'),
        ('https://example.org/paper', 'selected_for', 'website', 'chosen')])
    card = resolve_streams(store, now=NOW)['streams']['website']
    assert card['source_max_ts'] == NOW.isoformat()
    assert card['state'] == 'active'


def test_github_poll_is_idempotent_and_counts_legacy_failures(store):
    def runner(command, **kwargs):
        payload = [] if command[command.index('--state')+1] == 'merged' else [dict(
            reviews=[], comments=[], statusCheckRollup=[dict(conclusion='STARTUP_FAILURE'), dict(state='ERROR'), dict(state='FAILURE')])]
        return SimpleNamespace(stdout=json.dumps(payload))
    assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW) == 1
    assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW+timedelta(days=1)) == 0
    card = resolve_streams(store)['streams']['repo']
    assert card['source_max_ts'] == NOW.isoformat()
    assert 'failing checks 3' in card['slot_b'][0]['quote']


def test_github_merges_have_a_real_recent_window(store):
    commands = []
    def runner(command, **kwargs):
        commands.append(command)
        payload = [dict(number=1, mergedAt=NOW.isoformat()), dict(number=2, mergedAt=(NOW-timedelta(days=8)).isoformat())]
        return SimpleNamespace(stdout=json.dumps(payload) if 'merged' in command else '[]')
    poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW)
    text = resolve_streams(store)['streams']['repo']['slot_b'][0]['quote']
    assert 'recent merges 1' in text
    merged = next(command for command in commands if 'merged' in command)
    assert '--search' in merged
    assert 'merged:>=2026-11-30' in merged


def test_github_recent_merges_exceed_a_single_page_and_normalize_order(store):
    calls = 0
    def runner(command, **kwargs):
        nonlocal calls
        calls += 1
        assert int(command[command.index('--limit') + 1]) > 100
        payload = [dict(number=i, mergedAt=NOW.isoformat(), reviews=[dict(id=2), dict(id=1)]) for i in range(125)]
        if calls > 2:
            payload.reverse()
            for pr in payload:
                pr['reviews'].reverse()
        return SimpleNamespace(stdout=json.dumps(payload) if 'merged' in command else '[]')
    assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW) == 1
    assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW+timedelta(minutes=1)) == 0
    assert 'recent merges 125' in resolve_streams(store)['streams']['repo']['slot_b'][0]['quote']


def test_github_records_return_to_an_earlier_state(store):
    opened = 0
    def runner(command, **kwargs):
        payload = [dict(number=1)] if opened and 'open' in command else []
        return SimpleNamespace(stdout=json.dumps(payload))
    for index, value in enumerate((0, 1, 0)):
        opened = value
        assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW+timedelta(minutes=index)) == 1
    assert poll_github_repo_status(store, ['org/repo'], runner=runner, now=NOW+timedelta(minutes=3)) == 0
    card = resolve_streams(store)['streams']['repo']
    assert 'open PRs 0' in card['slot_b'][-1]['quote']
    assert card['source_max_ts'] == (NOW+timedelta(minutes=2)).isoformat()
    revisions = [row[0] for row in store.db.execute("SELECT revision FROM event WHERE kind='github_status' ORDER BY rowid")]
    assert [revision.split(':')[0] for revision in revisions] == ['1', '2', '3']


@pytest.mark.parametrize('operation', ['retire', 'supersede'])
def test_rule_keys_from_one_owner_event_remain_independent(store, operation):
    add(store, 'shared', 'Use blue. Keep links.')
    record_rule(store, 'color', 'shared', 'Use blue.', stream='essays')
    record_rule(store, 'links', 'shared', 'Keep links.', stream='essays')
    add(store, 'change', 'Use green.', when=NOW+timedelta(minutes=1))
    if operation == 'retire':
        retire_rule(store, 'color', 'change')
    else:
        record_rule(store, 'color', 'change', stream='essays')
    rules = resolve_streams(store)['streams']['essays']['slot_a']
    assert next(rule for rule in rules if rule['rule_key'] == 'links')['quote'] == 'Keep links.'
    assert {rule['rule_key'] for rule in rules} == ({'links'} if operation == 'retire' else {'links', 'color'})


def test_aliases_exclude_unverified_owner_and_reality_names(store):
    add(store, 'owner', 'Use a valid name.', stream='trusted')
    before = resolve_streams(store)['alias']
    add(store, 'invalid', 'Poison owner words.', stream='poison-owner')
    add(store, 'invalid-reality', 'Poison reality words.', 1, stream='poison-reality', probe=True)
    with store.db:
        store.db.execute("UPDATE event SET span_sha256='invalid' WHERE eid IN ('invalid','invalid-reality')")
    assert resolve_streams(store)['alias'] == before
    add(store, 'valid-reality', 'Status: real', 1, stream='real', probe=True)
    assert resolve_streams(store)['alias']['real'] == [('real', 0.25)]
