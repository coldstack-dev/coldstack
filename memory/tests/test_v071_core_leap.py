import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from coldmemory import card_router, hook_cmd, ledger, live_cards, mcp_server, scope_keys
from coldmemory.event_log import EventStore
from coldmemory.hub_server import HubServer

from test_b2b_rbac import NOW as RBAC_NOW
from test_b2b_rbac import READS, SCOPES, _live, canary, leaked
from test_b2b_rbac import company as _rbac_company  # noqa: F401
from test_card_router_e3 import NOW, args

RULES = 15


@pytest.fixture
def slow_rules(tmp_path, monkeypatch):
    with tempfile.TemporaryDirectory(prefix='c', dir=tmp_path.parent.parent) as directory:
        root = Path(directory)
        store = EventStore(root)
        try:
            for n in range(RULES):
                text = f'Deploy rule {n}: ship release builds through the canary lane number {n}.'
                source = root / f'rule-{n}.md'
                source.write_text(text, encoding='utf-8')
                eid = f'rule-{n}'
                span = dict(sid=eid, eid=eid, source_path=str(source), byte_lo=0, byte_hi=len(text.encode()),
                            line_lo=1, line_hi=1, sha256=hashlib.sha256(text.encode()).hexdigest())
                store.checkpoint(dict(fid='test'), [dict(eid=eid, fid='test', native_id=eid, revision='1', tier=0,
                    event_time=NOW.isoformat(), kind='rule', text=text,
                    ref=dict(stream_id='deploy', rule_key=f'canary-{n}', local_owner_file=True))], [span])
            live_cards.materialize_views(store, root / '_ledger/private/views', NOW)
        finally:
            store.close()
        real = live_cards._span_bytes
        clock = SimpleNamespace(now=1000.0, step=0.003)
        clock.monotonic = lambda: clock.now

        def slow_disk(*a, **k):
            clock.now += clock.step
            return real(*a, **k)
        monkeypatch.setattr(card_router, 'time', clock)
        monkeypatch.setattr(live_cards, 'time', clock)
        monkeypatch.setattr(live_cards, '_span_bytes', slow_disk)
        yield root


def _verified(packet):
    receipt = packet.rpartition('\n')[2]
    done, total = receipt.rpartition('verified ')[2].rstrip(']').split('/')
    return int(done), int(total)


def test_cold_hook_keeps_live_rules_after_compaction_on_slow_disk(slow_rules, monkeypatch):
    monkeypatch.delenv('COLDMEMORY_COLD_HOOK_DEADLINE_MS', raising=False)
    event = dict(hook_event_name='PostCompact', prompt='what are the deploy canary rules?', session_id='cold')
    packet = hook_cmd._metered_hook(args(slow_rules, 'claude'), json.dumps(event))[1]
    assert _verified(packet) == (RULES, RULES)
    assert 'canary lane number' in packet and 'L2:1 cards' in packet


def test_cold_hook_budget_env_override(slow_rules, monkeypatch):
    monkeypatch.setenv('COLDMEMORY_COLD_HOOK_DEADLINE_MS', '25')
    event = dict(hook_event_name='PostCompact', prompt='what are the deploy canary rules?', session_id='tight')
    packet = hook_cmd._metered_hook(args(slow_rules, 'claude'), json.dumps(event))[1]
    assert _verified(packet)[0] <= 4
    for raw, want in (('', 250.0), ('abc', 250.0), ('nan', 250.0), ('0', 250.0), ('5000', 250.0), ('400', 400.0)):
        monkeypatch.setenv('COLDMEMORY_COLD_HOOK_DEADLINE_MS', raw)
        assert hook_cmd._cold_hook_deadline_ms() == want


def test_warm_hub_and_socket_keep_the_10ms_verify_cap_only_cold_hook_gets_more(slow_rules):
    views = slow_rules / '_ledger/private/views'
    prompt = 'what are the deploy canary rules?'
    hub = HubServer(slow_rules, token='t')
    hub._snapshot = card_router.load_views(views)
    assert _verified(hub.route(dict(prompt=prompt, turn_kind='post_compact', wake_archive=False))['packet'])[0] <= 4
    warm = card_router.route_prompt(views, prompt, turn_kind='post_compact', now=NOW)
    assert _verified(warm)[0] <= 4
    long_deadline = card_router.route_prompt(views, prompt, turn_kind='post_compact', now=NOW, deadline_ms=250.0)
    assert _verified(long_deadline)[0] <= 4
    cold = card_router.route_prompt(views, prompt, turn_kind='post_compact', now=NOW, deadline_ms=250.0,
                                    verify_cap_ms=100.0)
    assert _verified(cold) == (RULES, RULES)


ROOT = Path(__file__).resolve().parents[1]
MEMORY_ASK_TOOLS_SHA256 = 'f3d811879284fb8f53931f74296c253dad5ff1e396314b4d1f4ff69edc3f00ec'
SECRET = 'ghp_' + '1234567890' + 'abcdefghijklmnopQRSTUV'
AWS_ID = 'AKIA' + 'ABCDEFGHIJKLMNOP'


def _span_card(root, sid, scope, text):
    source = root / f"{sid.replace('/', '-')}-source.md"
    source.write_text(text + '\n', encoding='utf-8')
    raw = text.encode()
    span = dict(sid=sid, eid=sid + '-e', source_path=str(source), byte_lo=0, byte_hi=len(raw), line_lo=1, line_hi=1,
                sha256=hashlib.sha256(raw).hexdigest())
    item = dict(eid=sid + '-e', timestamp=NOW.isoformat(), quote=text, spans=[span])
    return source, dict(sid=sid, name=sid, corpus='owner', scope=scope, updated_at=NOW.isoformat(), spans=[span],
                        slot_a=[item], slot_b=[], slot_c=[], links=[])


def _write_views(store, cards):
    views = Path(store) / '_ledger/private/views'
    views.mkdir(parents=True, exist_ok=True)
    (views / 'streams.json').write_text(json.dumps({card['sid']: card for card in cards}), encoding='utf-8')


def _stdio(store, *options, requests):
    lines = [dict(jsonrpc='2.0', id=0, method='initialize', params=dict(protocolVersion='2025-06-18'))]
    lines += [dict(jsonrpc='2.0', id=n, method=method, params=params) for n, (method, params) in enumerate(requests, 1)]
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')} | {'PYTHONPATH': str(ROOT)}
    done = subprocess.run([sys.executable, '-B', '-m', 'coldmemory.mcp_server', '--store', str(store), *options],
                          input=''.join(json.dumps(line) + '\n' for line in lines), capture_output=True, text=True,
                          env=env, timeout=120)
    replies = {reply['id']: reply for reply in map(json.loads, done.stdout.splitlines())}
    return [replies[n] for n in range(len(lines))]


@pytest.fixture
def private_store(tmp_path):
    store = tmp_path / 'store'
    rules = ledger.book(store, 'private') / 'rules'
    ledger.decide(rules, 'plain-english', 'Write every reply in plain English for the owner.')
    ledger.decide(rules, 'future-freeze', 'Freeze all deploys for the holiday week.',
                  valid_from='2099-12-20T00:00:00+00:00')
    ledger.decide(rules, 'old-promo', 'Mention the summer promo in every email.',
                  valid_from='2020-06-01T00:00:00+00:00', valid_until='2020-09-01T00:00:00+00:00')
    ledger.decide(rules, 'token-rule', f'Never paste the token {SECRET} anywhere.')
    decisions = ledger.book(store, 'private')
    ledger.decide(decisions, 'db-port', 'Postgres listens on port 5432.', decided='2026-11-01T00:00:00+00:00')
    ledger.decide(decisions, 'db-port', 'Postgres listens on port 6543.', decided='2026-12-01T00:00:00+00:00')
    source, deploy = _span_card(tmp_path, 'deploy', 'private', 'Deploys go through the canary lane first.')
    _, hidden = _span_card(tmp_path, 'payroll', 'hr', 'Payroll runs HIDDENHR7Q every Friday.')
    _, slashed = _span_card(tmp_path, 'a/b', 'private', 'Slash sid is never exposed.')
    _, keyed = _span_card(tmp_path, f'deploy-{AWS_ID}', 'private', 'Keyed card is never exposed.')
    deploy['slot_c'] = [dict(eid='deploy-agent-note', timestamp=NOW.isoformat(), quote='Skip the canary lane UNCHECKED7Z.')]
    _write_views(store, [deploy, hidden, slashed, keyed])
    return store, rules, source


def test_mcp_resources_over_stdio_list_read_live_and_fail_closed(private_store):
    store, rules, source = private_store
    bad = ['coldmemory://projects/payroll', 'coldmemory://projects/missing', 'coldmemory://projects/../payroll',
           'coldmemory://projects/a/b', 'coldmemory://projects/deploy\x00', 'coldmemory://projects/', 'coldmemory://nope',
           'file:///etc/passwd', 'coldmemory://rules/../decisions', f'coldmemory://projects/deploy-{AWS_ID}']
    replies = _stdio(store, '--local-unsigned', '--tools', 'memory_ask', requests=[
        ('tools/list', {}), ('resources/list', {}), ('resources/read', {'uri': 'coldmemory://rules'}),
        ('resources/read', {'uri': 'coldmemory://decisions'}), ('resources/read', {'uri': 'coldmemory://projects/deploy'}),
        ('resources/read', {'uri': 7}), *(('resources/read', {'uri': uri}) for uri in bad)])
    init, tools, listed, rules_text, decisions_text, project, wrong_type, *denied = replies
    assert init['result']['capabilities'] == {'tools': {}, 'resources': {}}
    compact = json.dumps(tools['result']['tools'], separators=(',', ':'))
    assert hashlib.sha256(compact.encode()).hexdigest() == MEMORY_ASK_TOOLS_SHA256
    assert [r['uri'] for r in listed['result']['resources']] == [
        'coldmemory://rules', 'coldmemory://decisions', 'coldmemory://projects/deploy']
    text = rules_text['result']['contents'][0]['text']
    assert '_ledger/private/rules/plain-english.md:6' in text and 'plain English for the owner' in text
    assert 'Freeze all deploys' not in text and 'summer promo' not in text
    assert 'Never paste the token' in text and SECRET not in text
    text = decisions_text['result']['contents'][0]['text']
    assert 'port 6543' in text and '_ledger/private/db-port.md:7' in text
    assert 'replaces _ledger/private/history/db-port@20261101' in text and 'port 5432' in text
    text = project['result']['contents'][0]['text']
    assert f'"Deploys go through the canary lane first." ({source}:1)' in text and 'verified 1/1' in text
    assert 'UNCHECKED7Z' not in text and '1 note(s) with no source file to check were left out' in text
    assert wrong_type['error']['code'] == -32602
    assert {json.dumps(reply['error']) for reply in denied} == {'{"code": -32002, "message": "resource not found"}'}
    assert 'HIDDENHR7Q' not in json.dumps(replies) and 'Keyed card' not in json.dumps(replies)
    assert AWS_ID not in json.dumps(replies)

    source.write_text('Deploys skip the canary lane now.\n', encoding='utf-8')
    (rules / 'plain-english.md').unlink()
    server = mcp_server.Server(store, local_unsigned=True)
    project = server.dispatch('resources/read', {'uri': 'coldmemory://projects/deploy'})['contents'][0]['text']
    assert 'verified 0/1' in project and 'canary lane' not in project
    assert 'plain English' not in server.dispatch('resources/read', {'uri': 'coldmemory://rules'})['contents'][0]['text']


def test_mcp_resources_rbac_zero_cross_tenant_leak(_rbac_company):  # noqa: F811
    company = _rbac_company
    for scope in SCOPES:
        ledger.decide(ledger.book(company.store, scope) / 'rules', f'{scope}-rule',
                      f'The {scope} team rule is {canary("RULE", scope)} always.')
    streams = _live(company.store, [(scope, [dict(
        native_id=f'{scope}-project', tier='T2_AGENT', kind='milestone', thread_id=f'{scope}-project',
        text=f'Project card {canary("CARD", scope)} live.', timestamp=(RBAC_NOW - timedelta(hours=2)).isoformat(),
        ref=dict(stream_id=f'{scope}-project'))]) for scope in SCOPES])[0]['streams']
    real = {scope: f'scope/{scope}/{scope}-project' for scope in SCOPES}
    assert set(real.values()) <= set(streams)
    for scope in SCOPES:
        assert set(mcp_server.project_cards(streams, {scope})) == {real[scope]}
    other = dict(streams[real['client-b']], sid=real['client-a'])
    for sid, card in ((real['client-a'], other), ('scope/client-a/../client-b', dict(other, sid='scope/client-a/../client-b')),
                      ('scope/client-a/x\x00', dict(other, scope='client-a', sid='scope/client-a/x\x00'))):
        assert mcp_server.project_cards({sid: card}, {'client-a', 'client-b'}) == {}
    kinds = ('LEDGER', 'RULE', 'CARD')
    for role in READS:
        server = mcp_server.Server(company.store, trust_keys=company.trust, role=role)
        listed = server.dispatch('resources/list', {})['resources']
        assert [r['uri'] for r in listed] == ['coldmemory://rules', 'coldmemory://decisions']
        seen = json.dumps(listed)
        for scope in SCOPES:
            seen += json.dumps(server.dispatch('resources/read', {'uri': 'coldmemory://rules'}))
            seen += json.dumps(server.dispatch('resources/read', {'uri': 'coldmemory://decisions'}))
            with pytest.raises(mcp_server.RpcError) as denied:
                server.dispatch('resources/read', {'uri': 'coldmemory://projects/' + real[scope]})
            assert (denied.value.code, str(denied.value)) == (-32002, 'resource not found')
        assert leaked(seen, kinds) == READS[role]
    replies = _stdio(company.store, '--role', 'agency-client-a', *(f'--trust-key={key}' for key in company.trust),
                     requests=[('resources/read', {'uri': 'coldmemory://rules'}),
                               ('resources/read', {'uri': 'coldmemory://projects/' + real['client-a']})])
    assert leaked(json.dumps(replies), kinds) == {'shared', 'client-a'}
    assert replies[2]['error'] == {'code': -32002, 'message': 'resource not found'}


def _signed(store, root, scopes):
    from coldmemory.cartridge_spec import compile_bundle
    from coldmemory.ingest import parse_source

    trust = []
    for scope in scopes:
        keys = scope_keys.generate(root, scope)
        vault = root / f'{scope}-vault'
        vault.mkdir()
        (vault / 'Notes.md').write_text(f'# Notes\n\nThe {scope} notes are signed.\n', encoding='utf-8')
        compile_bundle(store, f'{scope}-notes', [parse_source(f'obsidian:{vault}')], scope,
                       sign_key=keys / 'sign.pem', policy={'mosaics': []})
        trust.append(f"{scope}={keys / 'trust.pem'}")
    return trust


def test_signed_mode_never_serves_unsigned_live_card_projects(private_store):
    store = private_store[0]
    unsigned = mcp_server.Server(store, local_unsigned=True)
    assert 'coldmemory://projects/deploy' in {r['uri'] for r in unsigned.dispatch('resources/list', {})['resources']}
    signed = mcp_server.Server(store, trust_keys=_signed(store, store.parent, ['private']))
    assert [r['uri'] for r in signed.dispatch('resources/list', {})['resources']] == [
        'coldmemory://rules', 'coldmemory://decisions']
    with pytest.raises(mcp_server.RpcError) as denied:
        signed.dispatch('resources/read', {'uri': 'coldmemory://projects/deploy'})
    assert (denied.value.code, str(denied.value)) == (-32002, 'resource not found')
    assert 'plain English' in signed.dispatch('resources/read', {'uri': 'coldmemory://rules'})['contents'][0]['text']


def test_multi_scope_decisions_resource_shows_only_the_winner(tmp_path):
    store = tmp_path / 'store'
    ledger.decide(ledger.book(store, 'private'), 'db-host', 'The database host is alpha.')
    ledger.decide(ledger.book(store, 'team'), 'db-host', 'The database host is bravo.')
    ledger.decide(ledger.book(store, 'private'), 'queue', 'The queue broker is NATS.')
    ledger.decide(ledger.book(store, 'team'), 'queue', 'The queue broker is RabbitMQ.', locked=True)

    trust = _signed(store, tmp_path, ['private', 'team'])

    def decisions(scopes):
        server = mcp_server.Server(store, scopes=scopes, trust_keys=trust)
        return server.dispatch('resources/read', {'uri': 'coldmemory://decisions'})['contents'][0]['text']
    both = decisions(['private', 'team'])
    assert 'host is alpha' in both and 'host is bravo' not in both
    assert 'broker is RabbitMQ' in both and 'broker is NATS' not in both
    flipped = decisions(['team', 'private'])
    assert 'host is bravo' in flipped and 'host is alpha' not in flipped and 'broker is RabbitMQ' in flipped
    host = mcp_server.ledger_answer(store, ['private', 'team'], 'what is the database host', mcp_server.NO_MATCH)
    queue = mcp_server.ledger_answer(store, ['private', 'team'], 'which queue broker do we use', mcp_server.NO_MATCH)
    assert 'host is alpha' in host and 'host is bravo' not in host
    assert 'broker is RabbitMQ' in queue and 'broker is NATS' not in queue


def test_locked_fallback_or_explicit_decisions_never_override_an_auto_decision(tmp_path):
    store = tmp_path / 'store'
    for folder in ('', 'rules'):
        ledger.decide(ledger.book(store, 'private') / folder, 'queue', 'The queue broker is NATS.')
        ledger.decide(ledger.book(store, 'team') / folder, 'queue', 'The queue broker is RabbitMQ.', locked=True)
        ledger.decide(ledger.book(store, 'vault') / folder, 'queue', 'The queue broker is Kafka.', locked=True)
        ledger.decide(ledger.book(store, 'team') / folder, 'db-host', 'The database host is bravo.')
        ledger.decide(ledger.book(store, 'vault') / folder, 'cdn', 'The edge cache vendor is Fastly.', locked=True)
    server = mcp_server.Server(store, scopes=['private', 'team:ro,fallback', 'vault:ro,explicit'],
                               trust_keys=_signed(store, tmp_path, ['private', 'team', 'vault']))
    for uri in ('coldmemory://decisions', 'coldmemory://rules'):
        text = server.dispatch('resources/read', {'uri': uri})['contents'][0]['text']
        assert 'broker is NATS' in text and 'RabbitMQ' not in text and 'Kafka' not in text, text
        assert 'host is bravo' in text and 'Fastly' not in text, text


def test_garden_prescan_flags_concurrent_conflicts_not_superseded_ones(tmp_path):
    from coldmemory import garden_cmd

    store = tmp_path / 'store'
    book = ledger.book(store, 'private')
    rules = book / 'rules'
    ledger.decide(rules, 'deploy-style', 'Always deploy releases with blue green cutovers.')
    ledger.decide(book, 'release-cutover', 'Never deploy releases with blue green cutovers.')
    ledger.decide(rules, 'backup-window', 'Run nightly database backups at 2am.')
    ledger.decide(book, 'backup-schedule', 'Run nightly database backups at 4am.')
    ledger.decide(rules, 'db-port', 'Postgres listens on port 5432.', decided='2026-11-01T00:00:00+00:00')
    ledger.decide(rules, 'db-port', 'Postgres listens on port 6543.', decided='2026-12-01T00:00:00+00:00')
    ledger.decide(book, 'old-cache', 'Never cache the pricing pages.')
    ledger.forget(book, 'old-cache')
    ledger.decide(rules, 'cache-pricing', 'Cache the pricing pages for an hour.')
    ledger.decide(book, 'later-freeze', 'Never deploy releases during the freeze.',
                  valid_from='2099-01-01T00:00:00+00:00')
    ledger.decide(rules, 'plain-english', 'Write every reply in plain English.')
    ledger.decide(book, 'em-dash', 'Never use em dashes in docs.')
    ledger.decide(rules, 'token-rule', f'Never paste {SECRET} into chat replies.')
    ledger.decide(book, 'token-share', f'Paste {SECRET} into chat replies for support.')

    report = garden_cmd.garden_vaults(store=store, use_usage=False)
    prescan = report['ledger_prescan']
    pairs = {(c['reason'], frozenset((c['a']['key'], c['b']['key']))) for c in prescan['conflicts']}
    assert pairs == {('opposite directions', frozenset({'deploy-style', 'release-cutover'})),
                     ('different values', frozenset({'backup-window', 'backup-schedule'})),
                     ('opposite directions', frozenset({'token-rule', 'token-share'}))}
    assert not report['clean'] and {f['category'] for f in report['findings']} == {'rule_conflict'}
    assert [c['key'] for c in prescan['chains']] == ['db-port']
    chain = prescan['chains'][0]['chain']
    assert [v['quote'] for v in chain] == ['Postgres listens on port 6543.', 'Postgres listens on port 5432.']
    assert chain[0]['cite'] == '_ledger/private/rules/db-port.md:7'
    assert chain[1]['cite'].startswith('_ledger/private/rules/history/db-port@20261101') and chain[1]['decided'][:10] == '2026-11-01'
    out = io.StringIO()
    args = SimpleNamespace(path=[], store=str(store), scope='private', quarantine=False, quarantine_all=False,
                           dry_run=False, json=False, markdown=False, strict=True, no_usage=True)
    assert garden_cmd.run(args, out=out) == 1
    text = out.getvalue()
    assert 'rule_conflict' in text and 'no model calls' in text and 'db-port: _ledger/private/rules/db-port.md:7' in text
    out = io.StringIO()
    garden_cmd.run(SimpleNamespace(**{**vars(args), 'json': True}), out=out)
    assert json.loads(out.getvalue())['ledger_prescan']['checked'] == prescan['checked']
    assert SECRET not in text + out.getvalue()


def test_garden_note_supersedes_chain_and_prescan_speed(tmp_path):
    from coldmemory import garden_cmd

    vault = tmp_path / 'vault'
    vault.mkdir()
    (vault / 'queue-v1.md').write_text('---\ndecision_key: queue\n---\n# Queue v1\n- Broker: RabbitMQ\n', encoding='utf-8')
    (vault / 'queue-v2.md').write_text('---\ndecision_key: queue\nsupersedes: queue-v1\ndate: 2026-12-01\n---\n'
                                       '# Queue v2\n- Broker: NATS\n', encoding='utf-8')
    report = garden_cmd.garden_vaults([vault], use_usage=False)
    assert report['clean'] and report['ledger_prescan'] is None
    assert report['note_chains'] == [{'vault': str(vault), 'file': 'queue-v2.md', 'line': 6, 'date': '2026-12-01',
                                      'supersedes': ['queue-v1.md']}]
    assert 'Note queue-v2.md:6 (2026-12-01) supersedes queue-v1.md' in garden_cmd.format_report(report)

    class D:
        def __init__(self, n, quote):
            self.key, self.quote, self.decided, self.author = f'k{n}', quote, '2026-12-01', 'owner'

        def cite(self, base):
            return f'_ledger/private/{self.key}.md:5'
    directives = [garden_cmd._directive('rule', tmp_path, D(n, f"{'Never' if n % 2 else 'Always'} run "
                                        f"area{n // 2} job{n} worker{n} at {n % 12 + 1}am"))
                  for n in range(200)]
    best = min(_timed(garden_cmd.conflict_scan, directives) for _ in range(5))
    assert best < 0.010
    found = garden_cmd.conflict_scan(directives)
    assert [(c['a']['key'], c['b']['key'], c['reason']) for c in found] == [
        (f'k{2 * t}', f'k{2 * t + 1}', 'opposite directions') for t in range(100)]


def _timed(fn, *a):
    start = time.process_time()
    fn(*a)
    return time.process_time() - start


def test_garden_prescan_ignores_spacing_and_comparative_bounds(tmp_path):
    from coldmemory import garden_cmd

    store = tmp_path / 'store'
    book = ledger.book(store, 'private')
    rules = book / 'rules'
    ledger.decide(rules, 'backup-time', 'Run nightly database backups at 2am.')
    ledger.decide(book, 'backup-spacing', 'Run nightly database backups at 2 am.')
    ledger.decide(rules, 'backup-deadline', 'Finish nightly database backups no later than 2am.')
    ledger.decide(book, 'snapshot-cap', 'Keep at most 3 snapshot retention copies.')
    ledger.decide(rules, 'snapshot-floor', 'Keep at least 3 snapshot retention copies.')
    assert garden_cmd.ledger_prescan(store, 'private')['conflicts'] == []
    for key, quote, reason in (('backup-ban', 'Never run nightly database backups at 2 am.', 'opposite directions'),
                               ('backup-dont', 'Do not run nightly database backups at 2am.', 'opposite directions'),
                               ('backup-must', 'Backups must not run nightly at 2am database.', 'opposite directions'),
                               ('backup-late', 'Run nightly database backups at 4 am.', 'different values')):
        ledger.decide(book, key, quote)
        found = garden_cmd.ledger_prescan(store, 'private')['conflicts']
        assert {c['reason'] for c in found if key in (c['a']['key'], c['b']['key'])} == {reason}
        ledger.forget(book, key)


def test_garden_strict_passes_compatible_prohibitions_and_bounds_and_flags_impossible_ones(tmp_path):
    from coldmemory import garden_cmd

    store = tmp_path / 'store'
    book = ledger.book(store, 'private')
    rules = book / 'rules'
    ledger.decide(rules, 'no-saturday-deploys', 'Never deploy releases on Saturdays.')
    ledger.decide(rules, 'no-sunday-deploys', 'Never deploy releases on Sundays.')
    ledger.decide(rules, 'replica-floor', 'Keep at least 3 warm cache replicas.')
    ledger.decide(book, 'replica-cap', 'Keep at most 5 warm cache replicas.')
    ledger.decide(rules, 'freeze-start', 'Start the release freeze no earlier than 9am.')
    ledger.decide(book, 'freeze-end', 'Start the release freeze no later than 11 am.')
    args = SimpleNamespace(path=[], store=str(store), scope='private', quarantine=False, quarantine_all=False,
                           dry_run=False, json=False, markdown=False, strict=True, no_usage=True)
    out = io.StringIO()
    assert garden_cmd.run(args, out=out) == 0, out.getvalue()
    assert garden_cmd.ledger_prescan(store, 'private')['checked'] == 6
    for key, quote, other in (('replica-max', 'Keep no more than 2 warm cache replicas.', 'replica-floor'),
                              ('freeze-late', 'Start the release freeze no sooner than 1pm.', 'freeze-end')):
        ledger.decide(book, key, quote)
        found = garden_cmd.ledger_prescan(store, 'private')['conflicts']
        assert {(c['reason'], frozenset((c['a']['key'], c['b']['key']))) for c in found} == {
            ('impossible bounds', frozenset({key, other}))}
        assert garden_cmd.run(args, out=io.StringIO()) == 1
        ledger.forget(book, key)


def test_link_query_shares_one_verify_window_across_index_and_cards(slow_rules):
    live_cards.time.step = 0.013
    snapshot = card_router.load_views(slow_rules / '_ledger/private/views')
    deploy = snapshot['streams']['deploy']
    snapshot['streams']['reading-index'] = dict(deploy, sid='reading-index', name='reading index',
                                                slot_a=[], slot_b=deploy['slot_a'])
    snapshot['documents']['reading-index'] = dict(snapshot['documents']['deploy'])
    packet = card_router.route_snapshot(snapshot, 'share my links on the deploy canary rules', now=NOW,
                                        deadline_ms=1000.0, verify_cap_ms=100.0)
    done, total = _verified(packet)
    assert total == 2 * RULES and 5 <= done <= 11
