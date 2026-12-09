import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import ledger, owner_memory
from coldmemory.push import tokens

ROOT = Path(__file__).resolve().parent.parent
RULES = {
    'dogfood-coldvoice-always': 'Everything given to the owner to post must pass ColdVoice and all 4 AI detectors first.',
    'site-gate': 'No, I need to look at the website first.',
    'x-no-links-in-tweet-1': 'Never put an external link in the first post of a thread.',
    'plain-english': 'in plain english no jargon please',
    'front-door': 'Having the best front door to the product matters right after products that work.',
    'no-heavy-cpu-on-build-host': 'Never run heavy CPU jobs on the orchestration host; use the big desktop.',
    'parallel-agents-never-queue': 'Never queue independent work behind a busy agent.',
    'semver-patch-bumps': 'Use small patch bumps and never rush toward v1.0.',
    'no-real-contacts-in-demos': 'Never use real contacts or clients in public demo screenshots.',
    'tables-not-cards': 'Benchmarks must render as sortable tables, never stacked cards.',
    'no-wrapper-cartridges': 'Never ship a cartridge that is only a prompt wrapper.',
    'keep-sidebar-clean': 'Archive finished worker threads as soon as they hand off.',
    'top-level-threads': 'Launch concurrent workstreams as top-level threads.',
    'no-bragging-em-dashes': 'Never brag about having zero em dashes.',
    'stranger-test': 'Everything we publish must just work out of the box.',
}
HAND_WRITTEN = {
    'never-idle-router': '# Orchestrator Mandate: never let work sit idle\n\n- Rule: route every idea to an owner.\n',
    'no-local-only': '---\ntype: rule\nstatus: current\n---\nDo not market the product as local-only forever.\n',
}


@pytest.fixture
def stranger(tmp_path):
    home = tmp_path / 'home'
    work = tmp_path / 'work'
    home.mkdir()
    work.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith(('COLDMEMORY', 'XDG_'))}
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / '.local/share'), XDG_CONFIG_HOME=str(home / '.config'),
               XDG_CACHE_HOME=str(home / '.cache'), XDG_STATE_HOME=str(home / '.local/state'),
               TMPDIR=str(tmp_path / 'tmp'), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE='1')
    (tmp_path / 'tmp').mkdir()

    def run(*argv, stdin=None):
        done = subprocess.run([sys.executable, '-m', 'coldmemory', *argv], input=stdin, capture_output=True, text=True,
                              env=env, cwd=work, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    return dict(home=home, work=work, tmp=tmp_path / 'tmp', env=env, run=run,
                store=home / '.local/share/coldmemory')


def _mcp(stranger, *calls):
    process = subprocess.Popen([sys.executable, '-m', 'coldmemory', 'mcp', '--store', str(stranger['store']),
                                '--local-unsigned', '--tools', 'memory_ask'], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True, env=stranger['env'], cwd=stranger['work'])
    replies = []
    try:
        messages = [dict(method='initialize', params=dict(protocolVersion='2025-06-18', capabilities={},
                                                          clientInfo=dict(name='stranger', version='0'))),
                    dict(method='tools/list', params={})]
        messages += [dict(method='tools/call', params=dict(name='memory_ask', arguments=dict(query=q))) for q in calls]
        for number, message in enumerate(messages, 1):
            process.stdin.write(json.dumps(dict(jsonrpc='2.0', id=number, **message)) + '\n')
            process.stdin.flush()
            reply = json.loads(process.stdout.readline())
            assert reply['id'] == number and 'result' in reply, reply
            replies.append(reply['result'])
            if number == 1:
                process.stdin.write(json.dumps(dict(jsonrpc='2.0', method='notifications/initialized')) + '\n')
    finally:
        process.stdin.close()
        process.wait(timeout=10)
        process.stdout.close()
    assert process.returncode == 0
    return replies


def test_demo_runs_end_to_end_and_leaves_no_files(stranger):
    out = stranger['run']('demo')
    assert 'rm forgotten' in out.lower() or 'forget' in out.lower()
    assert list(stranger['tmp'].iterdir()) == []
    assert list(stranger['work'].iterdir()) == []


def test_init_compile_ask_then_rm_forgets_on_the_next_turn(stranger):
    notes = stranger['work'] / 'notes'
    notes.mkdir()
    (notes / 'deploy.md').write_text('# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n')
    stranger['run']('init', str(notes), '--clients', 'none', '--apply')
    store = str(stranger['store'])
    assert 'Tuesday at 3pm' in stranger['run']('ask', '--store', store, 'When is the staging deploy window?')
    (notes / 'pager.md').write_text('# Pager\n\nThe pager rotation hands over on Mondays at 9am.\n')
    stranger['run']('compile', '--store', store, '--id', 'notes', '--source', f'obsidian:{notes}')
    assert 'Mondays at 9am' in stranger['run']('ask', '--store', store, 'When does the pager rotation hand over?')
    (notes / 'deploy.md').unlink()
    gone = stranger['run']('ask', '--store', store, 'When is the staging deploy window?')
    assert 'No verified match' in gone and 'Tuesday' not in gone


def test_mcp_stdio_answers_then_forgets_after_rm(stranger):
    notes = stranger['work'] / 'notes'
    notes.mkdir()
    (notes / 'deploy.md').write_text('# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n')
    stranger['run']('init', str(notes), '--clients', 'none', '--apply')
    question = 'When is the staging deploy window?'
    info, listed, answer = _mcp(stranger, question)
    assert info['protocolVersion'] == '2025-06-18'
    assert [tool['name'] for tool in listed['tools']] == ['memory_ask']
    assert 'Tuesday at 3pm' in answer['content'][0]['text']
    (notes / 'deploy.md').unlink()
    after = _mcp(stranger, question)[2]['content'][0]['text']
    assert 'No verified match' in after and 'Tuesday' not in after


def test_every_standing_owner_rule_reaches_the_hook_on_empty_and_image_only_turns(stranger):
    folder = ledger.book(stranger['store'], 'private')
    rules = owner_memory.rules_folder(folder)
    for key, quote in RULES.items():
        ledger.decide(rules, key, quote, source='owner', author='owner')
    for key, text in HAND_WRITTEN.items():
        (rules / f'{key}.md').write_text(text)
        (rules / f'{key}.md').chmod(0o644)
    store = str(stranger['store'])
    stranger['run']('watch', '--store', store, '--once', '--owner-memory', '--quiet')
    quotes = {rule.key: rule.quote for rule in owner_memory.rules(folder)}
    assert quotes['never-idle-router'] == '- Rule: route every idea to an owner.', quotes
    assert quotes['no-local-only'] == 'Do not market the product as local-only forever.', quotes
    names = [*RULES, *HAND_WRITTEN]
    for kind, prompt in (('UserPromptSubmit', ''), ('UserPromptSubmit', 'reply to this'),
                         ('UserPromptSubmit', 'ok'), ('SessionStart', '')):
        event = json.dumps(dict(hook_event_name=kind, prompt=prompt, session_id='stranger', source='startup'))
        packet = stranger['run']('hook', '--store', store, '--scope', 'private', '--local-unsigned', '--format',
                                 'text', '--max-tokens', '480', stdin=event)
        missing = [name for name in names if not re.search(rf'\b{re.escape(name)}\b', packet)]
        assert not missing, (kind, prompt, missing, packet)
        assert tokens(packet) <= 495, packet
        assert f'L0:{len(names)} rules' in packet, packet
    compact = json.dumps(dict(hook_event_name='PostCompact', session_id='stranger'))
    packet = stranger['run']('hook', '--store', store, '--scope', 'private', '--local-unsigned', '--format', 'text',
                             '--max-tokens', '480', stdin=compact)
    assert tokens(packet) <= 150 and 'Owner rules' in packet and 'more' in packet, packet
    asked = json.dumps(dict(hook_event_name='UserPromptSubmit', prompt='who do I route every idea to?',
                            session_id='stranger'))
    packet = stranger['run']('hook', '--store', store, '--scope', 'private', '--local-unsigned', '--format', 'text',
                             '--max-tokens', '480', stdin=asked)
    assert 'route every idea to an owner' in packet, packet
