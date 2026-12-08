import json
import os
import stat
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, scorecard

ROOT = Path(__file__).resolve().parent.parent
END = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
EM_DASH = '\u2014'
XSS = '<script>alert(1)</script> "Joe\'s" & Co'


def row(actor='u_aaaaaaaaaaaa', kind='human', department='sales', task='draft', vault='default', count=1, days_ago=1):
    return dict(ts=END - timedelta(days=days_ago), actor_id=actor, actor_kind=kind, department=department,
                vault=vault, task_type=task, count=count)


@pytest.fixture
def log(tmp_path):
    return tmp_path / 'store' / '_ledger' / 'activity.jsonl'


def write_rows(log, *rows):
    for item in rows:
        scorecard.record_activity(log, env={}, **item)


@pytest.mark.parametrize('field,value', [
    ('actor_id', 'bob@example.com'),
    ('actor_id', 'Bob Smith'),
    ('actor_id', 'please summarize my notes'),
    ('actor_id', 'ghp_' + 'A1b2C3d4E5f6' * 3),
    ('actor_id', 'x' * 65),
    ('actor_id', 'Jane.Doe'),
    ('actor_id', 'u_abc'),
    ('actor_id', 'a_aaaaaaaaaaaa'),
    ('ts', datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5)))),
    ('actor_id', ''),
    ('department', 'Sales Team'),
    ('department', 'sales@example.com'),
    ('department', 'https://evil.example'),
    ('vault', '../etc'),
    ('task_type', 'Draft'),
    ('task_type', '9draft'),
    ('actor_kind', 'robot'),
    ('count', 0),
    ('count', 10001),
    ('count', True),
    ('count', '3'),
    ('ts', 'yesterday'),
])
def test_unsafe_or_personal_values_are_rejected(log, field, value):
    with pytest.raises(ValueError):
        scorecard.record_activity(log, env={}, **{**row(), field: value})
    assert not log.exists()


def test_unknown_fields_such_as_prompts_are_rejected(log):
    with pytest.raises(ValueError, match='unknown activity fields'):
        scorecard.record_activity(log, env={}, prompt='my secret plan', **row())
    with pytest.raises(ValueError):
        scorecard.validate_record({**row(), 'note': 'hello'})
    assert not log.exists()


def test_anonymize_actor_gives_a_stable_opaque_id_that_passes_validation(log):
    actor = scorecard.anonymize_actor('Bob@Example.com ')
    assert actor == scorecard.anonymize_actor('bob@example.com')
    assert actor.startswith('u_') and len(actor) == 14 and '@' not in actor
    assert scorecard.anonymize_actor(actor) == actor
    assert scorecard.anonymize_actor('Build Bot', 'agent').startswith('a_')
    written = scorecard.record_activity(log, env={}, **row(actor=actor))
    assert written['actor_id'] == actor


def test_ledger_rows_hold_only_the_bounded_fields_with_private_modes(log):
    write_rows(log, row(), row(kind='agent', actor='a_000000000007', task='custom_task', count=3))
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert [set(line) for line in lines] == [set(scorecard.FIELDS)] * 2
    assert lines[1]['count'] == 3 and lines[0]['ts'] == '2026-12-07T12:00:00Z'


def test_existing_loose_mode_is_tightened_to_0600(log):
    log.parent.mkdir(parents=True)
    log.write_text('')
    log.chmod(0o644)
    write_rows(log, row())
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_symlink_and_fifo_targets_are_refused(log, tmp_path):
    log.parent.mkdir(parents=True)
    target = tmp_path / 'elsewhere.jsonl'
    target.write_text('')
    log.symlink_to(target)
    with pytest.raises(ValueError, match='not a regular file'):
        write_rows(log, row())
    with pytest.raises(ValueError, match='not a regular file'):
        scorecard.build_weekly_scorecard(log, week_end=END)
    assert target.read_text() == ''
    log.unlink()
    os.mkfifo(log)
    with pytest.raises(ValueError, match='not a regular file'):
        write_rows(log, row())
    with pytest.raises(ValueError, match='not a regular file'):
        scorecard.read_activity(log)


def test_opt_out_env_writes_nothing(log):
    assert scorecard.record_activity(log, env={'COLDMEMORY_NO_ACTIVITY_LOG': '1'}, **row()) is None
    logger = scorecard.AsyncActivityLogger(log, env={'COLDMEMORY_NO_ACTIVITY_LOG': '1'})
    assert logger.enqueue(**row()) is False
    assert logger.close()
    assert not log.exists() and not log.parent.exists()


def test_malformed_lines_are_skipped_and_counted(log):
    write_rows(log, row())
    with open(log, 'a') as handle:
        handle.write('not json\n{"ts":"2026-12-07T12:00:00Z","actor_id":"a b"}\n[1,2]\n\n')
        handle.write(json.dumps({**scorecard.validate_record(row()), 'prompt': 'leak'}) + '\n')
    write_rows(log, row(count=2))
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['skipped_lines'] == 4
    assert card['total_runs'] == 3


def test_ledger_rotates_instead_of_growing_forever(log, monkeypatch):
    monkeypatch.setattr(scorecard, 'MAX_LOG_BYTES', 2000)
    write_rows(log, *[row() for _ in range(40)])
    rotated = log.with_name(log.name + '.1')
    assert rotated.exists() and rotated.stat().st_size <= 2000 + 200
    assert not log.exists() or log.stat().st_size <= 2000
    assert scorecard.build_weekly_scorecard(log, week_end=END)['total_runs'] > 0


def test_default_hours_saved_and_grouping_are_exact(log):
    write_rows(log,
               row(actor='u_0000000000a1', department='sales', task='draft', vault='client-a', count=10),
               row(actor='u_0000000000b2', department='sales', task='recall', vault='client-b', count=30),
               row(actor='u_0000000000a1', department='front-desk', task='handoff', vault='client-a', count=2),
               row(actor='a_000000000001', kind='agent', department='ops', task='search', count=4),
               row(actor='a_000000000002', kind='agent', department='ops', task='mystery-task', count=6))
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['total_runs'] == 52
    assert card['hours_saved'] == {'conservative': round(158 / 60, 2), 'best_case': round(400 / 60, 2)}
    assert card['active_actors'] == {'total': 4, 'humans': 2, 'agents': 2}
    sales = card['by_department'][0]
    assert sales == {'department': 'sales', 'runs': 40, 'humans': 2, 'agents': 0,
                     'hours_saved': {'conservative': 2.0, 'best_case': 5.0}, 'vaults': ['client-a', 'client-b'],
                     'prior_runs': 0, 'prior_hours_saved': {'conservative': 0.0, 'best_case': 0.0}}
    assert [d['department'] for d in card['by_department']] == ['sales', 'ops', 'front-desk']
    client_a = next(v for v in card['by_vault'] if v['vault'] == 'client-a')
    assert client_a['runs'] == 12 and client_a['humans'] == 1 and client_a['departments'] == ['front-desk', 'sales']
    tasks = {t['task_type']: t for t in card['by_task_type']}
    assert tasks['mystery-task']['minutes_each'] == {'conservative': 1.0, 'best_case': 3.0}
    assert tasks['handoff']['hours_saved'] == {'conservative': round(20 / 60, 2), 'best_case': round(50 / 60, 2)}


def test_custom_config_from_dict_file_and_store_default(log, tmp_path):
    write_rows(log, row(task='draft', count=6), row(task='mystery', count=6))
    custom = {'minutes': {'draft': {'conservative': 10, 'best_case': 20}},
              'fallback': {'conservative': 5, 'best_case': 5}}
    expected = {'conservative': 1.5, 'best_case': 2.5}
    assert scorecard.build_weekly_scorecard(log, week_end=END, config=custom)['hours_saved'] == expected
    path = tmp_path / 'cfg.json'
    path.write_text(json.dumps(custom))
    assert scorecard.build_weekly_scorecard(log, week_end=END, config=str(path))['hours_saved'] == expected
    log.with_name('scorecard_config.json').write_text(json.dumps(custom))
    assert scorecard.build_weekly_scorecard(log, week_end=END)['hours_saved'] == expected


@pytest.mark.parametrize('bad', [
    {'minutes': {'draft': {'conservative': 9, 'best_case': 3}}},
    {'minutes': {'draft': {'conservative': -1, 'best_case': 3}}},
    {'minutes': {'draft': {'conservative': float('nan'), 'best_case': 3}}},
    {'minutes': {'draft': {'conservative': float('inf'), 'best_case': float('inf')}}},
    {'minutes': {'draft': {'conservative': '2', 'best_case': 3}}},
    {'minutes': {'Bad Type': {'conservative': 1, 'best_case': 3}}},
    {'minutes': {'draft': {'conservative': 1}}},
    {'fallback': {'conservative': 4, 'best_case': 1}},
    {'surprise': 1},
    {'title': ''},
    [],
])
def test_bad_config_is_rejected(bad):
    with pytest.raises(ValueError):
        scorecard.load_config(bad)


def test_symlinked_config_is_rejected(log, tmp_path):
    real = tmp_path / 'real.json'
    real.write_text('{}')
    link = tmp_path / 'link.json'
    link.symlink_to(real)
    with pytest.raises(ValueError, match='not a regular file'):
        scorecard.load_config(str(link))


def test_week_over_week_compares_against_the_prior_window(log):
    write_rows(log,
               row(actor='u_0000000000a1', count=5, days_ago=1),
               row(actor='u_0000000000b2', count=5, days_ago=6),
               row(actor='u_0000000000a1', count=2, days_ago=8),
               row(actor='u_0000000000c3', count=99, days_ago=20),
               row(actor='u_0000000000d4', count=7, days_ago=-1))
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['total_runs'] == 10
    prior = card['prior_week']
    assert prior['total_runs'] == 2 and prior['active_actors']['total'] == 1
    assert prior['hours_saved'] == {'conservative': 0.2, 'best_case': 0.5}
    assert prior['change'] == {'total_runs': 8, 'active_actors': 1,
                               'hours_saved': {'conservative': 0.8, 'best_case': 2.0}}
    assert card['window'] == {'start': '2026-12-01T12:00:00Z', 'end': '2026-12-08T12:00:00Z', 'days': 7}


def test_empty_week_is_graceful_in_every_format(log):
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['total_runs'] == 0 and card['by_department'] == [] and card['skipped_lines'] == 0
    assert 'No activity was recorded this week.' in scorecard.render_markdown(card)
    assert 'No activity was recorded this week.' in scorecard.render_html(card)
    assert json.loads(scorecard.render_json(card)) == card


def test_markdown_is_plain_english_for_an_owner(log):
    write_rows(log, row(count=10), row(actor='a_000000000001', kind='agent', task='recall', department='ops', count=30),
               row(count=4, days_ago=9))
    text = scorecard.render_markdown(scorecard.build_weekly_scorecard(log, week_end=END))
    assert 'Your team saved about 2 to 5 hours this week.' in text
    assert '1 team member and 1 AI helper finished 40 tasks with help.' in text
    assert 'Compared with last week: 36 more tasks, and 1.6 more hours saved' in text
    assert 'Writing drafts' in text and 'Looking up past notes' in text
    for jargon in ('task_type', 'actor', 'JSONL', 'conservative', 'best_case', 'vault', EM_DASH):
        assert jargon not in text


def test_html_escapes_every_dynamic_field(log):
    write_rows(log, row(task='x-ss'))
    card = scorecard.build_weekly_scorecard(log, week_end=END, config={'title': XSS})
    page = scorecard.render_html(card)
    assert '<script>' not in page and 'alert(1)</script>' not in page
    assert '&lt;script&gt;alert(1)&lt;/script&gt; &quot;Joe&#x27;s&quot; &amp; Co' in page
    assert EM_DASH not in page and '<link' not in page and 'src=' not in page
    poisoned = json.loads(json.dumps(card))
    poisoned['by_department'][0]['department'] = '<img src=x onerror=alert(1)>'
    poisoned['by_task_type'][0]['task_type'] = '"><script>bad()</script>'
    page = scorecard.render_html(poisoned)
    assert '<img' not in page and '<script>' not in page


def test_async_logger_writes_every_row_after_flush(log):
    logger = scorecard.AsyncActivityLogger(log, env={})
    for n in range(100):
        assert logger.enqueue(**row(actor=f'u_{n:012x}'))
    assert logger.flush(timeout=5)
    assert len(log.read_text().splitlines()) == 100
    assert logger.close() and logger.dropped == 0 and logger.errors == 0


def test_async_logger_never_writes_invalid_rows(log):
    logger = scorecard.AsyncActivityLogger(log, env={})
    assert logger.enqueue(**row(actor='bob@example.com'))
    assert logger.enqueue(**row(), prompt='my secret plan')
    assert logger.enqueue(**row())
    assert logger.close()
    assert logger.rejected == 2
    assert [json.loads(line)['actor_id'] for line in log.read_text().splitlines()] == ['u_aaaaaaaaaaaa']


def test_async_logger_drops_instead_of_blocking_when_full(log, monkeypatch):
    release = threading.Event()
    real_append = scorecard._append
    monkeypatch.setattr(scorecard, '_append', lambda *a: (release.wait(5), real_append(*a)))
    logger = scorecard.AsyncActivityLogger(log, env={}, maxsize=1)
    assert logger.enqueue(**row())
    deadline = time.monotonic() + 5
    while not logger._queue.empty() and time.monotonic() < deadline:
        time.sleep(0.001)
    assert logger.enqueue(**row())
    started = time.perf_counter()
    assert logger.enqueue(**row()) is False
    assert time.perf_counter() - started < 0.05
    assert logger.dropped == 1
    release.set()
    assert logger.close()
    assert len(log.read_text().splitlines()) == 2


def run_cli(*args):
    env = {**os.environ, 'PYTHONPATH': str(ROOT)}
    env.pop('COLDMEMORY_NO_ACTIVITY_LOG', None)
    return subprocess.run([sys.executable, '-m', 'coldmemory', 'scorecard', *args],
                          capture_output=True, text=True, env=env, cwd=ROOT)


def test_cli_round_trip_in_every_format(tmp_path):
    store = tmp_path / 'store'
    base = ('--store', str(store), '--actor-kind', 'human', '--department', 'sales')
    done = run_cli('record', *base, '--actor', 'u_0000000000a1', '--task-type', 'draft', '--count', '6', '--json')
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)['count'] == 6
    refused = run_cli('record', '--store', str(store), '--actor-kind', 'human', '--department', 'Sales Team',
                      '--actor', 'u_0000000000a1', '--task-type', 'draft')
    assert refused.returncode != 0 and 'department' in refused.stderr
    end = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    for fmt in ('json', 'md', 'html'):
        out = tmp_path / f'report.{fmt}'
        made = run_cli('weekly', '--store', str(store), '--week-end', end, '--format', fmt, '--out', str(out))
        assert made.returncode == 0, made.stderr
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        text = out.read_text()
        assert EM_DASH not in text
        assert ('0.6 to 1.5 hours' in text) if fmt != 'json' else json.loads(text)['total_runs'] == 6
    printed = run_cli('weekly', '--store', str(store), '--week-end', end)
    assert 'Writing drafts' in printed.stdout


def test_cli_out_refuses_to_replace_a_symlink(tmp_path):
    target = tmp_path / 'keep.txt'
    target.write_text('keep')
    link = tmp_path / 'report.md'
    link.symlink_to(target)
    made = run_cli('weekly', '--store', str(tmp_path / 'store'), '--out', str(link))
    assert made.returncode != 0 and 'not a regular file' in made.stderr
    assert target.read_text() == 'keep' and link.is_symlink()


def router_snapshot(tmp_path):
    views = tmp_path / 'views'
    views.mkdir()
    now = '2026-12-08T06:00:00+00:00'
    card = dict(sid='orders:owner', name='orders:owner', corpus='owner', source_max_ts=now, updated_at=now,
                state='active', slot_a=[dict(eid='e' * 64, timestamp=now, quote='Decision: ship orders on Tuesday.', spans=[])], slot_b=[], slot_c=[], spans=[],
                links=[], milestone_counts={}, search_terms=['orders', 'shipping'])
    (views / 'streams.json').write_text(json.dumps({'orders:owner': card}))
    (views / 'alias.json').write_text('{}')
    (views / 'owner-card-global.txt').write_text('- "plain English" (owner.md:1)')
    (views / 'world-map.txt').write_text('orders:owner')
    return card_router.load_views(views)


def test_enqueue_adds_no_meaningful_latency_to_the_recall_hot_path(log, tmp_path):
    snapshot = router_snapshot(tmp_path)
    logger = scorecard.AsyncActivityLogger(log, env={})
    prompt = 'when do we ship orders?'
    assert 'ship orders on Tuesday' in card_router.route_snapshot(snapshot, prompt)
    for _ in range(10):
        card_router.route_snapshot(snapshot, prompt)
        logger.enqueue(actor_id='u_0000000000a1', actor_kind='human', department='sales', task_type='recall')
    alone, paired, enqueue = [], [], []
    for _ in range(50):
        started = time.perf_counter()
        card_router.route_snapshot(snapshot, prompt)
        alone.append(time.perf_counter() - started)
        started = time.perf_counter()
        card_router.route_snapshot(snapshot, prompt)
        middle = time.perf_counter()
        logger.enqueue(actor_id='u_0000000000a1', actor_kind='human', department='sales', task_type='recall')
        finished = time.perf_counter()
        paired.append(finished - started)
        enqueue.append(finished - middle)
    assert logger.close()
    to_ms = lambda values: statistics.median(values) * 1000
    print(f'route alone {to_ms(alone):.3f} ms, paired {to_ms(paired):.3f} ms, enqueue {to_ms(enqueue):.4f} ms')
    assert to_ms(alone) < 2.0
    assert to_ms(paired) < 2.0
    assert to_ms(enqueue) < 0.1
    assert len(log.read_text().splitlines()) == 60


def test_cli_stores_names_only_as_hashed_ids(tmp_path):
    store = tmp_path / 'store'
    for name in ('Jane.Doe', 'jane.doe@example.com'):
        done = run_cli('record', '--store', str(store), '--actor', name, '--actor-kind', 'human',
                       '--department', 'sales', '--task-type', 'draft')
        assert done.returncode == 0, done.stderr
    ledger = scorecard.default_log_path(store).read_text()
    assert 'Jane' not in ledger and 'jane' not in ledger and '@' not in ledger
    assert scorecard.anonymize_actor('Jane.Doe') in ledger
    with pytest.raises(ValueError, match='opaque id'):
        scorecard.record_activity(scorecard.default_log_path(store), env={}, **row(actor='Jane.Doe'))
    assert 'Jane' not in scorecard.default_log_path(store).read_text()


def test_concurrent_writers_and_reader_lose_nothing_across_rotation(log, monkeypatch):
    monkeypatch.setattr(scorecard, 'MAX_LOG_BYTES', 8000)
    write_rows(log, row())
    seen = []

    def writer(worker):
        for n in range(25):
            scorecard.record_activity(log, env={}, **{**row(), 'ts': END - timedelta(seconds=worker * 100 + n)})

    def reader():
        for _ in range(20):
            rows, skipped, _ = scorecard.read_activity(log)
            seen.append((len(rows), skipped))

    threads = [threading.Thread(target=writer, args=(w,)) for w in range(4)] + [threading.Thread(target=reader)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    rows, skipped, trimmed = scorecard.read_activity(log)
    assert log.with_name(log.name + '.1').exists() and not trimmed
    assert skipped == 0 and len(rows) == 101 and len({r['ts'] for r in rows}) == 101
    assert all(skipped == 0 for _, skipped in seen)
    assert [count for count, _ in seen] == sorted(count for count, _ in seen)
    lock = log.with_name('.' + log.name + '.lock')
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_close_then_enqueue_is_refused_and_flush_returns(log):
    logger = scorecard.AsyncActivityLogger(log, env={})
    assert logger.enqueue(**row())
    assert logger.close()
    assert logger.enqueue(**row()) is False
    assert logger.flush(0) is True
    assert logger.close() is True
    assert len(log.read_text().splitlines()) == 1


def test_out_of_range_time_is_rejected_and_the_writer_keeps_going(log):
    far = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5)))
    with pytest.raises(ValueError, match='out of range'):
        scorecard.record_activity(log, env={}, **{**row(), 'ts': far})
    logger = scorecard.AsyncActivityLogger(log, env={})
    assert logger.enqueue(**{**row(), 'ts': far})
    assert logger.flush(5)
    assert logger.enqueue(**row())
    assert logger.close()
    assert logger.rejected == 1 and logger._thread.is_alive() is False
    assert len(log.read_text().splitlines()) == 1


def test_trimmed_history_is_flagged_in_json_markdown_and_html(log, monkeypatch):
    whole = scorecard.build_weekly_scorecard(log, week_end=END)
    assert (whole['truncated_by_rotation'], whole['window_complete'], whole['prior_window_complete']) == (False, True, True)
    monkeypatch.setattr(scorecard, 'MAX_LOG_BYTES', 2000)
    write_rows(log, *[row(days_ago=9)] * 40, *[row(days_ago=8)] * 40, *[row(days_ago=1)] * 5)
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['truncated_by_rotation'] is True
    assert card['window_complete'] is True and card['prior_window_complete'] is False
    assert "last week's numbers may be incomplete" in scorecard.render_markdown(card)
    assert 'last week&#x27;s numbers may be incomplete' in scorecard.render_html(card)
    later = scorecard.build_weekly_scorecard(log, week_end=END - timedelta(days=2))
    assert later['window_complete'] is False
    assert 'this week may be missing early activity' in scorecard.render_markdown(later)


def test_breakdowns_carry_last_weeks_numbers(log):
    write_rows(log,
               row(department='sales', vault='client-a', task='draft', count=10, days_ago=1),
               row(department='sales', vault='client-a', task='draft', count=4, days_ago=9),
               row(department='ops', vault='client-b', task='recall', count=6, days_ago=10))
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    sales, ops = card['by_department']
    assert sales['department'] == 'sales' and sales['runs'] == 10 and sales['prior_runs'] == 4
    assert sales['prior_hours_saved'] == {'conservative': 0.4, 'best_case': 1.0}
    assert ops == {'department': 'ops', 'runs': 0, 'humans': 0, 'agents': 0, 'vaults': [],
                   'hours_saved': {'conservative': 0.0, 'best_case': 0.0}, 'prior_runs': 6,
                   'prior_hours_saved': {'conservative': 0.2, 'best_case': 0.5}}
    assert [(v['vault'], v['runs'], v['prior_runs']) for v in card['by_vault']] == [('client-a', 10, 4), ('client-b', 0, 6)]
    assert [(t['task_type'], t['runs'], t['prior_runs']) for t in card['by_task_type']] == [('draft', 10, 4), ('recall', 0, 6)]
    assert '| sales | 10 | 1 | 0 | 1 to 2.5 hours | 4 | 0.4 to 1 hours |' in scorecard.render_markdown(card)


@pytest.mark.parametrize('huge', [10 ** 400, -(10 ** 400), True], ids=['huge', 'negative', 'bool'])
def test_huge_or_boolean_minutes_raise_value_error(huge, tmp_path):
    with pytest.raises(ValueError, match='0 to 1440'):
        scorecard.load_config({'minutes': {'draft': {'conservative': huge, 'best_case': huge}}})
    path = tmp_path / 'cfg.json'
    path.write_text('{"minutes": {"draft": {"conservative": 1, "best_case": %s}}}' % json.dumps(huge))
    with pytest.raises(ValueError):
        scorecard.load_config(str(path))


def test_concurrent_first_writers_create_the_ledger_folder_safely(tmp_path):
    log = tmp_path / 'fresh' / 'store' / '_ledger' / 'activity.jsonl'
    start = threading.Barrier(8)
    failures = []

    def writer():
        start.wait()
        try:
            scorecard.record_activity(log, env={}, **row())
        except Exception as error:
            failures.append(error)

    threads = [threading.Thread(target=writer) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert failures == []
    assert len(log.read_text().splitlines()) == 8
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700


def test_close_can_be_retried_after_timing_out_on_a_full_queue(log, monkeypatch):
    release = threading.Event()
    real_append = scorecard._append
    monkeypatch.setattr(scorecard, '_append', lambda *a: (release.wait(5), real_append(*a)))
    logger = scorecard.AsyncActivityLogger(log, env={}, maxsize=1)
    assert logger.enqueue(**row())
    deadline = time.monotonic() + 5
    while not logger._queue.empty() and time.monotonic() < deadline:
        time.sleep(0.001)
    assert logger.enqueue(**row())
    assert logger.close(timeout=0.05) is False
    assert logger.enqueue(**row()) is False
    release.set()
    assert logger.close(timeout=5) is True
    assert not logger._thread.is_alive()
    assert logger.flush(0) is True
    assert len(log.read_text().splitlines()) == 2


def test_old_backfill_after_rotation_does_not_claim_a_complete_week(log, monkeypatch):
    monkeypatch.setattr(scorecard, 'MAX_LOG_BYTES', 2000)
    write_rows(log, *[row(days_ago=1)] * 20, *[row(days_ago=9)] * 40)
    rows, _, dropped = scorecard.read_activity(log)
    assert all(r['ts'] == '2026-11-29T12:00:00Z' for r in rows)
    assert dropped == '2026-12-07T12:00:00Z'
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['truncated_by_rotation'] is True
    assert card['window_complete'] is False and card['prior_window_complete'] is False
    assert 'this week may be missing early activity' in scorecard.render_markdown(card)


def test_breakdowns_show_when_only_last_week_had_activity(log):
    write_rows(log, row(count=4, days_ago=9))
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['total_runs'] == 0
    text = scorecard.render_markdown(card)
    assert 'No activity was recorded this week.' in text
    assert '| sales | 0 | 0 | 0 | 0 hours | 4 | 0.4 to 1 hours |' in text
    assert '| Writing drafts | 0 | 0 hours | 4 | 0.4 to 1 hours |' in text
    page = scorecard.render_html(card)
    assert '<h2>By team</h2>' in page and '<th>Hours saved last week</th>' in page
    assert '<td>0.4 to 1 hours</td>' in page


def test_salted_actor_ids_differ_from_plain_ones():
    plain = scorecard.anonymize_actor('Jane.Doe')
    salted = scorecard.anonymize_actor('Jane.Doe', salt='store-secret')
    assert salted != plain and salted == scorecard.anonymize_actor('jane.doe', salt='store-secret')
    assert scorecard.OPAQUE_ACTOR['human'].fullmatch(salted)
    assert scorecard.anonymize_actor('Build Bot', 'agent', salt='x').startswith('a_')


def folder_state(folder):
    return {p.name: (p.stat().st_mtime_ns, p.stat().st_size, p.stat().st_mode) for p in folder.iterdir()}


def test_weekly_report_writes_nothing_in_a_read_only_ledger(log, monkeypatch):
    monkeypatch.setattr(scorecard, 'MAX_LOG_BYTES', 2000)
    write_rows(log, *[row()] * 40)
    log.with_name('.activity.jsonl.lock').chmod(0o400)
    before = folder_state(log.parent)
    assert '.activity.jsonl.lock' in before
    log.parent.chmod(0o500)
    try:
        card = scorecard.build_weekly_scorecard(log, week_end=END)
        assert card['total_runs'] > 0
        assert folder_state(log.parent) == before
    finally:
        log.parent.chmod(0o700)


def test_weekly_report_never_creates_a_lock_when_logging_is_off(log, monkeypatch):
    write_rows(log, row(count=3))
    log.with_name('.activity.jsonl.lock').unlink()
    before = folder_state(log.parent)
    monkeypatch.setenv('COLDMEMORY_NO_ACTIVITY_LOG', '1')
    card = scorecard.build_weekly_scorecard(log, week_end=END)
    assert card['total_runs'] == 3 and card['truncated_by_rotation'] is False
    assert folder_state(log.parent) == before


def test_week_end_too_early_for_the_look_back_is_a_clean_error(tmp_path, log):
    with pytest.raises(ValueError, match='too early'):
        scorecard.build_weekly_scorecard(log, week_end='0001-01-01T00:00:00Z')
    made = run_cli('weekly', '--store', str(tmp_path / 'store'), '--week-end', '0001-01-01T00:00:00Z')
    assert made.returncode == 2
    assert 'too early' in made.stderr and 'Traceback' not in made.stderr
