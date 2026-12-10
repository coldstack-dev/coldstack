"""Owner weekly scorecard: a pseudonymous activity ledger and an hours-saved report.

The ledger never holds prompts, note text, file contents, URLs or emails. Each row has a time, a
pseudonymous actor id, caller-chosen team and client labels, a kind of work and a count. Actor ids
are deterministic SHA-256 prefixes of a name; without a per-store `salt` anyone who can guess a name
can recompute its id.
"""

import contextlib
import errno
import fcntl
import hashlib
import hmac
import html
import json
import os
import queue
import re
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG_NAME = 'activity.jsonl'
CONFIG_NAME = 'scorecard_config.json'
DISABLE_ENV = 'COLDMEMORY_NO_ACTIVITY_LOG'
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 1024
MAX_CONFIG_BYTES = 64 * 1024
QUEUE_SIZE = 4096
FIELDS = frozenset(('ts', 'actor_id', 'actor_kind', 'department', 'vault', 'task_type', 'count'))
ACTOR_KINDS = ('human', 'agent')
STANDARD_TASK_TYPES = ('recall', 'query', 'draft', 'search', 'decision', 'guard', 'handoff')
DEFAULT_MINUTES = {
    'recall': (2.0, 5.0),
    'query': (2.0, 5.0),
    'search': (3.0, 8.0),
    'draft': (6.0, 15.0),
    'decision': (3.0, 7.0),
    'handoff': (10.0, 25.0),
    'guard': (1.0, 3.0),
}
FALLBACK_MINUTES = (1.0, 3.0)
TASK_NAMES = {
    'recall': 'Looking up past notes',
    'query': 'Answering questions',
    'search': 'Searching',
    'draft': 'Writing drafts',
    'decision': 'Checking past decisions',
    'guard': 'Safety checks',
    'handoff': 'Handing off work',
}

ACTOR_PREFIX = {'human': 'u_', 'agent': 'a_'}
OPAQUE_ACTOR = {'human': re.compile(r'u_[0-9a-f]{12}'), 'agent': re.compile(r'a_[0-9a-f]{12}')}
SLUG_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
TASK_RE = re.compile(r'[a-z][a-z0-9_-]{0,31}')
TS_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')


def anonymize_actor(raw, kind='human', salt=None):
    """Return the pseudonymous id stored on disk: `u_<12hex>` for a human, `a_<12hex>` for an agent.

    A name or email becomes the first 12 hex digits of its SHA-256 (HMAC-SHA-256 when `salt` is given);
    an id that is already in that form for the kind is kept as is.
    """
    if kind not in ACTOR_KINDS:
        raise ValueError('actor_kind must be "human" or "agent"')
    text = str(raw).strip()
    if OPAQUE_ACTOR[kind].fullmatch(text):
        return text
    if not text:
        raise ValueError('actor must not be empty')
    data = text.lower().encode('utf-8')
    digest = hmac.new(str(salt).encode('utf-8'), data, hashlib.sha256) if salt else hashlib.sha256(data)
    return ACTOR_PREFIX[kind] + digest.hexdigest()[:12]


def is_disabled(env=None):
    return (os.environ if env is None else env).get(DISABLE_ENV, '').strip().lower() in ('1', 'true', 'yes', 'on')


def default_log_path(store):
    return Path(store).expanduser() / '_ledger' / LOG_NAME


def _parse_time(value):
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and len(value) <= 40:
        try:
            moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            raise ValueError('time must be an ISO-8601 timestamp') from None
    else:
        raise ValueError('time must be an ISO-8601 timestamp')
    try:
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).replace(microsecond=0)
    except (OverflowError, OSError, ValueError):
        raise ValueError('time is out of range') from None


def _format_time(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def _check(name, value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f'{name} must be a short id made of letters, digits, dot, dash or underscore')
    return value


def validate_record(record):
    """Return a clean ledger row, or raise ValueError for anything that is not a bounded safe field."""
    if not isinstance(record, dict):
        raise ValueError('activity record must be an object')
    unknown = set(record) - FIELDS
    if unknown:
        raise ValueError('unknown activity fields: ' + ', '.join(sorted(map(str, unknown))[:5]))
    kind = record.get('actor_kind')
    if kind not in ACTOR_KINDS:
        raise ValueError('actor_kind must be "human" or "agent"')
    actor = record.get('actor_id')
    if not isinstance(actor, str) or not OPAQUE_ACTOR[kind].fullmatch(actor):
        raise ValueError(f'actor_id must be an opaque id like {ACTOR_PREFIX[kind]}1a2b3c4d5e6f; pass names through anonymize_actor()')
    count = record.get('count', 1)
    if type(count) is not int or not 1 <= count <= 10000:
        raise ValueError('count must be a whole number from 1 to 10000')
    ts = record.get('ts')
    return {
        'ts': _format_time(datetime.now(timezone.utc) if ts is None else _parse_time(ts)),
        'actor_id': actor,
        'actor_kind': kind,
        'department': _check('department', record.get('department'), SLUG_RE),
        'vault': _check('vault', record.get('vault', 'default'), SLUG_RE),
        'task_type': _check('task_type', record.get('task_type'), TASK_RE),
        'count': count,
    }


def _encode(row):
    return (json.dumps(row, separators=(',', ':'), sort_keys=True) + '\n').encode('ascii')


def _open_regular(path, flags, mode=0o600):
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENXIO):
            raise ValueError(f'refusing to use {Path(path).name}: not a regular file') from None
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError(f'refusing to use {Path(path).name}: not a regular file')
    return fd, st


def _archive_path(log_path):
    return log_path.with_name(log_path.name + '.1')


def _lock_path(log_path):
    return log_path.with_name('.' + log_path.name + '.lock')


@contextlib.contextmanager
def _writer_lock(log_path):
    """Hold `.<log>.lock` around append and rotation. It stores the newest time of any row rotation dropped."""
    fd, st = _open_regular(_lock_path(log_path), os.O_RDWR | os.O_CREAT)
    try:
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def _reader_lock(log_path):
    """Share the lock read-only when it exists; never create, chmod or write anything."""
    try:
        fd, _ = _open_regular(_lock_path(log_path), os.O_RDONLY)
    except (FileNotFoundError, PermissionError):
        yield None
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield fd
    finally:
        os.close(fd)


UNKNOWN_DROP = '9999-12-31T23:59:59Z'
_TS_FIELD = re.compile(rb'"ts":"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')


def _dropped_through(lock_fd):
    marker = os.pread(lock_fd, 64, 0).strip().decode('ascii', 'replace')
    return None if not marker else marker if TS_RE.fullmatch(marker) else UNKNOWN_DROP


def _note_dropped(lock_fd, archive):
    try:
        raw, cut = _read_tail(archive, 4 * MAX_LOG_BYTES)
        times = _TS_FIELD.findall(raw)
        newest = UNKNOWN_DROP if cut or not times else max(times).decode('ascii')
    except (OSError, ValueError):
        newest = UNKNOWN_DROP
    newest = max(newest, _dropped_through(lock_fd) or newest)
    os.ftruncate(lock_fd, 0)
    os.pwrite(lock_fd, newest.encode('ascii') + b'\n', 0)


def _append(log_path, payload):
    log_path = Path(log_path)
    os.makedirs(log_path.parent, mode=0o700, exist_ok=True)
    with _writer_lock(log_path) as lock_fd:
        fd, st = _open_regular(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        try:
            if stat.S_IMODE(st.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            os.write(fd, payload)
            size = os.fstat(fd).st_size
        finally:
            os.close(fd)
        if size > MAX_LOG_BYTES:
            if os.path.lexists(_archive_path(log_path)):
                _note_dropped(lock_fd, _archive_path(log_path))
            os.replace(log_path, _archive_path(log_path))


def record_activity(log_path, *, env=None, **fields):
    """Append one validated row now. Returns the row, or None when the log is turned off."""
    row = validate_record(fields)
    if is_disabled(env):
        return None
    _append(log_path, _encode(row))
    return row


class AsyncActivityLogger:
    """Hot-path writer: `enqueue` never blocks; a daemon thread appends batches to the ledger."""

    def __init__(self, log_path, *, env=None, maxsize=QUEUE_SIZE):
        self.log_path = Path(log_path)
        self.disabled = is_disabled(env)
        self.dropped = 0
        self.rejected = 0
        self.errors = 0
        self._queue = queue.Queue(maxsize=maxsize)
        self._stop = object()
        self._lock = threading.Lock()
        self._closed = False
        self._close_lock = threading.Lock()
        self._stop_sent = False
        self._thread = threading.Thread(target=self._drain, name='coldmemory-activity', daemon=True)
        self._thread.start()

    def enqueue(self, **fields):
        """Queue a row without validating it here; the writer thread validates and counts rejects."""
        if self.disabled:
            return False
        if 'ts' not in fields:
            fields['ts'] = datetime.now(timezone.utc)
        with self._lock:
            if self._closed:
                return False
            try:
                self._queue.put_nowait(fields)
            except queue.Full:
                self.dropped += 1
                return False
        return True

    def _drain(self):
        while True:
            batch = [self._queue.get()]
            while len(batch) < 256:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            stopping = any(item is self._stop for item in batch)
            try:
                self._write(item for item in batch if item is not self._stop)
            finally:
                for _ in batch:
                    self._queue.task_done()
            if stopping:
                return

    def _write(self, items):
        rows = []
        for item in items:
            try:
                rows.append(_encode(validate_record(item)))
            except Exception:
                self.rejected += 1
        try:
            if rows:
                _append(self.log_path, b''.join(rows))
        except Exception:
            self.errors += 1

    def flush(self, timeout=5.0):
        """Wait up to `timeout` for queued rows to be written; True once nothing is waiting."""
        if not self._thread.is_alive():
            return not self._queue.unfinished_tasks
        deadline = threading.TIMEOUT_MAX if timeout is None else timeout
        done = self._queue.all_tasks_done
        with done:
            return done.wait_for(lambda: not self._queue.unfinished_tasks, deadline)

    def close(self, timeout=5.0):
        """Refuse new rows, write queued ones and stop the writer. True only once the writer has exited."""
        with self._lock:
            self._closed = True
        with self._close_lock:
            if self._thread.is_alive() and not self._stop_sent:
                self.flush(timeout)
                try:
                    self._queue.put(self._stop, timeout=timeout)
                except queue.Full:
                    return False
                self._stop_sent = True
            self._thread.join(timeout)
            return not self._thread.is_alive()


def _read_tail(path, limit):
    try:
        fd, st = _open_regular(path, os.O_RDONLY)
    except FileNotFoundError:
        return b'', False
    try:
        offset = max(0, st.st_size - limit)
        os.lseek(fd, offset, os.SEEK_SET)
        chunks, remaining = [], st.st_size - offset
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b''.join(chunks), offset > 0
    finally:
        os.close(fd)


def read_activity(log_path):
    """Return (rows, skipped_lines, dropped_through) from the rotated and current ledger files.

    `dropped_through` is None when rotation never dropped rows, else the newest time among dropped rows
    (UNKNOWN_DROP when that cannot be known). Reading never creates or changes a file.
    """
    log_path = Path(log_path)
    if not log_path.parent.is_dir():
        return [], 0, None
    with _reader_lock(log_path) as lock_fd:
        dropped = _dropped_through(lock_fd) if lock_fd is not None else None
        files = [_read_tail(path, 2 * MAX_LOG_BYTES) for path in (_archive_path(log_path), log_path)]
    rows, skipped = [], 0
    for raw, cut in files:
        if cut:
            dropped = UNKNOWN_DROP
        lines = raw.split(b'\n')
        if cut:
            lines = lines[1:]
        for line in lines:
            if not line.strip():
                continue
            try:
                if len(line) > MAX_LINE_BYTES:
                    raise ValueError
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get('ts'), str) or not TS_RE.fullmatch(row['ts']):
                    raise ValueError
                rows.append(validate_record(row))
            except ValueError:
                skipped += 1
    return rows, skipped, dropped


def _minutes(entry, where):
    if not isinstance(entry, dict) or set(entry) != {'conservative', 'best_case'}:
        raise ValueError(f'{where} needs exactly "conservative" and "best_case" minutes')
    low, high = entry['conservative'], entry['best_case']
    for value in (low, high):
        if type(value) not in (int, float) or not 0 <= value <= 24 * 60:
            raise ValueError(f'{where} minutes must be numbers from 0 to 1440')
    if low > high:
        raise ValueError(f'{where}: conservative minutes must not exceed best_case')
    return float(low), float(high)


def load_config(config=None, *, log_path=None):
    """Return {"title", "minutes", "fallback"} from a dict, a JSON file, or the store default file."""
    if config is None and log_path is not None:
        candidate = Path(log_path).with_name(CONFIG_NAME)
        if os.path.lexists(candidate):
            config = candidate
    if isinstance(config, (str, Path)):
        raw, cut = _read_tail(config, MAX_CONFIG_BYTES + 1)
        if cut or len(raw) > MAX_CONFIG_BYTES:
            raise ValueError('scorecard config is too large')
        try:
            config = json.loads(raw)
        except ValueError:
            raise ValueError('scorecard config is not valid JSON') from None
    config = {} if config is None else config
    if not isinstance(config, dict) or set(config) - {'title', 'minutes', 'fallback'}:
        raise ValueError('scorecard config may only contain "title", "minutes" and "fallback"')
    title = config.get('title', 'Your team')
    if not isinstance(title, str) or not title.strip() or len(title) > 120:
        raise ValueError('scorecard title must be text up to 120 characters')
    minutes = dict(DEFAULT_MINUTES)
    overrides = config.get('minutes', {})
    if not isinstance(overrides, dict):
        raise ValueError('scorecard "minutes" must be an object')
    for task, entry in overrides.items():
        _check('task_type', task, TASK_RE)
        minutes[task] = _minutes(entry, task)
    fallback = _minutes(config['fallback'], 'fallback') if 'fallback' in config else FALLBACK_MINUTES
    return {'title': _CONTROL_RE.sub(' ', title).strip(), 'minutes': minutes, 'fallback': fallback}


def _hours(total_minutes):
    return {'conservative': round(total_minutes[0] / 60, 2), 'best_case': round(total_minutes[1] / 60, 2)}


class _Tally:
    def __init__(self):
        self.runs = 0
        self.minutes = [0.0, 0.0]
        self.actors = set()
        self.related = set()

    def add(self, row, rate, related=None):
        self.runs += row['count']
        self.minutes[0] += row['count'] * rate[0]
        self.minutes[1] += row['count'] * rate[1]
        self.actors.add((row['actor_kind'], row['actor_id']))
        if related:
            self.related.add(related)

    def people(self):
        humans = sum(1 for kind, _ in self.actors if kind == 'human')
        return {'total': len(self.actors), 'humans': humans, 'agents': len(self.actors) - humans}


def _groups(tallies, key, related_key):
    out = []
    for name, tally in tallies.items():
        people = tally.people()
        item = {key: name, 'runs': tally.runs, 'humans': people['humans'], 'agents': people['agents'],
                'hours_saved': _hours(tally.minutes)}
        if related_key:
            item[related_key] = sorted(tally.related)
        out.append(item)
    return sorted(out, key=lambda item: (-item['runs'], item[key]))


def _summarize(rows, config):
    total, departments, vaults, tasks = _Tally(), {}, {}, {}
    for row in rows:
        rate = config['minutes'].get(row['task_type'], config['fallback'])
        total.add(row, rate)
        departments.setdefault(row['department'], _Tally()).add(row, rate, row['vault'])
        vaults.setdefault(row['vault'], _Tally()).add(row, rate, row['department'])
        tasks.setdefault(row['task_type'], _Tally()).add(row, rate)
    by_task = []
    for name, tally in tasks.items():
        rate = config['minutes'].get(name, config['fallback'])
        by_task.append({'task_type': name, 'runs': tally.runs, 'hours_saved': _hours(tally.minutes),
                        'minutes_each': {'conservative': rate[0], 'best_case': rate[1]}})
    return {
        'total_runs': total.runs,
        'active_actors': total.people(),
        'hours_saved': _hours(total.minutes),
        'by_department': _groups(departments, 'department', 'vaults'),
        'by_vault': _groups(vaults, 'vault', 'departments'),
        'by_task_type': sorted(by_task, key=lambda item: (-item['runs'], item['task_type'])),
    }


def _no_hours():
    return {'conservative': 0.0, 'best_case': 0.0}


def _with_prior(current, prior, key):
    before = {item[key]: item for item in prior}
    merged = []
    for item in current:
        old = before.pop(item[key], None)
        merged.append({**item, 'prior_runs': old['runs'] if old else 0,
                       'prior_hours_saved': old['hours_saved'] if old else _no_hours()})
    for old in before.values():
        gone = {**old, 'runs': 0, 'hours_saved': _no_hours(), 'prior_runs': old['runs'],
                'prior_hours_saved': old['hours_saved']}
        gone.update({field: 0 for field in ('humans', 'agents') if field in gone})
        gone.update({field: [] for field in ('vaults', 'departments') if field in gone})
        merged.append(gone)
    return sorted(merged, key=lambda item: (-item['runs'], -item['prior_runs'], item[key]))


def shared_notes(store, end, days):
    """Promoted team notes with no recall in the window, and ones past their review_by date; None when there are none."""
    from . import usage
    from .ingest import frontmatter

    root = Path(store).expanduser().absolute() / 'team-notes'
    paths = [p for p in sorted(root.glob('*/*.md')) if not p.is_symlink()] if root.is_dir() else []
    if not paths:
        return None
    stop = int(end.timestamp())
    used = {usage.ref_to_path(cite) for event in usage.read_events(since_ts=stop - days * 86400 + 1)
            if event['ts'] <= stop for cite in event['cites']}
    found = {'notes': len(paths), 'unused': [], 'overdue': []}
    for path in paths:
        meta, _ = frontmatter(path.read_text(encoding='utf-8', errors='replace').splitlines())
        row = {key: str((meta.get(key) or [''])[0]) for key in ('owner', 'review_by')}
        row['note'] = f'{path.parent.name}/{path.name}'
        if str(path) not in used:
            found['unused'].append(row)
        if row['review_by'] and row['review_by'] < end.date().isoformat():
            found['overdue'].append(row)
    return found


def build_weekly_scorecard(log_path, *, week_end=None, days=7, config=None, store=None):
    """Summarize the window (week_end - days, week_end] and compare it with the window before it."""
    if type(days) is not int or not 1 <= days <= 366:
        raise ValueError('days must be a whole number from 1 to 366')
    cfg = load_config(config, log_path=log_path)
    end = _parse_time(week_end) if week_end is not None else datetime.now(timezone.utc).replace(microsecond=0)
    span = timedelta(days=days)
    try:
        start, prior_start = end - span, end - 2 * span
    except OverflowError:
        raise ValueError(f'week end is too early to look back {2 * days} days') from None
    rows, skipped, dropped = read_activity(log_path)
    dropped = _parse_time(dropped) if dropped else None
    current, prior = [], []
    for row in rows:
        moment = _parse_time(row['ts'])
        if start < moment <= end:
            current.append(row)
        elif prior_start < moment <= start:
            prior.append(row)
    card = _summarize(current, cfg)
    before = _summarize(prior, cfg)
    shared = shared_notes(store, end, days) if store else None
    return {**({'shared_notes': shared} if shared else {}),
        'title': cfg['title'],
        'window': {'start': _format_time(start), 'end': _format_time(end), 'days': days},
        'total_runs': card['total_runs'],
        'active_actors': card['active_actors'],
        'hours_saved': card['hours_saved'],
        'prior_week': {
            'window': {'start': _format_time(prior_start), 'end': _format_time(start), 'days': days},
            'total_runs': before['total_runs'],
            'active_actors': before['active_actors'],
            'hours_saved': before['hours_saved'],
            'change': {
                'total_runs': card['total_runs'] - before['total_runs'],
                'active_actors': card['active_actors']['total'] - before['active_actors']['total'],
                'hours_saved': {k: round(card['hours_saved'][k] - before['hours_saved'][k], 2)
                                for k in ('conservative', 'best_case')},
            },
        },
        'by_department': _with_prior(card['by_department'], before['by_department'], 'department'),
        'by_vault': _with_prior(card['by_vault'], before['by_vault'], 'vault'),
        'by_task_type': _with_prior(card['by_task_type'], before['by_task_type'], 'task_type'),
        'skipped_lines': skipped,
        'truncated_by_rotation': dropped is not None,
        'window_complete': dropped is None or dropped <= start,
        'prior_window_complete': dropped is None or dropped <= prior_start,
    }


def render_json(scorecard):
    return json.dumps(scorecard, indent=2, sort_keys=True) + '\n'


def _num(value):
    text = f'{value:.2f}'.rstrip('0').rstrip('.')
    return '0' if text in ('-0', '') else text


def _plural(count, word, many=None):
    return f'{count} {word if count == 1 else (many or word + "s")}'


def _range(hours):
    low, high = _num(hours['conservative']), _num(hours['best_case'])
    return f'{low} hours' if low == high else f'{low} to {high} hours'


def _task_name(task):
    return TASK_NAMES.get(task, task.replace('_', ' ').replace('-', ' ').capitalize())


def _dates(window):
    start = datetime.strptime(window['start'], '%Y-%m-%dT%H:%M:%SZ')
    end = datetime.strptime(window['end'], '%Y-%m-%dT%H:%M:%SZ')
    return f'{start:%b} {start.day}, {start.year} to {end:%b} {end.day}, {end.year}'


def _change_line(scorecard):
    change = scorecard['prior_week']['change']
    if not scorecard['prior_week']['total_runs']:
        return 'Last week had no recorded activity, so there is nothing to compare yet.'
    runs, hours = change['total_runs'], change['hours_saved']['conservative']
    tasks = 'the same number of tasks' if runs == 0 else _plural(abs(runs), ('more' if runs > 0 else 'fewer') + ' task')
    saved = 'the same time saved' if hours == 0 else f'{_num(abs(hours))} {"more" if hours > 0 else "fewer"} hours saved'
    return f'Compared with last week: {tasks}, and {saved} (cautious estimate).'


def _headline(scorecard):
    if not scorecard['total_runs']:
        return 'No activity was recorded this week.'
    return f'Your team saved about {_range(scorecard["hours_saved"])} this week.'


def _who(scorecard):
    people = scorecard['active_actors']
    return (f'{_plural(people["humans"], "team member")} and {_plural(people["agents"], "AI helper")} '
            f'finished {_plural(scorecard["total_runs"], "task")} with help.')


def _history_note(scorecard):
    if not scorecard['window_complete']:
        return 'Note: some older records were cleared to save space, so this week may be missing early activity.'
    if not scorecard['prior_window_complete']:
        return "Note: some older records were cleared to save space, so last week's numbers may be incomplete."
    return ''


_LAST_WEEK = ('Hours saved', 'Last week', 'Hours saved last week')


def _counts(r):
    return (_range(r['hours_saved']), r['prior_runs'], _range(r['prior_hours_saved']))


def _sections(scorecard):
    if not scorecard['total_runs'] and not scorecard['prior_week']['total_runs']:
        return []
    return [
        ('By team', ('Team', 'Tasks', 'People', 'AI helpers', *_LAST_WEEK),
         [(r['department'], r['runs'], r['humans'], r['agents'], *_counts(r)) for r in scorecard['by_department']]),
        ('By client or workspace', ('Client or workspace', 'Tasks', *_LAST_WEEK),
         [(r['vault'], r['runs'], *_counts(r)) for r in scorecard['by_vault']]),
        ('By kind of work', ('Kind of work', 'Times', *_LAST_WEEK),
         [(_task_name(r['task_type']), r['runs'], *_counts(r)) for r in scorecard['by_task_type']]),
    ]


def _shared_lines(scorecard):
    shared = scorecard.get('shared_notes')
    if not shared:
        return []
    unused = ', '.join(f"{r['note']} ({r['owner']})" for r in shared['unused']) or 'none'
    overdue = ', '.join(f"{r['note']} ({r['owner']}, due {r['review_by']})" for r in shared['overdue']) or 'none'
    return [f"Shared team notes nobody recalled this week: {len(shared['unused'])} of {shared['notes']}: {unused}.",
            f"Shared team notes past their review date: {len(shared['overdue'])}: {overdue}."]


def _md_cell(text):
    return str(text).replace('|', '/')


def render_markdown(scorecard):
    lines = [f'# Weekly time saved: {_md_cell(scorecard["title"])}', '', _dates(scorecard['window']), '',
             f'**{_headline(scorecard)}**', '']
    if scorecard['total_runs']:
        lines += [f'- {_who(scorecard)}']
    lines.append(f'- {_change_line(scorecard)}')
    if _history_note(scorecard):
        lines += ['', _history_note(scorecard)]
    for heading, headers, rows in _sections(scorecard):
        lines += ['', f'## {heading}', '', '| ' + ' | '.join(headers) + ' |', '|' + '---|' * len(headers)]
        lines += ['| ' + ' | '.join(_md_cell(cell) for cell in cells) + ' |' for cells in rows]
    if _shared_lines(scorecard):
        lines += ['', '## Shared team notes', ''] + [f'- {line}' for line in _shared_lines(scorecard)]
    lines += ['', 'How we estimate: each kind of work is credited a few minutes saved, from a cautious guess to a '
              'best case. You can change these numbers in scorecard_config.json.', '']
    return '\n'.join(lines)


_CSS = """body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:24px auto;max-width:880px;padding:0 16px;
color:#1d2330;background:#fff}h1{font-size:1.6rem;margin:0}p.sub{color:#5b6475;margin:4px 0 20px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:20px}.card{flex:1 1 180px;border:1px solid #d9dee8;
border-radius:8px;padding:12px 14px}.card b{display:block;font-size:1.4rem}.card span{color:#5b6475;font-size:.9rem}
table{border-collapse:collapse;width:100%;margin:8px 0 20px}th,td{border-bottom:1px solid #e3e7ef;padding:6px 8px;
text-align:left}th{background:#f4f6fa}td.n{text-align:right}h2{font-size:1.15rem;margin:18px 0 4px}
.note{color:#5b6475;font-size:.9rem}@media print{body{margin:0}.card{break-inside:avoid}}"""


def _e(value):
    return html.escape(str(value), quote=True)


def _table(headers, rows):
    head = ''.join(f'<th>{_e(h)}</th>' for h in headers)
    body = ''.join('<tr>' + ''.join(f'<td>{_e(cell)}</td>' for cell in row) + '</tr>' for row in rows)
    return f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def render_html(scorecard):
    people = scorecard['active_actors']
    cards = [(_range(scorecard['hours_saved']), 'hours saved (cautious to best case)'),
             (scorecard['total_runs'], 'tasks finished with help'),
             (people['humans'], 'team members'),
             (people['agents'], 'AI helpers')]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f'<title>{_e("Weekly time saved: " + scorecard["title"])}</title><style>{_CSS}</style></head><body>',
        f'<h1>{_e("Weekly time saved: " + scorecard["title"])}</h1>',
        f'<p class="sub">{_e(_dates(scorecard["window"]))}</p>',
        f'<p><strong>{_e(_headline(scorecard))}</strong></p>',
        '<div class="cards">' + ''.join(f'<div class="card"><b>{_e(v)}</b><span>{_e(k)}</span></div>' for v, k in cards)
        + '</div>',
        f'<p>{_e(_change_line(scorecard))}</p>',
    ]
    if _history_note(scorecard):
        parts.append(f'<p class="note">{_e(_history_note(scorecard))}</p>')
    for heading, headers, rows in _sections(scorecard):
        parts += [f'<h2>{_e(heading)}</h2>', _table(headers, rows)]
    if _shared_lines(scorecard):
        parts += ['<h2>Shared team notes</h2>'] + [f'<p>{_e(line)}</p>' for line in _shared_lines(scorecard)]
    parts += ['<p class="note">How we estimate: each kind of work is credited a few minutes saved, from a cautious guess '
              'to a best case. You can change these numbers in scorecard_config.json.</p></body></html>\n']
    return '\n'.join(parts)


RENDERERS = {'json': render_json, 'md': render_markdown, 'html': render_html}
