"""Remember which verified file answered a question the memory missed, and point to it next time."""

import hashlib
import json
import os
import sqlite3
import stat
import time
from pathlib import Path

from . import ledger
from .card_router import _terms

_SCHEMA = '''CREATE TABLE IF NOT EXISTS hunt (
    topic_terms_json TEXT NOT NULL,
    resolved_path TEXT NOT NULL,
    line_lo INTEGER NOT NULL,
    snippet_sha256 TEXT NOT NULL,
    hits INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (topic_terms_json, resolved_path, line_lo))'''
MAX_ROWS = 10000
MAX_READ = 4 << 20


def _late(deadline):
    return deadline is not None and time.monotonic() >= deadline


def _db_path(store_root, scope):
    return ledger.book(store_root, scope) / 'missed_hunts.sqlite'


def _regular_file(path):
    if '..' in Path(path).parts:
        return False
    absolute = os.path.abspath(os.path.expanduser(path))
    if os.path.realpath(absolute) != absolute:
        return False
    try:
        return stat.S_ISREG(os.lstat(absolute).st_mode)
    except OSError:
        return False


def record_missed_hunt(store_root, scope, query_text, verified_path, *, line_lo=1, snippet=''):
    if not _regular_file(verified_path):
        raise ValueError('verified_path must be an existing regular file with no linked folders')
    resolved = os.path.abspath(os.path.expanduser(verified_path))
    terms = sorted(_terms(query_text))
    if not terms:
        raise ValueError('question has no topic words to learn from')
    if int(line_lo) < 1:
        raise ValueError('line_lo must be >= 1')
    path = _db_path(store_root, scope)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
    os.chmod(path, 0o600)
    row = (json.dumps(terms), resolved, int(line_lo), hashlib.sha256(snippet.encode('utf-8')).hexdigest(), time.time())
    with sqlite3.connect(path) as db:
        db.execute(_SCHEMA)
        db.execute('''INSERT INTO hunt VALUES (?,?,?,?,1,?)
                      ON CONFLICT (topic_terms_json, resolved_path, line_lo)
                      DO UPDATE SET hits=hits+1, snippet_sha256=excluded.snippet_sha256, updated_at=excluded.updated_at''', row)
        db.execute('DELETE FROM hunt WHERE rowid NOT IN (SELECT rowid FROM hunt ORDER BY rowid DESC LIMIT ?)',
                   (MAX_ROWS,))
    db.close()
    return dict(topic_terms=terms, path=resolved, line_lo=int(line_lo))


def lookup_missed_hunts(store_root, scope, prompt, *, limit=2):
    matches = lookup_hints(_db_path(store_root, scope), prompt, limit=limit)
    for match in matches:
        del match['snippet_sha256']
    return matches


def lookup_hints(db_path, prompt, *, limit=None, deadline=None):
    path = Path(db_path)
    query = set(_terms(prompt))
    if not query or not path.is_file():
        return []
    wait_ms = 5 if deadline is None else min(5, int((deadline - time.monotonic()) * 1000))
    if wait_ms <= 0:
        return []
    rows = []
    try:
        db = sqlite3.connect(path.absolute().as_uri() + '?mode=ro', uri=True, timeout=wait_ms / 1000)
        try:
            db.execute(f'PRAGMA busy_timeout = {wait_ms}')
            for row in db.execute('SELECT topic_terms_json, resolved_path, line_lo, hits, snippet_sha256 FROM hunt '
                                  'ORDER BY rowid DESC LIMIT ?', (MAX_ROWS,)):
                if _late(deadline):
                    return []
                rows.append(row)
        finally:
            db.close()
    except sqlite3.Error:
        return []
    found = {}
    for terms_json, resolved, line_lo, hits, snippet_sha256 in rows:
        if _late(deadline):
            return []
        try:
            terms = set(json.loads(terms_json))
        except (TypeError, ValueError):
            continue
        overlap = len(query & terms)
        if not overlap or overlap * 2 < len(terms):
            continue
        score = round(overlap / len(terms), 3)
        best = found.get((resolved, line_lo))
        if best is None or (score, hits) > (best['score'], best['hits']):
            found[(resolved, line_lo)] = dict(path=resolved, line_lo=line_lo, hits=hits, score=score,
                                              snippet_sha256=snippet_sha256)
    ranked = sorted(found.values(), key=lambda m: (-m['score'], -m['hits'], m['path'], m['line_lo']))
    matches = []
    for match in ranked:
        if _late(deadline):
            return []
        if _regular_file(match['path']):
            matches.append(match)
    return matches if limit is None else matches[:limit]


def _read_line(path, line_lo, deadline=None):
    """Read one line through file descriptors opened with O_NOFOLLOW at every step, so no symlink is followed."""
    parts = Path(path).parts
    if not os.path.isabs(path) or os.path.normpath(path) != str(path) or '..' in parts or len(parts) < 2:
        return None
    folder = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in parts[1:-1]:
            inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = inner
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    finally:
        os.close(folder)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            return None
        budget = MAX_READ
        for _ in range(max(1, int(line_lo))):
            if _late(deadline):
                return None
            raw = source.readline(budget + 1)
            budget -= len(raw)
            if not raw or budget < 0:
                return None
    return raw.rstrip(b'\r\n').decode('utf-8')


def verified_hints(db_path, prompt, *, limit=2, deadline=None):
    """Pointers from past missed hunts whose line still reads exactly as it did when learned."""
    hints = []
    for match in lookup_hints(db_path, prompt, deadline=deadline):
        if len(hints) >= limit or _late(deadline):
            break
        try:
            text = _read_line(match['path'], match['line_lo'], deadline)
        except (OSError, UnicodeError):
            continue
        if _late(deadline):
            break
        if text is None or hashlib.sha256(text.encode('utf-8')).hexdigest() != match['snippet_sha256']:
            continue
        quote = text.strip() if len(text.strip()) <= 160 else text.strip()[:160].rstrip() + ' [...]'
        hints.append(f'missed before, look here: "{quote}" ({match["path"]}:{match["line_lo"]})')
    return hints


def learn_line(store_root, prompt, path, line_lo, scope='private'):
    absolute = os.path.abspath(os.path.expanduser(path))
    try:
        text = _read_line(absolute, int(line_lo)) if _regular_file(path) and int(line_lo) >= 1 else None
    except (OSError, UnicodeError):
        text = None
    if text is None:
        raise ValueError(f'{path} has no line {line_lo}')
    return record_missed_hunt(store_root, scope, prompt, path, line_lo=line_lo, snippet=text)
