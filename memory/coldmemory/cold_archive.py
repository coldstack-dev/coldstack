"""Cold archive: every stream from the event log, indexed on disk for on-demand wake.

The hot views stay small. This archive keeps all streams, without the hot cap,
in one SQLite file that is published atomically and opened read-only to wake a card.
"""

import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import unicodedata
from pathlib import Path

from . import live_cards
from .push import tokens

STOPWORDS = frozenset((
    'a', 'about', 'an', 'and', 'any', 'are', 'as', 'at', 'be', 'but', 'by', 'can', 'did', 'do', 'does',
    'for', 'from', 'had', 'has', 'have', 'how', 'i', 'if', 'in', 'is', 'it', 'its', 'me', 'my', 'of',
    'on', 'or', 'our', 'so', 'that', 'the', 'their', 'then', 'there', 'this', 'to', 'up', 'us', 'was',
    'we', 'were', 'what', 'when', 'where', 'which', 'who', 'why', 'will', 'with', 'you', 'your',
))
CANDIDATES = 16
NAME_WORDS = 8
MAX_EXACT = 16000
_READERS = {}
_READERS_LOCK = threading.Lock()


def _fold(text):
    return ''.join(c for c in unicodedata.normalize('NFKD', str(text).casefold()) if not unicodedata.combining(c))


def _tokens(text):
    return re.findall(r'[^\W_]+', _fold(text))


def query_terms(prompt):
    """Words plus adjacent compounds, so 'light house' also finds 'lighthouse'."""
    words = [word for word in _tokens(prompt) if word not in STOPWORDS and len(word) > 1]
    terms = list(words)
    for left, right in zip(words, words[1:]):
        terms += [left + right, left + '-' + right]
    return list(dict.fromkeys(terms))


def _search_text(card):
    items = card['slot_a'] + card['slot_b'] + card['slot_c']
    name_words = _tokens(card['name'])
    return ' '.join([card['name'], ''.join(name_words)] + card.get('search_terms', [])
                    + [item.get('quote', '') for item in items])


def _fts5(db):
    try:
        db.execute("CREATE VIRTUAL TABLE archive_fts USING fts5(sid UNINDEXED, name, search_text, tokenize='unicode61')")
        return True
    except sqlite3.OperationalError:
        return False


def _write_archive(path, cards):
    db = sqlite3.connect(path)
    try:
        db.execute('PRAGMA journal_mode=MEMORY')
        db.execute('CREATE TABLE archive_card(sid TEXT PRIMARY KEY, name TEXT, corpus TEXT, state TEXT, '
                   'updated_at TEXT, card_json TEXT, scope TEXT)')
        fts = _fts5(db)
        if not fts:
            db.execute('CREATE TABLE archive_terms(term TEXT, sid TEXT, PRIMARY KEY(term, sid)) WITHOUT ROWID')
        with db:
            for card in cards:
                db.execute('INSERT INTO archive_card VALUES (?,?,?,?,?,?,?)',
                           (card['sid'], card['name'], card['corpus'], card['state'], card['updated_at'],
                            live_cards._json(card), card.get('scope')))
                text = _search_text(card)
                if fts:
                    db.execute('INSERT INTO archive_fts VALUES (?,?,?)', (card['sid'], card['name'], text))
                else:
                    db.executemany('INSERT OR IGNORE INTO archive_terms VALUES (?,?)',
                                   ((term, card['sid']) for term in set(_tokens(text))))
    finally:
        db.close()


def build_cold_archive(store, archive_path, *, now=None, archive_after_days=21, precomputed_views=None):
    """Index every stream, with no hot cap, and publish the file atomically with 0600 permissions."""
    start = time.perf_counter()
    views = precomputed_views or live_cards.resolve_streams(store, now, archive_after_days)
    cards = list(views['streams'].values())
    path = Path(archive_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    os.close(fd)
    try:
        os.chmod(temporary, 0o600)
        _write_archive(temporary, cards)
        with open(temporary, 'rb') as written:
            os.fsync(written.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return dict(cards=len(cards), archived_cards=sum(card['state'] == 'archived' for card in cards),
                elapsed_ms=round((time.perf_counter() - start) * 1000, 3), bytes=path.stat().st_size)


def _scoped(allowed_scopes, table):
    if allowed_scopes is None:
        return '', ()
    return (" AND (SELECT scope FROM archive_card AS card WHERE card.sid = " + table + ".sid) IN "
            "(SELECT value FROM json_each(?))", (json.dumps(sorted(allowed_scopes)),))


def _match(db, terms, exclude, allowed_scopes=None):
    fts = db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_fts'").fetchone()
    where, scoped = _scoped(allowed_scopes, 'archive_fts' if fts else 'archive_terms')
    if fts:
        query = ' OR '.join('"' + term.replace('"', '""') + '"' for term in terms)
        rows = db.execute('SELECT sid, bm25(archive_fts) FROM archive_fts WHERE archive_fts MATCH ?' + where
                          + ' ORDER BY bm25(archive_fts) LIMIT ?', (query, *scoped, CANDIDATES + len(exclude))).fetchall()
    else:
        words = sorted({word for term in terms for word in _tokens(term)} | {term for term in terms if '-' not in term})
        rows = db.execute('SELECT sid, -count(*) FROM archive_terms WHERE term IN (' + ','.join('?' * len(words))
                          + ')' + where + ' GROUP BY sid ORDER BY 2, sid LIMIT ?',
                          (*words, *scoped, CANDIDATES + len(exclude))).fetchall()
    return [(sid, score) for sid, score in rows if sid not in exclude][:CANDIDATES]


def _exact_names(prompt_words):
    names = set()
    for i in range(len(prompt_words)):
        for j in range(i + 1, min(len(prompt_words), i + NAME_WORDS) + 1):
            run = prompt_words[i:j]
            names.update((' '.join(run), '-'.join(run), ''.join(run)))
            if len(names) >= MAX_EXACT:
                return sorted(names)[:MAX_EXACT]
    return sorted(names)


def _exact(db, prompt_words, exclude, allowed_scopes=None):
    names = _exact_names(prompt_words)
    if not names:
        return []
    marks = ','.join('?' * len(names))
    where, scoped = _scoped(allowed_scopes, 'archive_card')
    rows = db.execute('SELECT sid FROM archive_card WHERE (lower(sid) IN (' + marks + ') OR lower(name) IN ('
                      + marks + '))' + where, [*names, *names, *scoped]).fetchall()
    return [sid for (sid,) in rows if sid not in exclude]


def _name_hit(name, prompt_words):
    joined = ''.join(_tokens(name))
    return bool(joined) and any(''.join(prompt_words[i:j]) == joined for i in range(len(prompt_words))
                                for j in range(i + 1, min(len(prompt_words), i + NAME_WORDS) + 1))


def _reader(path):
    """Reuse one read-only handle per archive until the published file changes (callers hold _READERS_LOCK)."""
    info = os.stat(path)
    identity = (info.st_ino, info.st_mtime_ns)
    key = str(path)
    cached = _READERS.get(key)
    if cached and cached[0] == identity:
        return cached[1]
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, check_same_thread=False)
    if cached:
        cached[1].close()
    _READERS[key] = (identity, db)
    return db


def warm_reader(archive_path, timeout_ms=None):
    if not _READERS_LOCK.acquire(timeout=-1 if timeout_ms is None else max(0.001, timeout_ms / 1000)):
        return False
    try:
        _reader(Path(archive_path))
        return True
    except (OSError, sqlite3.Error):
        return False
    finally:
        _READERS_LOCK.release()


def wake_archived_cards(archive_path, prompt, *, exclude_sids=(), limit=2, deadline_ms=5.0, stat_cache=None,
                        allowed_scopes=None):
    """Return up to limit full stream cards from the archive, with spans re-verified on disk.

    Exact stream-name matches are always considered. Nothing is returned after the deadline.
    """
    end = time.monotonic() + max(0.0, deadline_ms) / 1000
    terms = query_terms(prompt)
    path = Path(archive_path)
    if not terms or limit <= 0 or not path.is_file() or time.monotonic() >= end:
        return []
    exclude = set(exclude_sids)
    prompt_words = _tokens(prompt)
    if not _READERS_LOCK.acquire(timeout=max(0.001, end - time.monotonic())):
        return []
    try:
        db = _reader(path)
        db.execute('PRAGMA busy_timeout=' + str(max(1, int((end - time.monotonic()) * 1000))))
        scores = dict(_match(db, terms, exclude, allowed_scopes))
        for sid in _exact(db, prompt_words, exclude, allowed_scopes):
            scores.setdefault(sid, 0.0)
        if not scores or time.monotonic() >= end:
            return []
        rows = db.execute('SELECT sid, card_json FROM archive_card WHERE sid IN ('
                          + ','.join('?' * len(scores)) + ')', list(scores)).fetchall()
    except (OSError, sqlite3.Error):
        return []
    finally:
        _READERS_LOCK.release()
    ranked = []
    for sid, payload in rows:
        if time.monotonic() >= end:
            return []
        try:
            card = json.loads(payload)
            if allowed_scopes is not None and card.get('scope') not in allowed_scopes:
                continue
            key = (not _name_hit(card['name'], prompt_words), scores[sid] - (1.0 if card['slot_a'] else 0.0), sid)
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
        ranked.append((key, card))
    ranked.sort(key=lambda pair: pair[0])
    woken = []
    for _, card in ranked:
        remaining = (end - time.monotonic()) * 1000
        if remaining <= 0 or len(woken) >= limit:
            break
        try:
            verified = live_cards.verify_card_spans(card, deadline_ms=remaining, stat_cache=stat_cache)
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
        if time.monotonic() >= end:
            break
        woken.append(verified)
    return woken


def _line(item, prefix=''):
    if item.get('spans'):
        evidence = live_cards.render_evidence(item)
        return evidence + ' ' + item['timestamp'] if evidence else ''
    return prefix + item['timestamp'] + ' ' + live_cards.render_evidence(item).replace('\n', ' ')


def render_woken_card(card, *, max_tokens=220):
    """Render a woken card within max_tokens, or '' if even the header does not fit.

    Disk-backed items render as verbatim "quote" (path:line) plus timestamp, and only when the
    span still verifies. Spanless items render as timestamp, quote and [eid:...].
    Lines that do not fit are dropped whole, never cut.
    """
    header = card['sid'] + ' (' + card.get('state', 'archived') + ') updated_at=' + card['updated_at']
    if tokens(header + '\n') > max_tokens:
        return ''
    lines = [header]
    sections = (('A:', card['slot_a'], ''), ('B:', card['slot_b'][:3], ''),
                ('C:', list(reversed(card['slot_c'][-3:])), 'agent says '))
    for label, items, prefix in sections:
        if tokens('\n'.join(lines + [label]) + '\n') > max_tokens:
            break
        lines.append(label)
        for item in items:
            line = _line(item, prefix)
            if line and tokens('\n'.join(lines + [line]) + '\n') <= max_tokens:
                lines.append(line)
    return '\n'.join(lines) + '\n'
