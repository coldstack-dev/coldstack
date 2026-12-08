"""Already-seen links: a full-history index of every URL in the event log, keyed by canonical URL.

The index maps each canonical URL to its earliest sighting and lives in views/seen_links.json beside the other live
views. The router loads it once into a dict, so a prompt URL costs one canonicalization and one dict lookup.
"""

import ipaddress
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .redact import scrub

FILE = 'seen_links.json'
LIMIT = 3
X_HOSTS = {'twitter.com', 'www.twitter.com', 'mobile.twitter.com', 'mobile.x.com', 'www.x.com'}
TRACKING = {'s', 't', 'a', 'fbclid', 'gclid', 'ref_src', 'ref_url', 'si', 'feature', 'igsh', 'mc_cid', 'mc_eid'}
SENSITIVE = {'api_key', 'apikey', 'key', 'token', 'access_token', 'secret', 'auth', 'password', 'sig', 'signature'}
ACTORS = {0: 'owner', 2: 'agent'}
INTERNAL_SUFFIXES = ('.localhost', '.local', '.internal', '.lan', '.home', '.corp', '.intranet', '.localdomain',
                     '.home.arpa', '.ts.net')
URL = re.compile(r'https?://[^\s<>"`\']+', re.I)
TRAILING = ')]}.,;:!?'
OPENERS = {')': '(', ']': '[', '}': '{'}
LATEST = datetime.max.replace(tzinfo=timezone.utc)


def _internal(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host == 'localhost' or '.' not in host or host.endswith(INTERNAL_SUFFIXES)
    return not address.is_global


def canonicalize_url(raw_url):
    """The canonical form of one http(s) URL, or None when it is invalid, carries credentials, or names an
    internal host."""
    try:
        parts = urlsplit(str(raw_url).strip())
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), (parts.hostname or '').rstrip('.')
    if scheme not in ('http', 'https') or not host or '@' in parts.netloc or _internal(host):
        return None
    host = 'x.com' if host in X_HOSTS else host
    netloc = host if port in (None, 80 if scheme == 'http' else 443) else f'{host}:{port}'
    if ':' in host:
        netloc = f'[{host}]' + netloc[len(host):]
    path = parts.path.rstrip('/') or '/'
    query = sorted((k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                   if k.lower() not in TRACKING | SENSITIVE and not k.lower().startswith('utm_'))
    return urlunsplit((scheme, netloc, path, urlencode(query), ''))


def extract_urls(text):
    """http(s) URLs in prose, with trailing sentence punctuation and unbalanced closing brackets removed."""
    found = []
    for url in URL.findall(text or ''):
        while url and url[-1] in TRAILING:
            closer = url[-1]
            if closer in OPENERS and url.count(OPENERS[closer]) >= url.count(closer):
                break
            url = url[:-1]
        found.append(url)
    return found


def _utc(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def build_index(db):
    """{canonical URL: {scope: earliest sighting in that scope}} over every non-deleted event in the log, owner and
    agent alike. Earliest is by UTC time, so mixed offsets compare correctly."""
    from .live_cards import _stream

    rows = []
    query = ("SELECT event.rowid AS log_sequence, event.*, feed.scope AS feed_scope FROM event LEFT JOIN feed "
             "USING(fid) WHERE deleted=0 AND instr(text, '://') > 0")
    for row in db.execute(query):
        event = dict(row)
        canonical = sorted({c for c in map(canonicalize_url, extract_urls(event['text'])) if c and scrub(c) == c})
        if canonical:
            event['utc'] = _utc(event['event_time']) or _utc(event['observed_time'])
            rows.append((event['utc'] or LATEST, event['log_sequence'], event, canonical))
    index = {}
    for when, _, event, canonical in sorted(rows, key=lambda r: r[:2]):
        scope = event['feed_scope'] or 'private'
        entry = None
        for url in canonical:
            old = index.setdefault(url, {}).get(scope)
            if old:
                old['count'] += 1
                continue
            if entry is None:
                try:
                    ref = json.loads(event['ref_json'] or '{}')
                except ValueError:
                    ref = {}
                stream = _stream(dict(event, ref=ref if isinstance(ref, dict) else {}))[0]
                stamp = event['utc']
                entry = dict(first_seen=stamp.isoformat() if stamp else '',
                             first_seen_date=stamp.date().isoformat() if stamp else '',
                             actor=ACTORS.get(event['tier']) or (event['actor_kind'] or 'files').replace('filesystem', 'files'),
                             stream_id=stream,
                             thread_id=event['thread_id'] or '', eid=event['eid'], scope=scope)
            index[url][scope] = dict(entry, count=1)
    return index


def earliest(scopes, allowed_scopes=None):
    """The earliest sighting among the allowed scopes, or None."""
    found = [entry for scope, entry in scopes.items() if allowed_scopes is None or scope in allowed_scopes]
    return min(found, key=lambda entry: (entry.get('first_seen') or '~', entry.get('eid', ''))) if found else None


def write_index(views_dir, index):
    from .live_cards import _atomic

    _atomic(Path(views_dir) / FILE, json.dumps(index, sort_keys=True, separators=(',', ':')) + '\n')


def load_index(views_dir):
    try:
        data = json.loads((Path(views_dir) / FILE).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def lookup(index, prompt, limit=LIMIT, allowed_scopes=None):
    """[(canonical URL, entry)] for the prompt's URLs already in the index, first mention first, at most limit."""
    if not index or '://' not in prompt:
        return []
    found = {}
    for url in extract_urls(prompt):
        canonical = canonicalize_url(url)
        scopes = index.get(canonical) if canonical and canonical not in found else None
        entry = earliest(scopes, allowed_scopes) if scopes else None
        if entry:
            found[canonical] = entry
            if len(found) >= limit:
                break
    return list(found.items())


def header(url, entry):
    where = entry.get('stream_id') or entry.get('thread_id') or 'general'
    date, actor = entry.get('first_seen_date') or 'unknown', entry.get('actor')
    if actor in ACTORS.values():
        return f"[ALREADY SEEN: {url} | first shared {date} by {actor} in {where}]"
    return f"[ALREADY SEEN: {url} | first seen {date} in {actor}: {where}]"


def _index_for(store, scope):
    folder = Path(store).expanduser() / '_ledger' / scope
    index = load_index(folder / 'views')
    if index is not None:
        return index
    database = folder / 'events.sqlite'
    if not database.is_file():
        raise ValueError(f'no seen-links view or event log in {folder}')
    db = sqlite3.connect(f'{database.resolve().as_uri()}?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    try:
        return build_index(db)
    finally:
        db.close()


def check(args):
    raws = list(args.url) + (extract_urls(sys.stdin.read()) if args.stdin else [])
    if not raws:
        raise ValueError('give at least one URL, or --stdin')
    index = _index_for(args.store, args.scope)
    rows = []
    for raw in raws:
        canonical = canonicalize_url(raw)
        entry = earliest(index.get(canonical) or {}) if canonical else None
        rows.append(dict(entry or {}, url=canonical, seen=bool(entry)))
    if args.json:
        print(scrub(json.dumps(rows, sort_keys=True)))
    else:
        for row in rows:
            row['url'] = row['url'] and scrub(row['url'])
            if not row['url']:
                print('invalid: rejected (not a public http(s) URL)')
            elif row['seen']:
                print(header(row['url'], row).replace('[ALREADY SEEN: ', 'seen ', 1).rstrip(']'))
            else:
                print(f"new {row['url']}")
    return 1 if args.exit_if_seen and any(row['seen'] for row in rows) else 0


def register(commands):
    sub = commands.add_parser('seen-links', help='check whether URLs were already shared, with the first sighting')
    sub.set_defaults(run=check)
    sub.add_argument('--store', required=True)
    sub.add_argument('--scope', default='private')
    sub.add_argument('--stdin', action='store_true', help='also read URLs from standard input')
    sub.add_argument('--json', action='store_true')
    sub.add_argument('--exit-if-seen', action='store_true', help='exit 1 when any URL was already seen')
    sub.add_argument('url', nargs='*')
