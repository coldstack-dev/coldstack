"""Authenticated single-writer HTTP hub that shares one ColdMemory store across devices.

Every /v1 endpoint needs a Bearer token. The token decides the device role: only the
separate owner token may write T0_OWNER events, and each one must pass the owner span
check and is written to a local file so its span verifies on disk like any owner note.
"""

import hmac
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tempfile
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, card_router, live_cards, rbac
from .cold_archive import build_cold_archive, render_woken_card, wake_archived_cards
from .event_log import EventStore, ProvenanceTier, _hash, _json, _timestamp, classify_turn, owner_spans
from .hook_cmd import CLEAN_SLATE_PREFIX
from .push import tokens
from .redact import scrub

MAX_BODY = 1 << 20
MIN_REMOTE_TOKEN = 24
MAX_EVENTS = 500
TURN_KINDS = ('turn', 'session_start', 'post_compact', 'first_turn')
OWNER_KINDS = ('decision', 'rule', 'standing_rule', 'message')
AGENT_KINDS = ('milestone', 'agent_turn')
REF_KEYS = ('stream_id', 'topic', 'thread_title')
DEVICE_ID = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


class HubError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _loopback(host):
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _text(value, name, limit):
    if not isinstance(value, str) or not value or len(value) > limit:
        raise HubError(400, name + ' must be a non-empty string')
    return value


def _check_owner_text(text):
    if (classify_turn(text, source='t3', metadata=dict(role='user', createdBy='user', creationSource='mobile'))
            != ProvenanceTier.T0_OWNER or owner_spans(text) != [(0, len(text))]):
        raise HubError(403, 'owner provenance check failed')


def _tier(value):
    if isinstance(value, str) and value in ProvenanceTier.__members__:
        return ProvenanceTier[value]
    if type(value) is int and value in tuple(ProvenanceTier):
        return ProvenanceTier(value)
    raise HubError(400, 'tier must be one of ' + ', '.join(ProvenanceTier.__members__))


def _owner_witness(event, owner_dir):
    text = event['text']
    eid = event['eid']
    data = text.encode('utf-8')
    path = owner_dir / (eid + '.md')
    if not path.is_file() or path.read_bytes() != data:
        fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=owner_dir)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    event['ref']['local_owner_file'] = True
    return dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(data),
                line_lo=1, line_hi=text.count('\n') + 1, sha256=_hash(data))


def parse_events(body, role, scope='private'):
    """Validate a device batch. Non-owner roles can never produce T0_OWNER events."""
    device_id = body.get('device_id')
    if not isinstance(device_id, str) or not DEVICE_ID.match(device_id):
        raise HubError(400, 'device_id must match [A-Za-z0-9._-]{1,64}')
    items = body.get('events')
    if not isinstance(items, list) or len(items) > MAX_EVENTS:
        raise HubError(400, 'events must be a list of at most %d items' % MAX_EVENTS)
    fid = 'hub:' + role + ':' + ('' if scope == 'private' else scope + ':') + device_id
    events, seen = [], {}
    for item in items:
        if not isinstance(item, dict):
            raise HubError(400, 'each event must be an object')
        native = _text(item.get('native_id'), 'native_id', 200)
        revision = item.get('revision', '1')
        if isinstance(revision, bool) or not isinstance(revision, (str, int)):
            raise HubError(400, 'revision must be a string or integer')
        revision = str(revision)[:64]
        text = _text(item.get('text'), 'text', 20000)
        tier = _tier(item.get('tier', 'T2_AGENT'))
        if tier == ProvenanceTier.T0_OWNER and role != 'owner':
            raise HubError(403, 'T0_OWNER requires the owner device token')
        if tier == ProvenanceTier.T1_REALITY:
            tier = ProvenanceTier.T2_AGENT
        kind = item.get('kind')
        if tier == ProvenanceTier.T0_OWNER:
            kind = kind if kind in OWNER_KINDS else 'decision'
        else:
            kind = kind if kind in AGENT_KINDS else 'milestone'
        raw_ref = item.get('ref') if isinstance(item.get('ref'), dict) else {}
        ref = {key: str(raw_ref[key])[:200] for key in REF_KEYS if key in raw_ref}
        ref.update(source='hub', device_id=device_id)
        thread = item.get('thread_id')
        event = dict(eid=_hash(_json([fid, native, revision])), fid=fid, native_id=native, revision=revision,
                     event_time=_timestamp(item.get('timestamp')), tier=int(tier),
                     actor_kind='owner' if tier == ProvenanceTier.T0_OWNER else 'agent', actor_id=device_id,
                     provider='hub', thread_id=str(thread)[:200] if thread else '', kind=kind,
                     native_locator='hub:' + device_id + '#' + native, label=text[:200], text=text, ref=ref)
        if tier == ProvenanceTier.T0_OWNER:
            _check_owner_text(text)
        key = (native, revision)
        if key in seen:
            if seen[key] != text:
                raise HubError(409, 'native_id %s revision %s appears twice with different text' % key)
            continue
        seen[key] = text
        events.append(event)
    return dict(fid=fid, scope=scope, adapter='hub', source_identity=device_id), events


class _Handler(BaseHTTPRequestHandler):
    server_version = 'ColdMemoryHub'

    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        data = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise HubError(400, 'invalid Content-Length')
        if length < 0:
            raise HubError(400, 'invalid Content-Length')
        if length > self.server.hub.max_body:
            self.close_connection = True
            if length <= 8 * self.server.hub.max_body:
                while length > 0:
                    chunk = self.rfile.read(min(65536, length))
                    if not chunk:
                        break
                    length -= len(chunk)
            raise HubError(413, 'request body too large')
        try:
            body = json.loads(self.rfile.read(length) or b'{}')
        except (ValueError, UnicodeError):
            raise HubError(400, 'body must be JSON')
        if not isinstance(body, dict):
            raise HubError(400, 'body must be a JSON object')
        return body

    def _dispatch(self, method):
        hub = self.server.hub
        try:
            try:
                url = urlsplit(self.path)
            except ValueError:
                raise HubError(400, 'malformed request target')
            if not url.path.startswith('/v1/'):
                raise HubError(404, 'not found')
            role = hub.authenticate(self.headers.get('Authorization', ''))
            if role is None:
                raise HubError(401, 'missing or wrong bearer token')
            route = (method, url.path)
            if route == ('GET', '/v1/health'):
                result = hub.health(role)
            elif route == ('GET', '/v1/sync'):
                query = parse_qs(url.query)
                try:
                    since = int(query.get('since', ['0'])[0])
                    limit = int(query.get('limit', ['200'])[0])
                except ValueError:
                    raise HubError(400, 'since and limit must be integers')
                result = hub.sync(since, limit, role)
            elif route == ('POST', '/v1/route'):
                result = hub.route(self._body(), role)
            elif route == ('POST', '/v1/events'):
                result = hub.add_events(self._body(), role)
            else:
                raise HubError(404, 'not found')
            self._send(200, result)
        except HubError as error:
            self._send(error.status, dict(ok=False, error=str(error)))
        except Exception as error:
            self._send(500, dict(ok=False, error=type(error).__name__))

    def do_GET(self):
        self._dispatch('GET')

    def do_POST(self):
        self._dispatch('POST')


class _HubHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


class _HubHTTPServer6(_HubHTTPServer):
    address_family = socket.AF_INET6


def _ipv6(host):
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


class HubServer:
    def __init__(self, store, *, token=None, owner_token=None, host='127.0.0.1', port=0, max_body=MAX_BODY,
                 role_tokens=None, rbac_policy=None):
        """role_tokens maps a policy role to its bearer token. With rbac_policy (a dict or a policy path; None
        reads none) each request is limited to the scopes its role may read, and events to scopes it may write."""
        role_tokens = dict(role_tokens or {})
        if role_tokens and rbac_policy is None:
            raise ValueError('role_tokens need an rbac_policy')
        if rbac_policy is None and os.path.lexists(rbac.policy_path(store)):
            raise ValueError('this store has an access policy (%s); serve it with role tokens and that policy'
                             % rbac.POLICY)
        if token is None and not role_tokens:
            raise ValueError('a non-empty bearer token is required')
        if token is not None and (not isinstance(token, str) or not token):
            raise ValueError('a non-empty bearer token is required')
        if owner_token is not None and (not isinstance(owner_token, str) or not owner_token or owner_token == token):
            raise ValueError('owner_token must be a non-empty string different from token')
        for name, secret in role_tokens.items():
            if not isinstance(name, str) or not rbac.NAME.fullmatch(name) or not isinstance(secret, str) or not secret:
                raise ValueError('role_tokens must map role names to non-empty tokens')
        every = [t for t in (token, owner_token, *role_tokens.values()) if t is not None]
        if len(set(every)) != len(every):
            raise ValueError('every bearer token must be different')
        if not _loopback(host) and any(len(t) < MIN_REMOTE_TOKEN for t in every):
            raise ValueError('non-loopback bind needs bearer tokens of at least %d characters' % MIN_REMOTE_TOKEN)
        self.policy = None if rbac_policy is None else rbac.resolve_policy(store, rbac_policy)
        self.store = Path(store)
        self.private = self.store / '_ledger' / 'private'
        self.views_dir = self.private / 'views'
        self.archive = self.private / 'archive.sqlite'
        self.owner_dir = self.private / 'hub_owner'
        self.host, self.port, self.max_body = host, port, max_body
        self._tokens = [(('Bearer ' + token).encode(), 'agent')] if token else []
        self._tokens += [(('Bearer ' + secret).encode(), name) for name, secret in role_tokens.items()]
        if owner_token:
            self._tokens.append((('Bearer ' + owner_token).encode(), 'owner'))
        self._lock = threading.Lock()
        self._snapshot = None
        self._views_dirty = False
        self._server = None
        self._thread = None

    def authenticate(self, header):
        given = header.encode('utf-8', 'replace')
        role = None
        for expected, name in self._tokens:
            if hmac.compare_digest(given, expected):
                role = name
        return role

    @property
    def url(self):
        host, port = self._server.server_address[:2]
        return 'http://' + ('[' + host + ']' if ':' in host else host) + ':' + str(port)

    def _refresh(self, store):
        live_cards.materialize_views(store, self.views_dir)
        build_cold_archive(store, self.archive)
        self._snapshot = card_router.load_views(self.views_dir)
        self._views_dirty = False

    def start(self):
        self.owner_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._lock:
            store = EventStore(self.store)
            try:
                self._refresh(store)
            finally:
                store.close()
        self._server = (_HubHTTPServer6 if _ipv6(self.host) else _HubHTTPServer)((self.host, self.port), _Handler)
        self._server.hub = self
        self._thread = threading.Thread(target=self._server.serve_forever, name='coldmemory-hub', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join()
            self._server = self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def _archive_cards(self):
        try:
            with closing(sqlite3.connect(self.archive.resolve().as_uri() + '?mode=ro', uri=True)) as db:
                return db.execute('SELECT count(*) FROM archive_card').fetchone()[0]
        except sqlite3.Error:
            return 0

    def health(self, role='agent'):
        allowed = self._readable(role)
        if allowed is None:
            return dict(ok=True, version=__version__, streams=len(self._snapshot['streams']),
                        archive_cards=self._archive_cards())
        streams = [card for card in self._snapshot['streams'].values() if card.get('scope') in allowed]
        return dict(ok=True, version=__version__, streams=len(streams))

    def _readable(self, role):
        if self.policy is None:
            return None
        try:
            return rbac.allowed(self.policy, role)[0]
        except rbac.AccessDeniedError:
            raise HubError(403, 'access denied')

    def route(self, body, role='agent'):
        start = time.perf_counter()
        allowed = self._readable(role)
        prompt = _text(body.get('prompt'), 'prompt', 20000)
        turn_kind = body.get('turn_kind', 'turn')
        if turn_kind not in TURN_KINDS:
            raise HubError(400, 'turn_kind must be one of ' + ', '.join(TURN_KINDS))
        try:
            max_tokens = max(0, min(int(body.get('max_tokens', 480)), 495))
        except (TypeError, ValueError):
            raise HubError(400, 'max_tokens must be an integer')
        cwd = body.get('cwd') if isinstance(body.get('cwd'), str) else None
        clean_slate = body.get('clean_slate') is True or bool(CLEAN_SLATE_PREFIX.match(prompt))
        snapshot = self._snapshot

        def hot(limit):
            return card_router.route_snapshot(snapshot, prompt, cwd, turn_kind, limit, 100.0, clean_slate=clean_slate,
                                              allowed_scopes=allowed)

        packet, woken_sids = hot(max_tokens), []
        cards = re.search(r'L2:(\d+) cards', packet)
        if body.get('wake_archive', True) is True and not clean_slate and not (cards and int(cards[1])):
            woken = wake_archived_cards(self.archive, prompt, exclude_sids=snapshot['streams'], limit=1, deadline_ms=150,
                                        allowed_scopes=allowed)
            cold = render_woken_card(woken[0], max_tokens=min(160, max_tokens // 2)) if woken else ''
            if cold:
                combined = (hot(max(0, max_tokens - tokens(cold) - 1)) + '\n' + cold).strip() + '\n'
                if tokens(combined) <= max_tokens:
                    packet, woken_sids = combined, [woken[0]['sid']]
        return dict(packet=packet, tokens=tokens(packet), woken_sids=woken_sids,
                    elapsed_ms=round((time.perf_counter() - start) * 1000, 3))

    def add_events(self, body, role):
        scope = body.get('scope', 'private')
        if self.policy is None:
            if scope != 'private':
                raise HubError(400, 'scope needs an access policy on the hub')
        elif not rbac.can_access(self.policy, role, scope, 'write'):
            raise HubError(403, 'access denied')
        feed, events = parse_events(body, role, scope)
        with self._lock:
            store = EventStore(self.store)
            try:
                fresh = []
                for event in events:
                    row = store.db.execute('SELECT text FROM event WHERE fid=? AND native_id=? AND revision=?',
                                           (event['fid'], event['native_id'], event['revision'])).fetchone()
                    if row is None:
                        fresh.append(event)
                    elif row['text'] != scrub(event['text']):
                        raise HubError(409, 'native_id %s revision %s already stored with different text'
                                       % (event['native_id'], event['revision']))
                spans = [_owner_witness(event, self.owner_dir) for event in fresh
                         if event['tier'] == ProvenanceTier.T0_OWNER]
                try:
                    added = store.checkpoint(feed, fresh, spans)
                except ValueError as error:
                    raise HubError(403, str(error))
                if added:
                    self._views_dirty = True
                if self._views_dirty:
                    self._refresh(store)
            finally:
                store.close()
        return dict(ok=True, added=added, received=len(events))

    def sync(self, since, limit, role='agent'):
        limit = max(1, min(limit, 1000))
        allowed = self._readable(role)
        path = self.private / 'events.sqlite'
        where = '' if allowed is None else (' AND coalesce((SELECT scope FROM feed WHERE feed.fid=event.fid), '
                                            "'private') IN (SELECT value FROM json_each(?))")
        params = (since,) + (() if allowed is None else (json.dumps(sorted(allowed)),)) + (limit,)
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute('SELECT rowid AS cursor, eid, fid, native_id, revision, tier, kind, text, event_time, '
                              'thread_id, ref_json FROM event WHERE deleted=0 AND rowid > ?' + where +
                              ' ORDER BY rowid LIMIT ?', params).fetchall()
        events = [dict(row, tier=ProvenanceTier(row['tier']).name, ref=json.loads(row['ref_json'] or '{}')) for row in rows]
        for event in events:
            del event['ref_json']
        return dict(events=events, next_cursor=events[-1]['cursor'] if events else since)
