"""Offline-capable client for the ColdMemory hub.

Routing never raises: when the hub is unreachable it answers from the last cached packet.
Writes that cannot reach the hub go to a durable local outbox and are replayed later;
the hub deduplicates by (device, native_id, revision), so replays never duplicate rows.
"""

import fcntl
import hashlib
import http.client
import json
import os
import tempfile
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from .hook_cmd import CLEAN_SLATE_PREFIX
from .push import tokens

ROUTE_CACHE = 'hub_route_cache.json'
OUTBOX = 'hub_outbox.jsonl'
REJECTED = 'hub_outbox_rejected.jsonl'
OUTBOX_LOCK = '.hub_outbox.lock'
AUTH_ERRORS = (401, 403)


class HubRejected(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _atomic(path, data):
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        os.chmod(temporary, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class HubClient:
    def __init__(self, hub_url, token, device_id, local_cache_dir):
        self.hub_url = hub_url.rstrip('/')
        self.token = token
        self.device_id = device_id
        self.cache_dir = Path(local_cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.outbox = self.cache_dir / OUTBOX
        self._lock = threading.Lock()

    @contextmanager
    def _outbox_lock(self):
        with self._lock:
            fd = os.open(self.cache_dir / OUTBOX_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    def _request(self, method, path, payload, timeout_ms):
        data = None if payload is None else json.dumps(payload).encode('utf-8')
        request = urllib.request.Request(self.hub_url + path, data=data, method=method, headers={
            'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=max(0.001, timeout_ms / 1000)) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            if error.code < 500:
                try:
                    message = json.loads(error.read()).get('error', '')
                except (ValueError, AttributeError, OSError):
                    message = ''
                raise HubRejected(error.code, message or error.reason) from None
            raise OSError('hub returned %d' % error.code) from None
        except http.client.HTTPException as error:
            raise OSError('hub connection failed: ' + type(error).__name__) from None

    def route(self, prompt, *, cwd=None, turn_kind='turn', max_tokens=480, timeout_ms=250, clean_slate=False):
        try:
            max_tokens = int(max_tokens)
        except (TypeError, ValueError, OverflowError):
            max_tokens = 480
        clean_slate = clean_slate is True or bool(CLEAN_SLATE_PREFIX.match(str(prompt)))
        body = dict(prompt=prompt, cwd=cwd, turn_kind=turn_kind, max_tokens=max_tokens, clean_slate=clean_slate,
                    wake_archive=True)
        try:
            result = self._request('POST', '/v1/route', body, timeout_ms)
            if not clean_slate:
                with self._lock:
                    _atomic(self.cache_dir / ROUTE_CACHE, json.dumps(result))
            return dict(result, source='hub')
        except HubRejected as error:
            if error.status in AUTH_ERRORS:
                return dict(packet='', tokens=0, woken_sids=[], source='auth_error', status=error.status, online=True)
            return self._offline(max_tokens, clean_slate)
        except (OSError, ValueError):
            return self._offline(max_tokens, clean_slate)

    def _offline(self, max_tokens, clean_slate):
        if clean_slate:
            return dict(packet='', tokens=0, woken_sids=[], source='offline_cache')
        try:
            cached = json.loads((self.cache_dir / ROUTE_CACHE).read_text(encoding='utf-8'))
        except (OSError, ValueError):
            cached = None
        packet = cached.get('packet') if isinstance(cached, dict) else None
        if not isinstance(packet, str) or max_tokens <= 0 or tokens(packet) > max_tokens:
            packet = ''
        return dict(packet=packet, tokens=tokens(packet), woken_sids=[], source='offline_cache')

    def _batch(self, events):
        payload = json.dumps([self.device_id, events], sort_keys=True)
        return dict(batch_id=hashlib.sha256(payload.encode('utf-8')).hexdigest(), device_id=self.device_id,
                    events=events)

    def _queued(self):
        try:
            lines = self.outbox.read_text(encoding='utf-8').splitlines()
        except FileNotFoundError:
            return []
        return [json.loads(line) for line in lines if line.strip()]

    def _write_outbox(self, batches):
        _atomic(self.outbox, ''.join(json.dumps(batch, sort_keys=True) + '\n' for batch in batches))

    def _reject(self, batch, error):
        path = self.cache_dir / REJECTED
        try:
            existing = path.read_text(encoding='utf-8')
        except FileNotFoundError:
            existing = ''
        record = dict(batch, status=error.status, error=str(error))
        _atomic(path, existing + json.dumps(record, sort_keys=True) + '\n')
        return dict(batch_id=batch['batch_id'], status=error.status, error=str(error))

    def _post(self, batch, timeout_ms):
        return self._request('POST', '/v1/events', dict(device_id=batch['device_id'], events=batch['events']),
                             timeout_ms)

    def send_events(self, events, *, timeout_ms=500):
        batch = self._batch(list(events))
        try:
            return dict(self._post(batch, timeout_ms), online=True)
        except (OSError, ValueError):
            with self._outbox_lock():
                queued = self._queued()
                if all(old['batch_id'] != batch['batch_id'] for old in queued):
                    self._write_outbox(queued + [batch])
            return dict(queued=len(batch['events']), online=False)

    def flush_outbox(self, *, timeout_ms=1000):
        flushed = added = 0
        rejected = []
        with self._outbox_lock():
            queued = self._queued()
            while queued:
                try:
                    result = self._post(queued[0], timeout_ms)
                except (OSError, ValueError):
                    break
                except HubRejected as error:
                    rejected.append(self._reject(queued[0], error))
                    result = None
                queued = queued[1:]
                self._write_outbox(queued)
                if result is not None:
                    flushed += 1
                    added += result.get('added', 0)
        return dict(flushed=flushed, added=added, remaining=len(queued), rejected=rejected)

    def sync_since(self, cursor=0, *, limit=200, timeout_ms=500):
        """Return one page of events after cursor plus next_cursor; call again with next_cursor until events is empty."""
        try:
            return dict(self._request('GET', '/v1/sync?since=%d&limit=%d' % (int(cursor), int(limit)), None,
                                      timeout_ms), online=True)
        except (OSError, ValueError):
            return dict(events=[], next_cursor=cursor, online=False)

    def health(self, *, timeout_ms=500):
        return self._request('GET', '/v1/health', None, timeout_ms)
