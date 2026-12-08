"""Private local request transport for materialized card routing."""

import getpass
import hashlib
import json
import os
import stat
import socket
import socketserver
import threading
from pathlib import Path

from . import card_router, cold_archive


def socket_path(store):
    canonical = os.path.realpath(store)
    default = Path(canonical) / '_ledger/private/watch.sock'
    if len(os.fsencode(default)) <= 95:
        return default
    name = hashlib.sha256(os.fsencode(canonical)).hexdigest()[:16] + '.sock'
    uid = str(os.getuid()) if hasattr(os, 'getuid') else hashlib.sha256(getpass.getuser().encode()).hexdigest()[:8]
    fallback = Path('/tmp') / ('cm-sock-' + uid)
    configured = os.environ.get('XDG_RUNTIME_DIR', '')
    directory = Path(configured) / 'coldmemory' if configured and Path(configured).is_absolute() else fallback
    if len(os.fsencode(directory / name)) > 95:
        directory = fallback
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or hasattr(os, 'getuid') and info.st_uid != os.getuid():
        raise OSError('watch runtime directory must be owned by the current user')
    directory.chmod(0o700)
    return directory / name


def query_watch_socket(store, req, timeout_ms=15.0):
    if not hasattr(socket, 'AF_UNIX'):
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout_ms / 1000)
            client.connect(str(socket_path(store)))
            client.sendall(json.dumps(req).encode() + b'\n')
            with client.makefile('rb') as stream:
                response = stream.readline(65537)
            result = json.loads(response)
            return result['packet'] if isinstance(result.get('packet'), str) else None
    except (OSError, ValueError, KeyError):
        return None


class WatchSocket:
    def __init__(self, store):
        self.root = Path(store) / '_ledger/private'
        self.path = socket_path(store)
        self.server = None
        self.thread = None
        self.signature = None
        self.snapshot = None
        self.session_states = {}
        self._load_lock = threading.Lock()

    def refresh(self):
        views = self.root / 'views'
        if not (views / 'streams.json').is_file() and (self.archive() or self.missed_hunts()):
            if self.archive():
                cold_archive.warm_reader(self.archive(), timeout_ms=5)
            return card_router.empty_snapshot()
        if (views / 'streams.json').stat().st_mtime_ns == self.signature:
            return self.snapshot
        if not self._load_lock.acquire(blocking=self.snapshot is None):
            return self.snapshot
        try:
            signature = (views / 'streams.json').stat().st_mtime_ns
            if signature != self.signature:
                snapshot = card_router.load_views(views)
                cold_archive.warm_reader(self.root / 'archive.sqlite', timeout_ms=5)
                self.snapshot = snapshot
                self.signature = signature
            return self.snapshot
        finally:
            self._load_lock.release()

    def archive(self):
        path = self.root / 'archive.sqlite'
        return path if path.is_file() else None

    def missed_hunts(self):
        path = self.root / 'missed_hunts.sqlite'
        return path if path.is_file() else None

    def route(self, request):
        return card_router.route_snapshot(self.refresh(), **request, archive_path=self.archive(),
                                          missed_hunt_path=self.missed_hunts())

    def raw_hook(self, argv, raw, env=None):
        from . import hook_cmd, push
        args = hook_cmd._fast_parse_exec_args(argv)
        if args is None or args.scope != 'private' or args.trust_key or args.require_signed or args.prompt is not None:
            return None
        if Path(args.store).expanduser().resolve() != self.root.parent.parent.resolve():
            return None
        event = json.loads(raw or b'{}')
        if not isinstance(event, dict):
            return None
        fmt = args.format or 'json'
        if fmt not in ('claude', 'codex', 'json', 'antigravity'):
            return None
        antigravity = hook_cmd._provider(args, event, env) == 'antigravity'
        if antigravity:
            number = event.get('invocationNum', 0)
            if type(number) is not int or number != 0:
                return (b'{}\n' if fmt == 'antigravity' else b'', None)
        name = event.get('hook_event_name') or event.get('hookEventName') or 'UserPromptSubmit'
        if antigravity and name == 'PreInvocation':
            name = 'UserPromptSubmit'
        if name not in ('UserPromptSubmit', 'SessionStart', 'PostCompact'):
            return None
        if hook_cmd._pending_ledger(self.root, event.get('session_id', 'watch')):
            return None
        if (self.root.parent.parent / 'private/current.json').exists():
            return None
        prompt = event.get('lastUserInput', '') if antigravity else event.get('prompt', '')
        if not isinstance(prompt, str):
            return None
        kind = {'SessionStart': 'session_start', 'PostCompact': 'post_compact'}.get(name, 'first_turn')
        if name == 'SessionStart' and event.get('source') == 'compact':
            kind = 'post_compact'
        if antigravity:
            normalized = push.antigravity_event(self.root, event, env)
            if normalized is None:
                return (b'{}\n' if fmt == 'antigravity' else b'', None)
            event = dict(event, **normalized)
        session = push.session_of(event)
        state_path = push._state_path(self.root, session, env)
        cache_key = str(state_path)
        state = dict(self.session_states.get(cache_key, push._load_state(state_path))) if args.no_capture else push._load_state(state_path)
        if antigravity and event.get('turn') and state.get('turn') == event['turn']:
            return (b'{}\n' if fmt == 'antigravity' else b'', None)
        if name == 'UserPromptSubmit' and state.get('cards_seen'):
            kind = 'turn'
        clean_slate = args.clean_slate or hook_cmd.clean_slate_env(env) or hook_cmd._clean_slate_prompt(prompt)
        req = dict(prompt=prompt, cwd=event.get('cwd'), turn_kind=kind, max_tokens=args.max_tokens, tz_name=(env or {}).get('TZ'),
                   clean_slate=clean_slate)
        if kind == 'post_compact' and not clean_slate:
            from . import wip_state
            tasks = wip_state.open_tasks(self.root, cwd=push._project_dir(event), session=session)
            if tasks:
                req['open_tasks'] = tasks
        text = self.route(req)
        live = self.snapshot and (self.snapshot['owner'].strip()
                                  or any(card['state'] == 'active' for card in self.snapshot['streams'].values()))
        if not live and not (text and (self.archive() or self.missed_hunts() or req.get('open_tasks'))):
            return None
        if not clean_slate:
            state['cards_seen'] = True
        if event.get('turn'):
            state['turn'] = event['turn']
        if args.no_meter and text.rpartition('\n')[2].startswith('[ColdMemory:'):
            text = text.rpartition('\n')[0]
        capture = dict(event, prompt=prompt, provider=hook_cmd._provider(args, event, env)) if not args.no_capture and name == 'UserPromptSubmit' else None
        def commit():
            if args.no_capture:
                self.session_states[cache_key] = state
            else:
                push._save_state(state_path, state)
                hook_cmd._record_hook_usage(name, self.root.parent.parent, 'private', text, hook_cmd._provider(args, event, env), env=env)
                if capture:
                    threading.Thread(target=self.capture, args=(capture, env), daemon=True).start()
        if fmt == 'antigravity':
            result = {'injectSteps': [{'systemMessage': {'systemMessage': text}}]} if text else {}
        elif text:
            result = {'hookSpecificOutput': {'hookEventName': name, 'additionalContext': text}}
        else:
            return b'', commit
        return json.dumps(result).encode() + b'\n', commit

    def send_raw_reply(self, output, stream, reader):
        reply = output[0] if output is not None else b''
        stream.write((f'0 {len(reply)}\n'.encode() if output is not None else b'1 0\n') + reply)
        stream.flush()
        if output is not None and reader.read(1) == b'\x06' and output[1] is not None:
            output[1]()

    def capture(self, event, env=None):
        from . import event_log, push
        text = event.get('prompt', '')
        metadata = dict(event)
        metadata.setdefault('role', 'user')
        metadata['direct_client'] = True
        provider = event.get('provider', 'claude')
        if provider == 'antigravity':
            provider = 'claude'
        if not isinstance(text, str) or provider not in ('claude', 'codex'):
            return
        if event_log.classify_turn(text, source=provider, metadata=metadata) != event_log.ProvenanceTier.T0_OWNER:
            return
        try:
            push.record(self.root, text, source=event.get('session_id') or event.get('conversationId') or 'watch',
                        previous=push._previous_assistant(event.get('transcript_path')), project=push.project_of(self.root, event, env=env))
        except (OSError, ValueError):
            return

    def start(self):
        import importlib
        importlib.import_module('.hook_cmd', __package__)
        if not hasattr(socket, 'AF_UNIX'):
            return self
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.exists() or self.path.is_symlink():
            if not stat.S_ISSOCK(self.path.lstat().st_mode):
                raise OSError('watch socket path is not a socket')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(.015)
                try:
                    probe.connect(str(self.path))
                except ConnectionRefusedError:
                    self.path.unlink()
                else:
                    raise OSError('watch socket is already serving')
        try:
            self.refresh()
        except (OSError, ValueError, KeyError):
            pass
        pointer = self.root / 'watch.sock.path'
        from .live_cards import _atomic
        _atomic(pointer, str(self.path) + '\n')
        owner = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(.1)
                try:
                    first = self.rfile.readline(65537)
                    if first.startswith(b'CMHOOK2 '):
                        _, arg_size, raw_size, env_size = first.split()
                        arg_size, raw_size, env_size = int(arg_size), int(raw_size), int(env_size)
                        if not 0 <= arg_size <= 65536 or not 0 <= raw_size <= 1048576 or not 0 <= env_size <= 65536:
                            return
                        argv = [os.fsdecode(arg) for arg in self.rfile.read(arg_size).split(b'\0')]
                        raw = self.rfile.read(raw_size)
                        env_raw = self.rfile.read(env_size)
                        env = dict(os.fsdecode(item).split('=', 1) for item in env_raw.split(b'\0') if item)
                        allowed_env = {'CODEX_THREAD_ID', 'CODEX_SESSION_ID', 'COLDMEMORY_NO_USAGE_LOG', 'XDG_STATE_HOME', 'TZ', 'COLDMEMORY_CLEAN_SLATE'}
                        if set(env) - allowed_env:
                            return
                        output = owner.raw_hook(argv, raw, env) if len(raw) == raw_size and len(env_raw) == env_size else None
                        owner.send_raw_reply(output, self.wfile, self.rfile)
                        return
                    request = json.loads(first)
                    allowed = {'prompt', 'cwd', 'turn_kind', 'max_tokens', 'deadline_ms', 'capture', 'clean_slate', 'open_tasks'}
                    if not isinstance(request, dict) or set(request) - allowed:
                        return
                    capture = request.pop('capture', None)
                    packet = owner.route(request)
                    self.wfile.write(json.dumps(dict(packet=packet)).encode() + b'\n')
                    self.wfile.flush()
                    if isinstance(capture, dict):
                        threading.Thread(target=owner.capture, args=(capture,), daemon=True).start()
                except (OSError, ValueError, TypeError, KeyError):
                    return

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        self.server = Server(str(self.path), Handler)
        os.chmod(self.path, 0o600)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
        self.thread.start()
        return self

    def close(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join()
            self.path.unlink(missing_ok=True)
            (self.root / 'watch.sock.path').unlink(missing_ok=True)
            self.server = None
