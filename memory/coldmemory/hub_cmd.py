"""`coldmemory hub`: serve one store to other devices, or talk to a running hub."""

import json
import os
import signal
import sys
import tempfile
import threading


def _token(name):
    value = os.environ.get(name, '')
    if not value:
        print(f'coldmemory hub: set the {name} environment variable to a bearer token first', file=sys.stderr)
    return value


def _emit(args, result, text):
    print(json.dumps(result, sort_keys=True) if args.json else text, flush=True)


def serve(args):
    from .hub_server import HubServer
    owner, agent = _token(args.owner_token_env), _token(args.agent_token_env)
    if not owner or not agent:
        return 2
    try:
        hub = HubServer(args.store, token=agent, owner_token=owner, host=args.host, port=args.port).start()
    except ValueError as error:
        print(f'coldmemory hub: {error}', file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        _emit(args, dict(url=hub.url, store=str(args.store)), f'hub serving {args.store} at {hub.url}')
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop()
    return 0


def _client(args, cache_dir):
    from .hub_client import HubClient
    token = _token(args.token_env)
    return HubClient(args.url, token, 'cli', cache_dir) if token else None


def _with_client(args, action):
    cache_dir = getattr(args, 'cache_dir', None)
    if cache_dir:
        client = _client(args, cache_dir)
        return action(client) if client else 2
    with tempfile.TemporaryDirectory(prefix='coldmemory-hub-') as temporary:
        client = _client(args, temporary)
        return action(client) if client else 2


def status(args):
    from .hub_client import HubRejected

    def run(client):
        try:
            health = client.health()
        except HubRejected as error:
            print(f'coldmemory hub: the hub refused the request (HTTP {error.status})', file=sys.stderr)
            return 1
        except (OSError, ValueError):
            print(f'coldmemory hub: no hub answered at {args.url}', file=sys.stderr)
            return 1
        _emit(args, health, f"hub ok: version {health.get('version')}, {health.get('streams')} streams, "
                            f"{health.get('archive_cards')} archived cards")
        return 0
    return _with_client(args, run)


def route(args):
    def run(client):
        result = client.route(args.prompt, max_tokens=args.max_tokens, clean_slate=args.clean_slate)
        _emit(args, result, result.get('packet', ''))
        if result.get('source') == 'auth_error':
            print(f"coldmemory hub: the hub refused the token (HTTP {result.get('status')})", file=sys.stderr)
            return 1
        return 0
    return _with_client(args, run)


def flush(args):
    def run(client):
        result = client.flush_outbox()
        result['rejected'] = [dict(batch_id=item['batch_id'], status=item['status'],
                                   error=f"the hub refused this batch (HTTP {item['status']})")
                              for item in result['rejected']]
        _emit(args, result, f"flushed {result['flushed']} batches ({result['added']} new events), "
                            f"{result['remaining']} waiting, {len(result['rejected'])} rejected")
        return 1 if result['remaining'] or result['rejected'] else 0
    return _with_client(args, run)


def register(commands):
    hub = commands.add_parser('hub', help='share one store with other devices over an authenticated local hub')
    actions = hub.add_subparsers(dest='hub_command', required=True)

    sub = actions.add_parser('serve', help='serve a store (loopback only unless --host says otherwise)')
    sub.set_defaults(run=serve)
    sub.add_argument('--store', required=True)
    sub.add_argument('--host', default='127.0.0.1')
    sub.add_argument('--port', type=int, default=8765)
    sub.add_argument('--owner-token-env', default='COLDMEMORY_HUB_OWNER_TOKEN')
    sub.add_argument('--agent-token-env', default='COLDMEMORY_HUB_AGENT_TOKEN')

    for name, run, text in (('status', status, 'check that a hub is up'),
                            ('route', route, 'ask a hub for the memory packet for one prompt'),
                            ('flush', flush, 'send queued offline writes to the hub')):
        sub = actions.add_parser(name, help=text)
        sub.set_defaults(run=run)
        sub.add_argument('--url', required=True)
        sub.add_argument('--token-env', default='COLDMEMORY_HUB_TOKEN')
    actions.choices['route'].add_argument('--prompt', required=True)
    actions.choices['route'].add_argument('--cache-dir')
    actions.choices['route'].add_argument('--max-tokens', type=int, default=480)
    actions.choices['route'].add_argument('--clean-slate', action='store_true')
    actions.choices['flush'].add_argument('--cache-dir', required=True)
    for sub in actions.choices.values():
        sub.add_argument('--json', action='store_true')
