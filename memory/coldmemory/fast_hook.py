"""Lean hook transport: python -I -S fast_hook.py <hook arguments>."""

import _socket
import os
import sys


def main():
    argv = sys.argv[1:]
    raw = sys.stdin.buffer.read()
    try:
        store = argv[argv.index('--store') + 1]
        root = os.path.join(os.path.realpath(os.path.expanduser(store)), '_ledger', 'private')
        address = os.path.join(root, 'watch.sock')
        if len(os.fsencode(address)) > 95:
            with open(os.path.join(root, 'watch.sock.path'), encoding='utf-8') as pointer:
                address = pointer.read().strip()
        args = b'\0'.join(os.fsencode(arg) for arg in argv)
        env = b'\0'.join(os.fsencode(key + '=' + os.environ[key]) for key in ('CODEX_THREAD_ID', 'CODEX_SESSION_ID', 'COLDMEMORY_NO_USAGE_LOG', 'XDG_STATE_HOME', 'TZ', 'COLDMEMORY_CLEAN_SLATE') if key in os.environ)
        client = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        try:
            client.settimeout(.02)
            client.connect(address)
            client.sendall(f'CMHOOK2 {len(args)} {len(raw)} {len(env)}\n'.encode() + args + raw + env)
            response = b''
            while len(response) <= 1048576:
                chunk = client.recv(65536)
                if not chunk:
                    break
                response += chunk
                header, separator, output = response.partition(b'\n')
                if separator:
                    code, size = header.split()
                    size = int(size)
                    if code != b'0' or not 0 <= size <= 1048576:
                        break
                    if len(output) == size:
                        client.sendall(b'\x06')
                        sys.stdout.buffer.write(output)
                        return 0
        finally:
            client.close()
    except (OSError, ValueError, IndexError, AttributeError):
        pass
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bootstrap = 'import sys; sys.path.insert(0, sys.argv.pop(1)); from coldmemory.__main__ import main; main()'
    env = dict(os.environ, PYTHONPATH=root)
    return subprocess.run([sys.executable, '-I', '-c', bootstrap, root, 'hook', *argv], input=raw, env=env).returncode


if __name__ == '__main__':
    sys.exit(main())
