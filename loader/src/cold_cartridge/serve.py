"""Run verified cartridges on llama-server and route `model: "cold/<id>"` to the right LoRA."""

import contextlib
import io
import json
import os
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path

LOOPBACK = str(IPv4Address(socket.INADDR_LOOPBACK))
PREFIX = "cold/"
ROUTED = ("/v1/chat/completions", "/v1/completions")
BODY_LIMIT = 32 << 20
READ_TIMEOUT = 30
MAX_CLIENTS = 32
STARTUP_TIMEOUT = 600
STOP_GRACE = 10

COMMON_FLAGS = frozenset("""
--swa-full --perf --no-perf -e --escape --no-escape -kvo --kv-offload -nkvo --no-kv-offload
--repack -nr --no-repack --no-host --mmap --no-mmap --mlock --check-tensors
--op-offload --no-op-offload -cmoe --cpu-moe --ignore-eos -bs --backend-sampling
--jinja --no-jinja --reasoning-preserve --no-reasoning-preserve
--skip-chat-parsing --no-skip-chat-parsing --prefill-assistant --no-prefill-assistant
--log-disable -v --verbose --log-verbose --log-prefix --no-log-prefix
--log-timestamps --no-log-timestamps --offline --warmup --no-warmup
--context-shift --no-context-shift -sp --special
""".split())

COMMON_VALUES = frozenset("""
-t --threads -tb --threads-batch -C --cpu-mask -Cr --cpu-range --cpu-strict --prio --poll
-Cb --cpu-mask-batch -Crb --cpu-range-batch --cpu-strict-batch --prio-batch --poll-batch --numa
-c --ctx-size -n --predict --n-predict -b --batch-size -ub --ubatch-size --keep
-fa --flash-attn --rope-scaling --rope-scale --rope-freq-base --rope-freq-scale
--yarn-orig-ctx --yarn-ext-factor --yarn-attn-factor --yarn-beta-slow --yarn-beta-fast
-ctk --cache-type-k -ctv --cache-type-v -lm --load-mode -lzm --lazy-mode
-dev --device -ngl --gpu-layers --n-gpu-layers -sm --split-mode -ts --tensor-split -mg --main-gpu
-ncmoe --n-cpu-moe --moe-cache-mib -ncffn --n-cpu-ffn -fit --fit -fitt --fit-target -fitc --fit-ctx
-s --seed --samplers --sampler-seq --sampling-seq --temp --temperature --top-k --top-p --min-p
--top-nsigma --top-n-sigma --xtc-probability --xtc-threshold --typical --typical-p
--repeat-last-n --repeat-penalty --presence-penalty --frequency-penalty
--dry-multiplier --dry-base --dry-allowed-length --dry-penalty-last-n --dry-sequence-breaker
--adaptive-target --adaptive-decay --dynatemp-range --dynatemp-exp
--mirostat --mirostat-lr --mirostat-ent -l --logit-bias --grammar -j --json-schema
--reasoning-format -rea --reasoning --reasoning-effort --reasoning-budget --reasoning-budget-message
--chat-template --chat-template-kwargs --log-colors -lv --verbosity --log-verbosity
""".split())

SERVER_FLAGS = COMMON_FLAGS | frozenset("""
-cb --cont-batching -nocb --no-cont-batching -kvu --kv-unified -no-kvu --no-kv-unified
--cache-prompt --no-cache-prompt --cache-idle-slots --no-cache-idle-slots
--no-webui --no-ui --no-slots
""".split())

SERVER_VALUES = COMMON_VALUES | frozenset("""
-np --parallel --kv-unified-per-slot -cram --cache-ram --cache-reuse -sps --slot-prompt-similarity
-to --timeout --sse-ping-interval --threads-http --sleep-idle-seconds
""".split())

CLI_FLAGS = COMMON_FLAGS | frozenset("""
--no-display-prompt --display-prompt --simple-io -st --single-turn
--no-cnv --no-conversation -cnv --conversation
""".split())

CLI_VALUES = COMMON_VALUES | frozenset("""
-p --prompt -sys --system-prompt -r --reverse-prompt -co --color
""".split())


class ServeError(RuntimeError):
    pass


class _RequestTimeout(Exception):
    pass


_defer_depth = 0
_deferred_signal = False


def _record_interrupt(signum, frame):
    global _deferred_signal
    _deferred_signal = True


@contextlib.contextmanager
def defer_interrupts(*, reraise=True):
    global _defer_depth, _deferred_signal
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    sigs = [s for s in (signal.SIGINT, getattr(signal, "SIGTERM", None)) if s is not None]
    prev = {s: signal.signal(s, _record_interrupt) for s in sigs}
    _defer_depth += 1
    try:
        yield
    finally:
        for s, h in prev.items():
            signal.signal(s, h)
        _defer_depth -= 1
        if _defer_depth == 0:
            pending = _deferred_signal
            _deferred_signal = False
            if pending and reraise:
                raise KeyboardInterrupt


def routes(verified):
    table = {}
    for slot, bundle in enumerate(verified):
        name = PREFIX + bundle.manifest["id"]
        if name in table:
            raise ServeError(f"two cartridges share the id {bundle.manifest['id']!r}")
        table[name] = slot
    return table


def check_extra(extra, mode="server"):
    if mode == "server":
        flags, values = SERVER_FLAGS, SERVER_VALUES
    elif mode == "cli":
        flags, values = CLI_FLAGS, CLI_VALUES
    else:
        raise ServeError(f"unknown runtime mode {mode!r}")
    extra = list(extra)
    out = []
    i = 0
    while i < len(extra):
        arg = extra[i]
        opt = "--" + arg[2:].replace("_", "-") if arg.startswith("--") else arg
        if opt in flags:
            out.append(opt)
            i += 1
        elif opt in values:
            if i + 1 >= len(extra):
                raise ServeError(f"{arg} requires a value after --")
            out.extend((opt, extra[i + 1]))
            i += 2
        else:
            raise ServeError(f"{arg} is not an allowed {mode} option after --")
    return out


def child_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("LLAMA_ARG_")}


def server_command(exe, base, verified, host, port, extra=()):
    cmd = [str(exe), "-m", str(base), "--host", host, "--port", str(port)]
    for bundle in verified:
        cmd += ["--lora", str(bundle.adapter)]
    return cmd + ["--lora-init-without-apply", *check_extra(extra, mode="server")]


def free_port():
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def _get_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.load(response)


def wait_healthy(url, process=None, timeout=None):
    deadline = time.monotonic() + (STARTUP_TIMEOUT if timeout is None else timeout)
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise ServeError(f"llama-server exited with code {process.returncode}")
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.HTTPError):
            pass
        time.sleep(0.5)
    raise ServeError("llama-server did not become healthy in time")


def _set_scales(url, count):
    """llama-server can report scale 1 despite --lora-init-without-apply; turn every adapter off by default."""
    body = json.dumps([{"id": i, "scale": 0.0} for i in range(count)]).encode()
    request = urllib.request.Request(url + "/lora-adapters", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10):
        pass
    if any(a["scale"] != 0.0 for a in _get_json(url + "/lora-adapters")):
        raise ServeError("llama-server kept an adapter applied after reset")


def check_backend(url, verified, *, match_source=False):
    """The backend's adapter list must hold exactly our verified adapters in our order."""
    loaded = _get_json(url + "/lora-adapters")
    if not isinstance(loaded, list) or not all(isinstance(a, dict) and type(a.get("id")) is int for a in loaded):
        raise ServeError("backend returned an unexpected /lora-adapters response")
    want = [os.path.realpath(b.source / "adapter.gguf" if match_source else b.adapter) for b in verified]
    have = sorted(loaded, key=lambda a: a["id"])
    got = [os.path.realpath(a.get("path", "")) for a in have]
    if [a["id"] for a in have] != list(range(len(have))) or got != want:
        raise ServeError("backend adapters differ from the verified cartridges:\n"
                         f"  expected {want}\n  loaded   {got}")


class _DeadlineIO(io.RawIOBase):
    def __init__(self, sock, deadline):
        self._raw = sock.makefile("rb", 0)
        self._sock = sock
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, b):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise _RequestTimeout()
        self._sock.settimeout(remaining)
        try:
            n = self._raw.readinto(b)
        except TimeoutError:
            raise _RequestTimeout() from None
        if time.monotonic() > self.deadline:
            raise _RequestTimeout()
        return n

    def close(self):
        try:
            self._raw.close()
        finally:
            super().close()


def _raw_error(status, reason, message, kind="invalid_request_error"):
    body = json.dumps({"error": {"message": message, "type": kind}}).encode()
    head = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
            f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n").encode("ascii")
    return head + body


TIMEOUT_RESPONSE = _raw_error(408, "Request Timeout", "request was not received in time")


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    busy = _raw_error(503, "Service Unavailable", "too many open requests", "server_error")

    def __init__(self, address, handler, limit):
        self.slots = threading.BoundedSemaphore(limit)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(self.busy)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def make_proxy(backend, verified, host=LOOPBACK, port=0, limit=None):
    if not host:
        raise ServeError("listen host must not be empty; use localhost or name an interface")
    table = routes(verified)
    count = len(verified)
    models = [{"id": name, "object": "model", "owned_by": verified[slot].manifest["creator"]}
              for name, slot in table.items()]

    class Handler(BaseHTTPRequestHandler):
        timeout = READ_TIMEOUT

        def log_message(self, fmt, *args):
            pass

        def setup(self):
            super().setup()
            self._deadline = time.monotonic() + READ_TIMEOUT
            self.rfile.close()
            self._deadline_io = _DeadlineIO(self.connection, self._deadline)
            self.rfile = io.BufferedReader(self._deadline_io, buffer_size=8192)

        def handle_one_request(self):
            self._deadline = time.monotonic() + READ_TIMEOUT
            self._deadline_io.deadline = self._deadline
            try:
                super().handle_one_request()
            except _RequestTimeout:
                self.close_connection = True
                try:
                    self.connection.settimeout(5)
                    self.connection.sendall(TIMEOUT_RESPONSE)
                except OSError:
                    pass

        def _json(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status, message, kind="invalid_request_error"):
            self._json(status, {"error": {"message": message, "type": kind}})

        def do_GET(self):
            if time.monotonic() > self._deadline:
                raise _RequestTimeout()
            self.connection.settimeout(600)
            if self.path == "/v1/models":
                self._json(200, {"object": "list", "data": models})
            elif self.path == "/health":
                try:
                    with urllib.request.urlopen(backend + "/health", timeout=5) as response:
                        healthy = response.status == 200
                except (OSError, ValueError):
                    healthy = False
                if healthy:
                    self._json(200, {"status": "ok"})
                else:
                    self._json(503, {"status": "backend unavailable"})
            else:
                self._error(404, "not found")

        def _read_body(self, length):
            buf = bytearray()
            try:
                while len(buf) < length:
                    if time.monotonic() > self._deadline:
                        return None
                    chunk = self.rfile.read1(min(length - len(buf), 1 << 16))
                    if not chunk:
                        return None
                    buf.extend(chunk)
                    if time.monotonic() > self._deadline:
                        return None
            except (OSError, _RequestTimeout):
                return None
            if time.monotonic() > self._deadline:
                return None
            return buf

        def do_POST(self):
            if time.monotonic() > self._deadline:
                raise _RequestTimeout()
            self.close_connection = True
            if self.path not in ROUTED:
                self.connection.settimeout(600)
                return self._error(404, "not found")
            if self.headers.get_all("Transfer-Encoding"):
                self.connection.settimeout(600)
                return self._error(411, "chunked or encoded request bodies are not supported; send Content-Length")
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1:
                self.connection.settimeout(600)
                return self._error(411 if not lengths else 400, "send exactly one Content-Length header")
            text = lengths[0].strip()
            if not (text.isascii() and text.isdigit()):
                self.connection.settimeout(600)
                return self._error(400, "invalid Content-Length")
            trimmed = text.lstrip("0") or "0"
            if len(trimmed) > len(str(BODY_LIMIT)):
                self.connection.settimeout(600)
                return self._error(413, "request body is too large")
            length = int(trimmed)
            if length == 0:
                self.connection.settimeout(600)
                return self._error(400, "request body is empty")
            if length > BODY_LIMIT:
                self.connection.settimeout(600)
                return self._error(413, "request body is too large")
            data = self._read_body(length)
            self.connection.settimeout(600)
            if data is None:
                return self._error(408, "request body was not received in time")
            try:
                body = json.loads(data)
            except (ValueError, RecursionError):
                return self._error(400, "request body is not JSON")
            if not isinstance(body, dict):
                return self._error(400, "request body must be a JSON object")
            if not isinstance(body.get("model"), str):
                return self._error(400, f"model must be a string; use one of {sorted(table)}")
            slot = table.get(body["model"])
            if slot is None:
                return self._error(404, f"unknown model {body.get('model')!r}; use one of {sorted(table)}",
                                   "model_not_found")
            body["lora"] = [{"id": i, "scale": 1.0 if i == slot else 0.0} for i in range(count)]
            try:
                encoded = json.dumps(body).encode()
            except (ValueError, RecursionError):
                return self._error(400, "request body is not JSON")
            request = urllib.request.Request(backend + self.path, data=encoded,
                                             headers={"Content-Type": "application/json"}, method="POST")
            try:
                response = urllib.request.urlopen(request, timeout=600)
            except urllib.error.HTTPError as exc:
                response = exc
            except OSError as exc:
                return self._error(502, f"backend unavailable: {exc}", "server_error")
            with response:
                self.send_response(response.status)
                self.send_header("Content-Type", response.headers.get("Content-Type", "application/json"))
                self.end_headers()
                while chunk := response.read1(1 << 16):
                    self.wfile.write(chunk)
                    self.wfile.flush()

    return Proxy((host, port), Handler, MAX_CLIENTS if limit is None else limit)


def stop(process, grace=None):
    with defer_interrupts(reraise=False):
        if process.poll() is not None:
            return process.returncode
        process.terminate()
        try:
            return process.wait(timeout=STOP_GRACE if grace is None else grace)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait()


def launch(exe, base, verified, extra=(), log=None, owner=None):
    port = free_port()
    url = f"http://{LOOPBACK}:{port}"
    cmd = server_command(exe, base, verified, LOOPBACK, port, extra)
    process = None
    try:
        with defer_interrupts(reraise=True):
            process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=child_env())
            if owner is not None:
                owner(process)
        wait_healthy(url, process)
        check_backend(url, verified)
        _set_scales(url, len(verified))
    except BaseException:
        if process is not None:
            stop(process)
        raise
    return process, url


def find_executable(name, given=None):
    if given:
        if not Path(given).is_file():
            raise ServeError(f"{given} not found")
        return str(given)
    from shutil import which
    found = which(name)
    if not found:
        raise ServeError(f"{name} not on PATH; install llama.cpp or pass its path")
    return found
