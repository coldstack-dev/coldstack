import http.client
import json
import re
import os
import signal
import socket
from ipaddress import IPv4Address
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_bridge import OUTLINE

from cold_cartridge import bundle, serve
from cold_cartridge.bridge import extract_voice_beats


class FakeLlama:
    """Stands in for llama-server: records request bodies, lists adapters, streams on request."""

    def __init__(self, adapters, delay=0.0, reply=None):
        self.adapters, self.bodies, self.delay, self.reply = adapters, [], delay, reply
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload, kind="application/json"):
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/health":
                    return self._send(200, {"status": "ok"})
                self._send(200, [{"id": i, "path": p, "scale": 0.0} for i, p in enumerate(owner.adapters)])

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.bodies.append((self.path, body))
                time.sleep(owner.delay)
                if body.get("max_tokens") == -1:
                    return self._send(400, {"error": {"message": "bad max_tokens"}})
                if body.get("stream") and owner.reply:
                    active = [a["id"] for a in body["lora"] if a["scale"] == 1.0]
                    deltas = [{"choices": [{"index": 0, "delta": {"content": piece}}]}
                              for piece in re.findall(r"\S+\s*", owner.reply(active, body))]
                    deltas.append({"choices": [], "usage": {"total_tokens": 9}})
                    events = "".join(f"data: {json.dumps(d)}\n\n" for d in deltas).encode() + b"data: [DONE]\n\n"
                    return self._send(200, events, "text/event-stream")
                if body.get("stream"):
                    events = b"".join(b'data: {"n": %d}\n\n' % i for i in range(3)) + b"data: [DONE]\n\n"
                    return self._send(200, events, "text/event-stream")
                active = [a["id"] for a in body["lora"] if a["scale"] == 1.0]
                content = owner.reply(active, body) if owner.reply else f"adapter {active}"
                self._send(200, {"choices": [{"message": {"content": content}}]})

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.url = f"http://localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def stack(two):
    backend = FakeLlama([str(v.adapter) for v in two])
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}"
    yield url, backend
    proxy.shutdown()
    proxy.server_close()
    backend.close()


def post(url, body):
    request = urllib.request.Request(url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_models_lists_each_cartridge(stack):
    url, _ = stack
    with urllib.request.urlopen(url + "/v1/models") as r:
        data = json.load(r)["data"]
    assert [(m["id"], m["owned_by"]) for m in data] == [("cold/alpha", "tester"), ("cold/beta", "tester")]


@pytest.mark.parametrize("model, scales", [("cold/alpha", [1.0, 0.0]), ("cold/beta", [0.0, 1.0])])
def test_requests_route_to_their_own_adapter(stack, model, scales):
    url, backend = stack
    status, body = post(url + "/v1/chat/completions",
                        {"model": model, "messages": [{"role": "user", "content": "hi"}]})
    assert status == 200
    path, sent = backend.bodies[-1]
    assert path == "/v1/chat/completions"
    assert sent["lora"] == [{"id": 0, "scale": scales[0]}, {"id": 1, "scale": scales[1]}]
    assert sent["messages"] == [{"role": "user", "content": "hi"}]
    assert json.loads(body)["choices"][0]["message"]["content"] == f"adapter [{scales.index(1.0)}]"


def test_interleaved_requests_keep_their_routes(stack):
    url, backend = stack
    for model in ("cold/beta", "cold/alpha", "cold/beta"):
        post(url + "/v1/completions", {"model": model, "prompt": "x"})
    assert [[a["scale"] for a in b["lora"]] for _, b in backend.bodies] == [[0.0, 1.0], [1.0, 0.0], [0.0, 1.0]]


def test_unknown_model_is_404_and_never_reaches_backend(stack):
    url, backend = stack
    status, body = post(url + "/v1/chat/completions", {"model": "gpt-4", "messages": []})
    assert status == 404
    assert json.loads(body)["error"]["type"] == "model_not_found"
    assert backend.bodies == []


def test_streaming_is_passed_through(stack):
    url, _ = stack
    status, body = post(url + "/v1/chat/completions", {"model": "cold/alpha", "stream": True, "messages": []})
    assert status == 200
    assert body.count(b"data: ") == 4 and body.endswith(b"data: [DONE]\n\n")


def test_streamed_replies_keep_the_event_stream_type_and_are_not_cached(stack):
    url, _ = stack
    body = {"model": "cold/alpha", "stream": True, "messages": []}
    json_body = {"Content-Type": "application/json"}
    request = urllib.request.Request(url + "/v1/chat/completions", data=json.dumps(body).encode(), method="POST",
                                     headers=json_body)
    with urllib.request.urlopen(request, timeout=10) as r:
        assert r.headers["Content-Type"] == "text/event-stream" and r.headers["Cache-Control"] == "no-cache"
    request = urllib.request.Request(url + "/v1/chat/completions", method="POST", headers=json_body,
                                     data=json.dumps(dict(body, stream=False)).encode())
    with urllib.request.urlopen(request, timeout=10) as r:
        assert r.headers["Content-Type"] == "application/json" and r.headers["Cache-Control"] is None


def test_backend_errors_are_relayed(stack):
    url, _ = stack
    status, body = post(url + "/v1/completions", {"model": "cold/alpha", "prompt": "x", "max_tokens": -1})
    assert status == 400
    assert json.loads(body)["error"]["message"] == "bad max_tokens"


def test_bad_json_and_other_paths(stack):
    url, _ = stack
    request = urllib.request.Request(url + "/v1/chat/completions", data=b"{nope", method="POST")
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(request)
    assert exc.value.code == 400
    status, _ = post(url + "/v1/embeddings", {"model": "cold/alpha"})
    assert status == 404


def test_check_backend_accepts_matching_adapters(two):
    backend = FakeLlama([str(v.adapter) for v in two])
    try:
        serve.check_backend(backend.url, two)
    finally:
        backend.close()


@pytest.mark.parametrize("order", ["swapped", "missing", "foreign"])
def test_check_backend_rejects_other_adapters(two, env, order):
    paths = [str(v.adapter) for v in two]
    paths = {"swapped": list(reversed(paths)), "missing": paths[:1], "foreign": [paths[0], str(env.adapter)]}[order]
    backend = FakeLlama(paths)
    try:
        with pytest.raises(serve.ServeError, match="differ from the verified cartridges"):
            serve.check_backend(backend.url, two)
    finally:
        backend.close()


def test_duplicate_cartridge_ids_are_refused(env, two):
    copy = bundle.verify(env.make("alpha", out=env.tmp / "again" / "alpha.cold"), env.trust)
    with pytest.raises(serve.ServeError, match="share the id 'alpha'"):
        serve.routes([two[0], copy])


def test_server_command_loads_every_adapter_unapplied(two, env):
    cmd = serve.server_command("llama-server", env.base, two, "localhost", 9000, ["-c", "4096"])
    assert cmd == ["llama-server", "-m", str(env.base), "--host", "localhost", "--port", "9000",
                   "--lora", f"{two[0].adapter},{two[1].adapter}",
                   "--lora-init-without-apply", "-c", "4096"]


def test_server_command_refuses_adapter_path_with_comma(two, env):
    odd = SimpleNamespace(adapter=env.tmp / "a,b" / "adapter.gguf")
    with pytest.raises(serve.ServeError, match="','"):
        serve.server_command("llama-server", env.base, [two[0], odd], "localhost", 9000)


FAKE_SERVER = r'''
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
if os.environ.get("COLD_TEST_PIDFILE"):
    open(os.environ["COLD_TEST_PIDFILE"], "w").write(str(os.getpid()))
if any(k.startswith("LLAMA_ARG_") for k in os.environ):
    raise SystemExit(4)
args = sys.argv[1:]
port = int(args[args.index("--port") + 1])
lora_values = [args[i + 1] for i, a in enumerate(args) if a == "--lora"]
assert len(lora_values) <= 1, "llama-server keeps only the last --lora; pass one comma-separated value"
adapters = lora_values[-1].split(",") if lora_values else []
assert "--lora-init-without-apply" in args
scales = [1.0] * len(adapters)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        self._send({"status": "ok"} if self.path == "/health" else [
            {"id": i, "path": p, "scale": scales[i]} for i, p in enumerate(adapters)])
    def do_POST(self):
        for item in json.loads(self.rfile.read(int(self.headers["Content-Length"]))):
            scales[item["id"]] = item["scale"]
        self._send({"success": True})
HTTPServer(("localhost", port), H).serve_forever()
'''


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-server")
def test_launch_starts_server_and_checks_its_adapters(two, env):
    exe = env.tmp / "fake-llama-server"
    exe.write_text(f"#!{sys.executable}\n{FAKE_SERVER}")
    exe.chmod(0o755)
    process, url = serve.launch(str(exe), env.base, two)
    try:
        serve.check_backend(url, two)
        with urllib.request.urlopen(url + "/lora-adapters") as r:
            assert [a["scale"] for a in json.load(r)] == [0.0, 0.0]
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-server")
def test_launch_reports_a_server_that_exits(two, env):
    exe = env.tmp / "broken-llama-server"
    exe.write_text(f"#!{sys.executable}\nraise SystemExit(3)\n")
    exe.chmod(0o755)
    with pytest.raises(serve.ServeError, match="exited with code 3"):
        serve.launch(str(exe), env.base, two)


def fake_exe(env, name, body):
    exe = env.tmp / name
    exe.write_text(f"#!{sys.executable}\n{body}")
    exe.chmod(0o755)
    return str(exe)


HANG = r'''
import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if os.environ.get("COLD_TEST_PIDFILE"):
    open(os.environ["COLD_TEST_PIDFILE"], "w").write(str(os.getpid()))
time.sleep(600)
'''


def gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


@pytest.mark.parametrize("extra", [
    ["-m", "other.gguf"], ["--lora=evil.gguf"], ["--host", str(IPv4Address(socket.INADDR_ANY))],
    ["-hf", "someone/model"], ["--lora-scaled", "x:1"], ["--port", "1"],
    ["--lora_scaled", "x:1"], ["--override_kv", "k=int:1"], ["--model_url", "https://example.org/m.gguf"],
    ["--spec-draft-model", "draft.gguf"], ["--spec_draft_model", "draft.gguf"],
    ["--models-dir", "models"], ["--models-preset", "preset.ini"], ["--fim-qwen-7b-default"],
    ["--connect"], ["-p", "prompt"], ["-c"], ["-c", "4096", "stray.gguf"],
])
def test_forwarded_arguments_cannot_replace_verified_inputs(two, env, extra):
    with pytest.raises(serve.ServeError, match="not an allowed|requires a value"):
        serve.server_command("llama-server", env.base, two, "localhost", 9000, ["-c", "4096", *extra])


def test_check_extra_normalizes_allowed_options_and_separates_cli_from_server():
    assert serve.check_extra(["--ctx_size", "4096", "--jinja", "-ngl", "0", "--reasoning", "off"], mode="server") == [
        "--ctx-size", "4096", "--jinja", "-ngl", "0", "--reasoning", "off"]
    assert serve.check_extra(["-p", "Review", "-n", "64"], mode="cli") == ["-p", "Review", "-n", "64"]
    with pytest.raises(serve.ServeError, match="not an allowed cli option"):
        serve.check_extra(["-np", "2"], mode="cli")
    with pytest.raises(serve.ServeError, match="not an allowed cli option"):
        serve.check_extra(["--spec-draft-model", "draft.gguf"], mode="cli")


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-server")
def test_launch_hides_llama_arg_environment_from_the_server(two, env, monkeypatch):
    monkeypatch.setenv("LLAMA_ARG_MODEL", str(env.tmp / "other.gguf"))
    process, url = serve.launch(fake_exe(env, "fake-llama-server", FAKE_SERVER), env.base, two)
    try:
        serve.check_backend(url, two)
    finally:
        serve.stop(process)


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_stop_kills_and_reaps_a_child_that_ignores_sigterm(env):
    process = subprocess.Popen([fake_exe(env, "hang", HANG)])
    time.sleep(0.5)
    assert serve.stop(process, grace=0.5) == -signal.SIGKILL
    assert gone(process.pid)


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_launch_that_never_gets_healthy_reaps_an_unresponsive_child(two, env, monkeypatch):
    monkeypatch.setattr(serve, "STARTUP_TIMEOUT", 1)
    monkeypatch.setattr(serve, "STOP_GRACE", 0.5)
    owned = []
    with pytest.raises(serve.ServeError, match="did not become healthy"):
        serve.launch(fake_exe(env, "hang", HANG), env.base, two, owner=owned.append)
    assert owned[0].returncode == -signal.SIGKILL and gone(owned[0].pid)


def cold_serve_cmd(env, *args):
    return [sys.executable, "-c", "import sys; from cold_cartridge.cli import serve_main; sys.exit(serve_main())",
            *map(str, args)]


@pytest.fixture
def child_env(env, monkeypatch):
    pidfile = env.tmp / "child.pid"
    monkeypatch.setenv("COLD_TEST_PIDFILE", str(pidfile))
    monkeypatch.setenv("PYTHONPATH", str(Path(serve.__file__).parent.parent))
    return pidfile


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-server")
def test_failed_proxy_bind_stops_the_launched_server(env, child_env, capsys, monkeypatch):
    from cold_cartridge import cli
    monkeypatch.setattr(serve, "check_listen", lambda host, port: None)
    env.make("alpha")
    busy = socket.socket()
    busy.bind(("localhost", 0))
    busy.listen()
    try:
        code = cli.serve_main([str(env.tmp / "bundles" / "alpha.cold"), "--base", str(env.base),
                               "--trust", str(env.trust_file), "--port", str(busy.getsockname()[1]),
                               "--llama-server", fake_exe(env, "fake-llama-server", FAKE_SERVER)])
    finally:
        busy.close()
    pid = int(child_env.read_text())
    alive = not gone(pid)
    if alive:
        os.kill(pid, signal.SIGKILL)
    assert code == 1
    err = capsys.readouterr().err
    assert "starting llama-server" in err and "FAIL:" in err
    assert not alive


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_during_backend_startup_stops_the_backend(env, child_env, monkeypatch):
    env.make("alpha")
    exe = fake_exe(env, "hang", HANG.replace("signal.SIG_IGN", "signal.SIG_DFL"))
    cmd = cold_serve_cmd(env, env.tmp / "bundles" / "alpha.cold", "--base", env.base, "--trust", env.trust_file,
                         "--llama-server", exe, "--port", 0)
    proxy = subprocess.Popen(cmd, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 20
    while not child_env.exists() or not child_env.read_text():
        assert time.monotonic() < deadline and proxy.poll() is None
        time.sleep(0.05)
    pid = int(child_env.read_text())
    proxy.send_signal(signal.SIGTERM)
    try:
        proxy.wait(timeout=20)
    finally:
        if not gone(pid):
            os.kill(pid, signal.SIGKILL)
    assert gone(pid)


def raw(url, head, body=b"", timeout=5):
    host, port = url.split("//")[1].split(":")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        s.sendall(head.encode() + b"\r\n" + body)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return int(data.split(b" ", 2)[1]), data


@pytest.mark.parametrize("headers, status", [
    ("Content-Length: abc\r\n", 400),
    ("Content-Length: 2\r\nContent-Length: 2\r\n", 400),
    ("Transfer-Encoding: chunked\r\n", 411),
    ("", 411),
    (f"Content-Length: {serve.BODY_LIMIT + 1}\r\n", 413),
])
def test_ambiguous_or_oversized_framing_is_refused(stack, headers, status):
    url, backend = stack
    code, _ = raw(url, f"POST /v1/completions HTTP/1.1\r\nHost: x\r\n{headers}", b"{}")
    assert code == status
    assert backend.bodies == []


@pytest.mark.parametrize("model", [["cold/alpha"], {"id": 1}, 7, None])
def test_non_string_model_is_a_clean_400(stack, model):
    url, backend = stack
    status, body = post(url + "/v1/chat/completions", {"model": model, "messages": []})
    assert status == 400 and "model must be a string" in json.loads(body)["error"]["message"]
    assert backend.bodies == []


def test_slow_body_times_out(two, monkeypatch):
    monkeypatch.setattr(serve, "READ_TIMEOUT", 0.5)
    proxy = serve.make_proxy("http://localhost:9", two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        started = time.monotonic()
        code, _ = raw(f"http://localhost:{proxy.server_address[1]}",
                      "POST /v1/completions HTTP/1.1\r\nContent-Length: 50\r\n", b'{"mo')
        assert code == 408 and time.monotonic() - started < 4
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_open_connections_are_bounded(two):
    proxy = serve.make_proxy("http://localhost:9", two, limit=1)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    port = proxy.server_address[1]
    holder = socket.create_connection(("localhost", port))
    try:
        holder.sendall(b"POST /v1/completions HTTP/1.1\r\n")
        time.sleep(0.3)
        code, body = raw(f"http://localhost:{port}", "GET /v1/models HTTP/1.1\r\n")
        assert code == 503 and b"too many open requests" in body
    finally:
        holder.close()
        proxy.shutdown()
        proxy.server_close()


def test_health_reports_backend_availability(two):
    backend = FakeLlama([str(v.adapter) for v in two])
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/health"
    try:
        with urllib.request.urlopen(url) as r:
            assert r.status == 200
        backend.close()
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(url)
        assert exc.value.code == 503
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_empty_listen_host_is_refused(two):
    with pytest.raises(serve.ServeError, match="must not be empty"):
        serve.make_proxy("http://localhost:9", two, host="")


def test_concurrent_requests_keep_their_own_adapter(two):
    backend = FakeLlama([str(v.adapter) for v in two], delay=0.2)
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/v1/chat/completions"
    models = ["cold/alpha", "cold/beta"] * 6
    answers = [None] * len(models)

    def ask(i):
        answers[i] = post(url, {"model": models[i], "messages": []})

    threads = [threading.Thread(target=ask, args=(i,)) for i in range(len(models))]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    try:
        assert time.monotonic() - started < 0.2 * len(models) * 0.75
        for model, (status, body) in zip(models, answers):
            assert status == 200
            want = [0] if model == "cold/alpha" else [1]
            assert json.loads(body)["choices"][0]["message"]["content"] == f"adapter {want}"
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_slow_headers_exceeding_wall_clock_budget_time_out(two, monkeypatch):
    monkeypatch.setattr(serve, "READ_TIMEOUT", 0.4)
    proxy = serve.make_proxy("http://localhost:9", two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        started = time.monotonic()
        with socket.create_connection(("localhost", proxy.server_address[1]), timeout=5) as s:
            s.sendall(b"POST /v1/completions HTTP/1.1\r\n")
            for i in range(6):
                time.sleep(0.12)
                try:
                    s.sendall(f"X-Pad-{i}: 1\r\n".encode())
                except OSError:
                    break
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        assert int(data.split(b" ", 2)[1]) == 408
        assert time.monotonic() - started < 3.0
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_final_body_read_completing_after_deadline_is_rejected(two, monkeypatch):
    monkeypatch.setattr(serve, "READ_TIMEOUT", 0.4)
    backend = FakeLlama([str(v.adapter) for v in two])
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    payload = b'{"model":"cold/alpha"}'
    try:
        with socket.create_connection(("localhost", proxy.server_address[1]), timeout=5) as s:
            head = f"POST /v1/completions HTTP/1.1\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
            s.sendall(head + payload[:10])
            time.sleep(0.25)
            s.sendall(payload[10:15])
            time.sleep(0.25)
            try:
                s.sendall(payload[15:])
            except OSError:
                pass
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        assert int(data.split(b" ", 2)[1]) == 408
        assert backend.bodies == []
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_huge_decimal_content_length_and_deep_json_return_client_errors(stack):
    url, backend = stack
    code, _ = raw(url, f"POST /v1/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {'9' * 5000}\r\n", b"{}")
    assert code == 413
    deep = b"[" * 2500 + b"]" * 2500
    code, _ = raw(url, f"POST /v1/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {len(deep)}\r\n", deep)
    assert code == 400
    assert backend.bodies == []


def test_short_read_body_buffers_by_byte_count(two):
    import tracemalloc
    proxy = serve.make_proxy("http://localhost:9", two)
    try:
        handler = proxy.RequestHandlerClass.__new__(proxy.RequestHandlerClass)
        handler._deadline = time.monotonic() + 10

        class ShortReader:
            def read1(self, n):
                return bytearray(b"ab").__bytes__() if hasattr(bytearray, "__bytes__") else bytes(bytearray(b"ab"))

        handler.rfile = ShortReader()
        tracemalloc.start()
        try:
            data = handler._read_body(20_000)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert bytes(data) == b"ab" * 10_000
        assert peak < 100_000
    finally:
        proxy.server_close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_during_spawn_registration_still_stops_child(two, env, monkeypatch):
    from cold_cartridge import cli
    exe = fake_exe(env, "hang-spawn", HANG)
    real_popen = subprocess.Popen
    spawned = []

    def popen_then_sigterm(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        spawned.append(proc)
        os.kill(os.getpid(), signal.SIGTERM)
        return proc

    monkeypatch.setattr(serve.subprocess, "Popen", popen_then_sigterm)
    monkeypatch.setattr(serve, "STOP_GRACE", 0.3)
    prev = signal.signal(signal.SIGTERM, cli._interrupt)
    owned = []
    try:
        with pytest.raises(KeyboardInterrupt):
            serve.launch(exe, env.base, two, owner=owned.append)
    finally:
        signal.signal(signal.SIGTERM, prev)
        for proc in spawned:
            if not gone(proc.pid):
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait()
    assert len(spawned) == 1
    assert owned == spawned
    assert gone(spawned[0].pid)


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_during_stop_still_kills_and_reaps_child(env):
    from cold_cartridge import cli
    process = subprocess.Popen([fake_exe(env, "hang-stop", HANG)])
    time.sleep(0.3)
    prev = signal.signal(signal.SIGTERM, cli._interrupt)
    timer = threading.Timer(0.15, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        rc = serve.stop(process, grace=0.4)
    finally:
        timer.cancel()
        signal.signal(signal.SIGTERM, prev)
        if not gone(process.pid):
            os.kill(process.pid, signal.SIGKILL)
            process.wait()
    assert rc == -signal.SIGKILL
    assert gone(process.pid)


@pytest.mark.parametrize("prefix", [
    b"",
    b"POST /v1/comp",
    b"POST /v1/completions HTTP/1.1\r\nX-Pad: 1\r\n",
])
def test_timeout_before_or_after_request_line_returns_408_cleanly(two, monkeypatch, prefix):
    monkeypatch.setattr(serve, "READ_TIMEOUT", 0.3)
    proxy = serve.make_proxy("http://localhost:9", two)
    server_errors = []

    def record_error(request, client_address):
        server_errors.append(sys.exc_info()[1])

    proxy.handle_error = record_error
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        started = time.monotonic()
        with socket.create_connection(("localhost", proxy.server_address[1]), timeout=5) as s:
            if prefix:
                s.sendall(prefix)
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        elapsed = time.monotonic() - started
        assert server_errors == []
        assert elapsed < 3.0
        head, _, body = data.partition(b"\r\n\r\n")
        assert int(head.split(b" ", 2)[1]) == 408
        assert json.loads(body) == {
            "error": {"message": "request was not received in time", "type": "invalid_request_error"},
        }
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_proxy_forwards_response_format_json_schema_unchanged(two):
    seen = []

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(json.loads(raw))
            reply = json.dumps({"choices": [{"message": {"content": "{\"ok\":true}"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    backend = ThreadingHTTPServer((serve.LOOPBACK, 0), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    proxy = serve.make_proxy(f"http://localhost:{backend.server_address[1]}", two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    schema = {
        "type": "json_schema",
        "json_schema": {
            "name": "verdict",
            "strict": True,
            "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]},
        },
    }
    try:
        req = urllib.request.Request(
            f"http://localhost:{proxy.server_address[1]}/v1/chat/completions",
            data=json.dumps({
                "model": "cold/alpha",
                "messages": [{"role": "user", "content": "hi"}],
                "response_format": schema,
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
        assert len(seen) == 1
        assert seen[0]["response_format"] == schema
        assert seen[0]["lora"] == [{"id": 0, "scale": 1.0}, {"id": 1, "scale": 0.0}]
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.shutdown()
        backend.server_close()


def _echo_outline(active, body):
    if active == [0]:
        return OUTLINE
    msgs = body["messages"]
    system = [m["content"] for m in msgs if m["role"] == "system"]
    return json.dumps({"system": system, "user": msgs[-1]["content"]})


@pytest.fixture
def pipeline(env):
    verified = [
        bundle.verify(env.make("outliner", prompt_profile={"system_prompt": "OUTLINE_SYS"}), env.trust, env.base),
        bundle.verify(env.make("voice", prompt_profile={"system_prompt": "VOICE_SYS"}), env.trust, env.base),
    ]
    backend = FakeLlama([str(v.adapter) for v in verified], reply=_echo_outline)
    proxy = serve.make_proxy(backend.url, verified)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/v1/chat/completions"
    yield SimpleNamespace(url=url, backend=backend, verified=verified)
    proxy.shutdown()
    proxy.server_close()
    backend.close()


def _chat(url, model="outliner>>voice", **extra):
    status, raw = post(url, {"model": model, "messages": [{"role": "user", "content": "brief"}], **extra})
    return status, json.loads(raw)


def _final(resp):
    return json.loads(resp["choices"][0]["message"]["content"])


def _no_stage_keys_upstream(backend):
    assert backend.bodies
    for _, body in backend.bodies:
        assert not set(body) & set(serve.STAGE_KEYS)


def test_http_voice_beats_bridge_cleans_stage_one_output(pipeline):
    status, resp = _chat(pipeline.url, cold_stage_bridge="voice_beats")
    assert status == 200
    final = _final(resp)
    assert final == {"system": ["VOICE_SYS"], "user": extract_voice_beats(OUTLINE)}
    assert "# SECTION BEATS" not in final["user"] and "Attribution boundary:" not in final["user"]
    stages = resp["cold_pipeline_stages"]
    assert "bridge" not in stages[0] and stages[1]["bridge"] == "voice_beats"
    _no_stage_keys_upstream(pipeline.backend)


def test_http_without_bridge_keeps_v011_behavior(pipeline):
    status, resp = _chat(pipeline.url)
    assert status == 200
    assert _final(resp) == {"system": ["VOICE_SYS"], "user": OUTLINE}
    assert all("bridge" not in stage for stage in resp["cold_pipeline_stages"])


def test_http_per_stage_bridge_list(pipeline):
    status, resp = _chat(pipeline.url, cold_stage_bridge=[None, "voice_beats_raw"])
    assert status == 200
    assert _final(resp)["user"] == extract_voice_beats(OUTLINE, casual=False, max_bullets=None)
    assert resp["cold_pipeline_stages"][1]["bridge"] == "voice_beats_raw"


def test_http_templates_never_interpolate_other_braces(pipeline):
    template = "Rewrite {prev.__class__} {json: 1} {0} {}:\n{prev}"
    status, resp = _chat(pipeline.url, cold_stage_bridge="voice_beats", cold_stage_user_templates=[None, template])
    assert status == 200
    assert _final(resp)["user"] == "Rewrite {prev.__class__} {json: 1} {0} {}:\n" + extract_voice_beats(OUTLINE)
    _no_stage_keys_upstream(pipeline.backend)


def test_template_without_prev_appends_the_previous_output():
    assert serve._render_stage_template("Rewrite in my voice.", "beats") == "Rewrite in my voice.\n\nbeats"
    assert serve._render_stage_template("{prev} / {prev}", "x") == "x / x"
    with pytest.raises(serve.ServeError):
        serve._render_stage_template(["{prev}"], "x")
    with pytest.raises(serve.ServeError):
        serve._render_stage_template("x" * (serve.MAX_STAGE_TEXT + 1), "x")
    with pytest.raises(serve.ServeError, match="placeholders"):
        serve._render_stage_template("{prev}" * (serve.MAX_STAGE_PREV_REFS + 1), "x")
    with pytest.raises(serve.ServeError, match="exceeds limit"):
        serve._render_stage_template("{prev}{prev}{prev}{prev}", "x" * 40_000)
    with pytest.raises(serve.ServeError, match="exceeds limit"):
        serve._render_stage_template("Prefix", "x" * serve.MAX_RENDERED_STAGE_TEXT)


def test_http_stage_system_prompts_override_profile_only_where_given(pipeline):
    status, resp = _chat(pipeline.url, cold_stage_system_prompts=[None, "CUSTOM_VOICE"])
    assert status == 200
    assert _final(resp)["system"] == ["CUSTOM_VOICE"]
    first = pipeline.backend.bodies[0][1]["messages"]
    assert first[0] == {"role": "system", "content": "OUTLINE_SYS"}

    status, resp = post(pipeline.url, {
        "model": "voice",
        "messages": [{"role": "system", "content": "CALLER"}, {"role": "user", "content": "hi"}],
        "cold_stage_system_prompts": ["STAGE_ONE"],
    })
    assert status == 200
    assert json.loads(json.loads(resp)["choices"][0]["message"]["content"])["system"] == ["STAGE_ONE"]
    _no_stage_keys_upstream(pipeline.backend)


def test_http_single_stage_requests_strip_stage_keys(pipeline):
    status, _ = _chat(pipeline.url, model="voice", cold_stage_bridge="voice_beats",
                      cold_stage_user_templates=[None])
    assert status == 200
    _no_stage_keys_upstream(pipeline.backend)


@pytest.mark.parametrize("extra", [
    {"cold_stage_bridge": "nope"},
    {"cold_stage_bridge": 5},
    {"cold_stage_bridge": {"name": "voice_beats"}},
    {"cold_stage_bridge": [None, "nope"]},
    {"cold_stage_bridge": [None, "voice_beats", "voice_beats"]},
    {"cold_stage_user_templates": "{prev}"},
    {"cold_stage_user_templates": [None, 1]},
    {"cold_stage_user_templates": [None, "x" * (serve.MAX_STAGE_TEXT + 1)]},
    {"cold_stage_user_templates": [None, "{prev}" * (serve.MAX_STAGE_PREV_REFS + 1)]},
    {"cold_stage_user_templates": [None] * (serve.MAX_PIPELINE_STAGES + 1)},
    {"cold_stage_system_prompts": {"0": "x"}},
    {"cold_stage_system_prompts": [None, 7]},
    {"cold_stage_system_prompts": ["x" * (serve.MAX_STAGE_TEXT + 1)]},
    {"cold_stage_bridges": "voice_beats"},
    {"cold_stage_unknown": True},
    {"model": "voice", "cold_stage_bridges": "voice_beats"},
])
def test_http_rejects_bad_stage_controls_before_calling_backend(pipeline, extra):
    status, resp = _chat(pipeline.url, **extra)
    assert status == 400 and resp["error"]["type"] == "invalid_request_error"
    assert pipeline.backend.bodies == []


def test_stack_chat_accepts_names_callables_and_system_prompts(pipeline):
    def shout(text):
        return text.upper()

    resp = serve.stack_chat(pipeline.backend.url, pipeline.verified, "outliner>>voice",
                            [{"role": "user", "content": "brief"}], stage_bridges=shout,
                            stage_user_templates=[None, "{json: 1} {prev.__class__}\n{prev}"],
                            stage_system_prompts=[None, "CUSTOM"])
    assert _final(resp) == {"system": ["CUSTOM"], "user": "{json: 1} {prev.__class__}\n" + OUTLINE.upper()}
    assert resp["cold_pipeline_stages"][1]["bridge"] == "shout"

    resp = serve.stack_chat(pipeline.backend.url, pipeline.verified, "outliner>>voice",
                            [{"role": "user", "content": "brief"}], stage_bridges="voice_beats")
    assert _final(resp)["user"] == extract_voice_beats(OUTLINE)
    _no_stage_keys_upstream(pipeline.backend)


@pytest.mark.parametrize("kwargs", [
    {"stage_bridges": "nope"},
    {"stage_bridges": [None, 3]},
    {"stage_user_templates": [None, b"{prev}"]},
    {"stage_system_prompts": [None, None, None]},
])
def test_stack_chat_rejects_bad_stage_controls(pipeline, kwargs):
    with pytest.raises(serve.ServeError):
        serve.stack_chat(pipeline.backend.url, pipeline.verified, "outliner>>voice",
                         [{"role": "user", "content": "brief"}], **kwargs)
    assert pipeline.backend.bodies == []


def test_stack_chat_rejects_a_bridge_that_returns_non_text(pipeline):
    with pytest.raises(serve.ServeError, match="must return a string"):
        serve.stack_chat(pipeline.backend.url, pipeline.verified, "outliner>>voice",
                         [{"role": "user", "content": "brief"}], stage_bridges=lambda text: None)


def post_with(url, body, headers=None):
    request = urllib.request.Request(url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def scales(sent):
    return [a["scale"] for a in sent["lora"]]


@pytest.mark.parametrize("model, expected", [
    ("base", [0.0, 0.0]), ("none", [0.0, 0.0]), ("cold/none", [0.0, 0.0]), ("cartridge:none", [0.0, 0.0]),
    ("cartridge:beta", [0.0, 1.0]), ("base+alpha", [1.0, 0.0]), ("cold/base+beta", [0.0, 1.0]),
])
def test_model_selects_base_or_cartridge(stack, model, expected):
    url, backend = stack
    status, _ = post(url + "/v1/chat/completions", {"model": model, "messages": [{"role": "user", "content": "hi"}]})
    assert status == 200
    assert scales(backend.bodies[-1][1]) == expected


def test_cartridge_field_and_header_pick_the_adapter(stack):
    url, backend = stack
    msg = [{"role": "user", "content": "hi"}]
    assert post_with(url + "/v1/chat/completions", {"model": "gpt-4o", "cartridge": "beta", "messages": msg})[0] == 200
    sent = backend.bodies[-1][1]
    assert scales(sent) == [0.0, 1.0] and "cartridge" not in sent and sent["model"] == "gpt-4o"
    assert post_with(url + "/v1/completions", {"prompt": "x"}, {"X-Cold-Cartridge": "alpha"})[0] == 200
    assert scales(backend.bodies[-1][1]) == [1.0, 0.0]
    assert post_with(url + "/v1/completions", {"model": "cold/alpha", "prompt": "x"},
                     {"X-Cold-Cartridge": "none"})[0] == 200
    assert scales(backend.bodies[-1][1]) == [0.0, 0.0]
    assert post_with(url + "/v1/completions", {"cartridge": "beta", "prompt": "x"},
                     {"X-Cold-Cartridge": "alpha"})[0] == 200
    assert scales(backend.bodies[-1][1]) == [0.0, 1.0]


@pytest.mark.parametrize("body, headers, code", [
    ({"cartridge": "gamma", "prompt": "x"}, None, 404),
    ({"prompt": "x"}, {"X-Cold-Cartridge": "gamma"}, 404),
    ({"cartridge": "", "prompt": "x"}, None, 400),
    ({"cartridge": 7, "prompt": "x"}, None, 400),
    ({"prompt": "x"}, None, 400),
])
def test_bad_or_missing_cartridge_never_reaches_backend(stack, body, headers, code):
    url, backend = stack
    status, raw = post_with(url + "/v1/completions", body, headers)
    assert status == code
    assert "error" in json.loads(raw)
    assert backend.bodies == []


def test_adapter_switch_turns_off_prompt_cache(stack):
    url, backend = stack
    for model in ("cold/alpha", "cold/alpha", "cold/beta", "base", "base", "alpha+beta", "cold/alpha"):
        post(url + "/v1/chat/completions", {"model": model, "cache_prompt": True,
                                            "messages": [{"role": "user", "content": "same prefix"}]})
    assert [b["cache_prompt"] for _, b in backend.bodies] == [True, True, False, False, True, False, False]


def test_pipeline_stages_turn_off_prompt_cache_on_switch(stack):
    url, backend = stack
    status, body = post(url + "/v1/chat/completions",
                        {"model": "base>>alpha", "messages": [{"role": "user", "content": "draft"}]})
    assert status == 200
    assert [scales(b) for _, b in backend.bodies] == [[0.0, 0.0], [1.0, 0.0]]
    assert "cache_prompt" not in backend.bodies[0][1] and backend.bodies[1][1]["cache_prompt"] is False
    assert json.loads(body)["cold_pipeline_stages"][0]["adapters"] == []


def test_cartridges_endpoint_lists_hot_swappable_adapters(stack, two):
    url, _ = stack
    with urllib.request.urlopen(url + "/v1/cartridges") as r:
        data = json.load(r)
    assert data["base_aliases"] == ["base", "none"]
    assert [(c["id"], c["model"], c["base_sha256"]) for c in data["data"]] == [
        (v.manifest["id"], "cold/" + v.manifest["id"], v.manifest["base"]["sha256"]) for v in two]
    assert all(c["adapter_bytes"] > 0 for c in data["data"])


def test_a_cartridge_named_base_wins_over_the_alias(env):
    verified = [bundle.verify(env.make("base"), env.trust)]
    assert serve.parse_model_spec("base", serve.routes(verified)) == [[(0, 1.0)]]


def test_concurrent_cross_adapter_requests_never_bypass_cache_switch_guard(two):
    entered_alpha = threading.Event()
    release_alpha = threading.Event()

    def slow_reply(active, body):
        if active == [0] and not entered_alpha.is_set():
            entered_alpha.set()
            release_alpha.wait(timeout=5)
        return f"adapter {active}"

    backend = FakeLlama([str(v.adapter) for v in two], reply=slow_reply)
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/v1/chat/completions"
    results = {}

    def run_req(name, model):
        results[name] = post(url, {"model": model, "cache_prompt": True,
                                   "messages": [{"role": "user", "content": "same"}]})

    try:
        t1 = threading.Thread(target=run_req, args=("alpha1", "cold/alpha"))
        t1.start()
        assert entered_alpha.wait(timeout=5)
        t2 = threading.Thread(target=run_req, args=("beta", "cold/beta"))
        t2.start()
        time.sleep(0.05)
        release_alpha.set()
        t1.join(timeout=5)
        t2.join(timeout=5)
        t3 = threading.Thread(target=run_req, args=("alpha2", "cold/alpha"))
        t3.start()
        t3.join(timeout=5)

        assert all(results[k][0] == 200 for k in ("alpha1", "beta", "alpha2"))
        observed = [(scales(b), b.get("cache_prompt")) for _, b in backend.bodies]
        assert observed == [([1.0, 0.0], True), ([0.0, 1.0], False), ([1.0, 0.0], False)]
    finally:
        release_alpha.set()
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_overtaking_same_adapter_request_also_disables_cache_during_switch(two):
    entered_beta1 = threading.Event()
    release_beta1 = threading.Event()

    def reply(active, body):
        if active == [1] and not entered_beta1.is_set():
            entered_beta1.set()
            release_beta1.wait(timeout=5)
        return f"adapter {active}"

    backend = FakeLlama([str(v.adapter) for v in two], reply=reply)
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/v1/chat/completions"
    results = {}

    def run_req(name, model):
        results[name] = post(url, {"model": model, "cache_prompt": True,
                                   "messages": [{"role": "user", "content": "same"}]})

    try:
        assert post(url, {"model": "cold/alpha", "cache_prompt": True,
                          "messages": [{"role": "user", "content": "same"}]})[0] == 200
        t1 = threading.Thread(target=run_req, args=("beta1", "cold/beta"))
        t1.start()
        assert entered_beta1.wait(timeout=5)
        t2 = threading.Thread(target=run_req, args=("beta2", "cold/beta"))
        t2.start()
        t2.join(timeout=5)
        release_beta1.set()
        t1.join(timeout=5)
        assert post(url, {"model": "cold/beta", "cache_prompt": True,
                          "messages": [{"role": "user", "content": "same"}]})[0] == 200

        assert results["beta1"][0] == 200 and results["beta2"][0] == 200
        observed = [(scales(b), b.get("cache_prompt")) for _, b in backend.bodies]
        # Alpha(True), both overlapping Betas(False), then steady-state Beta3(True)
        assert observed == [([1.0, 0.0], True), ([0.0, 1.0], False), ([0.0, 1.0], False), ([0.0, 1.0], True)]
    finally:
        release_beta1.set()
        proxy.shutdown()
        proxy.server_close()
        backend.close()


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-server")
def test_a_port_in_use_fails_before_llama_server_starts(env, child_env, capsys):
    from cold_cartridge import cli
    env.make("alpha")
    busy = socket.socket()
    busy.bind(("localhost", 0))
    busy.listen()
    port = busy.getsockname()[1]
    try:
        code = cli.serve_main([str(env.tmp / "bundles" / "alpha.cold"), "--base", str(env.base),
                               "--trust", str(env.trust_file), "--port", str(port),
                               "--llama-server", fake_exe(env, "fake-llama-server", FAKE_SERVER)])
    finally:
        busy.close()
    err = capsys.readouterr().err
    assert code == 1 and f"FAIL: cannot listen on 127.0.0.1:{port}" in err and "--port" in err
    assert "starting llama-server" not in err and not child_env.exists()


def test_a_second_listener_on_the_same_port_is_refused(two):
    assert serve.Proxy.allow_reuse_address is (os.name != "nt")
    proxy = serve.make_proxy("http://localhost:9", two)
    try:
        with pytest.raises(serve.ServeError, match="cannot listen on"):
            serve.check_listen(serve.LOOPBACK, proxy.server_address[1])
        with pytest.raises(OSError):
            serve.make_proxy("http://localhost:9", two, port=proxy.server_address[1])
    finally:
        proxy.server_close()
    serve.check_listen(serve.LOOPBACK, proxy.server_address[1])


def send(url, method, path, headers, body=b""):
    port = url.rsplit(":", 1)[1]
    lines = [f"{method} {path} HTTP/1.1", *(f"{k}: {v.replace('PORT', port)}" for k, v in headers.items())]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    code, data = raw(url, "\r\n".join(lines) + "\r\n", body)
    return code, json.loads(data.partition(b"\r\n\r\n")[2])


CHAT = json.dumps({"model": "cold/alpha", "messages": [{"role": "user", "content": "hi"}]}).encode()
JSON_BODY = {"Content-Type": "application/json"}


@pytest.mark.parametrize("headers", [
    {"Host": "evil.example"},
    {"Host": "evil.example:PORT"},
    {"Host": "localhost.evil.example:PORT"},
    {"Host": "localhost:1"},
    {"Host": "localhost:PORT:1"},
    {"Host": "localhost:PORT", "Origin": "https://evil.example"},
    {"Host": "localhost:PORT", "Origin": "http://localhost:1"},
    {"Host": "localhost:PORT", "Origin": "http://127.0.0.1:PORT"},
    {"Host": "localhost:PORT", "Origin": "null"},
    {"Origin": "http://localhost:PORT"},
])
def test_requests_from_other_sites_are_refused(stack, headers):
    url, backend = stack
    for method, path, extra, body in (("GET", "/v1/models", {}, b""), ("GET", "/", {}, b""),
                                      ("POST", "/v1/chat/completions", JSON_BODY, CHAT)):
        code, reply = send(url, method, path, {**headers, **extra}, body)
        assert code == 403 and reply["error"]["type"] == "invalid_request_error"
        assert any(word in reply["error"]["message"] for word in ("Host header", "other sites"))
    assert backend.bodies == []


@pytest.mark.parametrize("headers", [
    {},
    {"Host": "localhost:PORT"},
    {"Host": "LocalHost:PORT"},
    {"Host": "127.0.0.1:PORT"},
    {"Host": "[::1]:PORT"},
    {"Host": "localhost"},
    {"Host": "localhost:PORT", "Origin": "http://localhost:PORT"},
    {"Host": "127.0.0.1:PORT", "Origin": "http://127.0.0.1:PORT"},
])
def test_requests_addressed_to_this_server_are_answered(stack, headers):
    url, backend = stack
    assert send(url, "GET", "/v1/models", headers)[0] == 200
    assert send(url, "POST", "/v1/chat/completions", {**headers, **JSON_BODY}, CHAT)[0] == 200
    assert len(backend.bodies) == 1


@pytest.mark.parametrize("kind, status", [(None, 415), ("text/plain", 415), ("application/x-www-form-urlencoded", 415),
                                          ("multipart/form-data", 415), ("application/json", 200),
                                          ("Application/JSON; charset=utf-8", 200)])
def test_post_needs_a_json_content_type(stack, kind, status):
    url, backend = stack
    code, reply = send(url, "POST", "/v1/chat/completions", {"Content-Type": kind} if kind else {}, CHAT)
    assert code == status and len(backend.bodies) == (status == 200)
    if status == 415:
        assert reply == {"error": {"message": "send Content-Type: application/json", "type": "invalid_request_error"}}


def test_a_listener_on_every_address_accepts_local_names_and_blocks_dns_rebinding(two):
    backend = FakeLlama([str(v.adapter) for v in two])
    proxy = serve.make_proxy(backend.url, two, host=str(IPv4Address(socket.INADDR_ANY)))
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}"
    local_host = socket.gethostname().strip().lower()
    try:
        local = {"Host": f"{local_host}:PORT", **JSON_BODY}
        assert send(url, "POST", "/v1/chat/completions", local, CHAT)[0] == 200
        assert send(url, "POST", "/v1/chat/completions", {**local, "Origin": f"http://{local_host}:PORT"}, CHAT)[0] == 200
        assert send(url, "POST", "/v1/chat/completions", {**local, "Origin": "http://evil.example"}, CHAT)[0] == 403
        # DNS rebinding: attacker controls both Host and Origin, must still be 403 refused on 0.0.0.0.
        rebind = {"Host": "attacker.example:PORT", "Origin": "http://attacker.example:PORT"}
        assert send(url, "GET", "/v1/models", rebind)[0] == 403
        assert send(url, "POST", "/v1/chat/completions", {**rebind, **JSON_BODY}, CHAT)[0] == 403
        assert len(backend.bodies) == 2
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_a_named_listen_host_is_the_only_extra_name_answered():
    assert serve._listen_names("192.168.1.5") == {"192.168.1.5"}
    assert serve._listen_names("My-Box.lan") == {"my-box.lan"}
    assert serve._listen_names("localhost") == serve._listen_names("127.0.0.1") == serve.LOCAL_NAMES
    for wild in ("0.0.0.0", "::"):
        allowed = serve._listen_names(wild)
        assert allowed is not None and serve.LOCAL_NAMES.issubset(allowed)
        assert "attacker.example" not in allowed


def hang_up(url, body, after):
    """Send a chat request, wait for `after`, then reset the connection the way a closed browser tab does."""
    host, port = url.split("//")[1].split(":")
    s = socket.create_connection((host, int(port)), timeout=5)
    s.sendall(f"POST /v1/chat/completions HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\n"
              f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    after(s)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()


def wait_for(check, what, timeout=10):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.02)


def one_slot_proxy(backend, verified):
    """A proxy with one request slot that records every error a handler lets escape."""
    proxy = serve.make_proxy(backend.url, verified, limit=1)
    errors = []
    proxy.handle_error = lambda request, client_address: errors.append(sys.exc_info()[1])
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}"

    def idle():
        try:
            with urllib.request.urlopen(url + "/v1/models", timeout=5) as r:
                return r.status == 200
        except OSError:
            return False

    return proxy, url, errors, idle


@pytest.mark.parametrize("stream", [True, False])
def test_a_client_that_hangs_up_mid_reply_ends_the_request_quietly(two, stream):
    backend = FakeLlama([str(v.adapter) for v in two], delay=0.4)
    proxy, url, errors, idle = one_slot_proxy(backend, two)
    try:
        hang_up(url, json.dumps({"model": "cold/alpha", "stream": stream, "messages": []}).encode(),
                lambda s: wait_for(lambda: backend.bodies, "the backend call"))
        wait_for(idle, "the request slot")
        assert errors == [] and len(backend.bodies) == 1
        assert post(url + "/v1/chat/completions", {"model": "cold/beta", "messages": []})[0] == 200
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_a_cross_adapter_request_waits_a_bounded_time_then_gets_a_503(two, monkeypatch):
    monkeypatch.setattr(serve, "SWITCH_TIMEOUT", 0.2)
    backend = FakeLlama([str(v.adapter) for v in two], delay=1.2)
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    url = f"http://localhost:{proxy.server_address[1]}/v1/chat/completions"
    first = []
    slow = threading.Thread(target=lambda: first.append(post(url, {"model": "cold/alpha", "messages": []})))
    try:
        slow.start()
        wait_for(lambda: backend.bodies, "the first backend call")
        started = time.monotonic()
        same = threading.Thread(target=lambda: first.append(post(url, {"model": "cold/alpha", "messages": []})))
        same.start()
        status, body = post(url, {"model": "cold/beta", "messages": []})
        waited = time.monotonic() - started
        assert status == 503 and 0.2 <= waited < 1.0
        assert json.loads(body) == {"error": {"message": "another cartridge is still answering; try again in a moment",
                                              "type": "server_error"}}
        slow.join(10)
        same.join(10)
        assert [status for status, _ in first] == [200, 200]
        assert [scales(sent) for _, sent in backend.bodies] == [[1.0, 0.0], [1.0, 0.0]]
        assert post(url, {"model": "cold/beta", "messages": []})[0] == 200
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_invalid_or_ambiguous_model_never_reaches_backend(stack):
    url, backend = stack
    for model in ("cold/", "cold/Alpha", "cold/alpha/", "cold/missing"):
        status, body = post(url + "/v1/completions", {"model": model, "prompt": "x"})
        assert status == 404 and json.loads(body)["error"]["type"] == "model_not_found"
    for data in (b'{"model":"cold/alpha","model":"cold/beta"}',
                 b'{"model":"cold/alpha","temperature":NaN}', b'{"model":"cold/alpha","temperature":1e400}'):
        status, _ = raw(url, "POST /v1/completions HTTP/1.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(data)}\r\n", data)
        assert status == 400
    assert backend.bodies == []


def test_concurrent_routes_replace_client_scales_on_both_endpoints(env):
    ids = ["alpha", "beta", "gamma"]
    verified = [bundle.verify(env.make(cid), env.trust, env.base) for cid in ids]
    backend = FakeLlama([str(v.adapter) for v in verified])
    proxy = serve.make_proxy(backend.url, verified)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    start = threading.Barrier(len(ids))

    def request(slot):
        url = f"http://{proxy.server_address[0]}:{proxy.server_address[1]}"
        for path in serve.ROUTED:
            start.wait(timeout=5)
            body = {"model": "cold/" + ids[slot], "lora": [{"id": (slot + 1) % len(ids), "scale": 1.0}]}
            body.update({"prompt": "x"} if path == "/v1/completions" else {"messages": []})
            status, data = post(url + path, body)
            assert status == 200
            assert json.loads(data)["choices"][0]["message"]["content"] == f"adapter [{slot}]"

    try:
        with ThreadPoolExecutor(max_workers=len(ids)) as pool:
            list(pool.map(request, range(len(ids))))
        assert len(backend.bodies) == len(ids) * len(serve.ROUTED)
        for _, sent in backend.bodies:
            assert sent["lora"] == [{"id": i, "scale": float(sent["model"] == "cold/" + cid)}
                                     for i, cid in enumerate(ids)]
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


@pytest.mark.parametrize("fault,expected", [
    ("disconnect", 502), ("invalid-response", 502), ("empty-body", 502),
    ("header-timeout", 504), ("body-timeout", 504),
])
def test_backend_failure_is_a_gateway_error_and_next_request_recovers(stack, monkeypatch, fault, expected):
    url, backend = stack
    release = threading.Event()

    def fail(handler):
        handler.rfile.read(int(handler.headers["Content-Length"]))
        if fault == "invalid-response":
            handler.wfile.write(b"invalid response\r\n\r\n")
        if fault in ("empty-body", "body-timeout"):
            handler.send_response(200)
            handler.send_header("Content-Length", "12")
            handler.end_headers()
        if fault.endswith("timeout"):
            release.wait(2)

    endpoint = url + "/v1/completions"
    try:
        with monkeypatch.context() as patch:
            patch.setattr(serve, "BACKEND_TIMEOUT", 0.2, raising=False)
            patch.setattr(backend.server.RequestHandlerClass, "do_POST", fail)
            try:
                status, data = post(endpoint, {"model": "cold/alpha", "prompt": "x"})
            except http.client.HTTPException as exc:
                pytest.fail(f"proxy closed without a gateway response: {exc}")
            assert status == expected
            assert json.loads(data)["error"]["type"] == "server_error"
    finally:
        release.set()
    status, data = post(endpoint, {"model": "cold/beta", "prompt": "x"})
    assert status == 200 and json.loads(data)["choices"][0]["message"]["content"] == "adapter [1]"


def test_interrupted_response_is_detectably_incomplete(stack, monkeypatch):
    url, backend = stack

    def partial(handler):
        handler.rfile.read(int(handler.headers["Content-Length"]))
        handler.send_response(200)
        handler.send_header("Content-Length", "12")
        handler.end_headers()
        handler.wfile.write(b'{"choices":')

    monkeypatch.setattr(backend.server.RequestHandlerClass, "do_POST", partial)
    with pytest.raises(http.client.IncompleteRead):
        post(url + "/v1/completions", {"model": "cold/alpha", "prompt": "x"})


def test_malformed_backend_path_is_a_clean_failure(two, monkeypatch):
    loaded = [{"id": i, "path": str(v.adapter)} for i, v in enumerate(two)]
    loaded[1]["path"] = None
    monkeypatch.setattr(serve, "_get_json", lambda url: loaded)
    with pytest.raises(serve.ServeError, match="unexpected"):
        serve.check_backend("unused", two)


@pytest.fixture
def python_server(monkeypatch):
    command = serve.server_command
    monkeypatch.setattr(serve, "server_command",
                        lambda *args: [sys.executable, "-c", FAKE_SERVER, *command(*args)[1:]])


def test_launch_rechecks_inventory_after_reset(two, env, monkeypatch, python_server):
    get_json = serve._get_json
    children = []

    def inventory(url):
        loaded = get_json(url)
        return loaded[:1] if all(a["scale"] == 0 for a in loaded) else loaded

    monkeypatch.setattr(serve, "_get_json", inventory)
    try:
        with pytest.raises(serve.ServeError, match="differ"):
            serve.launch(str(env.runtime), env.base, two, owner=children.append)
        assert len(children) == 1 and children[0].poll() is not None
    finally:
        for child in children:
            serve.stop(child)
