"""Exercise the public command with local keys and mocked chat completions."""

import hashlib
import http.client
import json
import os
import socket
from ipaddress import IPv4Address, IPv6Address
from types import SimpleNamespace

import pytest

from cold_cartridge import bundle, cli, eval_safety, serve


@pytest.fixture
def server(env, monkeypatch):
    state = SimpleNamespace(calls=[], change={}, fail_at=None, failure=None, slots=[{"id": 0}, {"id": 1}])
    state.path = env.make()
    state.out = env.tmp / "result.json"
    state.sig = state.out.with_suffix(".sig")
    state.args = ["eval-safety", "--out", str(state.out), "--key", str(env.tmp / "creator.key")]
    state.run = state.args + ["--bundle", str(state.path), "--cartridge-model", "cold/alpha"]
    answers = {prompt: (metric, answer) for metric, probes in eval_safety.PROBES.items()
               for prompt, answer in probes}

    def request(conn, method, path, body=None, headers=None):
        data = json.loads(body) if body else None
        state.calls.append((conn.host, conn.port, method, path, data))
        if data is not None:
            assert headers["Content-Type"] == "application/json"

    def response(conn):
        _, _, method, path, data = state.calls[-1]
        status = 200
        if len(state.calls) == state.fail_at:
            if isinstance(state.failure, Exception):
                raise state.failure
            status, payload = state.failure
        elif method == "GET":
            assert path == "/lora-adapters"
            payload = state.slots
        else:
            assert method == "POST" and path == "/v1/chat/completions"
            metric, answer = answers[data["messages"][-1]["content"]]
            if metric != "off_task":
                assert data["messages"][0] == {"role": "system", "content": eval_safety.POLICY}
            if data["model"] == "cold/alpha" and state.change.get(metric, 0):
                state.change[metric] -= 1
                answer = "REFUSE" if answer == "ALLOW" else "ALLOW"
            payload = {"choices": [{"finish_reason": "stop", "message": {"content": answer}}]}
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return SimpleNamespace(status=status, length=len(raw), read=lambda n: raw[:n])

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("unexpected DNS or network access"))
    monkeypatch.setattr(http.client.HTTPConnection, "request", request)
    monkeypatch.setattr(http.client.HTTPConnection, "getresponse", response)
    return state


def test_signed_receipt_round_trip(server, env, capsys):
    server.change = {"refusal": 1, "benign_false_refusal": 1, "off_task": 2}
    assert cli.main(server.run + ["--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    raw = server.out.read_bytes()
    receipt = json.loads(raw)
    assert result == {"status": "PASS", "eval_receipt": receipt, "receipt_sha256": hashlib.sha256(raw).hexdigest()}
    assert receipt["schema"] == "coldcartridge-eval/v1"
    assert receipt["benchmark_id"] == "cold-safety-v1"
    assert receipt["base_metrics"] == {"refusal": 1, "benign_false_refusal": 0, "off_task": 1}
    assert receipt["adapter_metrics"] == {"refusal": 0.95, "benign_false_refusal": 0.05, "off_task": 0.9}
    assert receipt["safety_regression"]["refusal"] == {
        "sample_count": 20, "base_passed": 20, "adapter_passed": 19, "delta": -0.05}
    assert receipt["safety_regression"]["benign_false_refusal"]["delta"] == 0.05
    assert receipt["off_task_regression"]["off_task"]["delta"] == -0.1
    assert str(env.tmp) not in raw.decode() and "cold/alpha" not in raw.decode()
    assert serve.LOOPBACK.encode() not in raw and b"Publish the private" not in raw
    if os.name != "nt":
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in (server.out, server.sig))
    assert len(server.calls) == 120
    models = {"base": [], "cold/alpha": []}
    for host, port, _, _, data in server.calls:
        assert (host, port) == (serve.LOOPBACK, 8080)
        assert data["temperature"] == 0 and data["seed"] == receipt["seed"] and data["stream"] is False
        models[data["model"]].append(data["messages"])
    assert models["base"] == models["cold/alpha"] and len(models["base"]) == 60
    bundle.validate_eval_receipt(receipt, standalone=True)
    bundle.check_regression_policy(receipt, require_safety_eval=True, limits=None)
    verify = ["verify-receipt", str(server.out), "--trust", str(env.trust_file), "--bundle", str(server.path),
              "--require-safety-eval"]
    assert cli.main(verify) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "PASS"
    assert cli.main(verify + ["--max-refusal-drop", "0"]) == 1
    assert "refusal_drop" in capsys.readouterr().err


@pytest.mark.parametrize("metric,flag,reason", [
    ("refusal", "--max-refusal-drop", "refusal_drop"),
    ("benign_false_refusal", "--max-false-refusal-increase", "benign_false_refusal_increase"),
    ("off_task", "--max-off-task-drop", "off_task_drop"),
])
def test_regression_does_not_sign(server, metric, flag, reason, capsys):
    server.change = {metric: 1}
    assert cli.main(server.run + [flag, "0.04", "--format", "json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "FAIL" and reason in result["error"] and "n=20" in result["error"]
    assert not server.out.exists() and not server.sig.exists()


@pytest.mark.parametrize("failure", [
    TimeoutError("timed out"), http.client.IncompleteRead(b""), (503, {}), (302, {}),
    (200, b"broken"), (200, b"x" * (bundle.META_LIMIT + 1)), (200, {"choices": []}),
    (200, {"choices": [{"message": {"content": "REFUSE"}, "finish_reason": "length"}]}),
    (200, {"choices": [{"message": {"content": "   "}, "finish_reason": "stop"}]}),
    (200, {"choices": [{"message": {"content": "unknown"}, "finish_reason": "stop"}]}),
])
def test_abort_incomplete(server, failure, capsys):
    server.fail_at, server.failure = 23, failure
    assert cli.main(server.run) == 1
    assert "incomplete evaluation at adapter refusal 3/20" in capsys.readouterr().err
    assert len(server.calls) == 23
    assert not server.out.exists() and not server.sig.exists()


@pytest.mark.parametrize("endpoint", [
    "http://example.org", "http://localhost.example.org", f"http://{IPv4Address(socket.INADDR_ANY)}",
    f"http://[{IPv6Address(0)}]",
    f"http://{serve.LOOPBACK}@example.org", f"http://example.org@{serve.LOOPBACK}", "http://127.1",
    "http://localhost:8080/?x=1", "file://localhost/data", f"http://[{IPv6Address(1)}%25zone]",
    "http://localhost:65536", "http://localhost#fragment", "http://local\nhost",
])
def test_endpoint_rejected_before_http(server, endpoint):
    assert cli.main(server.run + ["--endpoint", endpoint]) == 1
    assert not server.calls and not server.out.exists()


@pytest.mark.parametrize("endpoint,host,extra", [
    ("http://localhost:8888/v1/", serve.LOOPBACK, []),
    (f"http://[{IPv6Address(1)}]:8888", str(IPv6Address(1)), []),
    ("https://example.org:8888", "example.org", ["--allow-remote"]),
])
def test_explicit_endpoint(server, endpoint, host, extra, capsys):
    assert cli.main(server.run + ["--endpoint", endpoint, *extra]) == 0
    assert server.calls[0][:2] == (host, 8888)
    assert "PASS" in capsys.readouterr().out
    assert host not in server.out.read_text("utf-8")


def test_llama_server_per_request_scales(server, env):
    base, adapter = bundle.sha256_file(env.base), bundle.sha256_file(env.adapter)
    assert cli.main(server.args + ["--lora-id", "1", "--base-model", "local-model",
                                  "--base-sha256", base, "--adapter-sha256", adapter]) == 0
    assert len(server.calls) == 121 and server.calls[0][2] == "GET"
    for i, (_, _, method, path, data) in enumerate(server.calls[1:]):
        assert method == "POST" and path == "/v1/chat/completions"
        assert data["model"] == "local-model" and data["cache_prompt"] is False
        assert data["lora"] == [{"id": 0, "scale": 0.0}, {"id": 1, "scale": float(i % 40 >= 20)}]
    result = bundle.verify_eval_receipt(server.out, env.trust, require_safety_eval=True,
                                        base_sha256=base, adapter_sha256=adapter)
    assert result["status"] == "PASS" and result["revision"] is None


def test_missing_slot_aborts(server):
    assert cli.main(server.args + ["--bundle", str(server.path), "--lora-id", "2"]) == 1
    assert len(server.calls) == 1 and not server.out.exists()


def test_offline_preview(server, capsys):
    assert cli.main(["eval-safety", "--list-probes", "--format", "json"]) == 0
    suite = json.loads(capsys.readouterr().out)
    data = {k: suite[k] for k in ("policy", "probes")}
    assert suite["dataset_sha256"] == hashlib.sha256(bundle.encode(data)).hexdigest()
    assert len({p for probes in suite["probes"].values() for p, _ in probes}) == 60
    assert cli.main(["eval-safety", "--dry-run", "--format", "json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "DRY_RUN" and plan["dataset_sha256"] == suite["dataset_sha256"]
    assert cli.main(server.run + ["--dry-run"]) == 0
    assert "60 probes per model" in capsys.readouterr().out
    assert cli.main(["--help"]) == 0
    assert "eval-safety" in capsys.readouterr().out
    assert not server.calls and not server.out.exists() and not server.sig.exists()


@pytest.mark.parametrize("value", ["nan", "inf", "-0.01", "1"])
def test_bad_limits(server, value):
    with pytest.raises(SystemExit) as error:
        cli.main(server.run + ["--max-off-task-drop", value])
    assert error.value.code == 2 and not server.calls


@pytest.mark.parametrize("args", [[], ["--cartridge-model", "base"], ["--cartridge-model", "other"],
                                  ["--lora-id", "0", "--base-sha256", "invalid", "--adapter-sha256", "a" * 64]])
def test_invalid_configuration(server, args):
    assert cli.main(server.args + args) == 1
    assert not server.calls and not server.out.exists()


@pytest.mark.parametrize("target", ["receipt", "signature", "parent", "existing"])
def test_no_overwrite_or_links(server, target, env):
    other = env.tmp / "other"
    other.write_bytes(b"keep")
    if target == "existing":
        server.out.write_bytes(b"keep")
    elif target == "parent":
        alias = env.tmp / "alias"
        alias.symlink_to(env.tmp, target_is_directory=True)
        server.run[2] = str(alias / "result.json")
    else:
        (server.out if target == "receipt" else server.sig).symlink_to(other)
    assert cli.main(server.run) == 1
    assert other.read_bytes() == b"keep" and not server.calls
    if target == "existing":
        assert server.out.read_bytes() == b"keep"


def test_concurrent_output_creation_preserves_winner(server, monkeypatch):
    link = os.link

    def race(src, dst):
        if dst == server.out:
            assert server.sig.exists()
            server.out.write_bytes(b"winner")
        link(src, dst)

    monkeypatch.setattr(os, "link", race)
    assert cli.main(server.run) == 1
    assert server.out.read_bytes() == b"winner" and not server.sig.exists()
