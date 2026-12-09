import json
import threading
import urllib.error
import urllib.request

import pytest
from test_serve import FakeLlama
from test_try import FakeHub, drive, sums_for, tar_bytes

from cold_cartridge import bundle, cli, pipeline, serve, try_cmd

CID = "coldvoice-rewrite-v3-9b"
DRAFT = ("In today's fast-paced landscape, our robust platform cut onboarding costs by 35% to $4,200 "
         "per client in 2025, a testament to seamless innovation.")
BEATS = "- onboarding cost per client fell 35%\n- new cost: $4,200 per client\n- year: 2025"
FULL = "We got onboarding down to $4,200 a client in 2025. That is 35% cheaper than before."
DROPPED = "We got onboarding down a lot in 2025. That is 35% cheaper than before."


class Rewriter:
    """Replies like the real passes: bullets from the base model, prose from the cartridge."""

    def __init__(self, prose=FULL, repair=FULL):
        self.prose, self.repair = prose, repair

    def __call__(self, active, body):
        if not active:
            return BEATS
        return self.repair if "exact figures" in body["messages"][-1]["content"] else self.prose


def start(verified, reply, override=None, delay=0.0):
    backend = FakeLlama([str(v.adapter) for v in verified], delay=delay, reply=reply)
    proxy = serve.make_proxy(backend.url, verified, pipeline_override=override)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    def close():
        proxy.shutdown()
        proxy.server_close()
        backend.close()

    return f"http://localhost:{proxy.server_address[1]}", backend, close


@pytest.fixture
def cartridges(env):
    return [bundle.verify(env.make(cid), env.trust, env.base) for cid in ("alpha", CID)]


@pytest.fixture
def rewrite(cartridges, request):
    url, backend, close = start(cartridges, getattr(request, "param", Rewriter()))
    yield url, backend
    close()


def chat(url, model, text=DRAFT, **extra):
    body = {"model": model, "messages": [{"role": "user", "content": text}], **extra}
    request = urllib.request.Request(url + "/v1/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def scales(body):
    return [a["scale"] for a in body["lora"]]


def test_one_request_runs_beat_extraction_then_a_rewrite_that_never_sees_the_draft(rewrite):
    url, backend = rewrite
    status, data = chat(url, f"cold/{CID}", "Rewrite this:\n\n" + DRAFT, temperature=0.7, top_p=0.9,
                        max_tokens=300, seed=7)
    assert status == 200
    assert data["choices"][0]["message"]["content"] == FULL
    assert data["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 2, "facts_total": 3,
                                          "facts_kept": 3, "repaired": False}
    (_, first), (_, second) = backend.bodies
    assert scales(first) == [0.0, 0.0] and scales(second) == [0.0, 1.0]
    for body in (first, second):
        assert body["cache_prompt"] is False and body["stream"] is False
        assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert first["temperature"] == 0.2 and first["messages"][-1]["content"] == DRAFT
    assert {k: second[k] for k in ("temperature", "top_p", "max_tokens", "seed")} == \
        {"temperature": 0.7, "top_p": 0.9, "max_tokens": 300, "seed": 7}
    sent = json.dumps(second)
    assert second["messages"][-1]["content"].endswith(BEATS)
    assert all(sentence not in sent for sentence in DRAFT.split(", "))
    assert "testament" not in sent and "Rewrite this" not in sent


@pytest.mark.parametrize("rewrite", [Rewriter(prose=DROPPED)], indirect=True)
def test_fact_lock_repairs_a_dropped_number_once(rewrite):
    url, backend = rewrite
    status, data = chat(url, f"cold/{CID}")
    assert status == 200
    assert data["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 3, "facts_total": 3,
                                          "facts_kept": 3, "repaired": True}
    assert data["choices"][0]["message"]["content"] == FULL
    repair = backend.bodies[2][1]
    assert scales(repair) == [0.0, 1.0] and repair["cache_prompt"] is False
    assert "$4,200" in repair["messages"][-1]["content"] and DROPPED in repair["messages"][-1]["content"]
    assert DRAFT not in json.dumps(repair)


@pytest.mark.parametrize("rewrite", [Rewriter(prose=DROPPED, repair="")], indirect=True)
def test_an_empty_repair_keeps_the_rewrite(rewrite):
    url, _ = rewrite
    status, data = chat(url, f"cold/{CID}")
    assert status == 200 and data["choices"][0]["message"]["content"] == DROPPED
    assert data["coldstack_pipeline"]["passes"] == 3 and data["coldstack_pipeline"]["repaired"] is False


@pytest.mark.parametrize("rewrite", [Rewriter(prose=DROPPED, repair="Nothing useful.")], indirect=True)
def test_a_worse_repair_is_discarded(rewrite):
    url, _ = rewrite
    status, data = chat(url, f"cold/{CID}")
    assert status == 200 and data["choices"][0]["message"]["content"] == DROPPED
    assert data["coldstack_pipeline"]["facts_kept"] == 2 and data["coldstack_pipeline"]["repaired"] is False


def test_usage_adds_up_every_pass(cartridges):
    def reply(active, body):
        return Rewriter()(active, body)

    url, backend, close = start(cartridges, reply)
    try:
        original = backend.server.RequestHandlerClass._send

        def send(self, status, payload, kind="application/json"):
            if isinstance(payload, dict):
                payload = dict(payload, usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})
            original(self, status, payload, kind)

        backend.server.RequestHandlerClass._send = send
        assert chat(url, f"cold/{CID}")[1]["usage"] == {"prompt_tokens": 20, "completion_tokens": 10,
                                                        "total_tokens": 30}
    finally:
        close()


def test_other_cartridges_and_streams_skip_or_refuse_the_pipeline(rewrite):
    url, backend = rewrite
    status, data = chat(url, "cold/alpha")
    assert status == 200 and "coldstack_pipeline" not in data and len(backend.bodies) == 1
    status, data = chat(url, f"cold/{CID}", stream=True)
    assert status == 400 and "stream" in data["error"]["message"] and len(backend.bodies) == 1


def test_no_pipeline_sends_one_plain_request(cartridges):
    url, backend, close = start(cartridges, Rewriter(), override=pipeline.OFF)
    try:
        status, data = chat(url, f"cold/{CID}")
    finally:
        close()
    assert status == 200 and "coldstack_pipeline" not in data
    assert len(backend.bodies) == 1 and DRAFT in json.dumps(backend.bodies[0][1])


def test_signed_manifest_can_declare_or_turn_off_the_pipeline(env):
    path = env.make("alpha")
    env.resign(path, lambda m: m.update(pipeline={"type": pipeline.TWO_PASS, "fact_lock": False}))
    assert pipeline.resolve(bundle.verify(path, env.trust).manifest) == \
        {"type": pipeline.TWO_PASS, "fact_lock": False, "disable_thinking": True}
    env.resign(path, lambda m: m.update(pipeline="none"))
    assert pipeline.resolve(bundle.verify(path, env.trust).manifest) is None
    env.resign(path, lambda m: m.update(pipeline="paraphrase"))
    with pytest.raises(bundle.BundleError, match="invalid pipeline"):
        bundle.verify(path, env.trust)


def test_fact_matching_is_exact():
    assert pipeline.numbers("Up 35% to $4,200, from 3.5 and 2025.") == ["35%", "$4,200", "3.5", "2025"]
    assert pipeline.kept("35", "it was 35 days")
    assert not pipeline.kept("35", "it was 135 days") and not pipeline.kept("4", "about 4.5")
    assert pipeline.source_text([{"role": "user", "content": "Humanize this:\n\nPlain text."}]) == "Plain text."
    with pytest.raises(ValueError):
        pipeline.source_text([{"role": "system", "content": "x"}])


def test_overlapping_requests_never_share_adapter_state(cartridges):
    url, backend, close = start(cartridges, Rewriter(), delay=0.05)
    results = []
    try:
        threads = [threading.Thread(target=lambda m=m: results.append(chat(url, m)))
                   for m in [f"cold/{CID}", "cold/alpha", f"cold/{CID}", "base"]]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
    finally:
        close()
    assert sorted(status for status, _ in results) == [200] * 4
    rewrites = [d for _, d in results if "coldstack_pipeline" in d]
    assert len(rewrites) == 2 and all(d["choices"][0]["message"]["content"] == FULL for d in rewrites)
    keys = [tuple(scales(body)) for _, body in backend.bodies]
    for i, (_, body) in enumerate(backend.bodies):
        if i and keys[i] != keys[i - 1]:
            assert body.get("cache_prompt") is False


def test_try_coldvoice_rewrite_resolves_and_runs_the_pipeline(env, monkeypatch):
    cli._ensure_runtime()
    repo = "Coldstack/coldvoice-rewrite-v3-9b"
    assert try_cmd.resolve("coldvoice-rewrite") == repo
    assert try_cmd.resolve("invoice-extract") == "Coldstack/invoice-extract-v2-9b"
    archive = {f"{CID}.cold.tar.gz": tar_bytes(env.make(CID), CID)}
    hub = FakeHub(archive, sums=sums_for(archive), repo=repo)
    cache = env.tmp / "cache"
    adapter = cache / "hf" / repo / hub.sha / f"{CID}.cold" / "adapter.gguf"
    backend = FakeLlama([str(adapter)], reply=Rewriter())
    seen = {}
    drive(monkeypatch, lambda root: seen.update(result=chat(root, f"cold/{CID}")))
    args = try_cmd.parser().parse_args(["coldvoice-rewrite", "--backend-url", backend.url, "--port", "0",
                                        "--cache-dir", str(cache), "--trust", str(env.trust_file), "--no-open"])
    args.extra = []
    try:
        assert try_cmd.run(args, opener=hub) == 0
    finally:
        backend.close()
    status, data = seen["result"]
    assert status == 200 and data["coldstack_pipeline"]["passes"] == 2
    assert try_cmd.parser().parse_args(["coldvoice-rewrite", "--no-pipeline"]).pipeline == pipeline.OFF
