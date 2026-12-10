import json
import math
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest
from test_serve import FakeLlama, hang_up, one_slot_proxy, wait_for
from test_try import FakeHub, drive, sums_for, tar_bytes

from cold_cartridge import bundle, cli, detector, pipeline, serve, try_cmd

CID = "coldvoice-rewrite-v3-9b"
DRAFT = ("In today's fast-paced landscape, our robust platform cut onboarding costs by 35% to $4,200 "
         "per client in 2025, a testament to seamless innovation.")
BEATS = "- onboarding cost per client fell 35%\n- new cost: $4,200 per client\n- year: 2025"
FULL = "We got onboarding down to $4,200 a client in 2025. That is 35% cheaper than before."
DROPPED = "We got onboarding down a lot in 2025. That is 35% cheaper than before."
CLEAN = {"detector": "heuristic", "ai_score": 0.0, "reranked": False}
SLOPPY = ("In today's fast-paced landscape, onboarding is a testament to seamless innovation: "
          "$4,200 a client in 2025, 35% cheaper.")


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
                                          "facts_kept": 3, "repaired": False, **CLEAN}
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
                                          "facts_kept": 3, "repaired": True, **CLEAN}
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
    assert data["coldstack_pipeline"]["passes"] == 2 and data["coldstack_pipeline"]["repaired"] is False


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


def test_other_cartridges_skip_the_pipeline_and_sequential_streams_are_refused(rewrite):
    url, backend = rewrite
    status, data = chat(url, "cold/alpha")
    assert status == 200 and "coldstack_pipeline" not in data and len(backend.bodies) == 1
    status, data = chat(url, f"cold/alpha>>cold/{CID}", stream=True)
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
        {"type": pipeline.TWO_PASS, "fact_lock": False, "disable_thinking": True, "auto_rerank": True}
    env.resign(path, lambda m: m.update(pipeline="none"))
    assert pipeline.resolve(bundle.verify(path, env.trust).manifest) is None
    env.resign(path, lambda m: m.update(pipeline="paraphrase"))
    with pytest.raises(bundle.BundleError, match="invalid pipeline"):
        bundle.verify(path, env.trust)


def test_a_repair_that_cannot_reach_the_backend_keeps_the_rewrite():
    replies = iter([BEATS, DROPPED])

    def call(base_only, messages, sampling):
        reply = next(replies, None)
        if reply is None:
            raise urllib.error.URLError("connection refused")
        return {"choices": [{"message": {"content": reply}}]}, reply

    out = pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": DRAFT}], call)
    assert out["choices"][0]["message"]["content"] == DROPPED
    assert out["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 2, "facts_total": 3,
                                         "facts_kept": 2, "repaired": False, **CLEAN}


@pytest.mark.parametrize("text", ["Polish sales grew 18%: demand increased.", "rewrite this: inline 18%",
                                  "Rewrite these 3 lines:\n\n18% more", "Rewrite this:\n\n"])
def test_text_that_only_looks_like_a_lead_in_is_kept_whole(text):
    assert pipeline.source_text([{"role": "user", "content": text}]) == text.strip()


def test_a_colon_in_the_first_sentence_never_drops_its_numbers(rewrite):
    url, backend = rewrite
    text = "Polish sales grew 18%: demand increased."
    status, data = chat(url, f"cold/{CID}", text)
    assert status == 200 and backend.bodies[0][1]["messages"][-1]["content"] == text
    assert data["coldstack_pipeline"]["facts_total"] == 1


@pytest.mark.parametrize("fact, text", [("18", "it rose 0.18 points"), ("200", "it cost 4,200"),
                                        ("18", "it rose 18%"), ("18%", "it rose 18"), ("$4,200", "it cost 4,200")])
def test_a_number_inside_a_different_number_does_not_count(fact, text):
    assert not pipeline.kept(fact, text)


def test_thousands_commas_do_not_matter_but_units_do():
    assert pipeline.kept("$4,200", "it cost $4200.") and pipeline.kept("2025", "back in 2025.")
    assert pipeline.numbers("0.18 and 18 and 18% and $4,200 and $4200") == ["0.18", "18", "18%", "$4,200"]


def test_schema_and_loader_accept_the_same_pipeline_values():
    schema = json.loads((Path(__file__).parent.parent / "manifest.v2.schema.json").read_text())
    options = schema["properties"]["pipeline"]["oneOf"]
    consts = [o["const"] for o in options if "const" in o]
    (obj,) = [o for o in options if o.get("type") == "object"]
    assert sorted(consts, key=str) == sorted([None, pipeline.OFF, *pipeline.TYPES], key=str)
    assert set(obj["properties"]) == {"type", *pipeline.OPTIONS} and obj["properties"]["type"]["const"] in pipeline.TYPES
    for value in consts:
        pipeline.normalize(value)


@pytest.mark.parametrize("value", [{"type": []}, {"type": {}}, {"type": None}, ["two_pass_beat_rewrite"]])
def test_malformed_pipeline_types_are_refused_cleanly(env, value):
    with pytest.raises(ValueError):
        pipeline.normalize(value)
    path = env.make("alpha")
    env.resign(path, lambda m: m.update(pipeline=value))
    with pytest.raises(bundle.BundleError, match="invalid pipeline"):
        bundle.verify(path, env.trust)


def test_fact_matching_is_exact():
    assert pipeline.numbers("Up 35% to $4,200, from 3.5 and 2025.") == ["35%", "$4,200", "3.5", "2025"]
    assert pipeline.kept("35", "it was 35 days")
    assert not pipeline.kept("35", "it was 135 days") and not pipeline.kept("4", "about 4.5")
    assert pipeline.source_text([{"role": "user", "content": "Humanize this:\n\nPlain text."}]) == "Plain text."
    long_head = "Rewrite this paragraph for the newsletter using clear language and a friendly tone:\nActual body."
    assert pipeline.source_text([{"role": "user", "content": long_head}]) == long_head
    split_head = "Make\nthis:\n18% more"
    assert pipeline.source_text([{"role": "user", "content": split_head}]) == split_head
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


@pytest.mark.parametrize("text", ["1. Pick a date.", "**1. Pick a date.**", "**1.** Pick a date.", "2) Step two",
                                  "  10. Keep it simple.", "1. **Give yourself room.**", "__2. Plan__", "3.",
                                  "Intro\n4. Then go", "- 1. Read this.", "- 2) Check again", "* **3. Do it.**"])
def test_list_numbering_is_not_a_fact(text):
    assert pipeline.numbers(text) == []


@pytest.mark.parametrize("text, facts", [("2024. That was a record year.", ["2024"]), ("10.5 million users", ["10.5"]),
                                         ("42% of customers", ["42%"]), ("$4,200 was invoiced", ["$4,200"]),
                                         ("0.18 seconds", ["0.18"]), ("# 10 Tips for Staying Focused", ["10"]),
                                         ("1990. That year", ["1990"]), ("Read chapter 4 for 25 minutes", ["4", "25"]),
                                         ("1. Take a 5-minute break.", ["5"]), ("2) Do 10 practice questions", ["10"])])
def test_real_numbers_at_the_start_of_a_line_still_count(text, facts):
    assert pipeline.numbers(text) == facts


def calls(*replies):
    sent, replies = [], iter(replies)

    def call(base_only, messages, sampling):
        sent.append(messages[-1]["content"])
        reply = next(replies)
        return {"choices": [{"message": {"content": reply}}]}, reply

    return sent, call


LISTICLE = "# Study plan\n**1. Read chapter 4.** It is short.\n2) Do 10 practice questions, then 4 more."


def test_numbers_pass_1_dropped_reach_pass_2_once_with_clean_context():
    sent, call = calls("- read a chapter\n- do practice questions", "Read chapter 4, then do 10 practice questions.")
    out = pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": LISTICLE}], call)
    assert sent[1] == (pipeline.REWRITE_PROMPT + "- read a chapter\n- do practice questions\n- Read chapter 4."
                       "\n- Do 10 practice questions, then 4 more.")
    assert out["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 2, "facts_total": 2,
                                         "facts_kept": 2, "repaired": False, **CLEAN}


def test_one_sentence_holding_several_dropped_numbers_is_added_once():
    sent, call = calls("- study", "Do 10 practice questions on chapter 4.")
    pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": "1. Do 10 practice "
                                                                                    "questions on chapter 4."}], call)
    assert sent[1] == pipeline.REWRITE_PROMPT + "- study\n- Do 10 practice questions on chapter 4."


def test_pass_1_keeping_every_number_adds_nothing():
    beats = "- chapter 4\n- 10 practice questions"
    sent, call = calls(beats, "Read chapter 4 and do 10 practice questions.")
    pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": LISTICLE}], call)
    assert sent[1] == pipeline.REWRITE_PROMPT + beats


def test_repair_is_told_what_each_missing_figure_means():
    beats = "- reading: chapter 4\n- practice: 10 questions\n- topic: algebra"
    sent, call = calls(beats, "Read the chapter and practice algebra.", "Read chapter 4 and do 10 questions.")
    out = pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": LISTICLE}], call)
    assert sent[2].startswith("Revise the text below so it naturally includes these exact figures: 4, 10. "
                              "What they mean:\n- reading: chapter 4\n- practice: 10 questions\n\n")
    assert "- topic: algebra" not in sent[2] and out["coldstack_pipeline"]["repaired"] is True


def test_nested_bullet_numbering_and_wrapped_lines_keep_clean_sentence_context():
    text = "- 1. Read chapter 4.\n\n# Growth\nRevenue rose by\n10% in 2024."
    assert pipeline.numbers(text) == ["4", "10%", "2024"]
    assert pipeline.context("10%", text) == "Revenue rose by 10% in 2024."
    sent, call = calls("- reading note", "Read the note about growth.", "Read chapter 4. Revenue rose by 10% in 2024.")
    out = pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": text}], call)
    assert sent[1] == pipeline.REWRITE_PROMPT + "- reading note\n- Read chapter 4.\n- Revenue rose by 10% in 2024."
    assert "What they mean:\n- Read chapter 4.\n- Revenue rose by 10% in 2024.\n\n" in sent[2]
    assert out["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 3, "facts_total": 3,
                                         "facts_kept": 3, "repaired": True, **CLEAN}


@pytest.mark.parametrize("text", [
    DRAFT, SLOPPY,
    "It's not just a tool, it's a game-changer. Whether you're new or seasoned, let's delve in \u2014 together.",
    "## Why It Matters\n**Speed:** It is fast.\n**Scale:** It is big.\n**Trust:** It is safe.\n**Cost:** It is cheap.",
])
def test_heuristic_flags_obvious_ai_slop(text):
    assert detector.score_ai(text) == (detector.heuristic(text), "heuristic")
    assert detector.THRESHOLDS["heuristic"] <= detector.heuristic(text) <= 1.0


@pytest.mark.parametrize("text", [
    FULL, DROPPED, "Read chapter 4, then do 10 practice questions.", "",
    "I missed the bus on Tuesday, so I walked. It took forty minutes and my shoes got soaked. Worth it, though: "
    "the bakery on Elm had just opened and the bread was still warm.",
])
def test_heuristic_passes_plain_human_prose(text):
    assert detector.heuristic(text) < detector.THRESHOLDS["heuristic"]


def scorer(scores, backend="heuristic"):
    return lambda text: (scores[text], backend)


def rerank(replies, scores, config=pipeline.TWO_PASS, backend="heuristic"):
    sent, call = calls(*replies)
    stages = []
    out = pipeline.run(pipeline.normalize(config), [{"role": "user", "content": DRAFT}], call,
                       on_stage=stages.append, scorer=scorer(scores, backend))
    return out["choices"][0]["message"]["content"], out["coldstack_pipeline"], sent, stages


def test_a_flagged_rewrite_gets_one_second_take_and_the_lower_score_wins():
    text, meta, sent, stages = rerank([BEATS, SLOPPY, FULL], {SLOPPY: 0.9, FULL: 0.1})
    assert text == FULL and sent[2] == sent[1] == pipeline.REWRITE_PROMPT + BEATS
    assert meta == {"type": pipeline.TWO_PASS, "passes": 3, "facts_total": 3, "facts_kept": 3, "repaired": False,
                    "detector": "heuristic", "ai_score": 0.1, "reranked": True}
    assert stages == ["extracting_facts", "rewriting", "scoring", "reranking"]


def test_a_rewrite_that_passes_costs_no_extra_call():
    text, meta, sent, stages = rerank([BEATS, FULL], {FULL: 0.34})
    assert text == FULL and len(sent) == 2 and stages == ["extracting_facts", "rewriting", "scoring"]
    assert meta["passes"] == 2 and meta["ai_score"] == 0.34 and meta["reranked"] is False


def test_each_detector_uses_its_own_threshold():
    assert rerank([BEATS, FULL], {FULL: 0.49}, backend="onnx-browser-v2")[1]["passes"] == 2
    _, meta, _, _ = rerank([BEATS, FULL, FULL], {FULL: 0.5}, backend="onnx-browser-v2")
    assert meta["passes"] == 3 and meta["detector"] == "onnx-browser-v2" and meta["reranked"] is False


def test_a_second_take_that_scores_worse_or_comes_back_blank_is_dropped():
    text, meta, _, _ = rerank([BEATS, SLOPPY, FULL], {SLOPPY: 0.6, FULL: 0.7})
    assert text == SLOPPY and meta["passes"] == 3 and meta["ai_score"] == 0.6 and meta["reranked"] is False
    text, meta, _, _ = rerank([BEATS, SLOPPY, " "], {SLOPPY: 0.6, " ": 0.0}, {"type": pipeline.TWO_PASS,
                                                                           "fact_lock": False})
    assert text == SLOPPY and meta["reranked"] is False


def test_a_near_tie_goes_to_the_take_that_keeps_more_facts():
    text, meta, _, _ = rerank([BEATS, DROPPED, FULL], {DROPPED: 0.6, FULL: 0.61})
    assert text == FULL and meta["reranked"] is True and meta["facts_kept"] == 3 and meta["passes"] == 3
    text, meta, _, _ = rerank([BEATS, FULL, DROPPED], {FULL: 0.6, DROPPED: 0.61})
    assert text == FULL and meta["reranked"] is False


def test_fact_lock_repairs_the_winning_take_and_rescores_it():
    text, meta, sent, stages = rerank([BEATS, SLOPPY, DROPPED, FULL], {SLOPPY: 0.9, DROPPED: 0.2, FULL: 0.05})
    assert text == FULL and DROPPED in sent[3] and stages[-2:] == ["reranking", "fact_lock"]
    assert meta == {"type": pipeline.TWO_PASS, "passes": 4, "facts_total": 3, "facts_kept": 3, "repaired": True,
                    "detector": "heuristic", "ai_score": 0.05, "reranked": True}


def test_auto_rerank_off_never_scores_or_retries():
    config = {"type": pipeline.TWO_PASS, "auto_rerank": False}
    text, meta, sent, stages = rerank([BEATS, SLOPPY], {}, config)
    assert text == SLOPPY and len(sent) == 2 and stages == ["extracting_facts", "rewriting"]
    assert meta == {"type": pipeline.TWO_PASS, "passes": 2, "facts_total": 3, "facts_kept": 3, "repaired": False,
                    "detector": None, "ai_score": None, "reranked": False}


def test_a_second_take_that_cannot_reach_the_backend_keeps_the_first():
    replies = iter([BEATS, SLOPPY])

    def call(base_only, messages, sampling):
        reply = next(replies, None)
        if reply is None:
            raise urllib.error.URLError("connection refused")
        return {"choices": [{"message": {"content": reply}}]}, reply

    out = pipeline.run(pipeline.normalize(pipeline.TWO_PASS), [{"role": "user", "content": DRAFT}], call)
    assert out["choices"][0]["message"]["content"] == SLOPPY
    assert out["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 2, "facts_total": 3, "facts_kept": 3,
                                         "repaired": False, "detector": "heuristic", "ai_score": 1.0,
                                         "reranked": False}


def second_take(active, body):
    if not active:
        return BEATS
    return FULL if body.get("temperature") == 0.85 else SLOPPY


@pytest.mark.parametrize("rewrite", [second_take], indirect=True)
def test_the_second_take_keeps_caller_limits_and_changes_only_sampling(rewrite):
    url, backend = rewrite
    status, data = chat(url, f"cold/{CID}", temperature=0.7, top_p=0.9, max_tokens=300, seed=7)
    assert status == 200 and data["choices"][0]["message"]["content"] == FULL
    assert data["coldstack_pipeline"]["reranked"] is True and data["coldstack_pipeline"]["passes"] == 3
    (_, first), (_, second), (_, third) = backend.bodies
    assert "max_tokens" not in first and second["messages"] == third["messages"]
    assert {k: third[k] for k in ("temperature", "top_p", "max_tokens", "seed")} == \
        {"temperature": 0.85, "top_p": 0.9, "max_tokens": 300, "seed": 85}
    assert scales(third) == [0.0, 1.0] and third["cache_prompt"] is False and third["stream"] is False


def fake_model(monkeypatch, tmp_path, logits, calibration='{"temperature": 2.0}'):
    (tmp_path / "onnx").mkdir()
    (tmp_path / "onnx" / "model_quantized.onnx").write_bytes(b"model")
    (tmp_path / "tokenizer.json").write_text("{}")
    if calibration:
        (tmp_path / "calibration.json").write_text(calibration)
    seen = {"loads": 0}

    class Session:
        def __init__(self, path, providers):
            seen["loads"] += 1

        def get_inputs(self):
            return [SimpleNamespace(name="input_ids"), SimpleNamespace(name="attention_mask")]

        def run(self, names, feeds):
            seen["feeds"] = feeds
            if isinstance(logits, Exception):
                raise logits
            return [[logits]]

    class Tokenizer:
        @classmethod
        def from_file(cls, path):
            return cls()

        def enable_truncation(self, max_length):
            seen["max_length"] = max_length

        def encode(self, text):
            return SimpleNamespace(ids=[101, 7, 102], attention_mask=[1, 1, 1], type_ids=[0, 0, 0])

    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(array=lambda v, dtype: (v, dtype), int64="int64"))
    monkeypatch.setitem(sys.modules, "onnxruntime", SimpleNamespace(InferenceSession=Session))
    monkeypatch.setitem(sys.modules, "tokenizers", SimpleNamespace(Tokenizer=Tokenizer))
    monkeypatch.setenv("COLDSTACK_DETECTOR_DIR", str(tmp_path))
    monkeypatch.setattr(detector, "_cache", [])
    return seen


def test_onnx_detector_loads_once_and_scales_a_single_logit_or_two_classes(monkeypatch, tmp_path):
    seen = fake_model(monkeypatch, tmp_path, [2.0])
    prob, backend = detector.score_ai("some text")
    assert backend == "onnx-browser-v2" and math.isclose(prob, 1 / (1 + math.exp(-1.0)))
    assert detector.score_ai("again")[1] == "onnx-browser-v2" and seen["loads"] == 1 and seen["max_length"] == 512
    assert seen["feeds"] == {"input_ids": ([[101, 7, 102]], "int64"), "attention_mask": ([[1, 1, 1]], "int64")}


def test_onnx_detector_reads_label_1_of_a_two_class_model_and_defaults_the_temperature(monkeypatch, tmp_path):
    fake_model(monkeypatch, tmp_path, [0.0, 2.0], calibration=None)
    prob, backend = detector.score_ai("some text")
    assert backend == "onnx-browser-v2" and math.isclose(prob, math.exp(2.0) / (1 + math.exp(2.0)))


def test_a_broken_or_missing_onnx_model_falls_back_to_the_heuristic(monkeypatch, tmp_path):
    fake_model(monkeypatch, tmp_path, RuntimeError("bad model"))
    assert detector.score_ai(SLOPPY) == (detector.heuristic(SLOPPY), "heuristic")
    monkeypatch.setattr(detector, "_cache", [])
    monkeypatch.setenv("COLDSTACK_DETECTOR_DIR", str(tmp_path / "missing"))
    assert detector.score_ai(FULL) == (0.0, "heuristic")
    monkeypatch.setattr(detector, "_cache", [])
    monkeypatch.setitem(sys.modules, "onnxruntime", None)
    assert detector.score_ai(FULL) == (0.0, "heuristic")


def sse(url, model, text=DRAFT, **extra):
    body = {"model": model, "stream": True, "messages": [{"role": "user", "content": text}], **extra}
    request = urllib.request.Request(url + "/v1/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        raw = response.read().decode()
        frames = raw.split("\n\n")
        assert frames.pop() == "" and all(f.startswith("data: ") for f in frames)
        return response.headers, [f[6:] for f in frames]


@pytest.mark.parametrize("rewrite", [second_take], indirect=True)
def test_stream_true_sends_stage_events_then_the_winning_text_as_openai_chunks(rewrite):
    url, backend = rewrite
    headers, frames = sse(url, f"cold/{CID}")
    assert headers["Content-Type"] == "text/event-stream; charset=utf-8"
    assert headers["Cache-Control"] == "no-cache" and headers["X-Accel-Buffering"] == "no"
    assert frames[-1] == "[DONE]"
    events = [json.loads(f) for f in frames[:-1]]
    assert all(e["id"] == "cold-pipe" and e["object"] == "chat.completion.chunk" and len(e["choices"]) == 1
               and e["choices"][0]["index"] == 0 for e in events)
    stages = [e for e in events if "coldstack_stage" in e]
    assert [e["coldstack_stage"] for e in stages] == ["extracting_facts", "rewriting", "scoring", "reranking"]
    assert events[:4] == stages and all(e["choices"][0] == {"index": 0, "delta": {}, "finish_reason": None}
                                        for e in stages)
    content, last = events[4:-1], events[-1]
    assert len(content) > 5 and all(e["choices"][0]["delta"]["role"] == "assistant"
                                    and e["choices"][0]["finish_reason"] is None for e in content)
    assert "".join(e["choices"][0]["delta"]["content"] for e in content) == FULL
    assert last["choices"][0] == {"index": 0, "delta": {}, "finish_reason": "stop"}
    assert last["usage"] == {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    assert last["coldstack_pipeline"] == {"type": pipeline.TWO_PASS, "passes": 3, "facts_total": 3, "facts_kept": 3,
                                          "repaired": False, "detector": "heuristic", "ai_score": 0.0,
                                          "reranked": True}
    assert len(backend.bodies) == 3 and all(body["stream"] is False for _, body in backend.bodies)


def test_a_backend_failure_mid_stream_ends_with_an_error_event_and_done(rewrite):
    url, backend = rewrite
    headers, frames = sse(url, f"cold/{CID}", max_tokens=-1)
    assert headers["Content-Type"].startswith("text/event-stream") and frames[-1] == "[DONE]"
    events = [json.loads(f) for f in frames[:-1]]
    assert [e.get("coldstack_stage") for e in events[:-1]] == ["extracting_facts", "rewriting"]
    assert "backend pipeline error" in events[-1]["error"]["message"] and len(backend.bodies) == 2


def test_a_bad_streaming_request_is_still_a_plain_400(rewrite):
    url, backend = rewrite
    status, data = chat(url, f"cold/{CID}", " ", stream=True)
    assert status == 400 and "non-empty user message" in data["error"]["message"] and backend.bodies == []


@pytest.mark.parametrize("bad_temp", [float("nan"), float("inf"), 0.0, -1.0])
def test_non_finite_or_non_positive_onnx_temperature_falls_back_to_heuristic(monkeypatch, bad_temp):
    fake_loaded = (object(), object(), bad_temp, object())
    monkeypatch.setattr(detector, "_cache", [fake_loaded])
    score, backend = detector.score_ai("Plain coffee tastes good in the morning.")
    assert backend == detector.HEURISTIC and score == 0.0 and detector._cache == [None]


UNITS = "Revenue hit $4.2M, up 10x, with 5k users, 3pm launch, 20mg dose, 2GB file, 18% and $4,200."


def test_numbers_with_a_unit_attached_are_facts_and_ordinals_are_not():
    assert pipeline.numbers(UNITS) == ["$4.2M", "10x", "5k", "3pm", "20mg", "2GB", "18%", "$4,200"]
    assert pipeline.numbers("The 1st, 2nd, 3rd, 4th and 21st runs took 6 days, 4.5 hours and 310 tries.") == \
        ["6", "4.5", "310"]
    assert pipeline.numbers("Build v2 of H2O at 5kilometers, 1e10 and 0x1F.") == []
    assert pipeline.kept("$4.2M", "It reached $4.2M.") and not pipeline.kept("$4.2M", "It reached $4.2B.")
    assert not pipeline.kept("10x", "It grew 10 times.") and not pipeline.kept("5k", "About 50k people came.")


def test_fact_lock_catches_a_changed_unit(cartridges):
    wrong = "Revenue reached $4.2B, 10x more, from 5k users."
    right = "Revenue reached $4.2M, 10x more, from 5k users."

    def reply(active, body):
        if not active:
            return "- revenue was high"
        return right if "exact figures" in body["messages"][-1]["content"] else wrong

    url, backend, close = start(cartridges, reply)
    try:
        status, data = chat(url, f"cold/{CID}", "Revenue hit $4.2M, up 10x, with 5k users.")
    finally:
        close()
    assert status == 200 and data["choices"][0]["message"]["content"] == right
    assert data["coldstack_pipeline"]["facts_total"] == 3 and data["coldstack_pipeline"]["facts_kept"] == 3
    assert data["coldstack_pipeline"]["repaired"] is True
    assert backend.bodies[1][1]["messages"][-1]["content"].endswith("- Revenue hit $4.2M, up 10x, with 5k users.")
    assert "$4.2M" in backend.bodies[2][1]["messages"][-1]["content"]


def test_a_flood_of_numbers_is_capped_so_the_request_stays_fast(cartridges):
    soup = ";".join(str(n) for n in range(1000, 7300))
    assert len(pipeline.numbers(soup)) == 6300
    url, backend, close = start(cartridges, lambda active, body: "- many numbers" if active == [] else "Many.")
    started = time.monotonic()
    try:
        status, data = chat(url, f"cold/{CID}", soup)
    finally:
        close()
    assert status == 200 and time.monotonic() - started < 5
    assert data["coldstack_pipeline"]["facts_total"] == pipeline.MAX_FACTS == 60
    assert backend.bodies[1][1]["messages"][-1]["content"].count(soup) == 1


def test_a_client_that_hangs_up_mid_rewrite_stops_the_pipeline_quietly(cartridges):
    backend = FakeLlama([str(v.adapter) for v in cartridges], delay=0.4, reply=Rewriter())
    proxy, url, errors, idle = one_slot_proxy(backend, cartridges)
    body = {"model": f"cold/{CID}", "stream": True, "messages": [{"role": "user", "content": DRAFT}]}
    try:
        hang_up(url, json.dumps(body).encode(), lambda s: s.recv(65536) and wait_for(lambda: backend.bodies, "pass 1"))
        wait_for(idle, "the request slot")
        assert errors == [] and len(backend.bodies) == 1
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()
