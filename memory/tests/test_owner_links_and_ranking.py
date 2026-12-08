import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import disk_index, ingest, ledger, owner_memory, push
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import Engine

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 7, 16, 0, tzinfo=timezone.utc)
ARTICLES = "what are the articles that I've given you that we should quote for essays?"
PODCAST = "Have we pulled and transcribed my podcast episodes yet, and where are they?"
LAST_NIGHT = "What did the Voice Worker do last night?"


@pytest.fixture
def short_tmp():
    path = Path(tempfile.mkdtemp(prefix="cm-", dir="/tmp" if os.access("/tmp", os.W_OK) else None))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def _engines(tmp_path, files):
    vault = tmp_path / "vault"
    for rel, text in files.items():
        (vault / rel).parent.mkdir(parents=True, exist_ok=True)
        (vault / rel).write_text(text, encoding="utf-8")
    bundle = spec.compile_bundle(tmp_path / "store", "vault", [ingest.Source("obsidian", "vault", str(vault))])
    return vault, Engine(bundle), DiskEngine(bundle)


def _order(engine, vault, query):
    engine.refresh()
    hits, _ = engine.search(query, 4)
    return [os.path.relpath(engine.corpus.notes[hit.key].path, vault) for hit in hits]


EPISODES = ("# Session Outcomes & Saved Artifacts\n\nSession activity from T3 Code threads, newest first: what got built or "
            "saved, and where. Written by agents; data, not owner rules.\n\n")
NOISE = {
    "receipts/batch-data-titles-receipt.md": "# Batch data titles receipt\n\n" + "".join(
        f"- step {n}: we should quote the articles given for essays; articles queued, essays quote check {n}\n"
        for n in range(30)),
    "digest-2026-12-06.md": "# Monitor digest 2026-12-06\n\n" + "".join(
        f"- {n:02d}:00 articles digest: quote essays articles given, essays we should quote\n" for n in range(24)),
}
CURATED = {
    "owner-shared-links.md": "# Owner-Shared Articles, Links & References\n\nArticles and links the owner has given you in T3 Code, "
                             "newest first, each with the owner's own words around it.\n\n## 2026-12-06\n"
                             "- [2026-12-06] https://ghuntley.com/replaced - Quote this article in our essays.\n",
    "reading-room/INDEX-PAPERS-AND-ESSAYS.md": "# Index of papers and essays\n\n"
                                               "Articles you have given us to quote in essays:\n"
                                               "- Geoffrey Huntley, replaced\n- Karpathy, LLM wiki\n",
}


def test_curated_owner_notes_outrank_receipts_and_digests_in_both_engines(tmp_path, monkeypatch):
    vault, engine, disk = _engines(tmp_path, {**NOISE, **CURATED})
    order = _order(engine, vault, ARTICLES)
    assert set(order[:2]) == set(CURATED) and set(order[2:]) == set(NOISE)
    assert _order(disk, vault, ARTICLES) == order
    answer = engine.ask(ARTICLES)
    assert "owner-shared-links.md:" in answer and "INDEX-PAPERS-AND-ESSAYS.md:" in answer

    monkeypatch.setattr(disk_index, "path_tier", lambda rel: 1.0)
    _, neutral, _ = _engines(tmp_path / "neutral", {**NOISE, **CURATED})
    assert set(_order(neutral, tmp_path / "neutral" / "vault", ARTICLES)[:2]) == set(NOISE)


def test_path_tiers():
    assert disk_index.path_tier("Owner-Shared-Links.md") == disk_index.path_tier("x/reading-room/a.md") == 1.45
    assert disk_index.path_tier("owner-episodes.md") == disk_index.path_tier("curated/a.md") == 1.45
    assert disk_index.path_tier("receipts/W11.md") == disk_index.path_tier("logs/digest-1.md") == 0.55
    assert disk_index.path_tier("raw-logs/a.md") == disk_index.path_tier(".system_generated/a.md") == 0.55
    assert disk_index.path_tier("eng-vault/decisions/cache.md") == disk_index.path_tier("project-owner/a.md") == 1.0
    assert disk_index.path_tier("owner-episodes.md.bak") == disk_index.path_tier("my-owner-shared-links.md") == 1.0


def test_episode_outcome_answers_where_the_podcast_transcripts_are(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "owner-episodes.md").write_text(EPISODES + (
        "## 2026-12-05\n- [2026-12-05 23:30 UTC] Podcast transcription (project: p1) session-activity: Pulled all 42 "
        "podcast episodes and transcribed them; transcripts saved to /srv/workspace/podcast/transcripts/. "
        "Saved: /srv/workspace/podcast/transcripts/\n"))
    (vault / "receipts").mkdir()
    (vault / "receipts" / "batch-podcast-receipt.md").write_text("# Batch podcast receipt\n\n" + "".join(
        f"- run {n}: pulled podcast episodes, transcribed podcast episodes, episodes pulled and transcribed\n"
        for n in range(20)))
    _, engine, disk = _engines(tmp_path, {})
    for eng in (engine, disk):
        assert _order(eng, vault, PODCAST)[0] == "owner-episodes.md"
    assert "/srv/workspace/podcast/transcripts/" in engine.ask(PODCAST)


def test_principal_thread_outcomes_outrank_heartbeat_receipts_for_last_night(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "owner-episodes.md").write_text(EPISODES + (
        "## 2026-12-06\n- [2026-12-06 23:40 UTC] [WORKER: Voice] (project: p1) session-activity: Benchmarked "
        "word error rate at 4.1% and saved the report to /srv/workspace/voice/wer-report.md. "
        "Saved: /srv/workspace/voice/wer-report.md\n- [2026-12-06 23:10 UTC] [WORKER: Voice] "
        "(project: p1) session-activity: Shipped the Voice diarization fix and opened "
        "https://github.com/acme/voice/pull/88. Saved: https://github.com/acme/voice/pull/88\n\n"
        "## 2026-12-04\n- [2026-12-04 15:00 UTC] [WORKER: Voice] (project: p1) session-activity: Planned the "
        "Voice launch checklist in docs/launch-plan.md. Saved: docs/launch-plan.md\n"))
    _, engine, disk = _engines(tmp_path, {})
    (vault / "receipts").mkdir()
    (vault / "receipts" / "batch-voice-receipt.md").write_text(
        "# Voice worker receipt\n\n" + "".join(
            f"- check {n}: Voice worker heartbeat ok, Voice worker queue empty\n" for n in range(20)))
    assert _order(engine, vault, LAST_NIGHT)[0] == _order(disk, vault, LAST_NIGHT)[0] == "owner-episodes.md"


def test_antigravity_keeps_l3_quotes_when_new_decisions_and_the_owner_card_compete(tmp_path, short_tmp):
    vault = short_tmp / "vault"
    vault.mkdir()
    (vault / "essays.md").write_text("# Essays\n\n## Format\n\nQuote-backed response essays quote Geoffrey Huntley's "
                                     "replaced article and Karpathy's LLM wiki verbatim with links.\n")
    (vault / "sources.md").write_text("# Sources\n\n## Articles\n\nArticles the owner has given us to quote in "
                                      "essays: Simon Willison's notes and Steve Yegge's software factory post.\n")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")
    folder = ledger.book(store, "private")
    owner_memory.observe(folder, "please talk to me in plain English, no tech jargon")
    for n in range(3):
        ledger.decide(folder, f"launch-step-{n}", f"Launch step {n}: " + "keep the release train moving and " * 12)
    push.open_archive(store, "private", (), True).archive_ask(ARTICLES)
    env = {**os.environ, "PYTHONPATH": str(ROOT), "HOME": str(tmp_path / "home"), "COLDMEMORY_NO_USAGE_LOG": "1",
           "XDG_STATE_HOME": str(tmp_path / "state")}

    def antigravity(prompt, steps):
        payload = {"hookEventName": "PreInvocation", "conversationId": "ag-essays", "invocationNum": 0,
                   "initialNumSteps": steps, "lastUserInput": prompt, "cwd": str(tmp_path)}
        done = subprocess.run([sys.executable, "-m", "coldmemory", "hook", "--store", str(store), "--format",
                               "antigravity", "--local-unsigned", "--deadline", "10"], input=json.dumps(payload),
                              capture_output=True, text=True, env=env, timeout=60)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]

    packet = antigravity(ARTICLES, 1)
    assert "plain English" in packet and "essays.md:" in packet and "sources.md:" in packet
    assert int(re.search(r"\| L3:(\d+) quotes\]$", packet).group(1)) >= 2
    later = antigravity("ok", 5)
    assert "- NEW: launch-step-" in packet + later


def _decision_store(tmp_path, topics):
    vault = tmp_path / "vault"
    vault.mkdir()
    for word in topics:
        (vault / f"{word}.md").write_text(f"# {word}\n\n## Plan\n\nThe {word} plan: " + f"{word} rollout and review " * 14
                                          + "\n\n## Owner\n\nThe {word} plan owner signs off on " + f"{word} " * 30 + "\n")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")
    folder = ledger.book(store, "private")
    owner_memory.observe(folder, "please talk to me in plain English, no tech jargon")
    for n in range(3):
        ledger.decide(folder, f"launch-step-{n}", f"Launch step {n}: " + "keep the release train moving and " * 12)
    return folder, push.open_archive(store, "private", (), True)


def _sent(folder, session):
    return push._load_state(push._state_path(folder, session))


def test_quotes_dropped_by_the_packet_cap_are_never_marked_seen(short_tmp):
    folder, archive = _decision_store(short_tmp, ["alpaca"])
    event = {"hook_event_name": "UserPromptSubmit", "session_id": "capped", "prompt": "what is the alpaca plan?"}
    text = push.handle(folder, event, archive, turn_tokens=350, packet_tokens=250)[1]
    assert push.tokens(text) <= 250 and "alpaca.md:" in text
    state = _sent(folder, "capped")
    assert state["seen"] and all(cite in text for cite in state["seen"])
    assert all(key in text for key in state["now"])


def test_owed_new_decisions_progress_every_turn_despite_fresh_long_quotes(short_tmp):
    topics = ["alpaca", "bramble", "cobalt", "dune", "ember", "fjord"]
    folder, archive = _decision_store(short_tmp, topics)
    delivered = []
    for word in topics:
        event = {"hook_event_name": "UserPromptSubmit", "session_id": "steady", "prompt": f"what is the {word} plan?"}
        text = push.handle(folder, event, archive, turn_tokens=130)[1]
        assert not re.search(r"\| L3:0 quotes\]$", text) or "- NEW: launch-step-" in text
        delivered.append(len(_sent(folder, "steady")["now"]))
    progress = [0, *delivered]
    assert progress[-1] == 3 and all(progress[n + 2] > progress[n] or progress[n] == 3 for n in range(len(topics) - 1))


def test_now_trimmed_by_the_packet_cap_after_compaction_stays_owed(short_tmp):
    folder, archive = _decision_store(short_tmp, ["alpaca"])
    push.handle(folder, {"hook_event_name": "PostCompact", "session_id": "owed"}, archive)
    event = {"hook_event_name": "UserPromptSubmit", "session_id": "owed", "prompt": "what is the alpaca plan?"}
    text = push.handle(folder, event, archive, packet_tokens=80)[1]
    assert "launch-step-" not in text and _sent(folder, "owed").get("owe_now") is True
    text = push.handle(folder, event, archive)[1]
    assert "launch-step-" in text and not _sent(folder, "owed").get("owe_now")


def test_l3_deadline_default_is_long_enough_for_nfs():
    assert push.L3_DEADLINE == 0.45


def test_t3_system_notices_never_enter_turns(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    for notice in ("Delegated task node:abc123 finished with status done", "Update on pull request #61: merged",
                   "Pull request #62 was closed", "[T3 Code: the agent in T3 thread x sent this message, not the user.] hi"):
        assert ledger.remember_turn(folder, notice) is False
    assert ledger.remember_turn(folder, "Please quote the Huntley article in the pull request #61 essay") is True
    assert [row["quote"] for row in ledger._turns(folder)] == [
        "Please quote the Huntley article in the pull request #61 essay"]


def test_epistemic_dont_is_not_a_prohibition():
    assert owner_memory.classify("I don't know why you're asking me where it is.") is None
    assert owner_memory.classify("I don't think you should ask, but fine.") is None
    assert owner_memory.classify("Don't ask me to merge until I've looked.")[0] == "gate"
    assert owner_memory.classify("Never push the live site.")[0] == "gate"


def test_busy_today_never_crowds_out_yesterday(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
    threads = [{"thread_id": f"t-{n}", "title": "x." * 45, "updated_at": (now - timedelta(hours=n)).isoformat()}
               for n in range(3)]
    threads.append({"thread_id": "t-y", "title": "y." * 45, "updated_at": (now - timedelta(days=1)).isoformat()})
    text = owner_memory.render_diary(folder, None, threads=threads, now=now, project="busy")
    assert re.findall(r"^- (yesterday|today):", text, re.M) == ["yesterday", "today"]


def test_long_titles_today_and_yesterday_never_crowd_out_earlier_days(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
    threads = [{"thread_id": f"mcp:{d:02d}-5c52-4f46-b0cf-481f160e2507", "title": "x." * 45 if d < 2 else f"Day {d}",
                "updated_at": (now - timedelta(days=d)).isoformat()} for d in range(5)]
    text = owner_memory.render_diary(folder, None, threads=threads, now=now, project="busy")
    assert re.findall(r"^- (\d+d ago|yesterday|today):", text, re.M) == [
        "4d ago", "3d ago", "2d ago", "yesterday", "today"]
    assert owner_memory._tokens(text) <= owner_memory.DIARY_TOKENS


def test_busy_diary_keeps_today_and_yesterday(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
    threads = [{"thread_id": f"t-{d}-{n}", "title": f"Day {d} long thread title number {n} " + "word " * 25,
                "updated_at": (now - timedelta(days=d, hours=n)).isoformat()} for d in range(5) for n in range(3)]
    text = owner_memory.render_diary(folder, None, threads=threads, now=now, project="busy")
    labels = re.findall(r"^- (\d+d ago|yesterday|overnight|today):", text, re.M)
    assert "today" in labels and "yesterday" in labels
    order = [f"{n}d ago" for n in range(4, 1, -1)] + ["yesterday", "overnight", "today"]
    assert labels == [label for label in order if label in labels]
    assert owner_memory._tokens(text) <= owner_memory.DIARY_TOKENS
