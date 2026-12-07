import json
import os
import shlex
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from coldmemory import hooks_snippet, ledger, push
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.citations import parse_citations
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import Server, ledger_answer

ROOT = Path(__file__).resolve().parent.parent
OLD_RULE = ("# Handoff 2026-11-19\n\n## How the owner wants it run\n\n"
            "- Models: new builds go to Sol 6.2 medium. Reviews go to Terra 6.1 high.\n")
NEW_RULE = "New builders use Opus 5.5, with Neon 4 as the alternative; Sol and Astra review."


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "handoff-2026-11-19.md").write_text(OLD_RULE)
    (notes / "Tweets.md").write_text("# Tweets\n\nThe owner shared a tweet about local inference on a home rack.\n")
    store = tmp_path / "memory"
    compile_bundle(store, "notes", [parse_source(f"obsidian:{notes}")], "private")
    return store


@pytest.fixture
def book(store):
    return ledger.book(store, "private")


def server(store):
    return Server(store, ["private"], local_unsigned=True)


def ask(store, query):
    result = server(store).call_tool({"name": "memory_ask", "arguments": {"query": query}})
    assert not result["isError"], result
    return result["content"][0]["text"]


def test_a_newer_decision_for_the_same_key_supersedes_the_old_rule(store, book):
    before = ask(store, "which model do new builders use?")
    assert "handoff-2026-11-19.md:5 [current]" in before and "Sol 6.2" in before
    ledger.decide(book, "model-routing", "New builds go to Sol 6.2 medium.", decided="2026-11-19T10:00:00+00:00")
    ledger.decide(book, "model-routing", NEW_RULE, source="orch/COLDSTACK-NORTH-STAR.md:41")
    current, = ledger.load(book)
    assert current.quote == NEW_RULE and current.supersedes == "model-routing@20261119100000"
    old, = ledger.history(book, "model-routing")
    assert "superseded_by: model-routing" in old.path.read_text() and "Sol 6.2" in old.quote
    after = ask(store, "which model do new builders use?")
    top = after.index("Decisions in force")
    assert after.index(NEW_RULE) > top and after.index(NEW_RULE) < after.index("handoff-2026-11-19.md")
    assert "[current]" not in after and "[archive; the ledger decision above is in force]" in after
    cite = f"_ledger/private/model-routing.md:{current.line} [in force since"
    assert cite in after and current.path.read_text().splitlines()[current.line - 1] == NEW_RULE
    assert "Sol 6.2 medium.\"" not in after.split("handoff")[0]


def test_every_owner_turn_is_searchable_at_once_and_general_questions_still_reach_the_archive(store, book):
    ledger.capture(book, "I sent you a tweet about Aditya running a 4090 at home, keep it")
    found = ask(store, "what did Aditya run at home?")
    assert "The owner said" in found and "Aditya running a 4090" in found
    archive = ask(store, "tweet about local inference")
    assert "Tweets.md" in archive and "[current]" in archive and "Decisions in force" not in archive


def test_capture_takes_explicit_decisions_and_confirmations_but_not_relayed_agent_text(store, book):
    written = ledger.capture(book, "ok\ndecided: deploy-window: deploys only on Tuesdays")
    assert [d.key for d in written] == ["deploy-window"] and written[0].quote == "deploys only on Tuesdays"
    unnamed, = ledger.capture(book, "remember: the staging box is called kestrel")
    assert unnamed.key == "staging-box-called-kestrel"
    assert ledger.capture(book, "[T3 Code: the agent in thread x sent this message, not the user.]\n"
                                 "decided: deploy-window: never") == []
    assert ledger.load(book)[0].quote != "never"
    ledger.capture(book, "yes, do it", previous="Proposal: move the nightly backup to 02:00 UTC. Go?")
    row, = ledger.recent(book)
    assert row["quote"] == "yes, do it" and "nightly backup to 02:00" in row["context"]
    assert ledger.capture(book, "yes, do it", previous="other") == []


def test_now_has_a_fixed_ceiling_and_is_rendered_only_from_the_ledger(store, book):
    for n in range(200):
        ledger.decide(book, f"rule-{n:03d}", f"Rule number {n} says the team keeps doing thing {n} every week.",
                      decided=f"2026-11-{1 + n % 28:02d}T00:00:{n % 60:02d}+00:00")
    text, shown, _ = push.render_now(book)
    assert push.tokens(text) <= push.NOW_TOKENS and 0 < len(shown) < 200
    assert "older decisions and retractions are not listed" in text and "Tweets" not in text


def test_compaction_starts_a_new_epoch_so_day_one_facts_come_back(store, book):
    ledger.decide(book, "model-routing", NEW_RULE)
    state = push._load_state(push._state_path(book, "s1"))
    assert NEW_RULE in push.start(book, state, compacted=False)
    assert push.turn(book, state, "which model do new builders use?") == ""
    quoted = push.turn(book, state, "tweet about local inference on a home rack", server(store))
    assert "Tweets.md" in quoted
    assert push.turn(book, state, "tweet about local inference on a home rack", server(store)) == ""
    again = push.start(book, state, compacted=True)
    assert state["epoch"] == 1 and NEW_RULE in again
    assert "Tweets.md" in push.turn(book, state, "tweet about local inference on a home rack", server(store))


def test_turn_sends_changes_and_retractions_once_within_the_ceiling(store, book):
    ledger.decide(book, "deploy-window", "Deploys only on Tuesdays.")
    ledger.decide(book, "staging-name", "The staging box is called kestrel.")
    state = push._load_state(push._state_path(book, "s2"))
    push.start(book, state, compacted=False)
    ledger.decide(book, "deploy-window", "Deploys on Tuesdays and Thursdays.")
    ledger.forget(book, "staging-name")
    delta = push.turn(book, state, "anything new?")
    assert "CHANGED: deploy-window" in delta and "Thursdays" in delta
    assert "RETRACTED: decision staging-name" in delta and push.tokens(delta) <= push.TURN_TOKENS
    assert push.turn(book, state, "anything new?") == ""
    after = push.start(book, state, compacted=True)
    assert "kestrel" not in after and "RETRACTED" not in after
    for n in range(20):
        ledger.decide(book, f"topic-{n}", f"Deploy topic {n} needs a long and careful description of deploy rules.")
    many = push.turn(book, state, "deploy topic rules description")
    assert push.tokens(many) <= push.TURN_TOKENS and many.count(".md:") <= 25


def test_retraction_survives_compaction_for_a_session_that_saw_the_fact(store, book):
    ledger.decide(book, "staging-name", "The staging box is called kestrel.")
    state = push._load_state(push._state_path(book, "s3"))
    push.start(book, state, compacted=False)
    ledger.forget(book, "staging-name")
    now = push.start(book, state, compacted=True)
    assert "RETRACTED: decision staging-name" in now and "kestrel" not in now


def hook(command, event, env):
    started = time.perf_counter()
    done = subprocess.run(shlex.split(command), input=json.dumps(event), capture_output=True, text=True,
                          timeout=30, env=env, cwd="/")
    return done, time.perf_counter() - started


def test_push_hooks_answer_claude_code_events_with_hook_json(store, book, tmp_path):
    ledger.decide(book, "model-routing", NEW_RULE)
    config = json.loads(hooks_snippet.push_hooks(store, local_unsigned=True))
    assert set(config["hooks"]) == {"SessionStart", "PostCompact", "UserPromptSubmit"}
    command = config["hooks"]["SessionStart"][0]["hooks"][0]["command"]
    assert config["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == command
    patient = command.replace("coldmemory.push", "coldmemory.push --deadline 30")
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"} | {"XDG_STATE_HOME": str(tmp_path / "hook-state")}
    start, _ = hook(patient, {"hook_event_name": "SessionStart", "source": "startup", "session_id": "h"}, env)
    out = json.loads(start.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "SessionStart" and NEW_RULE in out["additionalContext"]
    times = []
    for n in range(5):
        prompt = {"hook_event_name": "UserPromptSubmit", "session_id": "h", "prompt": f"tweet local inference {n}"}
        done, took = hook(patient, prompt, env)
        assert done.returncode == 0 and done.stderr == ""
        times.append(took)
    assert "tweet local inference 4" in (book / "turns.jsonl").read_text()
    print(f"hook wall times (process start to exit): {[round(t * 1000) for t in times]} ms")
    assert sorted(times)[2] < 1.0
    slow, _ = hook(command.replace("coldmemory.push", "coldmemory.push --deadline 0.000001"),
                   {"hook_event_name": "SessionStart", "source": "compact", "session_id": "late"}, env)
    assert slow.returncode == 0 and slow.stdout == ""
    late, _ = hook(command.replace("coldmemory.push", "coldmemory.push --deadline 0.000001"),
                   {"hook_event_name": "UserPromptSubmit", "session_id": "late", "prompt": "recorded before the deadline"},
                   env)
    assert late.returncode == 0 and late.stdout == "" and "recorded before the deadline" in (book / "turns.jsonl").read_text()
    signed = command.replace(" --local-unsigned", "")
    assert signed != command
    denied, _ = hook(signed, {"hook_event_name": "UserPromptSubmit", "session_id": "h", "prompt": "secret plan"},
                     {**env, "COLD_ALLOWED_SCOPES": "public"})
    assert denied.stdout == "" and "secret plan" not in (book / "turns.jsonl").read_text()


def test_an_expired_deadline_prints_nothing_even_when_the_timer_never_fires(store, book, monkeypatch, capsys):
    import io

    ledger.decide(book, "model-routing", NEW_RULE)
    monkeypatch.setattr(push.signal, "setitimer", lambda *_: (0.0, 0.0))
    real = push.handle

    def slower_than_the_deadline(*args, **kwargs):
        time.sleep(0.01)
        return real(*args, **kwargs)

    monkeypatch.setattr(push, "handle", slower_than_the_deadline)

    def run(deadline, event):
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(event)))
        push.main(["--store", str(store), "--local-unsigned", "--deadline", deadline])
        return capsys.readouterr().out

    start = {"hook_event_name": "SessionStart", "source": "startup", "session_id": "fast-cpu"}
    assert run("0.001", start) == ""
    assert run("0", {**start, "source": "compact"}) == ""
    prompt = {"hook_event_name": "UserPromptSubmit", "session_id": "fast-cpu", "prompt": "kept past the deadline"}
    assert run("0", prompt) == "" and "kept past the deadline" in (book / "turns.jsonl").read_text()
    assert NEW_RULE in json.loads(run("30", start))["hookSpecificOutput"]["additionalContext"]
    compact = {"hook_event_name": "PreCompact", "session_id": "fast-cpu"}
    assert run("0.001", compact) == ""
    assert "1 decisions" in json.loads(run("30", compact))["systemMessage"]


def test_the_deadline_alarm_is_off_before_hook_state_is_saved(store, book, monkeypatch, capsys):
    import io
    import signal

    ledger.decide(book, "model-routing", NEW_RULE)
    seen, save, scrub = [], push._save_state, push.scrub

    def record(name, real):
        def recorded(*args):
            seen.append((name, signal.getitimer(signal.ITIMER_REAL)[0]))
            return real(*args)
        return recorded

    monkeypatch.setattr(push, "_save_state", record("save", save))
    monkeypatch.setattr(push, "scrub", record("scrub", scrub))
    event = {"hook_event_name": "SessionStart", "source": "startup", "session_id": "saved"}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(event)))
    push.main(["--store", str(store), "--local-unsigned", "--deadline", "30"])
    assert seen[-1] == ("save", 0.0) and seen[-2][0] == "scrub" and seen[-2][1] > 0
    assert NEW_RULE in capsys.readouterr().out


def test_coldmemory_decide_and_decisions_commands(store):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    run = lambda *a: subprocess.run([sys.executable, "-B", "-m", "coldmemory", *a], capture_output=True, text=True,
                                    env=env, timeout=60)
    assert run("decide", "--store", str(store), "model-routing", NEW_RULE).returncode == 0
    listed = run("decisions", "--store", str(store))
    assert listed.returncode == 0 and "model-routing" in listed.stdout and NEW_RULE in listed.stdout
    assert run("decide", "--store", str(store), "Bad Key!", "x").returncode != 0
    outside = store / "notes-copy.md"
    outside.write_text("keep me")
    assert run("forget", "--store", str(store), "../../notes-copy").returncode != 0 and outside.exists()
    assert run("decisions", "--store", str(store), "--scope", "public").returncode != 0


def test_tail_reads_only_new_owner_lines(store, book, tmp_path):
    root = tmp_path / "projects"
    (root / "p").mkdir(parents=True)
    log = root / "p" / "s.jsonl"
    row = lambda role, text: json.dumps({"type": role, "timestamp": "2026-12-04T10:00:00+00:00",
                                         "message": {"role": role, "content": text}}) + "\n"
    log.write_text(row("user", "old line before tailing"))
    assert ledger.tail(book, [root]) == 0
    with log.open("a") as out:
        out.write(row("user", "remember: the backup host is called wren") + row("assistant", "noted"))
    assert ledger.tail(book, [root]) == 1
    turns = (book / "turns.jsonl").read_text()
    assert "wren" in turns and "old line" not in turns and "noted" not in turns
    assert ledger.load(book)[0].key == "backup-host-called-wren"
    (root / "p" / "new.jsonl").write_text(row("user", "a brand new session line"))
    assert ledger.tail(book, [root]) == 1


def hermes_provider(store, monkeypatch):
    base = types.ModuleType("agent.memory_provider")
    base.MemoryProvider = type("MemoryProvider", (), {})
    monkeypatch.setitem(sys.modules, "agent", types.ModuleType("agent"))
    monkeypatch.setitem(sys.modules, "agent.memory_provider", base)
    monkeypatch.syspath_prepend(str(ROOT / "integrations" / "hermes"))
    monkeypatch.setenv("COLDMEMORY_STORE", str(store))
    monkeypatch.setenv("COLDMEMORY_SCOPE", "private")
    monkeypatch.setenv("COLDMEMORY_LOCAL_UNSIGNED", "1")
    sys.modules.pop("coldmemory_hermes", None)
    import importlib.util
    spec = importlib.util.spec_from_file_location("coldmemory_hermes",
                                                  ROOT / "integrations/hermes/coldmemory/__init__.py")
    plugin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin)
    registered = []
    plugin.register(types.SimpleNamespace(register_memory_provider=registered.append))
    provider, = registered
    return provider


def test_hermes_plugin_sends_now_after_compression_and_quotes_each_turn(store, book, monkeypatch):
    provider = hermes_provider(store, monkeypatch)
    assert provider.name == "coldmemory" and provider.is_available()
    ledger.decide(book, "model-routing", NEW_RULE)
    provider.initialize("hs")
    assert NEW_RULE in provider.system_prompt_block()
    assert "Tweets.md" in provider.prefetch("tweet about local inference")
    assert provider.prefetch("tweet about local inference") == ""
    assert "Do not restate" in provider.on_pre_compress([])
    assert NEW_RULE in provider.system_prompt_block() and provider.state["epoch"] == 1
    assert "Tweets.md" in provider.prefetch("tweet about local inference")
    answer = json.loads(provider.handle_tool_call("coldmemory_ask", {"query": "which model do new builders use"}))
    assert NEW_RULE in answer["result"] and provider.get_tool_schemas()[0]["name"] == "coldmemory_ask"


def test_hermes_resume_gets_retractions_made_while_in_another_session(store, book, monkeypatch):
    provider = hermes_provider(store, monkeypatch)
    ledger.decide(book, "release-codename", "The next release codename is HALIBUT.")
    provider.initialize("session-a")
    assert "HALIBUT" in provider.system_prompt_block()
    provider.on_pre_compress([])
    assert "HALIBUT" in provider.system_prompt_block() and provider.state["epoch"] == 1
    provider.on_session_switch("session-b", parent_session_id="session-a", reset=True, reason="new_session")
    assert "HALIBUT" in provider.system_prompt_block()
    ledger.forget(book, "release-codename")
    assert "RETRACTED: decision release-codename" in provider.prefetch("release codename")
    provider.on_session_switch("session-a", parent_session_id="session-b", reset=False, reason="resume")
    assert "RETRACTED: decision release-codename" in provider.prefetch("release codename")
    provider.on_session_switch("session-a2", parent_session_id="session-a", reset=False, reason="compression")
    assert "HALIBUT" not in provider.system_prompt_block() and provider.state["epoch"] == 2
    provider.on_session_switch("session-a", parent_session_id="session-a2", reset=False, reason="resume")
    provider.on_session_switch("session-a3", parent_session_id="session-a", reset=False, reason="branch")
    assert "HALIBUT" not in provider.system_prompt_block() and provider.state["epoch"] == 2
    provider.on_session_switch("session-a4", parent_session_id="session-a3", reset=False, reason="branch")
    provider.on_session_switch("session-a3", parent_session_id="session-a4", reset=False, reason="resume")
    provider.system_prompt_block()
    assert provider.state["epoch"] == 2

def test_hermes_now_after_each_compression_repeats_retractions_already_told(store, book, monkeypatch):
    provider = hermes_provider(store, monkeypatch)
    ledger.decide(book, "release-codename", "The next release codename is HALIBUT.")
    provider.initialize("hs")
    assert "HALIBUT" in provider.system_prompt_block()
    ledger.forget(book, "release-codename")
    assert "RETRACTED: decision release-codename" in provider.prefetch("release codename")
    for _ in range(2):
        provider.on_pre_compress([])
        assert "RETRACTED: decision release-codename" in provider.system_prompt_block()
        assert "RETRACTED" not in provider.prefetch("release codename")
    provider.on_session_switch("other", parent_session_id="hs", reset=True, reason="new_session")
    provider.system_prompt_block()
    provider.on_session_switch("hs", parent_session_id="other", reset=False, reason="resume")
    assert "RETRACTED: decision release-codename" in provider.system_prompt_block()
    ledger.decide(book, "release-codename", "The next release codename is MARLIN.")
    provider.on_pre_compress([])
    now = provider.system_prompt_block()
    assert "MARLIN" in now and "RETRACTED" not in now and provider.state["retracted"] == []
    ledger.forget(book, "release-codename")
    assert "RETRACTED: decision release-codename" in provider.prefetch("release codename")
    provider.on_pre_compress([])
    assert "RETRACTED: decision release-codename" in provider.system_prompt_block()

def test_hermes_replayed_retractions_never_crowd_out_a_new_one(store, book, monkeypatch):
    provider = hermes_provider(store, monkeypatch)
    old = [f"a-old-decision-number-{i:02d}" for i in range(30)]
    ledger.decide(book, "z-new", "The newest rule.")
    ledger.decide(book, "zz-fresh", "A rule deleted after the compression.")
    provider.initialize("hs")
    provider.system_prompt_block()
    for key in old:
        ledger.decide(book, key, f"Old rule {key}.")
        assert key in provider.prefetch("anything new?")
    for key in old:
        ledger.forget(book, key)
    while "RETRACTED" in provider.prefetch("anything new?"):
        pass
    assert len(provider.state["retracted"]) == 30
    ledger.forget(book, "z-new")
    provider.on_pre_compress([])
    now = provider.system_prompt_block()
    assert "RETRACTED: decision z-new" in now and push.tokens(now) <= push.NOW_TOKENS
    ledger.forget(book, "zz-fresh")
    told = [now, provider.prefetch("anything new?")]
    assert "RETRACTED: decision zz-fresh" in told[-1] and push.tokens(told[-1]) <= push.TURN_TOKENS
    while "RETRACTED" in told[-1]:
        told.append(provider.prefetch("anything new?"))
    assert all(f"RETRACTED: decision {key}" in "\n".join(told) for key in old)

def test_hermes_resumes_a_session_whose_saved_state_is_null(store, book, monkeypatch):
    provider = hermes_provider(store, monkeypatch)
    ledger.decide(book, "release-codename", "The next release codename is HALIBUT.")
    path = push._state_path(book, "hs")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("null")
    provider.initialize("other")
    provider.on_session_switch("hs", parent_session_id="other", reset=False, reason="resume")
    assert "HALIBUT" in provider.system_prompt_block()
    path.write_text("null")
    provider.on_session_switch("other", parent_session_id="hs", reset=True, reason="new_session")
    provider.on_session_switch("hs", parent_session_id="other", reset=False, reason="resume")
    provider.on_session_switch("hs-child", parent_session_id="hs", reset=False, reason="branch")
    assert "HALIBUT" in provider.system_prompt_block()

def test_a_public_server_never_reads_a_ledger_and_scopes_keep_their_own(store, book):
    ledger.decide(book, "model-routing", NEW_RULE)
    with pytest.raises(ValueError):
        ledger.book(store, "public")
    assert ledger.load(ledger.book(store, "orch")) == []
    answer = ledger_answer(store, {"public"}, "which model do new builders use?", "archive text")
    assert answer == "archive text"


def test_a_query_in_the_old_wording_still_gets_the_decision_and_only_related_excerpts_are_relabelled(store, book):
    ledger.decide(book, "model-routing", "New builds go to Sol 6.2 medium.", decided="2026-11-19T10:00:00+00:00")
    ledger.decide(book, "model-routing", "Builders now run on Opus 5.5 with Neon 4.")
    old_words = ask(store, "Sol 6.2 medium builds")
    assert "Builders now run on Opus 5.5" in old_words and "handoff-2026-11-19.md:5 [archive;" in old_words
    assert "[current" not in old_words.split("handoff-2026-11-19.md:5")[1].split("\n- ")[0]
    ledger.decide(book, "rack-tweets", "Tweets about the home rack go to the tweets note.")
    mixed = ask(store, "tweet about local inference on a home rack")
    assert "Tweets.md" in mixed
    unrelated = ledger_answer(store, {"private"}, "tweet home rack",
                              '- notes/Other.md:3 [current]\n  "Lunch is at noon on Fridays."')
    assert "notes/Other.md:3 [current]" in unrelated


def test_two_sessions_confirm_different_proposals_and_a_restored_decision_wins(book):
    ledger.capture(book, "yes, do it", previous="Move the nightly backup to 02:00 UTC?", source="a")
    ledger.capture(book, "yes, do it", previous="Rename the staging box to wren?", source="b")
    assert {r["context"] for r in ledger.recent(book)} == {"Move the nightly backup to 02:00 UTC?",
                                                           "Rename the staging box to wren?"}
    ledger.capture(book, "decided: deploy-window: Tuesdays only", source="a", when="2026-12-04T10:00:00+00:00")
    ledger.capture(book, "decided: deploy-window: Thursdays only", source="a", when="2026-12-04T10:05:00+00:00")
    ledger.capture(book, "decided: deploy-window: Tuesdays only", source="a", when="2026-12-04T10:10:00+00:00")
    assert ledger.load(book)[0].quote == "Tuesdays only" and len(ledger.history(book, "deploy-window")) == 2
    assert ledger.decide(book, "deploy-window", "Tuesdays only").supersedes == ledger.load(book)[0].supersedes


def test_retractions_that_do_not_fit_stay_owed_and_now_keeps_its_ceiling(book):
    keys = [f"retired-rule-number-{n:02d}-with-a-long-name" for n in range(60)]
    for key in keys:
        ledger.decide(book, key, "Something the team stopped doing.")
    ledger.decide(book, "keep", "The one rule left.")
    state = push._load_state(push._state_path(book, "r"))
    push.start(book, state, compacted=False)
    state["ever"] = sorted(set(keys) | {"keep"})
    for key in keys:
        ledger.forget(book, key)
    first = push.start(book, state, compacted=True)
    assert push.tokens(first) <= push.NOW_TOKENS and "not listed" in first
    told = first.count("RETRACTED")
    assert 0 < told < 60 and len(set(state["ever"]) & set(keys)) == 60 - told
    rounds = 0
    while set(state["ever"]) & set(keys):
        delta = push.turn(book, state, "anything new?")
        assert push.tokens(delta) <= push.TURN_TOKENS and delta.count("RETRACTED")
        rounds += 1
    assert rounds < 10


def test_a_long_decision_does_not_block_later_deltas_or_quotes(store, book):
    state = push._load_state(push._state_path(book, "long"))
    push.start(book, state, compacted=False)
    ledger.decide(book, "huge", "word " * 300)
    ledger.decide(book, "deploy-window", "Deploys only on Tuesdays.")
    delta = push.turn(book, state, "tweet about local inference on a home rack", server(store))
    assert "NEW: huge" in delta and "NEW: deploy-window" in delta and "Tweets.md" in delta
    assert push.tokens(delta) <= push.TURN_TOKENS and push.turn(book, state, "anything new?") == ""


def test_tail_applies_turns_oldest_first_and_keeps_the_proposal_before_a_confirmation(book, tmp_path):
    root = tmp_path / "projects"
    (root / "p").mkdir(parents=True)
    ledger.tail(book, [root])
    row = lambda role, text, when: json.dumps({"type": role, "timestamp": when,
                                               "message": {"role": role, "content": text}}) + "\n"
    (root / "p" / "a.jsonl").write_text(row("user", "decided: deploy-window: Thursdays", "2026-12-04T12:00:00+00:00"))
    (root / "p" / "b.jsonl").write_text(row("user", "decided: deploy-window: Tuesdays", "2026-12-04T09:00:00+00:00")
                                        + row("assistant", "Shall I move the backup to 02:00?", "2026-12-04T09:01:00+00:00"))
    assert ledger.tail(book, [root]) == 2 and ledger.load(book)[0].quote == "Thursdays"
    with (root / "p" / "b.jsonl").open("a") as out:
        out.write(row("user", "yes, do it", "2026-12-04T12:30:00+00:00"))
    assert ledger.tail(book, [root]) == 1
    assert ledger.recent(book, seconds=10 ** 9)[0]["context"] == "Shall I move the backup to 02:00?"


def test_a_one_word_excerpt_of_a_replaced_rule_is_not_current(store, book):
    ledger.decide(book, "deploy-window", "Tuesdays.", decided="2026-11-01T00:00:00+00:00")
    ledger.decide(book, "deploy-window", "Thursdays.")
    answer = ledger_answer(store, {"private"}, "deploy window Tuesdays", '- notes/Deploys.md:3 [current]\n  "Tuesdays."')
    assert "Thursdays." in answer and "[current]" not in answer and "notes/Deploys.md:3 [archive;" in answer
    assert "Decisions in force" not in server(store).archive_ask("deploy window Tuesdays")


def test_a_ranged_excerpt_of_a_replaced_rule_is_not_current(store, book):
    ledger.decide(book, "deploy-window", "Deploys run on Tuesdays.", decided="2026-11-01T00:00:00+00:00")
    ledger.decide(book, "deploy-window", "Deploys run on Thursdays.")
    answer = ledger_answer(store, {"private"}, "deploy window Tuesdays",
                           '- notes/Deploys.md:3-5 [current]\n  "Deploys run on Tuesdays."')
    assert "notes/Deploys.md:3-5 [archive;" in answer
    assert "Deploys run on Tuesdays." not in [c.quote for c in parse_citations(answer) if c.is_current]


def test_post_compact_alone_sends_now_on_the_next_prompt_and_one_compaction_counts_once(book):
    ledger.decide(book, "model-routing", NEW_RULE)
    ledger.decide(book, "staging-name", "The staging box is called kestrel.")
    session = {"session_id": "pc"}
    epoch = lambda: push._load_state(push._state_path(book, "pc"))["epoch"]
    push.handle(book, {"hook_event_name": "SessionStart", "source": "startup", **session})
    ledger.forget(book, "staging-name")
    assert push.handle(book, {"hook_event_name": "PostCompact", **session}) == ("PostCompact", "")
    _, text = push.handle(book, {"hook_event_name": "UserPromptSubmit", "prompt": "hello there", **session})
    assert NEW_RULE in text and "RETRACTED: decision staging-name" in text and epoch() == 1
    assert push.handle(book, {"hook_event_name": "UserPromptSubmit", "prompt": "hello again", **session})[1] == ""
    _, now = push.handle(book, {"hook_event_name": "SessionStart", "source": "compact", **session})
    assert NEW_RULE in now and epoch() == 2
    assert push.handle(book, {"hook_event_name": "PostCompact", **session}) == ("PostCompact", "")
    assert epoch() == 2
    push.handle(book, {"hook_event_name": "UserPromptSubmit", "prompt": "next", **session})
    push.handle(book, {"hook_event_name": "PostCompact", **session})
    assert epoch() == 3 and NEW_RULE in push.handle(book, {"hook_event_name": "UserPromptSubmit",
                                                           "prompt": "after", **session})[1]


def test_a_repeated_prompt_later_is_kept_but_the_same_turn_seen_twice_is_not(book):
    ledger.remember_turn(book, "status?", source="s", when="2026-12-04T10:00:00+00:00")
    ledger.remember_turn(book, "status?", source="s", when="2026-12-04T10:00:30+00:00")
    ledger.remember_turn(book, "status?", source="s", when="2026-12-04T10:20:00+00:00")
    assert (book / "turns.jsonl").read_text().count("status?") == 2


def test_a_keyless_decision_with_a_version_number_is_saved(book):
    written, = ledger.capture(book, "remember: use Python 3.12 for the hooks")
    assert written.key == "use-python-3-12-hook" and ledger.load(book)[0].quote == "use Python 3.12 for the hooks"


def test_codex_transcripts_give_the_proposal_behind_a_confirmation(tmp_path):
    log = tmp_path / "rollout.jsonl"
    log.write_text(json.dumps({"type": "response_item", "timestamp": "2026-12-04T10:00:00+00:00",
                               "payload": {"type": "message", "role": "assistant",
                                           "content": [{"type": "output_text", "text": "Move backups to 02:00?"}]}})
                   + "\n")
    assert push._previous_assistant(log) == "Move backups to 02:00?"


def test_concurrent_updates_keep_the_whole_supersedes_chain(book):
    threads = [threading.Thread(target=ledger.decide, args=(book, "busy", f"Version {n}.")) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    current, = ledger.load(book)
    chain = {d.quote for d in ledger.history(book, "busy")} | {current.quote}
    assert chain == {f"Version {n}." for n in range(8)}


def test_a_replayed_or_older_turn_never_replaces_a_newer_decision(book):
    ledger.capture(book, "decided: deploy-window: Tuesdays", source="a", when="2026-12-04T10:00:00+00:00")
    ledger.capture(book, "decided: deploy-window: Thursdays", source="a", when="2026-12-04T10:05:00+00:00")
    assert ledger.capture(book, "decided: deploy-window: Tuesdays", source="a", when="2026-12-04T10:00:00+00:00") == []
    ledger.capture(book, "decided: deploy-window: Mondays", source="b", when="2026-12-04T09:00:00+00:00")
    assert ledger.load(book)[0].quote == "Thursdays"


def test_an_excerpt_repeating_a_replaced_rule_is_relabelled_even_when_the_query_misses_the_decision(store, book):
    ledger.decide(book, "deploy-window", "Deploys only on Tuesdays at noon.", decided="2026-11-01T00:00:00+00:00")
    ledger.decide(book, "deploy-window", "Deploys on Thursdays.")
    answer = ledger_answer(store, {"private"}, "Tuesdays lunch parking",
                           '- notes/Deploys.md:3 [current]\n  "Deploys only on Tuesdays at noon."')
    assert "Deploys on Thursdays." in answer and "[current]" not in answer


def test_every_scope_lists_its_decisions_before_any_owner_turns(store, book):
    orch = ledger.book(store, "orch")
    ledger.capture(orch, "the deploy window question again")
    ledger.decide(book, "deploy-window", "Deploys only on Tuesdays.")
    answer = ledger_answer(store, {"private", "orch"}, "deploy window", "No verified match")
    assert answer.index("Decisions in force in private") < answer.index("The owner said in orch")


def test_tail_offsets_keep_no_secret_from_assistant_text(book, tmp_path):
    root = tmp_path / "projects"
    (root / "p").mkdir(parents=True)
    ledger.tail(book, [root])
    (root / "p" / "s.jsonl").write_text(json.dumps({"type": "assistant", "timestamp": "2026-12-04T10:00:00+00:00",
                                                    "message": {"role": "assistant",
                                                                "content": "pass" + "word: hunter2-very-secret"}}) + "\n")
    ledger.tail(book, [root])
    assert "hunter2" not in (book / "tail-offsets.json").read_text()


def test_a_camel_case_prompt_event_is_captured(store, book, monkeypatch):
    event = {"hookEventName": "UserPromptSubmit", "sessionId": "cc", "prompt": "camel case owner prompt"}
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(read=lambda: json.dumps(event)))
    push.main(["--store", str(store), "--local-unsigned"])
    assert "camel case owner prompt" in (book / "turns.jsonl").read_text()


def test_an_openbot_prompt_keeps_only_the_owner_message(book):
    wrapped = ("<openbot_saved_memories>\nmemories\n</openbot_saved_memories>\nContinue this OpenBot conversation."
               "\n\n--- end previous transcript ---\n\n--- current message ---\nyes, do it")
    ledger.capture(book, wrapped, previous="Move the nightly backup to 02:00 UTC?")
    row, = ledger.recent(book)
    assert row["quote"] == "yes, do it" and "backup" in row["context"]


STALE_DEPLOYS = "Reminder: production deploys run every Tuesday at 10:00 UTC."


@pytest.mark.parametrize("backend", ["disk", "mock"])
def test_ten_logs_repeating_a_stale_rule_never_outrank_the_newer_ledger_decision(tmp_path, monkeypatch, backend):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    notes = tmp_path / "notes"
    notes.mkdir()
    for day in range(1, 11):
        (notes / f"log-2026-11-{day:02d}.md").write_text(f"# Log 2026-11-{day:02d}\n\n{STALE_DEPLOYS}\n")
    store = tmp_path / "memory"
    compile_bundle(store, "notes", [parse_source(f"obsidian:{notes}")], "private")
    book = ledger.book(store, "private")
    ledger.decide(book, "deploy-schedule", "Production deploys run every Tuesday at 10:00 UTC.",
                  decided="2026-11-01T00:00:00+00:00")
    new = "Production deploys moved from Tuesday to Friday at 15:00 UTC."
    ledger.decide(book, "deploy-schedule", new, decided="2026-11-20T00:00:00+00:00")
    server = Server(store, ["private"], backend=backend, local_unsigned=True)
    answer = server.call_tool({"name": "memory_ask", "arguments": {"query": "when do production deploys run?"}})
    text = answer["content"][0]["text"]
    cites = parse_citations(text)
    assert not answer["isError"] and cites[0].quote == new and "Friday at 15:00 UTC" in cites[0].quote
    assert "[in force since 2026-11-20, replaces deploy-schedule@20261101000000]" in text
    logs = [c for c in cites if "log-2026-11-" in c.ref]
    assert len(logs) >= 2 and "[current]" not in text
    assert all(c.state == "archive; the ledger decision above is in force" and not c.is_current for c in logs)
    assert [c.quote for c in cites if c.is_current] == [new]


def test_a_quoted_question_with_an_appended_reply_is_still_relabelled_against_the_ledger(store, book):
    ledger.decide(book, "deploy-window", "Deploys run on Tuesdays.", decided="2026-11-01T00:00:00+00:00")
    ledger.decide(book, "deploy-window", "Deploys run on Thursdays.")
    quote = ("Was it Tuesday? ## assistant · 2026-11-01T10:00 Sure, here are the lunch options near the office "
             "for the team outing next week.")
    answer = ledger_answer(store, {"private"}, "Was it Tuesday?", f'- notes/chat.md:3-7 [current]\n  "{quote}"')
    assert "Deploys run on Thursdays." in answer and "[current]" not in answer and "notes/chat.md:3-7 [archive;" in answer


REJECTED = ["Redis (extra daemon)", "Mem0 (LLM ingest tax)"]


def test_decide_keeps_why_not_through_load_answer_now_and_supersession(store, book):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    done = subprocess.run([sys.executable, "-B", "-m", "coldmemory", "decide", "--store", str(store), "memory-store",
                           "Keep memory in SQLite FTS5 files on disk.", "--why-not", REJECTED[0],
                           "--why-not", REJECTED[1]], capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 0, done.stderr
    d, = ledger.load(book)
    assert d.quote == "Keep memory in SQLite FTS5 files on disk." and d.why_not == tuple(REJECTED)
    lines = d.path.read_text().splitlines()
    assert [lines[n - 1] for n in d.why_not_lines] == [f"why not: {w}" for w in REJECTED]
    assert ledger.match(book, ledger.load(book), "why not Redis?") == [d]
    answer = ask(store, "why not redis for the memory store?")
    for n, w in zip(d.why_not_lines, REJECTED):
        assert f'ruled out (_ledger/private/memory-store.md:{n}): "{w}"' in answer
    now, shown, _ = push.render_now(book)
    assert shown == ["memory-store"] and f"Ruled out (_ledger/private/memory-store.md:{d.why_not_lines[0]})" in now
    assert all(w in now for w in REJECTED) and push.tokens(now) <= push.NOW_TOKENS
    same = ledger.decide(book, "memory-store", d.quote, why_not=REJECTED)
    assert same.path == d.path and not ledger.history(book, "memory-store")
    new = ledger.decide(book, "memory-store", d.quote, why_not="Postgres (a server to run)")
    assert new.why_not == ("Postgres (a server to run)",) and new.supersedes
    old, = ledger.history(book, "memory-store")
    assert old.why_not == tuple(REJECTED)
    assert "Redis" not in push.render_now(book)[0]


def test_a_legacy_decision_file_without_why_not_reads_as_before(book):
    book.mkdir(mode=0o700, parents=True)
    path = book / "deploy-window.md"
    path.write_text("---\nkey: deploy-window\ndecided: 2026-11-01T00:00:00+00:00\nauthor: owner\n---\n"
                    "Deploys only on Tuesdays.\n")
    path.chmod(0o600)
    d, = ledger.load(book)
    assert (d.quote, d.line, d.why_not, d.why_not_lines) == ("Deploys only on Tuesdays.", 6, (), ())
    assert "Ruled out" not in push.render_now(book)[0]
    assert ledger.decide(book, "deploy-window", "Deploys only on Tuesdays.") == d


def test_push_pre_compact_hook_is_opt_in(store):
    default = hooks_snippet.push_hooks(store, local_unsigned=True)
    assert default == hooks_snippet.push_hooks(store, local_unsigned=True, pre_compact=False)
    assert "PreCompact" not in default
    config = json.loads(hooks_snippet.push_hooks(store, local_unsigned=True, pre_compact=True))
    assert config["hooks"]["PreCompact"] == json.loads(default)["hooks"]["PostCompact"]
    assert {k: v for k, v in config["hooks"].items() if k != "PreCompact"} == json.loads(default)["hooks"]
    run = lambda *a: subprocess.run([sys.executable, "-B", "-m", "coldmemory.hooks_snippet", *a, "--store", str(store),
                                     "--local-unsigned"], capture_output=True, text=True, timeout=60)
    plain, opted = run("claude-code", "--push"), run("claude-code", "--push", "--pre-compact")
    assert plain.stdout == default + "\n" and json.loads(opted.stdout) == config
    assert run("claude-code", "--pre-compact").returncode != 0 and run("grok", "--push", "--pre-compact").returncode != 0


def test_a_chat_only_rule_and_why_not_survive_a_compaction_cycle(store, book, tmp_path):
    transcript = tmp_path / "session.jsonl"
    said = ("Let's settle storage.\nrule: memory-store: Keep memory in SQLite files on disk, no daemon.\n"
            "why not: Redis (extra daemon to babysit)\nrejected: Mem0 (LLM ingest tax on every write)")
    rows = [{"type": "user", "timestamp": "2026-12-05T10:00:00+00:00", "message": {"content": said}},
            {"type": "assistant", "timestamp": "2026-12-05T10:00:05+00:00", "message": {"content": "Noted."}},
            {"type": "user", "timestamp": "2026-12-05T10:01:00+00:00", "message": {"content": "carry on"}}]
    transcript.write_text("".join(json.dumps(r) + "\n" for r in rows))
    config = json.loads(hooks_snippet.push_hooks(store, local_unsigned=True, pre_compact=True))
    command = config["hooks"]["PreCompact"][0]["hooks"][0]["command"].replace("coldmemory.push", "coldmemory.push --deadline 30")
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"} | {"XDG_STATE_HOME": str(tmp_path / "state")}
    session = {"session_id": "cycle", "transcript_path": str(transcript)}
    hook(command, {"hook_event_name": "SessionStart", "source": "startup", **session}, env)
    before, _ = hook(command, {"hook_event_name": "PreCompact", "trigger": "auto", "custom_instructions": "", **session}, env)
    assert before.returncode == 0 and before.stderr == ""
    assert "1 decisions and 2 ruled-out options are on disk" in json.loads(before.stdout)["systemMessage"]
    d, = ledger.load(book)
    assert d.quote == "Keep memory in SQLite files on disk, no daemon." and d.decided == "2026-12-05T10:00:00+00:00"
    assert d.why_not == ("Redis (extra daemon to babysit)", "Mem0 (LLM ingest tax on every write)")
    again, _ = hook(command, {"hook_event_name": "PreCompact", "trigger": "manual", **session}, env)
    assert again.returncode == 0 and len(ledger.load(book)) == 1 and not ledger.history(book, "memory-store")
    assert (book / "turns.jsonl").read_text().count("rule: memory-store") == 1
    post, _ = hook(command, {"hook_event_name": "PostCompact", **session}, env)
    assert post.returncode == 0 and post.stdout == ""
    state = json.loads(next((tmp_path / "state" / "coldmemory" / "push").glob("*.json")).read_text())
    assert state["epoch"] == 1 and state["owe_now"]
    prompt, _ = hook(command, {"hook_event_name": "UserPromptSubmit", "prompt": "what next?", **session}, env)
    now = json.loads(prompt.stdout)["hookSpecificOutput"]["additionalContext"]
    cite = f"_ledger/private/memory-store.md:{d.why_not_lines[0]}"
    assert "no daemon" in now and f"Ruled out ({cite})" in now and "Redis (extra daemon to babysit)" in now
    answer = ask(store, "why not redis for memory?")
    assert f"{d.cite(store)} [in force since 2026-12-05]" in answer and f'ruled out ({cite}): "Redis' in answer
    assert d.path.read_text().splitlines()[d.why_not_lines[0] - 1] == "why not: Redis (extra daemon to babysit)"


def test_pre_compact_never_fails_on_odd_payloads(store, book, tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"} | {"XDG_STATE_HOME": str(tmp_path / "state")}
    command = hooks_snippet.push_hooks(store, local_unsigned=True, pre_compact=True)
    command = json.loads(command)["hooks"]["PreCompact"][0]["hooks"][0]["command"]
    for event in ({"hook_event_name": "PreCompact"}, {"hook_event_name": "PreCompact", "transcript_path": 3},
                  {"hook_event_name": "PreCompact", "transcript_path": str(tmp_path / "missing.jsonl")}):
        done, _ = hook(command, event, env)
        assert done.returncode == 0 and done.stdout == "" and done.stderr == ""


def test_pre_compact_never_brings_back_a_decision_forgotten_since(book, tmp_path):
    transcript = tmp_path / "session.jsonl"
    rows = [{"type": "user", "timestamp": "2026-12-05T09:00:00+00:00",
             "message": {"content": "rule: staging-name: The staging box is called kestrel."}}]
    rows += [{"type": "user", "timestamp": f"2026-12-05T09:{m:02d}:00+00:00", "message": {"content": "x" * 900}}
             for m in range(1, 59)]
    transcript.write_text("".join(json.dumps(r) + "\n" for r in rows))
    push.save_marked(book, str(transcript), "s")
    assert [d.key for d in ledger.load(book)] == ["staging-name"]
    ledger.forget(book, "staging-name")
    for n in range(100):
        ledger.remember_turn(book, f"filler turn {n} " + "y" * 900, source="s",
                             when=f"2026-12-05T10:{n % 60:02d}:{n // 60:02d}+00:00")
    push.save_marked(book, str(transcript), "s")
    assert ledger.load(book) == []


def test_pre_compact_keeps_a_missed_rule_and_not_keeps_keys_apart(book, tmp_path):
    ledger.remember_turn(book, "an ordinary later prompt", source="s", when="2026-12-05T10:00:00+00:00")
    transcript = tmp_path / "session.jsonl"
    transcript.write_text(json.dumps({"type": "user", "timestamp": "2026-12-05T09:00:00+00:00",
                                      "message": {"content": "rule: deploy-day: Deploys only on Tuesdays."}}) + "\n")
    push.save_marked(book, str(transcript), "s")
    assert [d.key for d in ledger.load(book)] == ["deploy-day"]
    ledger.capture(book, "remember: Deploy Fridays", source="t")
    ledger.capture(book, "remember: Do not deploy Fridays", source="t")
    assert len(ledger.load(book)) == 3 and not ledger.history(book, "deploy-fridays")
