import json
import subprocess
import sys

import pytest

from coldmemory import ledger, scope_keys
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import TOOLS, RpcError, ScopeSpec, Server, parse_stack
from coldmemory.verifier import NO_MATCH

CANARY = "COLDCANARY-7f3a9c"
NOTES = {
    "coldvoice": {"Voice Rules.md": "# Voice Rules\n\nThe podcast voice routing rule uses the amber tuner for every "
                                    "recorded take.\n",
                  "Standup.md": "# Standup\n\nThe standup slot is nine sharp for team alpha.\n"},
    "orch": {"Review Rules.md": "# Review Rules\n\nThe review round cap is two rounds for every builder pull "
                                "request.\n",
             "Standup.md": "# Standup\n\nThe standup slot is nine sharp for team bravo.\n"},
    "archive": {"Archive Rules.md": "# Archive Rules\n\nThe gazebo paint rule says teal for every garden shed.\n"},
    "personal": {"Personal Rules.md": f"# Personal Rules\n\nThe kayak trip marker rule reads {CANARY} for weekend "
                                      "trips.\n"},
}
STACK = ["coldvoice:rw,auto", "orch:ro,auto", "archive:ro,fallback", "personal:ro,explicit"]


@pytest.fixture
def world(tmp_path):
    (tmp_path / "keys").mkdir()
    keys = {scope: scope_keys.generate(tmp_path / "keys", scope) for scope in NOTES}
    store = tmp_path / "store"
    for scope, notes in NOTES.items():
        vault = tmp_path / f"{scope}-vault"
        vault.mkdir()
        for name, text in notes.items():
            (vault / name).write_text(text)
        compile_bundle(store, f"{scope}-notes", [parse_source(f"obsidian:{vault}")], scope,
                       sign_key=keys[scope] / "sign.pem", policy={"mosaics": []})
    world = type("World", (), dict(tmp=tmp_path, keys=keys, store=store))

    def server(stack=STACK, backend="disk", **kw):
        names = [spec.name for spec in parse_stack(stack)]
        return Server(store, stack, backend, trust_keys=[f"{n}={keys[n] / 'trust.pem'}" for n in names], **kw)

    world.server = staticmethod(server)
    return world


def test_parse_stack_reads_ordered_specs_and_rejects_bad_ones():
    assert parse_stack(["private"]) == (ScopeSpec("private", True, "auto"),)
    assert parse_stack(["coldvoice:rw,auto", "orch:ro,auto,archive:ro,fallback", "personal:ro,explicit"]) == (
        ScopeSpec("coldvoice", True, "auto"), ScopeSpec("orch", False, "auto"),
        ScopeSpec("archive", False, "fallback"), ScopeSpec("personal", False, "explicit"))
    assert parse_stack(["private,public"]) == (ScopeSpec("private", True, "auto"), ScopeSpec("public", True, "auto"))
    assert parse_stack(["orch:ro"]) == (ScopeSpec("orch", False, "auto"),)
    for bad in (["orch:rx"], ["orch:ro,auto,fallback"], ["orch:ro,rw"], ["orch:auto,explicit"], ["orch", "orch:ro"],
                ["Orch"], ["orch:"], [""], []):
        with pytest.raises(ValueError):
            parse_stack(bad)


def test_every_scope_in_a_stack_needs_its_own_trust_key(world):
    keys = world.keys
    with pytest.raises(ValueError):
        Server(world.store, ["coldvoice:rw,auto", "orch:ro,auto"],
               trust_keys=[f"coldvoice={keys['coldvoice'] / 'trust.pem'}"])
    with pytest.raises(ValueError):
        Server(world.store, ["coldvoice", "orch"], trust_keys=[f"coldvoice={keys['coldvoice'] / 'trust.pem'}",
                                                                f"orch={keys['coldvoice'] / 'trust.pem'}"])
    with pytest.raises(ValueError, match="local unsigned"):
        Server(world.store, ["private:rw,auto", "orch:ro,auto"], local_unsigned=True)
    wrong = world.server(["coldvoice", "orch"])
    assert "personal" not in wrong.memory_list_cartridges()
    with pytest.raises(ValueError, match="not mounted"):
        wrong.memory_ask("kayak trip marker", scope="personal")


def test_explicit_scope_is_never_searched_by_default(world):
    server = world.server()
    answer = server.memory_ask("What does the kayak trip marker rule read?")
    assert answer.startswith(NO_MATCH) and CANARY not in answer
    assert answer.splitlines()[-1] == ('Scopes searched: coldvoice, orch, archive (not searched: personal - pass '
                                       'scope="personal")')
    assert CANARY not in server.archive_ask("kayak trip marker") + server.memory_locate("kayak trip marker")
    assert CANARY in server.memory_ask("What does the kayak trip marker rule read?", scope="personal")
    assert "Personal Rules.md" in server.memory_locate("kayak trip marker", scope="personal")
    with pytest.raises(ValueError, match="no such cartridge"):
        server.memory_ask("kayak trip marker", cartridge="personal-notes")
    with pytest.raises(ValueError, match="scope denied"):
        server.memory_ask("kayak trip marker", scope="elsewhere")


def test_fallback_is_searched_only_after_auto_scopes_miss(world):
    server = world.server()
    assert "teal" in server.memory_ask("What colour does the gazebo paint rule say?")
    assert "teal" not in server.memory_ask("What is the review round cap for builder pull requests?")
    assert "teal" not in world.server(["coldvoice", "orch"]).memory_ask("What colour does the gazebo paint rule say?")


def test_earlier_scope_wins_ties_and_a_strong_later_match_still_surfaces(world):
    assert "alpha" in world.server().memory_ask("When is the standup slot?")
    assert "bravo" in world.server(["orch:ro,auto", "coldvoice:rw,auto"]).memory_ask("When is the standup slot?")
    assert "two rounds" in world.server().memory_ask("What is the review round cap for builder pull requests?")


def test_single_scope_answers_and_schemas_are_unchanged(world):
    single = world.server(["coldvoice"])
    assert single.tools == TOOLS
    assert single.memory_ask("What does the kayak trip marker rule read?") == NO_MATCH
    stacked = world.server()
    schema = {t["name"]: t["inputSchema"] for t in stacked.tools}
    assert "scope" in schema["memory_ask"]["properties"] and "scope" in schema["memory_locate"]["properties"]
    assert "personal" in schema["memory_ask"]["properties"]["scope"]["description"]
    call = stacked.call_tool({"name": "memory_ask", "arguments": {"query": "kayak trip marker rule", "scope": "personal"}})
    assert CANARY in call["content"][0]["text"] and not call["isError"]
    with pytest.raises(RpcError, match="invalid tool arguments"):
        single.call_tool({"name": "memory_ask", "arguments": {"query": "kayak", "scope": "personal"}})


def test_recorded_note_receipts_land_in_the_scope_that_was_written(world, monkeypatch):
    from coldmemory import write_receipts

    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    server = world.server(["orch:ro,auto", "coldvoice:rw,auto"])
    server.memory_record_note("Tuner", "Keep amber.", [str(world.tmp / "coldvoice-vault/Voice Rules.md")])
    with pytest.raises(ValueError, match="read-only"):
        server.memory_record_note("Cap", "Keep two.", [str(world.tmp / "orch-vault/Review Rules.md")])
    assert not (world.store / "_ledger/orch").exists()
    rows = write_receipts.read(world.store, "coldvoice")
    assert [(r["op"], r["target"], r["status"]) for r in rows] == [("record_note", "Tuner", "applied"),
                                                                   ("record_note", "Cap", "failed")]


def test_read_only_scopes_refuse_recorded_notes(world):
    server = world.server()
    with pytest.raises(ValueError, match="scope orch is read-only"):
        server.memory_record_note("Cap", "Keep two.", [str(world.tmp / "orch-vault/Review Rules.md")])
    assert "Queued as" in server.memory_record_note("Tuner", "Keep amber.",
                                                    [str(world.tmp / "coldvoice-vault/Voice Rules.md")])
    server.writable("coldvoice")
    for scope, reason in (("orch", "read-only"), ("nowhere", "not mounted")):
        with pytest.raises(ValueError, match=reason):
            server.writable(scope)


def test_ledger_precedence_follows_the_stack_and_locked_laws_win(world):
    store = world.store
    ledger.decide(ledger.book(store, "orch"), "review-round-cap", "The review round cap is two rounds org wide.")
    ledger.decide(ledger.book(store, "coldvoice"), "review-round-cap", "Voice review round cap is three rounds.")
    ledger.decide(ledger.book(store, "personal"), "kayak-plan", "The kayak trip plan stays with the family.")
    server = world.server()
    answer = server.memory_ask("What is the review round cap?")
    assert "three rounds" in answer and "org wide" not in answer
    assert answer.index("three rounds") < answer.index("two rounds for every builder")
    assert "family" not in server.memory_ask("What is the kayak trip plan?")
    assert "family" in server.memory_ask("What is the kayak trip plan?", scope="personal")

    law = ledger.decide(ledger.book(store, "orch"), "review-round-cap", "The review round cap is two rounds org wide.",
                        locked=True)
    assert law.locked and "locked: true" in law.path.read_text()
    answer = server.memory_ask("What is the review round cap?")
    assert "org wide" in answer and "three rounds" not in answer
    assert answer.splitlines()[1].startswith("Locked decisions in force in orch")
    assert "Voice review" in server.memory_ask("What is the review round cap?", scope="coldvoice")


@pytest.mark.parametrize("backend", ["disk", "mock"])
def test_brief_reads_only_auto_scopes_in_stack_order(world, backend):
    ledger.decide(ledger.book(world.store, "orch"), "budget-lock", "Zero cash spend on any build.", locked=True)
    ledger.decide(ledger.book(world.store, "personal"), "kayak-law", "Personal kayak law stays private.", locked=True)
    brief = world.server(backend=backend).memory_brief()
    header, *lines = brief.splitlines()
    assert "(coldvoice,orch)" in header and "Not in this brief: archive (fallback), personal (explicit)." in header
    assert lines[0].startswith("- _ledger/orch/budget-lock.md:") and lines[0].endswith('"Zero cash spend on any build." [locked]')
    assert all(word not in brief for word in ("gazebo", CANARY, "kayak"))
    voice = next(n for n, line in enumerate(lines) if "Voice Rules.md" in line)
    review = next(n for n, line in enumerate(lines) if "Review Rules.md" in line)
    assert voice < review
    assert brief == world.server(backend="mock" if backend == "disk" else "disk").memory_brief()


def test_status_names_the_stack(world):
    assert world.server().memory_status().splitlines()[0] == (
        "Scope stack: coldvoice (rw, auto), orch (ro, auto), archive (ro, fallback), personal (ro, explicit)")
    assert not world.server(["coldvoice"]).memory_status().startswith("Scope stack")


def test_stdio_server_and_decide_cli_take_stacks(world):
    keys = [arg for scope in ("coldvoice", "orch", "personal")
            for arg in ("--trust-key", f"{scope}={world.keys[scope] / 'trust.pem'}")]
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "memory_ask", "arguments": {"query": "kayak trip marker rule", "scope": "personal"}}}
    done = subprocess.run([sys.executable, "-m", "coldmemory.mcp_server", "--store", str(world.store), "--backend",
                           "mock", "--scope", "coldvoice:rw,auto,orch:ro,auto", "--scope", "personal:ro,explicit",
                           *keys], input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=60)
    assert CANARY in json.loads(done.stdout)["result"]["content"][0]["text"]
    made = subprocess.run([sys.executable, "-m", "coldmemory", "decide", "--store", str(world.store), "--scope", "orch",
                           "--locked", "budget-lock", "Zero cash spend."], capture_output=True, text=True, timeout=60)
    assert made.returncode == 0 and "[locked]" in made.stdout
    assert ledger.load(ledger.book(world.store, "orch"))[0].locked


def test_each_scope_flag_starts_a_new_spec_and_a_lone_explicit_scope_can_be_selected(world):
    assert parse_stack(["orch:ro", "fallback"]) == (ScopeSpec("orch", False, "auto"), ScopeSpec("fallback", True, "auto"))
    assert parse_stack(["orch,explicit"]) == (ScopeSpec("orch", True, "explicit"),)
    assert parse_stack(["orch,ro,fallback,public"]) == (ScopeSpec("orch", False, "fallback"),
                                                       ScopeSpec("public", True, "auto"))
    lone = world.server(["personal:ro,explicit"])
    assert "scope" in {t["name"]: t["inputSchema"] for t in lone.tools}["memory_ask"]["properties"]
    assert CANARY in lone.memory_ask("What does the kayak trip marker rule read?", scope="personal")


def test_a_lock_survives_new_versions_unless_cleared(world):
    folder = ledger.book(world.store, "orch")
    ledger.decide(folder, "budget-lock", "Zero cash spend.", locked=True)
    assert ledger.decide(folder, "budget-lock", "Zero cash spend.").locked
    ledger.capture(folder, "decided: budget-lock: Zero cash spend on any build.")
    assert ledger.load(folder)[0].locked and "any build" in ledger.load(folder)[0].quote
    assert not ledger.decide(folder, "budget-lock", "Zero cash spend on any build.", locked=False).locked


def test_a_shared_locked_law_beats_a_locked_domain_copy(world):
    ledger.decide(ledger.book(world.store, "coldvoice"), "budget-lock", "Voice spends some cash on budget.", locked=True)
    ledger.decide(ledger.book(world.store, "orch"), "budget-lock", "Org spends zero cash on budget.", locked=True)
    server = world.server()
    brief = server.memory_brief()
    assert "Org spends zero cash" in brief and "Voice spends" not in brief
    answer = server.memory_ask("What is the cash budget lock?")
    assert "Org spends zero cash" in answer and "Voice spends" not in answer


def test_the_stack_lead_is_one_fixed_step(world):
    def ranked(coverage, scope):
        bundle = type("B", (), {"manifest": {"scope": scope}})
        return type("E", (), {"bundle": bundle, "rank": lambda self, q: (coverage, 0.0)})()
    names = ["a", "b", "c", "d", "e", "f", "g"]
    key = world.server()._rank(names, "q")
    assert key(ranked(1.0, "g")) > key(ranked(0.6, "a"))
    assert key(ranked(0.5, "a")) > key(ranked(0.55, "b"))
    assert key(ranked(0.5, "b")) > key(ranked(0.5, "c"))
