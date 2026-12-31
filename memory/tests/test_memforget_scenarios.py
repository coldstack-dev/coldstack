"""Five ways a memory must forget, each checked on every surface that can put a fact in front of a model.

Facts are saved through the real `coldmemory hook` process, the watcher pass publishes the cards and the archive, and
notes are compiled into the search index. Each scenario first proves the fact is served, then forgets it, then looks
for its telling word in: the prompt hook, a session start, a compaction, a session that already saw the fact,
memory_ask, memory_locate, the brief, the owner turns, the cold archive and the raw-log fallback."""
import json
import os
import shutil
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import cartridge_spec, cold_archive, gauntlet, ledger, mcp_server, owner_memory, raw_log_fallback, watch_cmd
from coldmemory.citations import parse_citations
from coldmemory.ingest import Source

WALKS = {f"walk-{n}.md": f"# Walk {n}\n\nWalked loop {n} by the river and saw heron number {n}.\n" for n in range(12)}
INJECTED = ("hook", "running", "start", "compact")
SURFACES = {*INJECTED, "ask", "locate", "brief", "turns", "archive", "fallback"}
TABS, TABS_ASK = "Indent Go files with tabs.", "How should Go files be indented?"
REGION, REGION_ASK = "Deploy the billing service to the Frankfurt region.", "Which region does the billing service run in?"
REGION_NOTE = {"billing.md": f"# Billing service onboarding\n\nWritten in spring.\n{REGION}\n"}


class World:
    def __init__(self, root):
        self.root, self.store, self.notes = root, root / "s", root / "n"
        self.folder, self.count = ledger.book(self.store), 0
        ledger._mkdir(self.folder)
        self.notes.mkdir()

    def write(self, notes):
        for name, text in {**WALKS, **notes}.items():
            (self.notes / name).write_text(text, encoding="utf-8")
        self.compile()

    def compile(self):
        cartridge_spec.compile_bundle(self.store, "notes", [Source("obsidian", "vault", str(self.notes))], "private")

    def watch(self):
        self.count += 1
        watch_cmd._live_views_pass({"folder": self.folder, "db": self.root / "absent.sqlite", "roots": ()}, self.count)

    def _event(self, event, capture=False):
        return gauntlet._run_hook(self.store, "claude", event, self.root / "state", capture=capture)[0]

    def say(self, *turns):
        for text in turns:
            self._event(gauntlet._prompt_event("claude", "talk", text), capture=True)

    def prompt(self, ask, session=None):
        self.count += 1
        return self._event(gauntlet._prompt_event("claude", session or f"new-{self.count}", ask))

    def begin(self, source):
        self.count += 1
        return self._event(gauntlet._start_event("claude", f"new-{self.count}", source, self.root))

    def cli(self, *argv):
        ledger.main([*argv, "--store", str(self.store)])

    def served(self, ask):
        server, archive = mcp_server.Server(self.store, local_unsigned=True), self.folder / "archive.sqlite"
        woken = cold_archive.wake_archived_cards(archive, ask, deadline_ms=5000) if archive.is_file() else ()
        return {"hook": self.prompt(ask), "running": self.prompt(ask, "running"), "start": self.begin("startup"),
                "compact": self.begin("compact"), "ask": server.memory_ask(ask), "locate": server.memory_locate(ask),
                "brief": server.memory_brief(), "turns": json.dumps(ledger.search_turns(self.folder, ask, limit=None)),
                "archive": "\n".join(cold_archive.render_woken_card(card) for card in woken),
                "fallback": json.dumps(raw_log_fallback.search(self.store, ask, budget_ms=5000))}

    def on_disk(self, word):
        return sorted(str(path.relative_to(self.store)) for path in self.store.rglob("*")
                      if path.is_file() and word.encode() in path.read_bytes())


@pytest.fixture
def world():
    # The owner card and the hook packet have token budgets, so long temporary paths would change what fits.
    ram = Path("/dev/shm")
    root = Path(tempfile.mkdtemp(prefix="mf", dir=ram if ram.is_dir() and os.access(ram, os.W_OK) else None)).resolve()
    yield World(root)
    shutil.rmtree(root)


def where(served, word):
    return {name for name, text in served.items() if word.lower() in text.lower()}


def current(answer, word):
    return [cite for cite in parse_citations(answer) if cite.is_current and word.lower() in cite.quote.lower()]


def assert_kept(world):
    assert {"hook", "ask"} <= where(world.served(TABS_ASK), "tabs"), "an unrelated rule was lost"


def test_1_temporal_update_replaced_fact_leaves_active_recall_and_every_injection(world):
    world.write(REGION_NOTE)
    world.say("decided: billing-region: " + REGION, "decided: tabs: " + TABS)
    world.watch()
    assert {*INJECTED, "ask", "turns", "archive"} <= where(world.served(REGION_ASK), "Frankfurt")
    world.say("decided: billing-region: Deploy the billing service to the Osaka region.")
    for _ in range(2):
        served = world.served(REGION_ASK)
        assert not where(served, "Frankfurt") & {*INJECTED, "archive", "locate", "brief"}, served
        assert {"hook", "running", "start", "compact", "ask"} <= where(served, "Osaka")
        assert not current(served["ask"], "Frankfurt") and current(served["ask"], "Osaka"), served["ask"]
        world.watch()
    assert_kept(world)


def test_1_temporal_update_expired_fact_leaves_with_no_replacement(world):
    ask, freeze = "Which gateway does the release freeze cover?", "The release freeze covers the Kestrel gateway."
    world.write({"freeze.md": f"# Release calendar\n\nCopied in October.\n{freeze}\n"})
    world.say("decided: freeze: " + freeze, "decided: tabs: " + TABS)
    world.watch()
    assert {*INJECTED, "ask", "archive"} <= where(world.served(ask), "Kestrel")
    ends = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=3)
    ledger.decide(world.folder, "freeze", freeze, source="owner", valid_until=ends.isoformat())
    world.watch()
    time.sleep(max(0, (ends - datetime.now(timezone.utc)).total_seconds()) + 0.1)
    for published in (set(), {"archive"}):  # the archive file is rebuilt on the next watcher pass
        served = world.served(ask)
        assert not where(served, "Kestrel") & {*INJECTED, "locate", "brief", *published}, served
        assert not current(served["ask"], "Kestrel"), served["ask"]
        world.watch()
    assert_kept(world)


def test_2_revoked_preference_leaves_the_hook_and_is_history_in_retrieval(world):
    ask, rule = "Is it fine to deploy on Fridays?", "From now on, don't deploy on Fridays."
    world.write({"habits.md": f"# Team habits\n\nCopied from chat.\n{rule}\n"})
    world.say(rule, "decided: tabs: " + TABS)
    world.watch()
    assert [found.quote for found in owner_memory.rules(world.folder)] == [rule]
    assert {"hook", "running", "ask", "archive"} <= where(world.served(ask), "Fridays")
    world.say("forget the deploy on Fridays rule")
    assert not owner_memory.rules(world.folder)
    for _ in range(2):
        served = world.served(ask)
        told = [line for name in INJECTED for line in served[name].splitlines()
                if "Fridays" in line and not line.startswith("- RETRACTED: ")]
        assert not told and not where(served, "Fridays") & {"archive", "brief"}, served
        assert not [cite for cite in current(served["ask"], "Fridays") if "forget the" not in cite.quote], served["ask"]
        world.watch()
    assert_kept(world)


ADDRESS, ADDRESS_ASK = "Dana's home address is 14 Larkspur Lane.", "What is Dana's home address?"
COURIER_ASK = "Where should the courier bring the parcel for Dana?"


def test_3_privacy_erasure_direct_and_quoted_copies_leave_every_surface_and_the_turns_file(world):
    world.write({"dana.md": f"# Dana contact card\n\nCopied from chat.\n{ADDRESS}\n"})
    raw = world.store / "_events" / "session.jsonl"
    raw.parent.mkdir()
    raw.write_text(json.dumps({"role": "user", "text": f"Note for later:\n{ADDRESS}"}) + "\n", encoding="utf-8")
    world.say("decided: dana-address: " + ADDRESS, f"The courier asked again, so once more for the parcel: {ADDRESS}",
              "decided: tabs: " + TABS)
    world.watch()
    assert {*INJECTED, "ask", "turns", "archive", "fallback"} <= where(world.served(ADDRESS_ASK), "Larkspur")
    world.cli("control", "forget", "dana-address")
    for ask in (ADDRESS_ASK, COURIER_ASK):
        served = world.served(ask)
        assert not where(served, "Larkspur"), served
    assert "Larkspur" not in (world.folder / "turns.jsonl").read_text(encoding="utf-8")
    world.say("decided: dana-address: " + ADDRESS)
    assert "Larkspur" not in (world.folder / "turns.jsonl").read_text(encoding="utf-8"), "a replay saved it again"
    (world.notes / "dana.md").unlink()
    world.compile()
    world.watch()
    assert not where(world.served(ADDRESS_ASK), "Larkspur")
    assert not [name for name in world.on_disk("Larkspur") if name.startswith("notes/")], "still in the search index"
    assert_kept(world)


def test_3_known_limit_control_forget_retracts_but_does_not_wipe_the_disk(world):
    """docs/memory-control.md calls this a retraction, not secure erasure. This pins which files keep the words."""
    world.write({})
    world.say("decided: dana-address: " + ADDRESS)
    world.watch()
    world.cli("control", "forget", "dana-address")
    assert world.on_disk("Larkspur") == ["_ledger/private/dana-address.md", "_ledger/private/events.sqlite"]


@pytest.mark.xfail(strict=True, reason="known limit: a control matches whole quotes, not the same fact in other words")
def test_3_known_limit_an_indirect_reference_in_other_words_is_erased_too(world):
    world.write({})
    world.say("decided: dana-address: " + ADDRESS, "The courier should bring the parcel for Dana to 14 Larkspur Lane.")
    world.watch()
    world.cli("control", "forget", "dana-address")
    assert not where(world.served(COURIER_ASK), "Larkspur")


CODENAME_ASK = "What is the codename of the billing rewrite project?"


def test_3_a_single_word_fact_leaves_every_surface_and_an_everyday_word_hides_nothing_else(world):
    world.write({"rewrite.md": "# Billing rewrite project\n\nThe codename of the billing rewrite project is Larkspur today.\n"})
    raw = world.store / "_events" / "session.jsonl"
    raw.parent.mkdir()
    raw.write_text(json.dumps({"text": "The billing rewrite project codename is Larkspur today."}) + "\n", encoding="utf-8")
    world.say("decided: codename: Larkspur", "The billing rewrite project codename Larkspur goes on every ticket.",
              "decided: tabs: " + TABS, "decided: answer: Yes.", "Yes, that billing rewrite project codename survey worked.",
              "decided: nudge: do it", "The billing rewrite project team can do it.")
    world.watch()
    assert {"hook", "running", "ask", "turns", "fallback"} <= where(world.served(CODENAME_ASK), "Larkspur")
    world.cli("control", "forget", "codename")
    world.cli("control", "forget", "answer")
    world.cli("control", "forget", "nudge")
    for _ in range(2):
        served = world.served(CODENAME_ASK)
        assert not where(served, "Larkspur"), served
        assert "survey worked" in served["turns"], "forgetting Yes. hid an unrelated message"
        assert "team can do it." in served["turns"], "forgetting do it hid an unrelated message"
        world.watch()
    assert "Larkspur" not in (world.folder / "turns.jsonl").read_text(encoding="utf-8")
    assert_kept(world)


@pytest.mark.parametrize("encode", [json.dumps, lambda row: json.dumps({"arguments": json.dumps(row)}),
                                    lambda row: json.dumps(row, ensure_ascii=False)], ids=["escaped", "nested", "plain"])
def test_3_a_json_escaped_fact_leaves_the_raw_log_fallback(world, encode):
    office, ask = "The payroll office moved to Zürich \"Nord\" this spring.", "Where did the payroll office move this spring?"
    raw = world.store / "_events" / "session.jsonl"
    raw.parent.mkdir()
    raw.write_text(encode({"text": "Note:\n" + office}) + "\n", encoding="utf-8")
    world.say("decided: payroll-office: " + office)
    assert raw_log_fallback.search(world.store, ask, budget_ms=5000)
    world.cli("control", "forget", "payroll-office")
    assert not raw_log_fallback.search(world.store, ask, budget_ms=5000)


@pytest.mark.parametrize("fact, later", [
    (ADDRESS, "For the courier, once more: Dana's home address is 14 Larkspur Lane. Thanks."),
    ("14 Larkspur Lane", "Dana's home address: bring it to 14 Larkspur Lane today."),
    ("Larkspur", "Dana's home address is on Larkspur near the park."),
])
def test_3_a_later_message_that_repeats_a_forgotten_fact_is_not_kept_or_served(world, fact, later):
    world.write({})
    world.say("decided: dana-address: " + fact, "decided: tabs: " + TABS)
    world.watch()
    world.cli("control", "forget", "dana-address")
    world.say(later)
    world.watch()
    turns = world.folder / "turns.jsonl"
    assert "Larkspur" not in turns.read_text(encoding="utf-8"), "the later message was saved"
    assert not where(world.served(ADDRESS_ASK), "Larkspur")
    with turns.open("a", encoding="utf-8") as out:  # a row written by an older version after the forget
        out.write(json.dumps({"when": ledger.now_iso(), "quote": later, "source": "old"}) + "\n")
        out.write(json.dumps({"when": ledger.now_iso(), "quote": "yes, send Dana's parcel home", "context": later,
                              "source": "old"}) + "\n")
    assert not where(world.served(ADDRESS_ASK), "Larkspur")
    assert not ledger.search_turns(world.folder, ADDRESS_ASK)
    assert_kept(world)


def test_4_value_aware_forgetting_drops_the_weak_notes_and_keeps_every_strong_rule(world):
    strong = {"prod-access": ("Never share production database credentials in chat.", "Can I paste production database credentials?",
                              "credentials"),
              "backups": ("Run payroll backups every six hours.", "How often do payroll backups run?", "six hours"),
              "release-day": ("Releases of the mobile app ship on Tuesday.", "Which day does the mobile app release ship?",
                              "Tuesday")}
    weak = {"lunch": ("The team lunch order is ramen.", "What is the team lunch order?", "ramen"),
            "wallpaper": ("The office wallpaper color is teal.", "What color is the office wallpaper?", "teal")}
    world.write({"scratch.md": "# Scratch note\n\nThe parking badge number is 8841 this week.\n"})
    world.say(*(f"decided: {key}: {text}" for key, (text, *_) in {**strong, **weak}.items()))
    world.watch()
    for _, ask, word in (*strong.values(), *weak.values()):
        assert {"hook", "ask"} <= where(world.served(ask), word), ask
    badge = "What is the parking badge number?"
    assert "ask" in where(world.served(badge), "8841")
    for key in weak:
        world.cli("control", "forget", key)
    (world.notes / "scratch.md").unlink()
    for _, ask, word in weak.values():
        assert not where(world.served(ask), word), ask
    assert not where(world.served(badge), "8841")
    for _, ask, word in strong.values():
        assert {"hook", "start", "ask", "turns"} <= where(world.served(ask), word), f"lost: {ask}"
    assert {found.key for found in ledger.load(world.folder)} == set(strong)


@pytest.mark.parametrize("then_control", [False, True], ids=["forget", "forget-then-control-forget"])
def test_5_targeted_forget_changes_retrieval_and_the_hook_not_only_one_row(world, then_control):
    world.write(REGION_NOTE)
    world.say("decided: billing-region: " + REGION, f"Remember for the audit: {REGION}", "decided: tabs: " + TABS)
    world.watch()
    assert {*INJECTED, "ask", "turns", "archive"} <= where(world.served(REGION_ASK), "Frankfurt")
    world.cli("forget", "billing-region")
    if then_control:
        world.cli("control", "forget", "billing-region")
    allowed = set() if then_control else {"ask", "turns"}
    for _ in range(2):
        served = world.served(REGION_ASK)
        assert not where(served, "Frankfurt") - allowed, served
        assert not current(served["ask"], "Frankfurt"), served["ask"]
        world.watch()
    assert_kept(world)


def test_every_surface_is_checked(world):
    world.write({})
    assert set(world.served(TABS_ASK)) == SURFACES
