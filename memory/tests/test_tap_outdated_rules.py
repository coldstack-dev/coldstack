"""The hook must not put a replaced, withdrawn or expired rule back in the prompt by quoting an old note or turn."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from coldmemory import cartridge_spec, hook_cmd, ledger, owner_memory, tap_shoulder, watch_cmd, watch_socket
from coldmemory.ingest import Source

OLD = "Run database backups every night at 02:00 UTC."
NEW = "Run database backups every six hours."
ASK = "How often do database backups run?"
NOTES = {
    "onboarding.md": f"# Onboarding notes for db-backups\n\nThis page was not updated.\n{OLD}\n",
    "standup.md": f"# Standup, day 161\n\nReminder from the team: {OLD}\nNo change planned yet.\n",
    "restore.md": "# Database backups restore drill\n\nThe database backups restore took nine minutes on the spare host.\n",
    "bike.md": "# Bike repair\n\nTrue the rear wheel and replace the brake pads before the spring ride.\n",
    "garden.md": "# Garden plan\n\nPlant tomatoes and basil along the south fence after the last frost.\n",
    "travel.md": "# Lisbon trip\n\nBook the tram tour and the fado dinner for the second evening.\n",
    "piano.md": "# Piano practice\n\nScales in contrary motion, then the slow movement of the sonata.\n",
    "aquarium.md": "# Aquarium\n\nChange a quarter of the water weekly and test the nitrate level.\n",
    "running.md": "# Running log\n\nTempo intervals on the river path, easy miles on the hills after.\n",
    "reading.md": "# Reading list\n\nFinish the history of navigation and the biography of a lighthouse keeper.\n",
    "taxes.md": "# Tax filing\n\nScan receipts into the shared folder and file the quarterly estimate in April.\n",
}


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("COLD_ALLOWED_SCOPES", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", "1")
    notes = tmp_path / "notes"
    notes.mkdir()
    filler = {f"walk-{n}.md": f"# Walk {n}\n\nWalked loop {n} by the river and saw heron number {n}.\n" for n in range(30)}
    for name, text in {**NOTES, **filler}.items():
        (notes / name).write_text(text, encoding="utf-8")
    root = tmp_path / "store"
    ledger.decide(ledger.book(root, "private"), "db-backups", OLD, source="owner")
    ledger.decide(ledger.book(root, "private"), "docs-location", "Put design docs in docs/design.", source="owner")
    cartridge_spec.compile_bundle(root, "notes", [Source("obsidian", "vault", str(notes))], "private")
    return root


def ask(root, session, views=True):
    folder = ledger.book(root, "private")
    if views:
        watch_cmd._live_views_pass({"folder": folder, "db": root / "absent.sqlite", "roots": ()}, 0)
    parsed = hook_cmd._fast_parse_exec_args(["--store", str(root), "--format", "codex", "--local-unsigned",
                                             "--max-tokens", "480"])
    parsed.packet_tokens, parsed.explicit_deadline = None, False
    event = {"hook_event_name": "UserPromptSubmit", "prompt": ASK, "session_id": session}
    return hook_cmd._execute_hook(parsed, json.dumps(event))[1]


def test_old_notes_quoting_a_replaced_rule_stay_out_of_the_prompt(store):
    before = ask(store, "one")
    assert "02:00" in before.partition(tap_shoulder.HEADER)[2], "a note agreeing with the current rule still shows"
    ledger.decide(ledger.book(store, "private"), "db-backups", NEW, source="owner")
    after = ask(store, "two")
    assert NEW in after and "02:00" not in after, after
    assert "onboarding.md" not in after and "standup.md" not in after, after
    assert "restore.md" in after, "a note that does not repeat the old rule still shows"


def test_old_notes_quoting_a_withdrawn_rule_stay_out_of_the_prompt(store):
    ledger.forget(ledger.book(store, "private"), "db-backups")
    shown = ask(store, "one")
    assert "02:00" not in shown and "restore.md" in shown, shown


def test_archive_quotes_leave_a_withdrawn_rule_out_without_decisions_or_views(store):
    folder = ledger.book(store, "private")
    assert "02:00" in ask(store, "one", views=False)
    ledger.forget(folder, "db-backups")
    ledger.forget(folder, "docs-location")
    assert ledger.load(folder) == [] and not (folder / "views").exists()
    shown = ask(store, "two", views=False)
    assert "02:00" not in shown and "restore.md" in shown, shown


@pytest.mark.parametrize("name, text", [
    ("heading.md", f"# {OLD}\n\nThe database backups run was checked by the team.\n"),
    ("section.md", f"# Handbook\n\nWelcome.\n\n## {OLD}\n\nThe database backups run was checked by the team.\n"),
    ("Run database backups every night at 02-00 UTC.md", "The database backups run was checked by the team.\n"),
])
def test_a_note_titled_with_a_replaced_rule_stays_out_of_the_prompt(store, tmp_path, name, text):
    (tmp_path / "notes" / name).write_text(text, encoding="utf-8")
    cartridge_spec.compile_bundle(store, "notes", [Source("obsidian", "vault", str(tmp_path / "notes"))], "private")
    watcher = watch_socket.WatchSocket(str(store))
    assert name in watcher.whisper("Who checked the database backups run with the team?", "")
    ledger.decide(ledger.book(store, "private"), "db-backups", NEW, source="owner")
    assert name not in watcher.whisper("Who checked the database backups run with the team?", "")


def test_a_short_rule_filename_stays_out_of_the_prompt(store, tmp_path):
    name = "Deploy on Fridays.md"
    (tmp_path / "notes" / name).write_text("The release checklist was updated for the sprint.\n", encoding="utf-8")
    cartridge_spec.compile_bundle(store, "notes", [Source("obsidian", "vault", str(tmp_path / "notes"))], "private")
    folder = ledger.book(store, "private")
    ledger.decide(folder, "deploys", "Deploy on Fridays.", source="owner")
    watcher = watch_socket.WatchSocket(str(store))
    assert name in watcher.whisper("Where is the release checklist for Friday deploys?", "")
    ledger.decide(folder, "deploys", "Never deploy on Fridays.", source="owner")
    assert name not in watcher.whisper("Where is the release checklist for Friday deploys?", "")


def test_the_warm_watcher_leaves_a_replaced_rule_out_too(store):
    watcher = watch_socket.WatchSocket(str(store))
    assert "02:00" in watcher.whisper(ASK, "")
    ledger.decide(ledger.book(store, "private"), "db-backups", NEW, source="owner")
    shown = watcher.whisper(ASK, "")
    assert "02:00" not in shown and "restore.md" in shown, shown


def test_an_earlier_owner_turn_stating_a_replaced_rule_is_not_quoted(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    ledger.decide(folder, "db-backups", OLD, source="owner")
    ledger.remember_turn(folder, "From now on: " + OLD)
    assert "02:00" in "\n".join(tap_shoulder.said(folder, ASK))
    ledger.decide(folder, "db-backups", NEW, source="owner")
    assert tap_shoulder.said(folder, ASK) == []


def test_out_of_force_covers_expired_and_standing_rules_and_spares_current_ones(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    rules = owner_memory.rules_folder(folder)
    past = datetime.now(timezone.utc) - timedelta(days=2)
    ledger.decide(folder, "freeze", "Hold every release this week.", source="owner",
                  decided=(past - timedelta(days=2)).isoformat(), valid_until=past.isoformat())
    ledger.decide(rules, "deploys", "Deploy on Fridays.", source="owner")
    ledger.decide(rules, "deploys", "Never deploy on Fridays.", source="owner")
    ledger.decide(folder, "tabs", "Yes.", source="owner")
    ledger.decide(folder, "tabs", "Use tabs.", source="owner")
    outdated = ledger.out_of_force(folder)
    assert outdated("note: HOLD every *release* this week")
    assert outdated("We deploy on Fridays after lunch.")
    assert not outdated("Rule: never deploy on Fridays.")
    assert not outdated("We redeploy on Fridays.")
    assert not outdated("Yes, that worked.")
    ledger.decide(rules, "deploys", "Deploy on Fridays.", source="owner")
    assert not ledger.out_of_force(folder)("We deploy on Fridays after lunch.")


def test_a_short_withdrawn_rule_only_covers_text_that_restates_it(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    ledger.decide(folder, "color", "Use blue", source="owner")
    ledger.remember_turn(folder, "Use blue storage labels on the archive shelves.")
    ledger.forget(folder, "color")
    outdated = ledger.out_of_force(folder)
    for valid in ("Use blue storage labels.", "We use **blue** storage labels.", "Use blue-green deploys."):
        assert not outdated(valid), valid
    for stale in ("Use blue", "Rule: use blue. Storage labels are separate.", "We use blue for buttons.", "Use *blue*!"):
        assert outdated(stale), stale
    assert "blue storage labels" in "\n".join(tap_shoulder.said(folder, "Which storage labels go on the shelves?"))


def test_an_old_rule_beside_its_current_negation_is_still_outdated(tmp_path):
    folder = ledger.book(tmp_path / "store", "private")
    ledger.decide(folder, "deploys", "Deploy on Fridays.", source="owner")
    ledger.decide(folder, "deploys", "Never deploy on Fridays.", source="owner")
    outdated = ledger.out_of_force(folder)
    assert outdated("Deploy on Fridays. Never deploy on Fridays.")
    assert outdated("Never deploy on Fridays. The old page said deploy on Fridays.")
    assert not outdated("Never deploy on Fridays. I repeat: never deploy on Fridays.")
