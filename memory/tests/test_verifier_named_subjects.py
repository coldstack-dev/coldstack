from coldmemory import cartridge_spec as spec
from coldmemory.ingest import Source
from coldmemory.verifier import Engine

PROFILE = "---\ncreated: 2026-03-14\n---\n# {name}\n\nOwner: Dana Novak\n\n{lines}\n"
FILLER = ("Reviewed the {e} dashboards.", "Upgraded the base image for {e}.", "{e} metrics look normal.")


def build(tmp_path, files):
    root = tmp_path / "notes"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return Engine(spec.compile_bundle(tmp_path / "store", "notes", [Source("obsidian", "notes", str(root))]))


def profile(name, *facts):
    return PROFILE.format(name=name, lines="\n".join([*facts, *(f.format(e=name) for f in FILLER)]))


def meeting(day, *bullets):
    return f"# Weekly sync {day}\n\nAttendees: Ravi, Ines\n\n" + "\n".join(f"- {b}" for b in bullets) + "\n"


def sources(answer):
    return [line for line in answer.split("\n") if line.startswith("- ") and "[" in line]


def test_dated_note_on_the_asked_entity_replaces_its_profile_line(tmp_path):
    answer = build(tmp_path, {
        "Services/Ember Router.md": profile("Ember Router", "The on-call owner for Ember Router is Mirela Okafor."),
        "Decisions/2026-06-27 Ember Router on-call owner.md":
            "# Ember Router on-call owner\n\nThe on-call owner for Ember Router is Hugo Castillo.\n",
    }).ask("What is the on-call owner for Ember Router?")
    assert "Hugo Castillo" in answer, answer
    assert "Services/Ember Router.md may be out of date" in answer, answer
    assert "Mirela Okafor" not in answer, answer


def test_newer_meeting_bullet_replaces_profile_line(tmp_path):
    answer = build(tmp_path, {
        "Services/Basalt Router.md": profile("Basalt Router", "The log retention for Basalt Router is 26 days."),
        "Meetings/2026-09-03 weekly sync.md": meeting(
            "2026-09-03", "Cinder Relay metrics look normal.",
            "Basalt Router: log retention changed. The log retention for Basalt Router is 311 days."),
    }).ask("What is the log retention for Basalt Router?")
    assert "311 days" in answer and "26 days" not in answer, answer
    assert sources(answer)[0].startswith("- ") and "weekly sync" in sources(answer)[0], answer


def test_meetings_about_other_entities_do_not_hide_the_answer(tmp_path):
    answer = build(tmp_path, {
        "Meetings/2026-06-27 weekly sync.md": meeting(
            "2026-06-27", "Amber Mailer: release day changed. The release day for Amber Mailer is Friday."),
        "Meetings/2026-08-06 weekly sync.md": meeting(
            "2026-08-06", "Amber Mailer metrics look normal after the patch.",
            "Basalt Scheduler: release day changed. The release day for Basalt Scheduler is Tuesday."),
    }).ask("What is the release day for Amber Mailer?")
    assert "Amber Mailer is Friday" in answer, answer
    assert "out of date" not in answer, answer


def test_a_different_qualifier_on_the_same_entity_is_not_a_replacement(tmp_path):
    answer = build(tmp_path, {
        "Services/Garnet Scheduler.md": profile(
            "Garnet Scheduler", "The staging health check for Garnet Scheduler listens on port 8652."),
        "Meetings/2026-08-01 weekly sync.md": meeting(
            "2026-08-01", "The production health check for Garnet Scheduler listens on port 8559."),
    }).ask("Which port does the staging health check for Garnet Scheduler listen on?")
    assert "8652" in answer, answer
    assert "out of date" not in answer, answer


def test_notes_naming_the_asked_client_outrank_look_alike_clients(tmp_path):
    files = {f"Clients/{name} Legal.md": profile(f"{name} Legal", f"{name} Legal has a free quarterly photo shoot.")
             for name in ("Saffron", "Alder", "Vesper", "Birch", "Quarry", "Tundra")}
    files["Clients/Harbor Legal.md"] = profile("Harbor Legal", "Harbor Legal has a free quarterly photo shoot.")
    files["Meetings/2026-07-09 weekly sync.md"] = meeting(
        "2026-07-09", "Saffron Legal liked the new landing page copy.", "Scheduled the Alder Legal posts.",
        "Budget check for Vesper Legal came back on track.",
        "The free quarterly photo shoot for Harbor Legal was discontinued on 2026-07-09.")
    answer = build(tmp_path, files).ask("Is the quarterly photo shoot for Harbor Legal still free?")
    assert "Harbor Legal was discontinued" in answer, answer
    assert "Clients/Harbor Legal.md may be out of date" in answer, answer
    assert "weekly sync" in sources(answer)[0], answer


def test_parallel_project_notes_respect_the_named_folder(tmp_path):
    engine = build(tmp_path, {
        "accounts/cedar/billing/cycle.md": "# Cedar billing cycle\n\nCedar invoices are due on Mondays.",
        "accounts/flint/billing/cycle.md": "# Flint billing cycle\n\nFlint invoices are due on Fridays.",
    })
    answer = engine.ask("When are cedar invoices due?")
    assert "Mondays" in answer and "Fridays" not in answer, answer
    answer = engine.ask("When are Flint invoices due?")
    assert "Fridays" in answer and "Mondays" not in answer, answer
    for prompt in ("Compare Cedar and Flint invoices", "When are invoices due?"):
        answer = engine.ask(prompt)
        assert "Mondays" in answer and "Fridays" in answer, answer


def test_parallel_project_notes_keep_cross_references(tmp_path):
    engine = build(tmp_path, {
        "cedar/renewal.md": "# Cedar renewal\n\nCedar renews in April.",
        "flint/renewal.md": "# Flint renewal\n\nFlint shares the Cedar renewal deadline in April.",
    })
    answer = engine.ask("When is the Cedar renewal?")
    assert "shares" in answer and "renews" in answer, answer
