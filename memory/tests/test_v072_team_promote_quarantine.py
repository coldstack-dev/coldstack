import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import ledger, promote_cmd, scorecard

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-" + "live-" + "a1b2c3d4" * 4


@pytest.fixture
def stranger(tmp_path):
    home, work = tmp_path / "home", tmp_path / "work"
    for folder in (home, work, tmp_path / "tmp"):
        folder.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COLDMEMORY", "XDG_"))}
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_CACHE_HOME=str(home / ".cache"), XDG_STATE_HOME=str(home / ".local/state"),
               TMPDIR=str(tmp_path / "tmp"), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")

    def run(*argv, code=0):
        done = subprocess.run([sys.executable, "-m", "coldmemory", *argv], capture_output=True, text=True, env=env,
                              cwd=work, timeout=120)
        assert done.returncode == code, done.stdout + done.stderr
        return done.stdout + done.stderr

    return dict(home=home, work=work, run=run, store=home / ".local/share/coldmemory")


def _note(folder, name, text):
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_stranger_promotes_recalls_scores_quarantines_and_restores(stranger):
    run, store, work = stranger["run"], stranger["store"], stranger["work"]
    refunds = _note(work, "refunds.md", "# Refund policy\n\nRefunds over 500 dollars need the finance lead "
                                        f"sign-off within 2 days.\napi_key = {SECRET}\n")
    holiday = _note(work, "holiday.md", "# Holiday hours\n\nThe shop closes at noon on Christmas Eve.\n")

    out = run("promote", str(refunds), "--to-scope", "team-sales", "--owner", "@dana", "--review-by", "2026-01-15")
    assert "owner @dana" in out and "1 secrets redacted" in out
    run("promote", str(holiday), "--to-scope", "team-sales", "--owner", "@lee", "--review-by", "2099-01-01")
    shared = store / "team-notes/team-sales/refunds.md"
    assert SECRET not in shared.read_text() and (shared.stat().st_mode & 0o777) == 0o600

    ask = ["ask", "--store", str(store / "_team/team-sales"), "--scope", "team-sales",
           "--trust-key", f"team-sales={store / '_keys/team-sales/trust.pem'}", "Who signs off on big refunds?"]
    assert f"{shared}:11" in run(*ask)

    report = run("scorecard", "weekly", "--store", str(store))
    assert "nobody recalled this week: 1 of 2: team-sales/holiday.md (@lee)" in report
    assert "past their review date: 1: team-sales/refunds.md (@dana, due 2026-01-15)" in report

    run("quarantine", "refunds", "--scope", "team-sales", "--reason", "wrong threshold")
    after = run(*ask)
    assert "refunds.md" not in after and "500 dollars" not in after
    held = (store / "_quarantine/team-sales/refunds.md").read_text()
    assert "status: quarantined" in held and "quarantine_reason: wrong threshold" in held

    run("quarantine", "refunds", "--scope", "team-sales", "--restore")
    assert "status: active" in shared.read_text() and "quarantine" not in shared.read_text()
    assert f"{shared}:11" in run(*ask)


def test_promote_rejects_missing_or_bad_owner_and_date_with_exit_2(stranger):
    run, note = stranger["run"], _note(stranger["work"], "n.md", "# N\n\nA fact.\n")
    base = ["promote", str(note), "--to-scope", "team-a"]
    assert "--owner" in run(*base, "--review-by", "2027-01-01", code=2)
    assert "--review-by" in run(*base, "--owner", "@a", code=2)
    assert "--owner must be" in run(*base, "--owner", "", "--review-by", "2027-01-01", code=2)
    assert "--review-by must be" in run(*base, "--owner", "@a", "--review-by", "2027-13-01", code=2)
    assert "--review-by must be" in run(*base, "--owner", "@a", "--review-by", "20270101", code=2)
    assert not (stranger["store"] / "team-notes/team-a/n.md").exists()


def test_promote_writes_frontmatter_and_never_overwrites_without_force(tmp_path):
    note = _note(tmp_path, "pricing.md", "---\ntags: [sales]\n---\n# Pricing\n\nGold tier costs 40 dollars.\n")
    store = tmp_path / "store"
    result = promote_cmd.promote(store, str(note), "team-a", "@kim", "2027-02-01", reason="sales asked")
    meta, body = promote_cmd.parse(Path(result["path"]))
    assert {k: meta[k] for k in promote_cmd.FIELDS} == {
        "owner": "@kim", "review_by": "2027-02-01", "scope": "team-a", "promoted_from": str(note.resolve()),
        "promoted_at": meta["promoted_at"], "status": "active"}
    assert meta["reason"] == "sales asked" and "tags" not in meta and "Gold tier" in body
    with pytest.raises(ValueError, match="already exists"):
        promote_cmd.promote(store, str(note), "team-a", "@kim", "2027-02-01")
    promote_cmd.promote(store, str(note), "team-a", "@ana", "2027-03-01", force=True)
    assert promote_cmd.parse(Path(result["path"]))[0]["owner"] == "@ana"


def test_promote_refuses_symlinks(tmp_path):
    real = _note(tmp_path, "real.md", "# Real\n\nA fact.\n")
    (tmp_path / "link.md").symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        promote_cmd.promote(tmp_path / "store", str(tmp_path / "link.md"), "team-a", "@kim", "2027-02-01")
    store = tmp_path / "store2"
    (store / "team-notes").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    (store / "team-notes/team-a").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="not a plain folder"):
        promote_cmd.promote(store, str(real), "team-a", "@kim", "2027-02-01")
    assert not list((tmp_path / "elsewhere").iterdir())
    victim = _note(tmp_path, "victim.md", "keep me\n")
    store3 = tmp_path / "store3"
    folder = promote_cmd.notes_dir(store3, "team-a")
    (folder / "real.md").symlink_to(victim)
    with pytest.raises(ValueError, match="already exists"):
        promote_cmd.promote(store3, str(real), "team-a", "@kim", "2027-02-01")
    with pytest.raises(OSError):
        promote_cmd.promote(store3, str(real), "team-a", "@kim", "2027-02-01", force=True)
    assert victim.read_text() == "keep me\n"


def test_promote_rolls_back_a_note_the_team_release_gate_refuses(tmp_path):
    note = _note(tmp_path, "secret-plan.md", "# Plan\n\nThe merger closes in May. #private\n")
    store = tmp_path / "store"
    with pytest.raises(ValueError, match="classification"):
        promote_cmd.promote(store, str(note), "team-a", "@kim", "2027-02-01")
    assert not list((store / "team-notes/team-a").iterdir())


@pytest.mark.parametrize("head", ["classification: private", "tags: [private]", "tags:\n  - restricted",
                                  "\ufeff---\ntags: [private]"])
def test_promote_refuses_a_note_classified_or_tagged_private(tmp_path, head):
    head = head if head.startswith("\ufeff") else f"---\n{head}"
    note = _note(tmp_path, "plan.md", f"{head}\n---\n# Plan\n\nThe merger closes in May.\n")
    with pytest.raises(ValueError, match="private"):
        promote_cmd.promote(tmp_path / "store", str(note), "team-a", "@kim", "2027-02-01")
    assert not (tmp_path / "store/team-notes/team-a/plan.md").exists()


def test_failed_force_promote_keeps_the_previous_shared_note(tmp_path):
    store = tmp_path / "store"
    good = promote_cmd.promote(store, str(_note(tmp_path, "plan.md", "# Plan\n\nShip in May.\n")), "team-a",
                               "@kim", "2027-02-01")["path"]
    before = Path(good).read_bytes()
    (tmp_path / "v2").mkdir()
    bad = _note(tmp_path / "v2", "plan.md", "# Plan\n\nThe merger closes in May. #private\n")
    with pytest.raises(ValueError, match="classification"):
        promote_cmd.promote(store, str(bad), "team-a", "@ana", "2027-03-01", force=True)
    assert Path(good).read_bytes() == before


def test_ask_hint_survives_a_store_path_with_spaces(tmp_path):
    import shlex
    store = tmp_path / "my store"
    hint = promote_cmd.promote(store, str(_note(tmp_path, "a.md", "# A\n\nAlpha.\n")), "team-a", "@kim",
                               "2099-01-01")["ask"]
    argv = shlex.split(hint)
    assert argv[argv.index("--store") + 1] == str(store / "_team/team-a")
    assert argv[argv.index("--trust-key") + 1] == f"team-a={store / '_keys/team-a/trust.pem'}"


def test_promote_a_ledger_decision_key(tmp_path):
    store = tmp_path / "store"
    ledger.decide(ledger.book(store), "deploy-day", "We deploy on Tuesdays only.", why_not=["Fridays break weekends"])
    result = promote_cmd.promote(store, "deploy-day", "team-ops", "@ops-lead", "2027-01-01")
    meta, body = promote_cmd.parse(Path(result["path"]))
    assert meta["promoted_from"] == "ledger:private/deploy-day"
    assert "We deploy on Tuesdays only." in body and "why not: Fridays break weekends" in body
    with pytest.raises(ValueError, match="no note file or private ledger key"):
        promote_cmd.promote(store, "no-such-key", "team-ops", "@ops-lead", "2027-01-01")


def test_quarantine_needs_a_reason_and_round_trips(tmp_path):
    store = tmp_path / "store"
    promote_cmd.promote(store, str(_note(tmp_path, "a.md", "# A\n\nAlpha fact.\n")), "team-a", "@kim", "2027-01-01")
    with pytest.raises(ValueError, match="--reason"):
        promote_cmd.quarantine(store, "a", "team-a")
    held = promote_cmd.quarantine(store, "a.md", "team-a", "stale")
    assert held["status"] == "quarantined" and not (store / "team-notes/team-a/a.md").exists()
    assert not (store / "_team/team-a/promoted-team-a").exists()
    with pytest.raises(ValueError, match="no note"):
        promote_cmd.quarantine(store, "a", "team-a", "again")
    back = promote_cmd.quarantine(store, "a", "team-a", restore=True)
    assert back["status"] == "active" and (store / "_team/team-a/promoted-team-a").is_dir()


def test_scorecard_counts_a_recalled_shared_note_as_used(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    store = tmp_path / "store"
    path = promote_cmd.promote(store, str(_note(tmp_path, "a.md", "# A\n\nAlpha.\n")), "team-a", "@kim",
                               "2099-01-01")["path"]
    from coldmemory import usage
    usage.record_recall("mcp_ask", str(store), "team-a", [f"{path}:3"])
    card = scorecard.build_weekly_scorecard(scorecard.default_log_path(store), store=store)
    assert card["shared_notes"] == {"notes": 1, "unused": [], "overdue": []}
    late = promote_cmd.promote(store, str(_note(tmp_path, "b.md", "# B\n\nBeta.\n")), "team-a", "@kim",
                               "2099-01-01")["path"]
    usage.record_recall("mcp_ask", str(store), "team-a", [f"{late}:3"], ts=1_900_000_000)
    earlier = scorecard.build_weekly_scorecard(scorecard.default_log_path(store), store=store,
                                               week_end="2030-01-01T00:00:00Z")
    assert [row["note"] for row in earlier["shared_notes"]["unused"]] == ["team-a/a.md", "team-a/b.md"]
    assert "shared_notes" not in scorecard.build_weekly_scorecard(scorecard.default_log_path(tmp_path / "x"))
    assert json.loads(scorecard.render_json(card))["shared_notes"]["notes"] == 1
