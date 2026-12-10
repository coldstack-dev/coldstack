import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import benchmark, ledger, owner_memory, push

ROOT = Path(__file__).resolve().parent.parent
SECRET = "ghp_" + "aB01" * 9
QUERY = "When is the staging deploy window?"
RULES = {f"standing-rule-{n:02d}": f"Standing owner rule number {n}: always keep work item {n} verified before shipping."
         for n in range(16)}
DECISIONS = {f"decision-{n}": f"Decision {n}: the release train for component {n} ships on Thursday mornings."
             for n in range(6)}
TASKS = [f"Open task {n}: finish migration step {n} for the billing service" for n in range(5)]


@pytest.fixture
def stranger(tmp_path):
    home, work, tmp = tmp_path / "home", tmp_path / "work", tmp_path / "tmp"
    for folder in (home, work, tmp):
        folder.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COLDMEMORY", "XDG_"))}
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_CACHE_HOME=str(home / ".cache"), XDG_STATE_HOME=str(home / ".local/state"),
               TMPDIR=str(tmp), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")

    def run(*argv, code=0):
        done = subprocess.run([sys.executable, "-m", "coldmemory", *argv], capture_output=True, text=True,
                              env=env, cwd=work, timeout=120)
        assert done.returncode == code, done.stdout + done.stderr
        return done.stdout

    notes = work / "notes"
    notes.mkdir()
    (notes / "deploy.md").write_text("# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n")
    run("init", str(notes), "--clients", "none", "--apply")
    store = home / ".local/share/coldmemory"
    folder = ledger.book(store, "private")
    for key, quote in RULES.items():
        ledger.decide(owner_memory.rules_folder(folder), key, quote, decided=f"2026-12-01T00:00:{int(key[-2:]):02d}Z")
    for key, quote in DECISIONS.items():
        ledger.decide(folder, key, quote)
    leaked = folder / "leaked-token.md"
    leaked.write_text(f"---\nkey: leaked-token\ndecided: 2099-01-01T00:00:00Z\n---\nUse token {SECRET} for CI.\n")
    leaked.chmod(0o600)
    for text in TASKS:
        run("task", "add", text)
    return dict(run=run, notes=notes, store=store, work=work, tmp=tmp)


def _card(stranger, *extra):
    return json.loads(stranger["run"]("handoff", "--fresh-thread", "--query", QUERY, "--json", *extra))


def test_fresh_thread_card_fits_cap_cites_live_disk_and_forgets_after_rm(stranger):
    text = stranger["run"]("handoff", "--fresh-thread", "--query", QUERY)
    card = text.rstrip("\n")
    assert push.tokens(card) <= 600 and benchmark.tokens(card) <= 600
    assert card.startswith("# ColdMemory Fresh-Thread Handoff (")
    assert "every citation is verified from live disk" in card
    assert "_ledger/private/rules/standing-rule-15.md:" in card and "more)" in card
    assert "ships on Thursday" in card and "## Active Decisions in Force" in card
    assert all(f"Open task {n}:" in card for n in range(5))
    assert "Tuesday at 3pm" in card and re.search(r"deploy\.md:\d+", card)
    assert SECRET not in card and "\u2014" not in card
    footer = card.splitlines()[-1]
    assert re.fullmatch(r"\[ColdMemory Fresh-Thread Card: \d+ tok \(<=600\) \| 16 rules \| 7 decisions \| "
                        r"5 open tasks \| verified (\d+)/\1\]", footer), footer

    (stranger["notes"] / "deploy.md").unlink()
    after = stranger["run"]("handoff", "--fresh-thread", "--query", QUERY)
    assert "Tuesday at 3pm" not in after and not re.search(r"deploy\.md:\d+", after)


def test_explicit_max_tokens_is_clamped_to_600(stranger):
    payload = _card(stranger, "--max-tokens", "5000")
    assert payload["max_tokens"] == 600 and payload["estimated_tokens"] <= 600
    assert _card(stranger)["max_tokens"] == 580


def test_out_writes_atomically_and_refuses_symlink(stranger):
    target = stranger["work"] / "card.md"
    summary = stranger["run"]("handoff", "--card", "--query", QUERY, "--out", str(target))
    assert "Wrote handoff" in summary and "Standing Owner Rules" not in summary
    written = target.read_text()
    assert "## Standing Owner Rules" in written and push.tokens(written.rstrip("\n")) <= 600
    assert oct(target.stat().st_mode & 0o777) == "0o600"

    victim = stranger["tmp"] / "victim.txt"
    victim.write_text("keep me\n")
    link = stranger["work"] / "link.md"
    link.symlink_to(victim)
    stranger["run"]("handoff", "--fresh-thread", "--out", str(link), code=2)
    assert victim.read_text() == "keep me\n" and link.is_symlink()


def test_json_reports_mode_cap_and_matches_brief(stranger):
    payload = _card(stranger)
    assert payload["mode"] == "fresh_thread" and payload["token_cap"] == 600
    assert payload["estimated_tokens"] == push.tokens(payload["brief"]) <= 600
    assert f"| verified {payload['verified_citations']}/{payload['verified_citations']}]" in payload["brief"]
    assert payload["rules_in_force"] == 16 and payload["open_tasks"] == 5
    assert SECRET not in json.dumps(payload)


def test_default_handoff_is_unchanged(stranger):
    payload = json.loads(stranger["run"]("handoff", "--json"))
    assert "mode" not in payload and payload["max_tokens"] == 1500
    assert payload["brief"].startswith("# ColdMemory Handoff Brief (")


def _private_store(tmp_path):
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    return store


def test_stale_topic_citation_keeps_its_warning(tmp_path, monkeypatch):
    from coldmemory import handoff_cmd

    class Engine:
        def ask(self, query, max_words):
            return '- notes/old.md:3 [stale]\n  "The deploy window was Monday."'

        def close(self):
            pass

    class FakeServer:
        def __init__(self, *args, **kwargs):
            self.engines = {"private": Engine()}

    monkeypatch.setattr(handoff_cmd, "Server", FakeServer)
    card = handoff_cmd.build_handoff(_private_store(tmp_path), query="deploy window", cwd=str(tmp_path),
                                     include_git=False, fresh_thread=True)["brief"]
    assert '- `notes/old.md:3` [stale] "The deploy window was Monday."' in card


def test_long_project_name_respects_tight_budget(tmp_path):
    from coldmemory import handoff_cmd

    repo = tmp_path / ("p" * 240)
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    payload = handoff_cmd.build_handoff(_private_store(tmp_path), max_tokens=120, cwd=str(repo), fresh_thread=True)
    assert payload["estimated_tokens"] <= 120 and "p" * 41 not in payload["brief"]


@pytest.mark.parametrize("depth, verified", [(60, 1), (600, 0)])
def test_long_citation_path_is_kept_whole_or_dropped_uncounted(tmp_path, monkeypatch, depth, verified):
    from coldmemory import handoff_cmd

    ref = "notes/" + "deep/" * depth + "deploy.md:3"

    class Engine:
        def ask(self, query, max_words):
            return f'- {ref} [current]\n  "The staging deploy window is Tuesday at 3pm."'

        def close(self):
            pass

    class FakeServer:
        def __init__(self, *args, **kwargs):
            self.engines = {"private": Engine()}

    monkeypatch.setattr(handoff_cmd, "Server", FakeServer)
    payload = handoff_cmd.build_handoff(_private_store(tmp_path), query="deploy", cwd=str(tmp_path),
                                        include_git=False, fresh_thread=True)
    assert payload["verified_citations"] == verified and payload["estimated_tokens"] <= 600
    assert ("deep/deep" in payload["brief"]) == bool(verified) and (f"`{ref}`" in payload["brief"]) == bool(verified)


def test_expected_fail_without_summary_is_shown(tmp_path):
    from coldmemory import handoff_cmd

    card = handoff_cmd.build_handoff(_private_store(tmp_path), cwd=str(tmp_path), include_git=False,
                                     expected_fail=["tests/test_x.py::test_flaky"], fresh_thread=True)["brief"]
    assert "- Tests: expected fail: tests/test_x.py::test_flaky" in card


def test_query_citation_survives_a_long_path_outside_cwd(stranger, tmp_path):
    far = tmp_path / ("n" * 130)
    far.mkdir()
    (far / "deploy.md").write_text("# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n")
    stranger["run"]("compile", "--store", str(stranger["store"]), "--id", "notes", "--source", f"obsidian:{far}")
    from coldmemory import handoff_cmd

    payload = handoff_cmd.build_handoff(stranger["store"], query=QUERY, cwd=str(stranger["work"]), fresh_thread=True)
    card = payload["brief"]
    assert f"{far}/deploy.md:" in card and "Tuesday at 3pm" in card
    assert payload["estimated_tokens"] <= 600 and "## Standing Owner Rules" in card
    v = payload["verified_citations"]
    assert card.endswith(f"| verified {v}/{v}]") and card.count("` \"") >= v


def test_run_fresh_thread_json_in_process(tmp_path):
    import argparse
    import io

    from coldmemory import handoff_cmd

    out = io.StringIO()
    args = argparse.Namespace(store=str(_private_store(tmp_path)), fresh_thread=True, json=True,
                              cwd=str(tmp_path), no_git=True)
    assert handoff_cmd.run(args, stdout=out, stderr=io.StringIO()) == 0
    payload = json.loads(out.getvalue())
    assert payload.get("mode") == "fresh_thread" and payload.get("token_cap") == 600
    assert payload["max_tokens"] == 580 and payload["estimated_tokens"] <= 600
    assert payload["brief"].startswith("# ColdMemory Fresh-Thread Handoff (")
