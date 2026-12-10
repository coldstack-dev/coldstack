import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from coldmemory import slim_cmd

ROOT = Path(__file__).resolve().parent.parent


def bloated():
    lines = ["# Project rules", "", "Always run tests before pushing.", ""]
    lines += ["## Build", "", "Run `make build`.", ""]
    lines += ["## Release runbook", ""]
    lines += [f"Step {i}: verify release artifact {i} against the staging checklist and sign it." for i in range(60)]
    lines += ["", "## Database migrations", "", "```bash", "## fake heading inside a fence", "# comment", "```"]
    lines += [f"Migration rule {i}: snapshot before batch {i} and keep it for 14 days." for i in range(50)]
    lines += ["The migration freeze window is Friday 18:00 UTC.", ""]
    lines += ["## Hot path", "<!-- coldmemory:keep -->"]
    lines += [f"Hot rule {i} that agents need every session for the deploy pipeline." for i in range(25)]
    return "\n".join(lines) + "\n"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Room:
    def __init__(self, base):
        self.base = base
        self.home = base / "home"
        self.proj = base / "proj"
        self.dirs = {n: base / n for n in ("data", "config", "state", "cache", "t")}
        for path in (self.home, self.proj, *self.dirs.values()):
            path.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.home),
            "XDG_DATA_HOME": str(self.dirs["data"]), "XDG_CONFIG_HOME": str(self.dirs["config"]),
            "XDG_STATE_HOME": str(self.dirs["state"]), "XDG_CACHE_HOME": str(self.dirs["cache"]),
            "TMPDIR": str(self.dirs["t"]), "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.file = self.proj / "CLAUDE.md"
        self.file.write_text(bloated(), encoding="utf-8")

    @property
    def store(self):
        return self.dirs["data"] / "coldmemory"

    def run(self, *argv):
        return subprocess.run([sys.executable, "-m", "coldmemory", *argv], capture_output=True, text=True,
                              env=self.env, cwd=self.proj, timeout=120, check=False)

    def usage(self, *cites):
        log = self.dirs["state"] / "coldmemory" / "usage.jsonl"
        log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        row = {"ts": int(time.time()), "source": "memory_ask", "store": str(self.store), "scope": "private",
               "cites": list(cites)}
        log.write_text(json.dumps(row) + "\n", encoding="utf-8")
        os.chmod(log, 0o600)


@pytest.fixture
def room(tmp_path):
    return Room(tmp_path)


def section(summary, heading):
    return next(row for row in summary["sections"] if row["heading"] == heading)


def test_clean_room_stranger_dry_run_apply_ask_restore(room):
    room.usage(f"{room.file}:3")
    before = sha(room.file)
    dry = room.run("slim")
    assert dry.returncode == 0, dry.stderr
    assert "dry run" in dry.stdout
    assert f"before: {len(bloated().splitlines())} lines" in dry.stdout and "after:  " in dry.stdout and "saved:  ~" in dry.stdout
    assert "MOVE" in dry.stdout and "Release runbook (cold)" in dry.stdout
    assert sha(room.file) == before
    assert not room.store.exists()

    done = room.run("slim", "--apply", "--json")
    assert done.returncode == 0, done.stderr
    summary = json.loads(done.stdout)
    assert summary["applied"] and summary["before"]["lines"] > 150 and summary["after"]["lines"] < 50
    assert summary["after"]["lines"] == len(room.file.read_text(encoding="utf-8").splitlines())
    text = room.file.read_text(encoding="utf-8")
    assert "<!-- coldmemory:slim:begin -->" in text and "- Database migrations" in text
    assert "Hot rule 24" in text and "Run `make build`." in text and "Migration rule" not in text
    assert oct(room.store.stat().st_mode & 0o777) == "0o700"
    backups = list((room.store / "_slim").iterdir())
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in backups)
    note = Path(summary["notes_dir"]) / "database-migrations.md"
    assert note.read_text(encoding="utf-8").startswith("---\nsource_file: ")

    asked = room.run("ask", "--local-unsigned", "When is the migration freeze window?")
    assert asked.returncode == 0, asked.stderr
    line = note.read_text(encoding="utf-8").splitlines().index("The migration freeze window is Friday 18:00 UTC.") + 1
    assert f"{note}:{line}" in asked.stdout
    assert "Friday 18:00 UTC" in asked.stdout

    restored = room.run("slim", "--restore")
    assert restored.returncode == 0, restored.stderr
    assert "byte-for-byte" in restored.stdout
    assert sha(room.file) == before
    assert not note.parent.exists()
    assert not (room.store / summary["bundle_id"]).exists()
    assert list((room.store / "_slim").iterdir()) == []


def test_usage_hits_keep_a_frequently_used_section_inline(room):
    start = bloated().splitlines().index("## Release runbook") + 1
    room.usage(f"{room.file}:{start + 5}", f"{room.file}:{start + 9}")
    done = room.run("slim", "--json")
    summary = json.loads(done.stdout)
    runbook = section(summary, "Release runbook")
    assert runbook["action"] == "KEEP" and runbook["reason"] == "used" and runbook["hits"] == 2
    assert section(summary, "Database migrations")["action"] == "MOVE"


def test_usage_hits_on_a_moved_note_path_count(tmp_path):
    notes = tmp_path / "notes"
    events = [{"cites": [f"{notes}/release-runbook.md:3"]}]
    parts = slim_cmd.plan(bloated(), tmp_path / "CLAUDE.md", notes, events)
    assert next(p for p in parts if p["heading"] == "Release runbook")["reason"] == "used"


def test_fences_do_not_split_and_keep_marker_and_pattern_keep_inline(tmp_path):
    parts = slim_cmd.parse(bloated())
    assert [p["heading"] for p in parts] == [None, "Build", "Release runbook", "Database migrations", "Hot path"]
    assert "## fake heading inside a fence" in parts[3]["text"]
    assert "".join(p["text"] for p in parts) == bloated()
    seen = [{"cites": [f"{tmp_path / 'CLAUDE.md'}:3"]}]
    planned = slim_cmd.plan(bloated(), tmp_path / "CLAUDE.md", tmp_path, seen, keep=["RELEASE"])
    reasons = {p["heading"]: (p["action"], p["reason"]) for p in planned}
    assert reasons["Hot path"] == ("KEEP", "marker")
    assert reasons["Release runbook"] == ("KEEP", "--keep")
    assert reasons["Build"] == ("KEEP", "small")
    assert reasons["Database migrations"] == ("MOVE", "cold")


def test_tilde_fence_and_longer_fence_close(tmp_path):
    text = "## A\n~~~~\n## not a heading\n~~~\nstill fenced\n~~~~\n## B\nx\n"
    assert [p["heading"] for p in slim_cmd.parse(text)] == [None, "A", "B"]


def test_symlink_and_missing_file_exit_2(room):
    link = room.proj / "AGENTS.md"
    link.symlink_to(room.file)
    refused = room.run("slim", "AGENTS.md", "--apply")
    assert refused.returncode == 2 and "symlink" in refused.stderr
    missing = room.run("slim", "nope.md")
    assert missing.returncode == 2 and "not found" in missing.stderr
    link.unlink()
    room.file.unlink()
    none = room.run("slim")
    assert none.returncode == 2 and "no CLAUDE.md or AGENTS.md" in none.stderr


def test_double_apply_keeps_the_original_backup(room):
    room.usage(f"{room.file}:3")
    before = sha(room.file)
    assert room.run("slim", "--apply").returncode == 0
    orig = next((room.store / "_slim").glob("*.orig.md"))
    again = room.run("slim", "--apply")
    assert again.returncode == 0 and "already slimmed" in again.stdout
    room.file.write_text(room.file.read_text(encoding="utf-8") + "\nedited after slim\n", encoding="utf-8")
    edited = room.run("slim", "--apply")
    assert edited.returncode == 1 and "run --restore first" in edited.stderr
    assert sha(orig) == before
    assert room.run("slim", "--restore").returncode == 0
    assert sha(room.file) == before


def test_restore_without_backup_fails_cleanly(room):
    result = room.run("slim", "--restore")
    assert result.returncode == 1 and "no slim backup" in result.stderr


def test_nothing_to_move_writes_nothing(room):
    result = room.run("slim", "--apply", "--min-tokens", "100000")
    assert result.returncode == 0 and "nothing to move" in result.stdout
    assert not room.store.exists()


def test_existing_notes_in_notes_dir_are_never_overwritten_or_deleted(room):
    room.usage(f"{room.file}:3")
    notes = room.base / "my-notes"
    notes.mkdir()
    mine = notes / "release-runbook.md"
    mine.write_text("# My own runbook\n\nThe owner keeps the pager key in the blue drawer.\n", encoding="utf-8")
    kept = sha(mine)
    before = sha(room.file)
    done = room.run("slim", "--apply", "--notes-dir", str(notes))
    assert done.returncode == 0, done.stderr
    assert sha(mine) == kept
    moved = notes / "release-runbook-2.md"
    assert "Step 59: verify release artifact 59" in moved.read_text(encoding="utf-8")
    asked = room.run("ask", "--local-unsigned", "What does step 59 of the release runbook verify?")
    assert asked.returncode == 0, asked.stderr
    assert f"{moved}:" in asked.stdout
    assert room.run("slim", "--restore").returncode == 0
    assert sha(room.file) == before
    assert sha(mine) == kept
    assert sorted(p.name for p in notes.iterdir()) == ["release-runbook.md"]


def test_apply_refuses_a_pre_existing_bundle_and_leaves_it_untouched(room):
    room.usage(f"{room.file}:3")
    summary = json.loads(room.run("slim", "--json").stdout)
    theirs = room.store / summary["bundle_id"]
    theirs.mkdir(parents=True)
    (theirs / "keep.txt").write_text("user bundle\n", encoding="utf-8")
    before = sha(room.file)
    refused = room.run("slim", "--apply")
    assert refused.returncode == 1 and "refusing to replace" in refused.stderr
    assert sha(room.file) == before
    assert sorted(p.name for p in theirs.iterdir()) == ["keep.txt"]
    assert not (room.store / "_slim").exists()


def test_sections_too_big_to_index_stay_inline(tmp_path, monkeypatch):
    from coldmemory import ingest

    monkeypatch.setattr(ingest, "MAX_BYTES", 2000)
    planned = slim_cmd.plan(bloated(), tmp_path / "CLAUDE.md", tmp_path / "notes", [])
    reasons = {p["heading"]: (p["action"], p["reason"]) for p in planned}
    assert reasons["Release runbook"] == ("KEEP", "too big to index")
    assert reasons["Database migrations"] == ("KEEP", "too big to index")
