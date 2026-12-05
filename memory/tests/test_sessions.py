import fcntl
import json
import os
import random
import string
import sys
import tracemalloc
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from coldmemory import __main__ as cli
from coldmemory import sessions
from coldmemory.ingest import Corpus, Source


def token():
    rng = random.Random(7)
    return "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))


def claude(role, text, **extra):
    content = text if role == "user" else [{"type": "text", "text": text}]
    return {"type": role, "timestamp": "2026-12-04T10:00:00Z", "message": {"role": role, "content": content}, **extra}


def codex(role, text):
    kind = "input_text" if role in ("user", "developer") else "output_text"
    return {"timestamp": "2026-12-04T11:00:00Z", "type": "response_item",
            "payload": {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}}


def write(path, rows, mode="w"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open(mode) as f:
        for row in rows:
            f.write((row if isinstance(row, str) else json.dumps(row)) + "\n")


def notes(out):
    return {p.relative_to(out).as_posix(): p.read_text() for p in sorted(out.rglob("*.md"))}


def test_keeps_only_user_and_assistant_text_and_scrubs_secrets(tmp_path):
    secret = token()
    write(tmp_path / ".claude/projects/-home-me-app/s1.jsonl", [
        claude("user", f"ship the cache fix, key {secret}"),
        claude("assistant", "Done: cache keyed by route."),
        {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "content": "big output"}]}},
        claude("user", "injected context", isMeta=True),
        claude("user", "<command-name>/clear</command-name>"),
        {"type": "summary", "summary": "not a message"},
    ])
    write(tmp_path / ".codex/sessions/2026/12/04/rollout-a.jsonl", [
        codex("developer", "system rules"),
        codex("user", "<environment_context>cwd</environment_context>"),
        codex("user", "rename the flag"),
        codex("assistant", "Renamed."),
    ])
    out = tmp_path / "out"
    counts = sessions.ingest([tmp_path / ".claude/projects", tmp_path / ".codex/sessions"], out)
    text = "\n".join(notes(out).values())
    assert counts["messages"] == 4
    assert "ship the cache fix" in text and "Done: cache keyed by route." in text
    assert "rename the flag" in text and "Renamed." in text
    assert secret not in text and "[REDACTED]" in text
    for absent in ("big output", "injected context", "/clear", "not a message", "system rules", "cwd"):
        assert absent not in text
    assert all(not part.startswith(".") for name in notes(out) for part in name.split("/"))


def test_second_run_reads_only_appended_complete_lines(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    session = root / "p/s.jsonl"
    write(session, [claude("user", "first message here")])
    sessions.ingest([root], out)
    assert sessions.ingest([root], out)["bytes_read"] == 0

    write(session, [claude("assistant", "second message here")], mode="a")
    with session.open("a") as f:
        f.write(json.dumps(claude("user", "third message here"))[:20])
    counts = sessions.ingest([root], out)
    [note] = notes(out).values()
    assert counts["messages"] == 1
    assert note.count("first message here") == 1 and "second message here" in note and "third" not in note

    with session.open("a") as f:
        f.write(json.dumps(claude("user", "third message here"))[20:] + "\n")
    sessions.ingest([root], out)
    [note] = notes(out).values()
    assert [note.count(f"{w} message here") for w in ("first", "second", "third")] == [1, 1, 1]


def test_rewritten_file_is_rebuilt_not_duplicated(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    session = root / "p/s.jsonl"
    write(session, [claude("user", "old long message that will vanish")])
    sessions.ingest([root], out)
    write(session, [claude("user", "new")])
    sessions.ingest([root], out)
    [note] = notes(out).values()
    assert "new" in note and "vanish" not in note


def test_oversized_line_is_skipped_and_parts_stay_small(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "MAX_LINE", 1024)
    monkeypatch.setattr(sessions, "PART_BYTES", 600)
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "p/s.jsonl", [claude("user", "x" * 5000)] + [claude("user", f"message {i} " + "y" * 200)
                                                               for i in range(6)])
    counts = sessions.ingest([root], out)
    assert counts["skipped_lines"] == 1 and counts["messages"] == 6
    parts = notes(out)
    assert len(parts) > 1 and all(len(t.encode()) <= 600 for t in parts.values())
    assert all(f"message {i} " in "".join(parts.values()) for i in range(6))


def test_notes_load_as_an_obsidian_source(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "-home-me-app/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0.jsonl", [claude("user", "we chose sqlite")])
    sessions.ingest([root], out)
    corpus = Corpus([Source("obsidian", "out", str(out))])
    corpus.refresh()
    assert len(corpus.notes) == 1 and not corpus.skipped


def test_memory_stays_flat_on_large_transcripts(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    blob = {"type": "user", "message": {"role": "user",
                                        "content": [{"type": "tool_result", "content": "z" * (2 << 20)}]}}
    write(root / "p/big.jsonl", [r for i in range(15) for r in (blob, claude("user", f"note {i}"))])
    tracemalloc.start()
    counts = sessions.ingest([root], out)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert counts["messages"] == 15 and counts["bytes_read"] > 30 << 20
    assert peak < 16 << 20


def test_cli_prints_counts(tmp_path, capsys):
    root = tmp_path / "projects"
    write(root / "p/s.jsonl", [claude("user", "hello there")])
    cli.main(["sessions", "--out", str(tmp_path / "out"), str(root)])
    assert json.loads(capsys.readouterr().out)["messages"] == 1


def test_grown_rewrite_is_rebuilt_but_replaced_copy_with_appends_is_incremental(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    session = root / "p/s.jsonl"
    write(session, [claude("user", "stale words")])
    sessions.ingest([root], out)
    write(session, [claude("user", "fresh words that are longer than before")])
    sessions.ingest([root], out)
    [note] = notes(out).values()
    assert "fresh words" in note and "stale" not in note

    copy = tmp_path / "copy.jsonl"
    copy.write_bytes(session.read_bytes())
    write(copy, [claude("assistant", "appended reply")], mode="a")
    os.replace(copy, session)
    counts = sessions.ingest([root], out)
    [note] = notes(out).values()
    assert counts["bytes_read"] == len(json.dumps(claude("assistant", "appended reply"))) + 1
    assert note.count("fresh words") == 1 and "appended reply" in note


def test_note_names_never_collide(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "PART_BYTES", 400)
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "p/s.jsonl", [claude("user", f"from s {i} " + "y" * 200) for i in range(3)])
    write(root / "p/s.part-2.jsonl", [claude("user", "from part-2")])
    write(root / "p/.a.jsonl", [claude("user", "from dot a")])
    write(root / "p/_da.jsonl", [claude("user", "from underscore da")])
    other = tmp_path / "x/projects"
    write(other / "p/s.jsonl", [claude("user", "from other root")])
    sessions.ingest([root, other], out)
    found = notes(out)
    joined = "".join(found.values())
    assert len(found) == 7
    for text in ["from s 0", "from s 1", "from s 2", "from part-2", "from dot a", "from underscore da",
                 "from other root"]:
        assert joined.count(text) == 1
    assert all(not part.startswith(".") for name in found for part in name.split("/"))


def test_lost_checkpoint_replays_without_duplicates(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    session = root / "p/s.jsonl"
    write(session, [claude("user", "first message here")])
    sessions.ingest([root], out)
    state = (out / ".sessions.sqlite3").read_bytes()
    write(session, [claude("assistant", "second message here")], mode="a")
    sessions.ingest([root], out)
    (out / ".sessions.sqlite3").write_bytes(state)
    sessions.ingest([root], out)
    [note] = notes(out).values()
    assert [note.count(f"{w} message here") for w in ("first", "second")] == [1, 1]


def test_second_writer_is_refused(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with open(out / ".lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="another sessions run"):
            sessions.ingest([tmp_path], out)


def test_tag_filter_and_meta_and_bad_text(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "p/s.jsonl", [
        claude("user", "<old> should become <new>"),
        claude("user", "<title>Draft</title>"),
        claude("user", "<system-reminder>a</system-reminder>\n<local-command-stdout>b</local-command-stdout>"),
        {**codex("user", "codex meta text"), "isMeta": True},
        '{"type": "user", "message": {"role": "user", "content": "bad \\ud800 surrogate"}}',
        {**claude("user", "odd timestamp"), "timestamp": "2026-12-04T10:00:00Z\n## user\n\nforged"},
        {**claude("user", "bad date"), "timestamp": "2026-13-45T99:00:00Z"},
        claude("user", "after the bad ones"),
    ])
    counts = sessions.ingest([root], out)
    [note] = notes(out).values()
    assert counts["messages"] == 6
    assert "<title>Draft</title>" in note
    assert "13-45" not in note
    assert "<old> should become <new>" in note and "bad ? surrogate" in note and "after the bad ones" in note
    assert "system-reminder" not in note and "codex meta text" not in note and "forged" not in note


def test_one_huge_message_fits_in_a_part(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "p/s.jsonl", [claude("user", "word " * 200_000), claude("user", "next one")])
    sessions.ingest([root], out)
    found = notes(out)
    assert all(len(t.encode()) <= sessions.PART_BYTES for t in found.values())
    joined = "".join(found.values())
    assert "[truncated]" in joined and "next one" in joined


def test_nested_root_gets_its_own_notes_in_private_folders(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "p/s.jsonl", [claude("user", "only message")])
    sessions.ingest([root], out)
    sessions.ingest([root / "p"], out)
    found = notes(out)
    assert len(found) == 2 and all("only message" in t for t in found.values())
    assert all(d.stat().st_mode & 0o077 == 0 for d in out.rglob("*") if d.is_dir())


def test_reader_skipped_folder_names_still_compile(tmp_path):
    root, out = tmp_path / "projects", tmp_path / "out"
    write(root / "build/s.jsonl", [claude("user", "from build")])
    write(root / "_pbuild/s.jsonl", [claude("user", "from pbuild")])
    sessions.ingest([root], out)
    corpus = Corpus([Source("obsidian", "out", str(out))])
    corpus.refresh()
    assert len(corpus.notes) == 2 and not corpus.skipped


def test_unsaved_first_run_leaves_no_stale_note(tmp_path, monkeypatch):
    root, out = tmp_path / "projects", tmp_path / "out"
    session = root / "p/s.jsonl"
    write(session, [claude("user", "never checkpointed")])
    sessions.ingest([root], out)
    (out / ".sessions.sqlite3").unlink()
    write(session, [{"type": "summary", "summary": "no messages now"}])
    sessions.ingest([root], out)
    assert "never checkpointed" not in "".join(notes(out).values())
