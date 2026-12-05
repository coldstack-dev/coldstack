"""Chat-gated pseudo-relevance feedback: chat sessions bridge on shared user-turn words; owner notes rank as before."""

import sqlite3
import sys
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from coldmemory import cartridge_spec as spec
from coldmemory import verifier
from coldmemory.ingest import Source
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import Engine

QUESTION = "Which birthday gift did I buy for my nephew?"
ANSWER = "vault/2023-05-01.md"
BRIDGE = "vault/2023-06-11.md"
FILLER = {
    "2023-04-02.md": "I need a birthday cake recipe with lemon frosting.",
    "2023-04-09.md": "How do I wrap a gift neatly with brown paper?",
    "2023-04-16.md": "My sister asked about running shoes for a marathon.",
    "2023-04-23.md": "Can you suggest houseplants that survive low light?",
    "2023-05-14.md": "What should I pack for a weekend camping trip?",
    "2023-05-21.md": "Explain how compound interest works on savings.",
}
TURNS = {
    "2023-05-01.md": "I bought a refractor telescope as a birthday gift for my nephew Theodric at Lindenwood mall.",
    "2023-06-11.md": "Theodric and I carried the refractor telescope to Lindenwood park to watch Saturn.",
    **FILLER,
}


def chat(when, text, heading, reply=True):
    answer = f"\n## assistant · {when}\n\nNoted.\n" if reply else ""
    return f"---\ndate: {when}\n---\n# Chat session {when}\n\n## {heading}\n\n{text}\n{answer}"


def vault(tmp_path, *, heading="user · {when}", turns=TURNS, reply=True):
    root = tmp_path / "vault"
    root.mkdir()
    for rel, text in turns.items():
        when = rel.removesuffix(".md")
        (root / rel).write_text(chat(when, text, heading.format(when=when), reply), encoding="utf-8")
    return root, Source("obsidian", "vault", str(root))


def engine(tmp_path, source, kind, monkeypatch):
    if kind == "disk-cache":
        monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
        cls = DiskEngine
    else:
        monkeypatch.delenv("COLDMEMORY_INDEX_CACHE", raising=False)
        cls = Engine
    bundle = spec.compile_bundle(tmp_path / "store", "chat", [source])
    eng = cls(bundle)
    eng.refresh()
    return eng


def ranked(eng, query=QUESTION, **kw):
    eng.memo = None
    hits, _ = eng.search(query, 10, **kw)
    return [hit.key for hit in hits]


@pytest.fixture(params=["engine", "disk-cache"])
def kind(request):
    return request.param


def test_chat_session_without_query_words_ranks_second_through_user_turns(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert ranked(eng)[:2] == [ANSWER, BRIDGE]
    finally:
        eng.close()


def test_disk_cache_reopen_ranks_like_a_fresh_engine(tmp_path, monkeypatch):
    _, source = vault(tmp_path)
    fresh = engine(tmp_path, source, "engine", monkeypatch)
    try:
        expected = ranked(fresh)
    finally:
        fresh.close()
    first = engine(tmp_path, source, "disk-cache", monkeypatch)
    first.close()
    reopened = DiskEngine(first.bundle)
    try:
        reopened.refresh()
        assert reopened._disk_index is not None
        assert ranked(reopened) == expected
    finally:
        reopened.close()


@pytest.mark.parametrize("heading, reply", [("notes", True), ("Users", True), ("user guide", True),
                                            ("user", False)])
def test_owner_notes_rank_exactly_as_without_feedback(tmp_path, monkeypatch, kind, heading, reply):
    _, source = vault(tmp_path, heading=heading, reply=reply)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        with_feedback = ranked(eng)
        monkeypatch.setattr(verifier, "FEEDBACK_TERMS", 0)
        assert ranked(eng) == with_feedback
        assert BRIDGE not in with_feedback
        assert with_feedback[0] == ANSWER
    finally:
        eng.close()


def test_sessions_notes_with_bare_user_heading_also_bridge(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path, heading="user")
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert ranked(eng)[:2] == [ANSWER, BRIDGE]
    finally:
        eng.close()


def test_words_under_a_nested_heading_in_a_user_turn_still_bridge(tmp_path, monkeypatch, kind):
    nested = "I bought a birthday gift for my nephew.\n\n### details\n\n" \
             "A refractor telescope for Theodric from Lindenwood mall."
    _, source = vault(tmp_path, turns={**TURNS, "2023-05-01.md": nested})
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert ranked(eng)[:2] == [ANSWER, BRIDGE]
    finally:
        eng.close()


def test_bridge_keeps_its_sections_when_several_are_asked_per_note(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert BRIDGE in ranked(eng, per_note=3)
    finally:
        eng.close()


def test_locate_fills_its_limit_with_matching_notes_past_a_bridge(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert ranked(eng)[1] == BRIDGE
        listing = eng.locate(QUESTION, 2).splitlines()
        assert len(listing) == 2
        assert "2023-05-01.md" in listing[0]
        assert "2023-06-11.md" not in "\n".join(listing)
    finally:
        eng.close()


def test_term_lookups_beyond_the_sqlite_variable_limit_do_not_fail(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        eng._disk_index._con.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 32766)
        rows = eng._disk_index.batch_term_rows([f"zz{n}" for n in range(40000)] + ["theodric"])
        assert list(rows) == ["theodric"]
    finally:
        eng.close()


def test_removed_or_edited_bridge_is_suppressed_at_once(tmp_path, monkeypatch, kind):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "0")
    root, source = vault(tmp_path)
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert BRIDGE in ranked(eng)
        original = (root / "2023-05-01.md").read_text()
        (root / "2023-05-01.md").write_text(chat("2023-05-01", "I bought a birthday gift for my nephew.", "user · 2023-05-01"))
        eng.refresh()
        assert ranked(eng)[0] == ANSWER and BRIDGE not in ranked(eng)
        (root / "2023-05-01.md").write_text(original)
        eng.refresh()
        assert BRIDGE in ranked(eng)
        (root / "2023-05-01.md").unlink()
        eng.refresh()
        assert ANSWER not in ranked(eng) and BRIDGE not in ranked(eng)
        (root / "2023-05-01.md").write_text(original)
        eng.refresh()
        assert BRIDGE in ranked(eng)
        (root / "2023-06-11.md").unlink()
        eng.refresh()
        assert BRIDGE not in ranked(eng)
        (root / "2023-06-11.md").write_text(chat("2023-06-11", "I repainted the fence green.", "user · 2023-06-11"))
        eng.refresh()
        assert BRIDGE not in ranked(eng)
    finally:
        eng.close()


def test_single_note_and_no_match_corpora_do_not_crash(tmp_path, monkeypatch, kind):
    _, source = vault(tmp_path, turns={"2023-05-01.md": TURNS["2023-05-01.md"]})
    eng = engine(tmp_path, source, kind, monkeypatch)
    try:
        assert ranked(eng) == [ANSWER]
        assert ranked(eng, "zeppelin quartz") == []
        assert ranked(eng, "") == []
    finally:
        eng.close()
