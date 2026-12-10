import ast
import hashlib
import json
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
import tomllib
from collections import defaultdict
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

import coldmemory
from coldmemory import __main__ as cli
from coldmemory import cartridge_spec as spec
from coldmemory import hooks_snippet, ingest, redact
try:
    from coldmemory import train_cartridge
except ImportError:
    train_cartridge = None
from coldmemory.benchmark import CANARIES, Client, leaks, materialize, run
from coldmemory.ingest import (Corpus, Refused, Source, compile_dataset, decision_section, parse_answer, parse_source,
                               read_bytes, render_answer, render_prompt)
from coldmemory.mcp_server import MAX_LINE, TOOLS, Server
from coldmemory.redact import MARK, scrub
from coldmemory.multihop_retriever import WIKI, DiskEngine, words
from coldmemory.verifier import NO_MATCH, WEAK, Changing, Engine, LlamaBackend, MockBackend, flat, terms


def vault(tmp_path, files, kind="obsidian", name="vault"):
    root = tmp_path / name
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return Source(kind, name, str(root))


def corpus(*sources):
    result = Corpus(list(sources))
    result.refresh()
    return result


@pytest.fixture
def company(tmp_path):
    root, sources = materialize(tmp_path)
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "company", [parse_source(s) for s in sources])
    return SimpleNamespace(root=root, sources=sources, store=store, bundle=bundle,
                           vault=root / "engineering-vault")


@pytest.fixture
def small(tmp_path):
    source = vault(tmp_path, {
        "Queue.md": "# Queue\n\n## Decision\n\nUse the amber queue with 3 replicas.\n",
        "Old Queue.md": "---\nsuperseded_by: '[[Queue]]'\n---\n# Old Queue\n\nUse the violet queue.\n",
        "Cache.md": "# Cache\n\nKeep entries for 20 minutes. See [[Queue]].\n"})
    store = tmp_path / "store"
    return SimpleNamespace(source=source, root=Path(source.root), store=store,
                           bundle=spec.compile_bundle(store, "small", [source]))


# Parsing


def test_obsidian_links_tags_frontmatter_and_backlinks(tmp_path):
    notes = corpus(vault(tmp_path, {
        "A.md": "---\ntitle: Alpha\naliases:\n  - First\ntags: [one, two]\nstatus: Accepted\n---\n"
                "# Heading\n\nSee [[folder/B#Part|the B note]], ![[C]] and [[Missing]]. #three\n\n"
                "`[[C2]]`\n\n```\n[[D]] #not-a-tag\n```\n",
        "folder/B.md": "# B\n\nBack to [[First]].\n", "C.md": "# C\n", "C2.md": "# C2\n", "D.md": "# D\n"})).notes
    a = notes["vault/A.md"]
    assert (a.title, a.aliases, a.status, a.tags) == ("Alpha", ["First"], "accepted", ["one", "three", "two"])
    assert a.links == ["vault/C.md", "vault/folder/B.md"]
    assert a.dangling == 1
    assert a.backlinks == ["vault/folder/B.md"]
    assert notes["vault/D.md"].backlinks == notes["vault/C2.md"].backlinks == []


def test_same_name_link_prefers_the_same_folder(tmp_path):
    notes = corpus(vault(tmp_path, {"x/Plan.md": "# Plan\n", "y/Plan.md": "# Plan\n", "y/A.md": "[[Plan]]\n"})).notes
    assert notes["vault/y/A.md"].links == ["vault/y/Plan.md"]


def test_long_code_blocks_parse_in_linear_time(tmp_path):
    code = "```\n" + "x = 1  # filler line of code\n" * 80 + "```\n"
    source = vault(tmp_path, {"Old.md": "# Old\n\n" + code + "\n> [!note] Superseded by [[New]]\n",
                              "New.md": "# New\n\n" + code})
    start = time.perf_counter()
    notes = corpus(source).notes
    assert time.perf_counter() - start < 0.5
    assert notes["vault/Old.md"].superseded_by == ["vault/New.md"]


def test_notion_ids_encoded_links_and_properties(company):
    notes = corpus(parse_source(company.sources[2])).notes
    by_title = {n.title: n for n in notes.values()}
    assert set(by_title) == {"Company Wiki", "Travel Policy", "Remote Work", "Laptop Policy", "Device Policy"}
    assert len(by_title["Company Wiki"].links) == 2
    assert by_title["Travel Policy"].tags == ["policy"]
    assert by_title["Laptop Policy"].status == "deprecated"
    assert by_title["Laptop Policy"].superseded_by == [by_title["Device Policy"].key]


def test_repo_reads_tracked_documents_only(company):
    repo = company.root / "atlas-service"
    (repo / "untracked.md").write_text("# Untracked\n")
    (repo / "docs/tool.py").write_text("print('not a document')\n")
    subprocess.run(["git", "-C", str(repo), "add", "docs/tool.py"], check=True, capture_output=True)
    assert "??" in subprocess.run(["git", "-C", str(repo), "status", "--short"], capture_output=True, text=True).stdout
    assert ".env" in subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True).stdout
    keys = corpus(parse_source(f"repo:{repo}")).notes.keys()
    assert "atlas-service/docs/adr/0001-storage.md" in keys
    assert len(keys) == 8 and not any("untracked" in k or ".env" in k or k.endswith(".py") for k in keys)


def test_fixture_is_large_linked_and_multi_source(company):
    notes = corpus(*map(parse_source, company.sources)).notes
    vaults = [n for n in notes.values() if n.source.kind == "obsidian"]
    assert len(notes) == 69 and len(vaults) == 52
    assert sum(bool(n.links or n.backlinks) for n in vaults) >= 45
    assert len({n.source.label for n in notes.values()}) == 5


@pytest.mark.parametrize("old,new", [
    ("engineering-vault/Decisions/Event Queue v1.md", "engineering-vault/Decisions/Event Queue v2.md"),
    ("engineering-vault/Decisions/Event Retention Draft.md", "engineering-vault/Decisions/Event Retention.md"),
    ("engineering-vault/Decisions/Mobile Framework 2024.md", "engineering-vault/Decisions/Mobile Framework 2025.md"),
    ("atlas-service/docs/adr/0001-storage.md", "atlas-service/docs/adr/0004-storage.md"),
    ("operations-vault/Box Cleaning 2024.md", "operations-vault/Box Cleaning.md")])
def test_replacements_are_found_from_either_side(company, old, new):
    live = corpus(*map(parse_source, company.sources))
    assert live.notes[old].stale and live.current(old) == [new]


def test_replacement_chain_and_cycle(tmp_path):
    live = corpus(vault(tmp_path, {
        "A.md": "Superseded by [[B]]\n", "B.md": "Superseded by [[C]]\n", "C.md": "# C\n",
        "X.md": "Superseded by [[Y]]\n", "Y.md": "Superseded by [[X]]\n"}))
    assert live.current("vault/A.md") == ["vault/C.md"]
    assert live.current("vault/X.md") == []


def test_two_sources_with_one_label_are_refused(tmp_path):
    with pytest.raises(ValueError, match="same folder name"):
        Corpus([Source("obsidian", "v", "/a"), Source("obsidian", "v", "/b")])


# Safe reads


@pytest.mark.parametrize("rel", [
    "../secret.md", "/etc/passwd.md", "a/../../b.md", ".env", ".hidden/a.md", "a//b.md", "a\\b.md", "node_modules/a.md",
    "image.png", "AKIA" + "Q7ZP4MXW2LTN8VRB.md"])
def test_unsafe_paths_are_refused(tmp_path, rel):
    with pytest.raises(Refused):
        read_bytes(str(tmp_path), rel)


def test_symlinks_pipes_and_large_files_are_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.md").write_text("OUTSIDE-TEXT")
    source = vault(tmp_path, {"ok.md": "# ok\n", "big.md": "x" * ((1 << 20) + 1)})
    root = Path(source.root)
    (root / "link.md").symlink_to(outside / "private.md")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    os.mkfifo(root / "pipe.md")
    live = corpus(source)
    assert set(live.notes) == {"vault/ok.md"}
    assert sum(live.skipped.values()) == 3
    for rel in ("link.md", "linked/private.md", "pipe.md", "big.md"):
        with pytest.raises(Refused):
            read_bytes(str(root), rel)


def test_file_swapped_for_a_symlink_after_compile_is_not_read(company, tmp_path):
    target = tmp_path / "private.md"
    target.write_text("# Release Train\n\nThe release train leaves from OUTSIDE-TEXT.\n")
    path = company.vault / "Areas/Release Train.md"
    engine = Engine(company.bundle)
    assert "every Tuesday at eleven" in engine.ask("When does the release train leave?")
    path.unlink()
    path.symlink_to(target)
    answer = engine.ask("When does the release train leave?")
    assert "OUTSIDE-TEXT" not in answer and "Areas/Release Train.md" not in answer


# Secrets


@pytest.mark.parametrize("text", [
    f"key {CANARIES['AWS_KEY']}", f"aws_secret_access_key = {CANARIES['AWS_SECRET']}", CANARIES["AWS_SECRET"],
    f"the staging password is {CANARIES['PASSWORD']}", "postgres:" f"//u:{CANARIES['DB_PASSWORD']}@h/db",
    f"hook: {CANARIES['SLACK_HOOK']}", f"Authorization: Bearer {CANARIES['BEARER']}",
    f"Wi-Fi password: {CANARIES['WIFI']}", f"`{CANARIES['GITHUB']}`", f"PAYMENTS={CANARIES['ENV']}",
    f"| API key | {CANARIES['WIFI']} |", f"api_key: \"{CANARIES['WIFI']}\"",
    f"machine deploy.example.internal login deployer password {CANARIES['PASSWORD']}",
    f"machine deploy.example.internal\n  login deployer\n  password {CANARIES['PASSWORD']}\n",
    f"machine deploy.example.internal login deployer account ops password {CANARIES['PASSWORD']}",
    f"machine deploy.example.internal password {CANARIES['PASSWORD']} login deployer",
    f"default login anonymous password {CANARIES['PASSWORD']}",
    f"default password {CANARIES['PASSWORD']} login anonymous",
    f"machine deploy.example.internal\n  login deployer\n  password \"open {CANARIES['PASSWORD']}\"\n",
    "-----BEGIN RSA PRIVATE " + f"KEY-----\n{CANARIES['PRIVATE_KEY']}\n"])
def test_secrets_are_removed_without_moving_lines(text):
    clean = scrub(text)
    assert not leaks(clean) and MARK in clean
    assert clean.count("\n") == text.count("\n")
    assert scrub(clean) == clean


@pytest.mark.parametrize("text", [
    "commit c202236235762e1c871ad0ccb60c8ee5ba337b9a", "sha256 " + hashlib.sha256(b"x").hexdigest(),
    "Token budget: 200 tokens", "Secret management: use the vault", "See [[API keys]] and docs/adr/0001-storage.md",
    "postgres://localhost:5432/events", "ATLAS_FALLBACK_SPEED = 38",
    "Open the login page password reset form",     "engineering-vault/Company Wiki 0f1e2d3c4b5a69788796a5b4c3d2e1f0/Travel Policy.md"])
def test_ordinary_text_is_kept(text):
    assert scrub(text) == text


def unfiltered_scrub(text):
    text = redact._PEM.sub(lambda m: MARK + "\n" * m.group().count("\n"), text)
    text = redact._TOKENS.sub(MARK, text)
    for pattern in redact._AFTER_PREFIX:
        text = pattern.sub(lambda m: m["keep"] + MARK, text)
    return redact._RANDOM.sub(redact._looks_random, text)


def test_prefiltered_scrub_matches_every_pattern_run_in_full():
    texts = [p.read_text() for p in (PROJECT / "tests/fixtures").rglob("*") if p.is_file()]
    texts += [f"{v}" for v in CANARIES.values()] + [
        "paſsword" + ": hunter2hunter2", "PİN is 4417x", "api_Key" + " = Zq81mm0Yx2", "ıtoken" + ": 9f8e7d6c5b",
        "credentials" + ": abcdef123456", "Bearer" + " abcdefghijklmnop1234", "the pin was 99x88", "sk-" + "live-abcdefghijklmnopq"]
    lines = texts[-8:] + ["plain line", "", "token: x", "machine host.example login me", "password hunter2x"]
    texts += ["\n".join(lines), "\n".join(reversed(lines)), " ".join(lines) + "\n", "\nİ\n" + "\n".join(lines)]
    texts += ["sk-" + "a" * 20 + " sk-" + "b" * 20 + "\nghp_" + "c" * 24 + "\nx", "pwd: 1\npwd: 2\n\npwd: 3"]
    assert all(scrub(t) == unfiltered_scrub(t) for t in texts)
    assert scrub("paſsword" + ": hunter2hunter2") != "paſsword" + ": hunter2hunter2"


def test_no_canary_reaches_the_bundle(company):
    raw = "\n".join(p.read_text() for p in company.root.rglob("*") if p.is_file() and ".git" not in p.parts)
    assert len(leaks(raw)) == len(CANARIES) == 10
    assert leaks("\n".join(p.read_text() for p in company.bundle.path.iterdir())) == []


# Training data


def test_dataset_is_deterministic_and_holds_out_wordings(company):
    live = corpus(*map(parse_source, company.sources))
    train, val = compile_dataset(live)
    assert (train, val) == compile_dataset(corpus(*map(parse_source, company.sources)))
    assert all(r.keys() == {"id", "group", "prompt", "text"} for r in train + val)
    assert len({r["id"] for r in train + val}) == len(train + val)
    assert {r["group"] for r in train} == {r["group"] for r in val}
    assert not {r["prompt"] for r in train} & {r["prompt"] for r in val}
    for row in train + val:
        assert set(parse_answer(row["text"])[1]) <= live.notes.keys()


def test_out_of_date_notes_only_train_as_out_of_date(company):
    live = corpus(*map(parse_source, company.sources))
    train, val = compile_dataset(live)
    text = "\n".join(r["text"] for r in train + val)
    assert "RabbitMQ" not in text and "MongoDB" not in text and "chlorine wipes." not in text
    answers = [r["text"] for r in train if r["prompt"] == render_prompt("Is Event Queue v1 still current?")]
    assert len(answers) == 1 and answers[0].startswith("No. Event Queue v1 is out of date. Use Event Queue v2.")


# Bundle store


def test_bundle_is_private_and_its_sums_verify(company):
    for path in [company.store, *company.store.rglob("*")]:
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path
    done = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=company.bundle.path, capture_output=True, text=True)
    assert done.returncode == 0 and done.stdout.count(": OK") == 4
    manifest = company.bundle.manifest
    assert manifest["base"] == {"model": "Qwen/Qwen3.5-9B", "revision": "c202236235762e1c871ad0ccb60c8ee5ba337b9a"}
    assert {s["label"]: s["sha256"] for s in manifest["sources"]}.keys() == {
        "engineering-vault", "operations-vault", "company-wiki", "atlas-service", "beacon-app"}
    assert all(len(s["sha256"]) == 64 for s in manifest["sources"])
    assert manifest["scope"] == "private" and manifest["built_at"] > 0 and not company.bundle.trained


def _tamper(path):
    with open(path, "ab") as out:
        out.write(b" ")


@pytest.mark.parametrize("damage", [
    lambda p: _tamper(p / "graph.json"), lambda p: _tamper(p / "memory.json"), lambda p: _tamper(p / "train.jsonl"),
    lambda p: (p / "extra").touch(mode=0o600), lambda p: (p / "val.jsonl").unlink(),
    lambda p: (p / "graph.json").chmod(0o644), lambda p: p.chmod(0o755),
    lambda p: ((p / "val.jsonl").rename(p.parent / "moved"), (p / "val.jsonl").symlink_to(p.parent / "moved"))])
def test_damaged_bundle_is_refused(small, damage):
    damage(small.bundle.path)
    with pytest.raises((ValueError, OSError)):
        spec.load(small.store, "small")
    with pytest.raises(ValueError, match="no memory bundle"):
        Server(small.store, local_unsigned=True)


@pytest.mark.parametrize("damage", [
    lambda p: p.chmod(0o755), lambda p: p.parent.chmod(0o755), lambda p: (p / "graph.json").chmod(0o644)])
def test_running_server_notices_a_loosened_bundle_folder_or_file(small, damage):
    server = Server(small.store, local_unsigned=True)
    damage(small.bundle.path)
    with pytest.raises(ValueError, match="no memory bundle"):
        server._engines()


def test_recomputed_sums_cannot_hide_changed_data(small):
    path = small.bundle.path
    (path / "train.jsonl").write_text("{}\n")
    (path / "SHA256SUMS").write_text("".join(
        f"{spec.sha256_file(path / n)}  {n}\n" for n in sorted(spec.FILES)))
    with pytest.raises(ValueError, match="does not belong"):
        spec.load(small.store, "small")


def test_store_rejects_bad_names_shared_folders_and_source_overlap(small, tmp_path):
    for name in ("../x", "A", "", ".hidden"):
        with pytest.raises(ValueError):
            spec.compile_bundle(small.store, name, [small.source])
    with pytest.raises(ValueError, match="outside every source"):
        spec.compile_bundle(small.root / "store", "x", [small.source])
    open_store = tmp_path / "open"
    open_store.mkdir(mode=0o755)
    open_store.chmod(0o755)
    with pytest.raises(ValueError, match="0700"):
        spec.compile_bundle(open_store, "x", [small.source])


def test_freshness_lists_added_changed_and_deleted(small):
    engine = Engine(small.bundle)
    assert engine.status() == {"added": [], "changed": [], "deleted": []}
    (small.root / "New.md").write_text("# New\n")
    (small.root / "Cache.md").write_text("# Cache\n\nKeep entries for 50 minutes.\n")
    (small.root / "Queue.md").unlink()
    assert engine.status() == {"added": ["vault/New.md"], "changed": ["vault/Cache.md"], "deleted": ["vault/Queue.md"]}


def test_rewrite_with_the_same_size_and_mtime_is_noticed(small):
    path = small.root / "Cache.md"
    engine = Engine(small.bundle)
    assert "20 minutes" in engine.ask("How long does the cache keep entries?")
    before = path.stat()
    path.write_text(path.read_text().replace("20", "35"))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
    answer = engine.ask("How long does the cache keep entries?")
    assert "35 minutes" in answer and "20 minutes" not in answer and "changed since compile" in answer


def _same_size_same_mtime(path, old, new):
    before = path.stat()
    path.write_text(path.read_text().replace(old, new))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert (path.stat().st_size, path.stat().st_mtime_ns) == (before.st_size, before.st_mtime_ns)


def test_parsed_note_cache_is_reused_owner_only_and_notices_edits(small, tmp_path, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_NOTE_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(ingest, "PARALLEL_READS", 1)
    first = corpus(small.source)
    [cache] = (tmp_path / "cache").iterdir()
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600 and len(first.notes) == 3
    real, reads = Corpus.read, []
    monkeypatch.setattr(Corpus, "read", staticmethod(lambda source, rel: reads.append(rel) or real(source, rel)))
    second = corpus(small.source)
    assert reads == [] and {k: n.sha256 for k, n in second.notes.items()} == {k: n.sha256 for k, n in first.notes.items()}
    _same_size_same_mtime(small.root / "Cache.md", "20", "35")
    monkeypatch.setattr(ingest, "PARALLEL_READS", 2)
    third = corpus(small.source)
    assert reads == ["Cache.md"] and "35 minutes" in "\n".join(third.notes["vault/Cache.md"].lines)
    monkeypatch.setattr(ingest, "PARSER", "a changed parser")
    assert Corpus([small.source]).parsed == {}
    cache.chmod(0o644)
    monkeypatch.undo()
    monkeypatch.setenv("COLDMEMORY_NOTE_CACHE", str(tmp_path / "cache"))
    with pytest.raises(Refused, match="owner-only"):
        Corpus([small.source])
    cache.chmod(0o600)
    cache.rename(cache.with_name("real"))
    cache.symlink_to(cache.with_name("real"))
    with pytest.raises(Refused, match="owner-only"):
        Corpus([small.source])


def test_throttled_walk_still_drops_a_rewritten_or_deleted_cited_note(small, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    engine = Engine(small.bundle)
    assert "20 minutes" in engine.ask("How long does the cache keep entries?")
    _same_size_same_mtime(small.root / "Cache.md", "20", "35")
    answer = engine.ask("How long does the cache keep entries?")
    assert "35 minutes" in answer and "20 minutes" not in answer
    (small.root / "Cache.md").unlink()
    assert "minutes" not in engine.ask("How long does the cache keep entries?")


@pytest.mark.parametrize("walk_seconds", ["", "3600"])
@pytest.mark.parametrize("kind", [Engine, DiskEngine])
def test_removed_note_stops_matching_without_a_new_index_and_returns_when_restored(small, monkeypatch, kind,
                                                                                    walk_seconds):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", walk_seconds)
    engine = kind(small.bundle)
    question = "How long does the Cache keep entries?"
    assert "20 minutes" in engine.ask(question)
    built, real = [], kind._index
    monkeypatch.setattr(kind, "_index", lambda self: built.append(1) or real(self))
    path = small.root / "Cache.md"
    saved = path.read_bytes()
    path.unlink()
    assert "minutes" not in engine.ask(question)
    path.write_bytes(saved)
    assert "20 minutes" in engine.ask(question) and built == []


def test_restore_after_an_unchanged_walk_is_seen_by_a_repeated_question(small, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    engine = Engine(small.bundle)
    question = "How long does the Cache keep entries?"
    assert "20 minutes" in engine.ask(question)
    path = small.root / "Cache.md"
    saved = path.read_bytes()
    path.unlink()
    assert "minutes" not in engine.ask(question)
    engine.corpus.walked = None
    assert "minutes" not in engine.ask(question)
    path.write_bytes(saved)
    assert "20 minutes" in engine.ask(question)


def test_restored_file_that_is_now_refused_does_not_force_a_walk_on_every_query(small, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    engine = Engine(small.bundle)
    question = "How long does the Cache keep entries?"
    assert "20 minutes" in engine.ask(question)
    path = small.root / "Cache.md"
    path.unlink()
    assert "minutes" not in engine.ask(question)
    path.symlink_to(small.root / "Queue.md")
    engine.ask(question)
    walks, real = [], Corpus.refresh
    monkeypatch.setattr(Corpus, "refresh", lambda self: walks.append(self.walked is None) or real(self))
    engine.ask(question)
    engine.ask(question)
    assert walks and not any(walks)


def test_note_dropped_from_a_repo_index_but_left_on_disk_does_not_force_a_walk_on_every_query(tmp_path, monkeypatch):
    source = vault(tmp_path, {"Queue.md": "# Queue\n\nUse the amber queue.\n",
                              "Cache.md": "# Cache\n\nKeep entries for 20 minutes.\n"}, kind="repo")
    git = ["git", "-C", source.root]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    engine = Engine(spec.compile_bundle(tmp_path / "store", "repo", [source]))
    question = "How long does the Cache keep entries?"
    assert "20 minutes" in engine.ask(question)
    subprocess.run([*git, "rm", "-q", "--cached", "Cache.md"], check=True)
    assert "minutes" not in engine.ask(question)
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    walks, real = [], Corpus.refresh
    monkeypatch.setattr(Corpus, "refresh", lambda self: walks.append(self.walked is None) or real(self))
    assert "minutes" not in engine.ask(question)
    assert "minutes" not in engine.ask(question)
    assert walks and not any(walks)


def test_note_of_only_stop_words_is_indexed(tmp_path):
    bundle = spec.compile_bundle(tmp_path / "store", "x", [vault(tmp_path, {"A.md": "# A\n"})])
    assert Engine(bundle).ask("a") is not None


def _scan_every_posting(engine, query, limit):
    from coldmemory.verifier import NOTE_BLEND, _temporal_multiplier, parse_temporal_hint
    scores = defaultdict(float)
    note_bonus = defaultdict(float)
    hint = parse_temporal_hint(query, engine._max_date_str)
    present, weights, _ = engine._expand_query(set(terms(query)))
    for term, weight in zip(present, weights):
        for doc, count in zip(*engine.postings[term]):
            size = engine.docs[doc][2] / engine.average
            scores[doc] += weight * count * 2.2 / (count + 1.2 * (0.25 + 0.75 * size))
        if NOTE_BLEND > 0 and term in engine.note_postings:
            ratio = engine._note_idf(term) / (engine._idf(term) or 1.0)
            for num, count in zip(*engine.note_postings[term]):
                note_bonus[engine.keys[num]] += NOTE_BLEND * weight * ratio * count * 2.2 / (count + engine.note_norm[num])
    def total_score(doc, score):
        key = engine.docs[doc][0]
        mult = _temporal_multiplier(engine.corpus.notes[key].date, hint, engine._min_date_ord, engine._max_date_ord) if hint else 1.0
        return (score + note_bonus[key]) * mult
    best = {}
    for doc, score in sorted(scores.items(), key=lambda item: (-total_score(item[0], item[1]), item[0])):
        key = engine.docs[doc][0]
        best.setdefault(key, (total_score(doc, score), engine.docs[doc][1]))
    return [(key, score, section) for key, (score, section) in best.items()][:limit]


def test_search_that_skips_notes_ranks_exactly_like_reading_every_posting(company, monkeypatch):
    engine = Engine(company.bundle)
    engine.refresh()
    scored, real = [], engine._best
    monkeypatch.setattr(engine, "_best", lambda *args: scored.append(1) or real(*args))
    vocabulary = sorted(engine.postings, key=lambda term: (len(engine.postings[term][0]), term))
    rare, common = vocabulary[:len(vocabulary) // 2], vocabulary[-40:]
    chance = random.Random(7)
    queries = [note.title for note in engine.corpus.notes.values()]
    queries += [" ".join(chance.sample(rare, chance.randint(0, 2)) + chance.sample(common, chance.randint(1, 3)))
                for _ in range(300)]
    compared = matched = 0
    for query in queries:
        for limit in (1, 3, 5):
            expected = _scan_every_posting(engine, query, limit)
            if any(engine.corpus.notes[key].stale for key, _, _ in expected):
                continue
            hits, _ = engine.search(query, limit)
            assert [(h.key, h.score, h.section) for h in hits] == expected, query
            compared += 1
            matched += len(_scan_every_posting(engine, query, len(engine.docs)))
    assert compared > 800 and len(scored) * 4 < matched


def _score_every_line(note, wanted, expanded):
    decision, choices = decision_section(note), []
    for begin, heading, end in note.sections:
        for number in range(begin, end):
            line = note.lines[number].strip()
            if not line or line.startswith("#") or not words(WIKI.sub("", line)):
                continue
            found = set(terms(line))
            score = (len(wanted & found), len(expanded & found))
            preferred = decision is not None and begin == decision[0]
            choices.append(((score, preferred, -number), (number, heading, number + 1)))
    if choices:
        (score, _, _), section = max(choices)
        return score, section


def test_line_choice_that_skips_unmatched_lines_matches_scoring_every_line(company):
    engine = DiskEngine(company.bundle)
    engine.refresh()
    graph, notes = engine.link_graph, list(engine.corpus.notes.values())
    queries = [note.title for note in notes] + ["When does the alarm start?", "retry limit", ""]
    compared = 0
    for query in queries:
        wanted = set(terms(query))
        expanded = wanted.union(*(group for group in graph.synonyms if group & wanted))
        for note in notes:
            assert graph.best_line(note, wanted, expanded) == _score_every_line(note, wanted, expanded), query
            compared += 1
    assert compared > 1000


def test_old_revisions_are_pruned_and_rollback_works(small, monkeypatch):
    clock = iter(range(2_000_000_000, 2_000_000_010))
    monkeypatch.setattr(spec.time, "time", lambda: next(clock))
    made = [small.bundle.revision]
    made += [spec.compile_bundle(small.store, "small", [small.source]).revision for _ in range(3)]
    kept = {p.name for p in (small.store / "small").iterdir() if len(p.name) == 64}
    assert kept == set(made[-2:])
    assert spec.activate(small.store, "small").revision == made[-2]
    assert spec.load(small.store, "small").revision == made[-2]


# Weights


def _string(text):
    return struct.pack("<Q", len(text)) + text.encode()


def _gguf(path, tensors, fields):
    header = struct.pack("<4sIQQ", b"GGUF", 3, len(tensors), len(fields))
    for name, kind, value in fields:
        header += _string(name) + struct.pack("<I", kind) + value
    body = b""
    for name, shape in tensors:
        body += bytes(-len(body) % 32)
        header += _string(name) + struct.pack("<I", len(shape)) + struct.pack(f"<{len(shape)}Q", *shape)
        header += struct.pack("<IQ", 1, len(body))
        body += bytes(2 * shape[0] * shape[1])
    path.write_bytes(header + bytes(-len(header) % 32) + body + bytes(-len(body) % 32))


@pytest.fixture
def trained(small, tmp_path):
    tensor = "blk.0.attn_output.weight"
    arch = ("general.architecture", 8, _string("qwen35"))
    base, runtime, out = tmp_path / "base.gguf", tmp_path / "llama-server", tmp_path / "trained"
    out.mkdir()
    _gguf(base, [(tensor, (5, 7))], [arch])
    runtime.write_bytes(b"synthetic runtime")
    _gguf(out / "adapter.gguf", [(tensor + ".lora_a", (5, 2)), (tensor + ".lora_b", (2, 7))],
          [arch, ("general.type", 8, _string("adapter")), ("adapter.type", 8, _string("lora")),
           ("adapter.lora.alpha", 6, struct.pack("<f", 4))])
    receipt = {"train_sha256": small.bundle.manifest["files"]["train.jsonl"],
               "adapter_sha256": spec.sha256_file(out / "adapter.gguf"), "base_model": spec.BASE,
               "base": {"sha256": spec.sha256_file(base), "runtime_sha256": spec.sha256_file(runtime),
                        "architecture": "qwen35"}}
    (out / "receipt.json").write_text(json.dumps(receipt))
    key = tmp_path / "key.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True, capture_output=True)
    return SimpleNamespace(**vars(small), out=out, key=key, receipt=receipt, base=base, runtime=runtime)


def _attach(t, **options):
    args = {"revision": t.bundle.revision, "trained": t.out, "key": t.key, "creator": "owner"} | options
    return spec.attach(t.store, "small", **args)


def test_attached_weights_go_live_only_on_activate(trained, monkeypatch):
    attached = _attach(trained)
    assert attached.trained and not spec.load(trained.store, "small").trained
    spec.activate(trained.store, "small", attached.revision)
    (trained.root / "New.md").write_text("# New\n\nA new note.\n")
    newer = spec.compile_bundle(trained.store, "small", [trained.source])
    assert newer.revision != attached.revision
    assert spec.load(trained.store, "small").revision == attached.revision
    spec.activate(trained.store, "small", newer.revision)
    assert spec.activate(trained.store, "small").revision == attached.revision
    for path in attached.path.rglob("*"):
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)


@pytest.mark.parametrize("change", [
    {"train_sha256": "0" * 64}, {"adapter_sha256": "0" * 64}, {"base_model": {"model": "other", "revision": "x"}},
    {"base": {"sha256": "x", "runtime_sha256": "0" * 64, "architecture": "qwen35"}}])
def test_mismatched_weights_are_refused(trained, change):
    (trained.out / "receipt.json").write_text(json.dumps(trained.receipt | change))
    before = sorted((trained.store / "small").iterdir())
    with pytest.raises(ValueError):
        _attach(trained)
    assert sorted((trained.store / "small").iterdir()) == before


def test_cartridges_are_private_local_memory_unless_an_open_license_is_chosen(trained):
    private = json.loads((_attach(trained).path / "small.cold/manifest.v2.json").read_bytes())
    assert (private["kind"], private["license"]["adapter"]) == ("memory", "private-local")
    assert "private-local" in (spec.load(trained.store, "small", _attach(trained).revision).path
                               / "small.cold/LICENSE.txt").read_text()
    shared = _attach(trained, license="MIT", release="1.0.1")
    manifest = json.loads((shared.path / "small.cold/manifest.v2.json").read_bytes())
    assert (manifest["kind"], manifest["license"]["adapter"]) == ("expert", "MIT")
    assert "private" not in (shared.path / "small.cold/LICENSE.txt").read_text()
    with pytest.raises(ValueError, match="license must be"):
        _attach(trained, license="Proprietary")


def test_changed_weights_cannot_be_activated(trained):
    attached = _attach(trained)
    _tamper(attached.path / "small.cold/adapter.gguf")
    with pytest.raises(ValueError, match="adapter.gguf does not match"):
        spec.activate(trained.store, "small", attached.revision)


def test_resolve_v2_spec_path(tmp_path, monkeypatch):
    assert hasattr(coldmemory, "resolve_v2_spec_path")
    monkeypatch.setenv("COLDMEMORY_V2_SPEC", str(tmp_path))
    assert coldmemory.resolve_v2_spec_path() == tmp_path
    assert coldmemory.resolve_v2_spec_path({}) is None
    assert coldmemory.resolve_v2_spec_path({"COLDMEMORY_V2_SPEC": ""}) is None
    assert coldmemory.resolve_v2_spec_path({"COLDMEMORY_V2_SPEC": "external/spec"}) == Path("external/spec")
    monkeypatch.delenv("COLDMEMORY_V2_SPEC")
    assert coldmemory.resolve_v2_spec_path() is None


def test_real_v2_validator_accepts_our_cartridge(trained, monkeypatch):
    pytest.importorskip("cryptography")
    v2 = coldmemory.resolve_v2_spec_path()
    if v2 is None or not (v2 / "cartridge_v2.py").is_file():
        pytest.skip("set COLDMEMORY_V2_SPEC to the v2_nightly_spec folder to run this check")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.syspath_prepend(v2)
    import cartridge_v2
    public = load_pem_private_key(trained.key.read_bytes(), None).public_key()
    raw_key = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    pins = trained.receipt["base"]
    host = cartridge_v2.Host.inspect(trained.base, trained.runtime, {(pins["sha256"], pins["runtime_sha256"])})
    trusted = {("owner", "small"): raw_key}
    with pytest.raises(ValueError, match="invalid cartridge identity"):
        cartridge_v2.inspect_bundle(_attach(trained).path / "small.cold", host, trusted, 1 << 30)
    for license in spec.OPEN_LICENSES:
        cold = _attach(trained, license=license).path / "small.cold"
        identity, manifest = cartridge_v2.inspect_bundle(cold, host, trusted, 1 << 30)
        assert identity == spec.sha256_file(cold / "manifest.v2.json")
        assert (manifest["kind"], manifest["registers"]) == ("expert", ["memory"])
        assert (manifest["license"]["adapter"], manifest["license"]["commercial_safe"]) == (license, False)
    _tamper(cold / "NOTICE.txt")
    with pytest.raises(ValueError):
        cartridge_v2.inspect_bundle(cold, host, trusted, 1 << 30)


# Answers


def test_answer_quotes_the_cited_lines(company):
    engine = Engine(company.bundle)
    for query in ("How do we round clinic invoices?", "What is a dead leg?", "How long do we keep Harbor events?"):
        lines = engine.ask(query).split("\n")
        found = [(a, b) for a, b in zip(lines, lines[1:]) if a.startswith("- /") and b.startswith('  "')]
        assert found
        for where, quote in found:
            path, _, numbers = where[2:].rpartition(" [")[0].rpartition(":")
            first, _, last = numbers.partition("-")
            cited = flat("\n".join(Path(path).read_text().split("\n")[int(first) - 1:int(last or first)]))
            assert re.search(".*?".join(map(re.escape, flat(quote).strip('"').split(MARK))), cited)
            assert not leaks(quote)


MODELS_YAML = """# Live role routing. effort is provider-specific; default preserves provider default.
coordinator: {provider: codex, model: gpt-6.1-sol, effort: high}
builder-default: {provider: codex, model: gpt-6.1-sol, effort: high}
builder-fast: {provider: claudeAgent, model: claude-sonnet-5-5, effort: high}
builder-hard: {provider: claudeAgent, model: claude-sonnet-5-5, effort: high}
builder-ui: {provider: claudeAgent, model: claude-sonnet-5-5, effort: high}
auditor/verifier: {provider: codex, model: gpt-6.1-terra, effort: high}
auditor-high-stakes: {provider: claudeAgent, model: claude-opus-5-5, effort: high}
gate-verifier: {provider: codex, model: gpt-6.1-terra, effort: high}
reviewer: {provider: codex, model: gpt-6.1-terra, effort: high}
second-frontier: {provider: codex, model: gpt-6.1-sol, effort: high}
light: {provider: claudeAgent, model: claude-haiku-5-5, effort: default}
bulk: {provider: claudeAgent, model: claude-haiku-5-5, effort: default}
bulk-codex: {provider: codex, model: gpt-6-luna, effort: default}
orchestrator: {provider: claudeAgent, model: claude-sonnet-5-5, effort: high}
subagent: {provider: codex, model: gpt-6.1-sol, effort: high}
"""


@pytest.mark.parametrize("backend", ["disk", None])
def test_quote_window_reaches_a_matched_line_deep_in_a_long_block(tmp_path, backend):
    source = vault(tmp_path, {"models.yaml.txt": MODELS_YAML})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    engine = Server(tmp_path / "store", local_unsigned=True).engines["x"] if backend else Engine(bundle)
    answer = engine.ask("reviewer: provider codex model gpt-6.1-terra")
    lines = answer.split("\n")
    where, quote = next((a, b) for a, b in zip(lines, lines[1:]) if "models.yaml.txt:" in a)
    first, _, last = where.split("models.yaml.txt:")[1].split(" ")[0].partition("-")
    assert int(first) <= 10 <= int(last or first)
    assert "reviewer: {provider: codex, model: gpt-6.1-terra, effort: high}" in quote
    cited = MODELS_YAML.split("\n")[int(first) - 1:int(last or first)]
    assert flat(quote).strip('"') in flat("\n".join(cited))


def cited_pairs(answer):
    lines = answer.split("\n")
    return [(a, b, c) for a, b, c in zip(lines, lines[1:], lines[2:] + [""]) if a.startswith("- ") and b.startswith('  "')]


def test_quote_prefers_the_line_that_adds_what_its_heading_lacks(tmp_path):
    text = ("# Hosts\n\n## Host roles and overflow\n- Recorded host role notes; replaces older host role notes.\n"
            "- alpha: CI only.\n- Overflow goes to the least loaded machine.\n")
    bundle = spec.compile_bundle(tmp_path / "store", "x", [vault(tmp_path, {"Hosts.md": text})])
    (where, quote, context), = cited_pairs(Engine(bundle).ask("alpha host role"))
    assert where.endswith("Hosts.md:5 [current]") and quote == '  "- alpha: CI only."'
    assert context == '  context: L3 "## Host roles and overflow"'


def test_table_row_quote_carries_its_header_row(tmp_path):
    text = ("# Bench\n\n## Sealed exam results\n\n| System | TRUE_pub_pct |\n|---|---:|\n| Bo4 | 47.33 |\n"
            "| Bo1 | 38.67 |\n\nBo4 passed the sealed exam gate; the sealed exam has other scopes.\n")
    bundle = spec.compile_bundle(tmp_path / "store", "x", [vault(tmp_path, {"Bench.md": text})])
    (where, quote, context), = cited_pairs(Engine(bundle).ask("Bo4 sealed exam TRUE pub"))
    assert where.endswith("Bench.md:7 [current]") and quote == '  "| Bo4 | 47.33 |"'
    assert context == '  context: L3 "## Sealed exam results"; L5 "| System | TRUE_pub_pct |"'


def test_stale_decision_is_flagged_and_replaced(company):
    for backend in (None, MockBackend(company.bundle)):
        answer = Engine(company.bundle, backend).ask("Do we run RabbitMQ for the Harbor event queue?")
        assert "NATS JetStream" in answer and "on RabbitMQ with mirrored queues" not in answer
        assert "Event Queue v1.md is out of date. Replaced by:" in answer


@pytest.mark.parametrize("query,new,old", [
    ("Which region does production run in?", "Dublin region", "Frankfurt region"),
    ("How long is an on-call shift?", "three days each", "one week at a time")])
def test_unmarked_contradiction_keeps_the_newer_note(company, query, new, old):
    answer = Engine(company.bundle).ask(query)
    assert new in answer and old not in answer
    assert "may be out of date (not marked)" in answer and "it says the rule changed" in answer


CONFLICT = "---\ndate: {date}\n---\n# Payout {name}\n\nWe pay couriers every {value} by bank transfer.\n"


@pytest.mark.parametrize("old_date,new_date,expect", [
    ("2024-02-01", "2025-07-15", "dated 2025-07-15; the other is dated 2024-02-01"),
    ("2025-07-15", "2024-02-01", "dated 2025-07-15; the other is dated 2024-02-01"),
    ("2025", "2025-03-01", "Possible conflict")])
def test_unmarked_contradiction_is_settled_by_dates_or_flagged(tmp_path, old_date, new_date, expect):
    source = vault(tmp_path, {
        "Payout Schedule.md": CONFLICT.format(date=old_date, name="Schedule", value="Friday"),
        "Payout Schedule Review.md": CONFLICT.format(date=new_date, name="Schedule Review", value="Tuesday")})
    answer = Engine(spec.compile_bundle(tmp_path / "store", "x", [source])).ask("When do we pay couriers?")
    assert expect in answer
    if expect.startswith("dated"):
        newest = "Friday" if old_date > new_date else "Tuesday"
        assert newest in answer and ({"Friday", "Tuesday"} - {newest}).pop() not in answer
    else:
        assert "Friday" in answer and "Tuesday" in answer


@pytest.mark.parametrize("files", [
    {"Payout Schedule.md": CONFLICT.format(date="2024", name="Schedule", value="Friday"),
     "Payout Schedule Copy.md": CONFLICT.format(date="2025", name="Schedule Copy", value="Friday")},
    {"Payout Schedule.md": CONFLICT.format(date="2024", name="Schedule", value="Friday"),
     "Courier Banking.md": CONFLICT.format(date="2025", name="Banking", value="Tuesday").replace(
         "# Payout Banking", "# Courier Banking")}])
def test_agreeing_or_unrelated_notes_are_not_called_conflicts(tmp_path, files):
    source = vault(tmp_path, files)
    answer = Engine(spec.compile_bundle(tmp_path / "store", "x", [source])).ask("When do we pay couriers?")
    assert "out of date" not in answer and "conflict" not in answer and "Friday" in answer


def test_notes_on_different_subjects_are_not_called_conflicts(tmp_path):
    note = "---\ndate: {date}\n---\n# ADR {number}: {name} request signing\n\n{name} keeps {count} replicas.\n"
    source = vault(tmp_path, {
        "0038-delta.md": note.format(date="2025-09-18", number="0038", name="Delta Broker", count=4),
        "0039-quarry.md": note.format(date="2025-09-19", number="0039", name="Quarry Cache", count=9)})
    answer = Engine(spec.compile_bundle(tmp_path / "store", "x", [source])).ask("How many replicas does Delta Broker keep?")
    assert "Delta Broker keeps 4 replicas" in answer
    assert "out of date" not in answer and "conflict" not in answer


class CitingBackend:
    label = "stub recall"

    def __init__(self, text, keys):
        self.answer = render_answer(text, keys)

    def recall(self, query):
        return self.answer


def test_recall_cannot_bring_back_a_note_the_dates_replaced(tmp_path):
    note = "---\ndate: {date}\n---\n# Queue Policy\n\nThe queue keeps {count} replicas.\n"
    source = vault(tmp_path, {"Queue Policy.md": note.format(date="2024-01-01", count=4),
                              "Queue Policy Update.md": note.format(date="2025-06-01", count=9)})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("The queue keeps 4 replicas.", ["vault/Queue Policy.md"])).ask(
        "What replicas does the queue policy keep?")
    assert "keeps 9 replicas" in answer and "4 replicas" not in answer
    assert "withheld: it relied on an out-of-date note" in answer


def test_recall_citing_an_old_note_beside_its_replacement_is_withheld(tmp_path):
    note = "---\ndate: {date}\n---\n# Queue Policy\n\nThe queue keeps {count} replicas.\n"
    source = vault(tmp_path, {"Queue Policy.md": note.format(date="2024-01-01", count=4),
                              "Queue Policy Update.md": note.format(date="2025-06-01", count=9)})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    backend = CitingBackend("The queue keeps 4 replicas.", ["vault/Queue Policy.md", "vault/Queue Policy Update.md"])
    answer = Engine(bundle, backend).ask("What replicas does the queue policy keep?")
    assert "keeps 9 replicas" in answer and "4 replicas" not in answer
    assert "withheld: it relied on an out-of-date note" in answer


def test_recall_of_the_oldest_of_three_versions_shows_only_the_newest(tmp_path):
    note = "---\ndate: {date}\n---\n# Queue Policy {name}\n\n{text}\n"
    versions = {"Queue Policy.md": ("2023-01-01", "", "The queue keeps 4 replicas."),
                "Queue Policy Revision.md": ("2024-01-01", "Revision", "The queue keeps 6 replicas."),
                "Queue Policy Update.md": ("2025-01-01", "Update", "The queue keeps 9 replicas.")}
    source = vault(tmp_path, {file: note.format(date=d, name=n, text=x) for file, (d, n, x) in versions.items()})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("The queue keeps 4 replicas.", ["vault/Queue Policy.md"])).ask(
        "What replicas does the queue policy keep?")
    assert "keeps 9 replicas" in answer
    assert "4 replicas" not in answer and "6 replicas" not in answer


def test_recall_of_a_marked_note_skips_a_replacement_the_dates_dropped(tmp_path):
    note = "---\n{meta}\n---\n# Queue Policy {name}\n\nThe queue keeps {count} replicas.\n"
    source = vault(tmp_path, {
        "Queue Policy.md": note.format(meta='superseded_by: "[[Queue Policy Revision]]"', name="", count=4),
        "Queue Policy Revision.md": note.format(meta="date: 2024-01-01", name="Revision", count=6),
        "Queue Policy Update.md": note.format(meta="date: 2025-01-01", name="Update", count=9)})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("The queue keeps 4 replicas.", ["vault/Queue Policy.md"])).ask(
        "What replicas does the queue policy keep?")
    assert "keeps 9 replicas" in answer
    assert "keeps 6 replicas" not in answer


def test_recall_of_a_marked_note_compares_a_weak_replacement_with_newer_notes(tmp_path):
    note = "---\n{meta}\n---\n# {title}\n\n{text}\n"
    source = vault(tmp_path, {
        "Broker Notes.md": note.format(meta='superseded_by: "[[Queue Copies]]"', title="Broker Notes",
                                       text="Brokers hold 4 copies."),
        "Queue Copies.md": note.format(meta="date: 2024-01-01", title="Queue Copies",
                                       text="Brokers hold 6 copies of each message."),
        "Queue Update.md": note.format(meta="date: 2025-06-01", title="Queue Update", text="The queue keeps 9 replicas.")})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("Brokers hold 4 copies.", ["vault/Broker Notes.md"])).ask(
        "What replicas does the queue keep?")
    assert "keeps 9 replicas" in answer
    assert "4 copies" not in answer and "6 copies" not in answer


def test_recall_found_by_paraphrase_is_checked_against_newer_notes(tmp_path):
    source = vault(tmp_path, {
        "Queue Policy.md": "---\ndate: 2024-01-01\n---\n# Queue Policy\n\nBrokers hold 4 copies of each message.\n",
        "Queue Policy Update.md": "---\ndate: 2025-06-01\n---\n# Queue Policy Update\n\n"
                                  "The queue keeps 9 replicas.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("Brokers hold 4 copies of each message.", ["vault/Queue Policy.md"])).ask(
        "What replicas does the queue keep?")
    assert "keeps 9 replicas" in answer and "4 copies" not in answer
    assert "withheld: it relied on an out-of-date note" in answer


def test_recall_of_a_note_with_a_missing_replacement_is_not_quoted(tmp_path):
    old = "---\nsuperseded_by: \"[[Queue Policy v2]]\"\n---\n# Queue Policy\n\nBrokers hold 4 copies.\n"
    other = "# Queue Notes\n\nThe queue keeps replicas on three racks.\n"
    source = vault(tmp_path, {"Queue Policy.md": old, "Queue Notes.md": other})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle, CitingBackend("Brokers hold 4 copies.", ["vault/Queue Policy.md"])).ask(
        "What replicas does the queue keep?")
    assert "4 copies" not in answer and "three racks" in answer


def test_replacement_that_is_missing_or_empty_keeps_the_note_stale(tmp_path):
    old = "---\nsuperseded_by: \"[[Queue Policy v2]]\"\n---\n# Queue Policy\n\nThe queue keeps 4 replicas.\n"
    source = vault(tmp_path, {"Queue Policy.md": old})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    engine = Engine(bundle)
    assert "STALE, no current replacement found" in engine.ask("How many replicas does the queue keep?")
    (tmp_path / "vault/Queue Policy v2.md").write_text("\n")
    assert "STALE, no current replacement found" in engine.ask("How many replicas does the queue keep?")


@pytest.mark.parametrize("meta,title,date", [
    ("date: 2025-03-04", "Plan", "2025-03-04"), ("updated: 2024-11", "Plan", "2024-11"),
    ("", "Plan 2023", "2023"), ("Last edited time: March 5, 2025", "Plan", "2025-03-05"),
    ("", "Batch size 2048", ""), ("", "Plan", "")])
def test_note_dates_come_from_metadata_or_title(tmp_path, meta, title, date):
    front = f"---\n{meta}\n---\n" if meta.startswith(("date", "updated")) else ""
    body = f"{meta}\n\n" if meta.startswith("Last") else ""
    source = vault(tmp_path, {"Note.md": f"{front}# {title}\n{body}\nText.\n"}, kind="notion")
    assert corpus(source).notes["vault/Note.md"].date == date


def test_stale_note_without_a_replacement_is_labelled(company):
    answer = Engine(company.bundle).ask("What was the Lantern dashboard for dispatchers?")
    assert "Lantern.md" in answer and "STALE, no current replacement found" in answer


def test_no_match_weak_match_and_word_limit(company):
    engine = Engine(company.bundle)
    assert engine.ask("zyzzyva quokka") == engine.ask("what is the") == NO_MATCH
    assert engine.ask("What is the daily meal allowance when travelling?").startswith(WEAK)
    assert "seven years" in engine.ask("How long do we keep Harbor events?", 80)


@pytest.mark.parametrize("limit", [40, 60, 80, 180])
def test_every_answer_keeps_a_source_within_the_word_limit(company, limit):
    cases = [c for name in ("cases", "holdout")
             for c in json.loads((PROJECT / f"tests/fixtures/benchmark_{name}.json").read_text()) if "key" in c]
    engine = Engine(company.bundle, MockBackend(company.bundle))
    answers = [engine.ask(c["query"], limit) for c in cases]
    assert len(answers) == 47
    assert all("\n- /" in a and len(a.split()) <= limit for a in answers)


def test_folder_name_with_many_spaces_does_not_hide_the_only_source(tmp_path):
    source = vault(tmp_path, {"Queue.md": "# Queue\n\n" + "Use the amber queue for all work here. " * 8},
                   name="one two three four five six seven eight nine ten")
    answer = Engine(spec.compile_bundle(tmp_path / "store", "x", [source])).ask("Which amber queue?", 40)
    assert "Queue.md:3" in answer and "amber" in answer and len(answer.split()) <= 40


def test_locate_returns_live_lines_and_replacements(company):
    answer = Engine(company.bundle).locate("Harbor event queue RabbitMQ", 3)
    assert len(answer.split("\n")) == 3
    assert "Event Queue v2.md:" in answer and "(replaces " in answer


@pytest.mark.parametrize("reply,reason", [
    ("Use the amber queue with 3 replicas.", "cited no source"),
    ("Use it.\nSources: vault/Missing.md", "does not exist"),
    ("Use it.\nSources: vault/../../etc/passwd", "does not exist"),
    ("Use it.\nSources: vault/Queue.md; vault/Missing.md", "does not exist"),
    ("Use the violet queue.\nSources: vault/Old Queue.md", "out-of-date note"),
    ("It says \"use the cobalt queue everywhere\".\nSources: vault/Queue.md", "quotation is not"),
    ("Use 7 replicas.\nSources: vault/Queue.md", "number is not"),
    ("", "no recall"), (None, "recall unavailable")])
def test_unsupported_recall_is_withheld(small, reply, reason):
    def recall(query):
        if reply is None:
            raise ConnectionRefusedError("server down")
        return reply

    answer = Engine(small.bundle, SimpleNamespace(label="fake", recall=recall)).ask("Which queue do we use?")
    assert "Synthesized Context withheld: " in answer and reason in answer
    assert "amber queue" in answer and (not reply or reply.split("\n")[0] not in answer.split("withheld")[1])


def test_supported_recall_is_kept_apart_and_dropped_after_an_edit(small):
    reply = "Use the amber queue with 3 replicas.\nSources: vault/Queue.md"
    engine = Engine(small.bundle, SimpleNamespace(label="fake", recall=lambda query: reply))
    answer = engine.ask("Which queue do we use?")
    assert answer.index("Verified Sources") < answer.index("Synthesized Context (fake")
    (small.root / "Queue.md").write_text("# Queue\n\n## Decision\n\nUse the green queue with 3 replicas.\n")
    answer = engine.ask("Which queue do we use?")
    assert "green queue" in answer and "amber" not in answer and "a cited file changed since compile" in answer


def _with_recall(small, reply):
    return Engine(small.bundle, SimpleNamespace(label="fake", recall=lambda query: reply))


PARAPHRASE = "Where does pending work wait?"


def test_recall_can_find_a_file_that_shares_no_words_with_the_question(small):
    assert Engine(small.bundle).ask(PARAPHRASE) == NO_MATCH
    engine = _with_recall(small, "Pending work waits in the amber queue, in three places.\nSources: vault/Queue.md")
    answer = engine.ask(PARAPHRASE)
    assert answer.startswith(WEAK) and "Queue.md:5 [current, proposed by recall]" in answer
    assert "Use the amber queue with 3 replicas." in answer
    assert "Pending work waits" not in answer and "withheld: the disk match is weak" in answer
    (small.root / "Queue.md").write_text("# Queue\n\n## Decision\n\nUse the green queue.\n")
    answer = engine.ask(PARAPHRASE)
    assert "green queue" in answer and "amber" not in answer and "changed since compile, proposed by recall" in answer
    (small.root / "Queue.md").unlink()
    assert engine.ask(PARAPHRASE).startswith(NO_MATCH)


def test_out_of_date_file_from_recall_leads_to_its_replacement(small):
    answer = _with_recall(small, "The violet queue.\nSources: vault/Old Queue.md").ask(PARAPHRASE)
    assert "amber queue" in answer and "violet" not in answer
    assert "Old Queue.md is out of date. Replaced by:" in answer


@pytest.mark.parametrize("key", ["vault/Missing.md", "/etc/passwd", "vault/../../etc/passwd", "vault/.env"])
def test_recall_cannot_open_a_file_outside_the_index(small, key):
    (small.root / ".env").write_text("OUTSIDE-TEXT")
    answer = _with_recall(small, f"Look there.\nSources: {key}").ask(PARAPHRASE)
    assert answer == f"{NO_MATCH}\nSynthesized Context withheld: it cited a file that does not exist."


def test_recall_adds_a_second_source_to_a_strong_match(small):
    answer = _with_recall(small, "Both matter.\nSources: vault/Cache.md").ask("Which amber queue do we use?")
    assert answer.index("Queue.md:5 [current]") < answer.index("Cache.md:3 [current, proposed by recall]")
    assert answer.index("Cache.md:3") < answer.index("Synthesized Context (fake")


def test_auto_routing_still_asks_recall_when_no_bundle_matches(small, tmp_path):
    other = vault(tmp_path, {"Merger.md": "# Merger\n\nThe merger codename is marigold.\n"}, name="legal-vault")
    spec.compile_bundle(small.store, "legal", [other])
    for owner, key, text in (("legal", "legal-vault/Merger.md", "marigold"), ("small", "vault/Queue.md", "amber")):
        server = Server(small.store, local_unsigned=True)
        assert _call(server, "memory_ask", query=PARAPHRASE) == (NO_MATCH, False)
        for name, engine in server._engines().items():
            reply = f"Look there.\nSources: {key}" if name == owner else ""
            engine.backend = SimpleNamespace(label="fake", recall=lambda query, reply=reply: reply)
        assert text in _call(server, "memory_ask", query=PARAPHRASE)[0]


def test_secret_split_across_lines_is_removed_from_the_joined_quote(tmp_path):
    source = vault(tmp_path, {"Lab.md": f"# Lab\n\nThe lab door password\nis {CANARIES['PASSWORD']} for visitors.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "x", [source])
    answer = Engine(bundle).ask("What is the lab door password?")
    assert "Lab.md:3-4" in answer and MARK in answer and leaks(answer) == []
    assert leaks("\n".join(p.read_text() for p in bundle.path.iterdir())) == []


def test_recall_that_prints_a_secret_is_scrubbed(small):
    reply = f"Use the amber queue. password: {CANARIES['WIFI']}\nSources: vault/Queue.md"
    engine = Engine(small.bundle, SimpleNamespace(label="fake", recall=lambda query: reply))
    assert leaks(engine.ask("Which queue do we use?")) == []


def test_edit_during_an_answer_is_retried_and_endless_edits_fail(small):
    path, edits = small.root / "Queue.md", iter(["green", "green"])

    def once(query):
        color = next(edits)
        path.write_text(f"# Queue\n\n## Decision\n\nUse the {color} queue with 3 replicas.\n")
        return "no"

    answer = Engine(small.bundle, SimpleNamespace(label="fake", recall=once)).ask("Which queue do we use?")
    assert "green queue" in answer and "amber" not in answer

    count = iter(range(100))

    def always(query):
        path.write_text(f"# Queue\n\n## Decision\n\nUse queue number {next(count)}.\n")
        return "no"

    with pytest.raises(Changing):
        Engine(small.bundle, SimpleNamespace(label="fake", recall=always)).ask("Which queue do we use?")


# Local model


@pytest.fixture
def llama():
    state = SimpleNamespace(adapters=[], content="", requests=[], status=200)

    class Handler(BaseHTTPRequestHandler):
        def reply(self, value):
            data = json.dumps(value).encode()
            self.send_response(state.status)
            if state.status == 302:
                self.send_header("Location", "http://127.0.0.1:9/stolen")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            state.requests.append((self.path, None))
            self.reply(state.adapters)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.requests.append((self.path, body))
            self.reply({"content": state.content})

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("url", [
    "http://example.com:80", "https://127.0.0.1:8080", "http://localhost:8080", "http://0.0.0.0:8080",
    "http://user@127.0.0.1:8080", "http://127.0.0.1", "http://127.0.0.1:8080/path", "http://127.0.0.1.evil.com:80",
    "file:///etc/passwd", ""])
def test_only_literal_loopback_urls_are_allowed(small, url):
    with pytest.raises(ValueError, match="127.0.0.1:PORT"):
        LlamaBackend(small.bundle, url)


def test_llama_uses_only_this_revisions_adapter(trained, llama, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    bundle = _attach(trained)
    llama.adapters = [{"id": 0, "path": "C:\\mem\\other.cold\\adapter.gguf", "scale": 1.0},
                      {"id": 1, "path": f"C:\\mem\\{bundle.revision}\\small.cold\\adapter.gguf", "scale": 0.0}]
    llama.content = "Use the amber queue with 3 replicas.\nSources: vault/Queue.md"
    engine = Engine(bundle, LlamaBackend(bundle, llama.url))
    assert "Synthesized Context (local model recall" in engine.ask("Which queue do we use?")
    path, body = llama.requests[-1]
    assert path == "/completion" and body["prompt"] == render_prompt("Which queue do we use?")
    assert body["lora"] == [{"id": 0, "scale": 0.0}, {"id": 1, "scale": 1.0}]
    assert body["cache_prompt"] is False and body["temperature"] == 0

    llama.adapters[1]["path"] = f"/mem/{'0' * 64}/small.cold/adapter.gguf"
    answer = engine.ask("Which queue do we use?")
    assert "does not have this revision's adapter" in answer and "amber queue" in answer


def test_model_problems_fall_back_to_disk(trained, small, llama):
    assert "no trained weights" in Engine(small.bundle, LlamaBackend(small.bundle, llama.url)).ask("Which queue?")
    bundle = _attach(trained)
    llama.status = 302
    answer = Engine(bundle, LlamaBackend(bundle, llama.url)).ask("Which queue do we use?")
    assert "HTTP 302" in answer and "amber queue" in answer and len(llama.requests) == 1
    answer = Engine(bundle, LlamaBackend(bundle, "http://127.0.0.1:1")).ask("Which queue do we use?")
    assert "recall unavailable" in answer and "amber queue" in answer


# MCP


def test_tools_flag_serves_only_the_named_tools(company):
    with Client(company.store, "--backend", "mock", "--tools", "memory_locate") as client:
        assert "instructions" not in client.info
    with Client(company.store, "--backend", "mock", "--tools", "memory_ask") as client:
        assert "memory_ask" in client.info["instructions"]
        assert [t["name"] for t in client.request("tools/list")["tools"]] == ["memory_ask"]
        assert "half-even rounding" in client.call("memory_ask", query="How do we round clinic invoices?")
        client.send({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                     "params": {"name": "memory_locate", "arguments": {"topic": "invoice rounding"}}})
        assert json.loads(client.process.stdout.readline())["error"]["message"] == "unknown tool"
    done = subprocess.run([sys.executable, "-B", "-m", "coldmemory.mcp_server", "--store", str(company.store),
                           "--tools", "memory_nope"], capture_output=True, text=True, timeout=60)
    assert done.returncode == 2 and "memory_nope" in done.stderr

def test_mcp_round_trip_over_stdio(company):
    with Client(company.store, "--backend", "mock") as client:
        assert client.info["protocolVersion"] == "2025-06-18" and "tools" in client.info["capabilities"]
        assert client.request("ping") == {}
        names = [t["name"] for t in client.request("tools/list")["tools"]]
        assert names == ["memory_ask", "memory_locate", "memory_list_cartridges", "memory_status", "memory_record_note"]
        assert "half-even rounding" in client.call("memory_ask", query="How do we round clinic invoices?")
        assert "Invoice Rounding.md:" in client.call("memory_locate", topic="invoice rounding", top_k=1)
        assert "company: 69 notes" in client.call("memory_list_cartridges")
        assert "company: fresh" in client.call("memory_status")
        source = str(company.vault / "Decisions/Invoice Rounding.md")
        assert "Queued as" in client.call("memory_record_note", title="Rounding", decision="Keep it.",
                                          source_paths=[source])
        assert "1 recorded notes waiting" in client.call("memory_status")
    assert client.process.returncode == 0


def _line(server, message):
    return server.handle_line(json.dumps(message).encode())


def test_mcp_protocol_rules(small):
    server = Server(small.store, local_unsigned=True)

    def version(asked):
        return _line(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {"protocolVersion": asked}})["result"]["protocolVersion"]

    assert version("2024-11-05") == "2024-11-05" and version("1999-01-01") == "2025-11-25"
    assert _line(server, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert _line(server, {"jsonrpc": "2.0", "id": 5, "result": {}}) is None
    assert server.handle_line(b"{oops")["error"]["code"] == -32700
    assert server.handle_line(b"[" * 100_000)["error"]["code"] == -32700
    assert server.handle_line(b" " * (MAX_LINE + 1))["error"]["code"] == -32600
    for bad in ([], 5, {"id": 1}, {"jsonrpc": "2.0", "id": None, "method": "ping"},
                {"jsonrpc": "2.0", "id": True, "method": "ping"},
                {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []}):
        assert _line(server, bad)["error"]["code"] == -32600
    assert _line(server, {"jsonrpc": "2.0", "id": "a", "method": "nope"})["error"]["code"] == -32601
    batch = _line(server, [{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "method": "x"}, 3])
    assert [r.get("id") for r in batch] == [1, None] and len(batch) == 2


@pytest.fixture(name="Server", params=("local-unsigned", "signed"))
def private_server_factory(request, small, tmp_path):
    if request.param == "local-unsigned":
        return partial(Server, local_unsigned=True)
    from coldmemory.scope_keys import generate

    key = generate(tmp_path, "private")
    spec.compile_bundle(small.store, "small", [small.source], sign_key=key / "sign.pem")
    return partial(Server, trust_keys=[f"private={key / 'trust.pem'}"])


@pytest.mark.parametrize("name,arguments", [
    ("nope", {}), (None, {}), ("memory_ask", {}), ("memory_ask", {"query": ""}), ("memory_ask", {"query": 5}),
    ("memory_ask", {"query": "x" * 1001}), ("memory_ask", {"query": "x", "extra": 1}),
    ("memory_ask", {"query": "x", "max_words": 39}), ("memory_ask", {"query": "x", "max_words": True}),
    ("memory_locate", {"topic": "x", "top_k": 0}), ("memory_status", []),
    ("memory_record_note", {"title": "t", "decision": "d", "source_paths": []}),
    ("memory_record_note", {"title": "t", "decision": "d", "source_paths": "a.md"})])
def test_mcp_rejects_bad_arguments(small, Server, name, arguments):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    assert _line(Server(small.store), message)["error"]["code"] == -32602


def test_oversized_line_does_not_break_the_next_request(small):
    with Client(small.store) as client:
        client.process.stdin.write("x" * (2 * MAX_LINE + 5) + "\n")
        client.process.stdin.flush()
        assert json.loads(client.process.stdout.readline())["error"]["code"] == -32600
        assert client.request("ping") == {}


def _call(server, tool, **arguments):
    result = server.call_tool({"name": tool, "arguments": arguments})
    return result["content"][0]["text"], result["isError"]


def test_tool_errors_and_internal_errors_hide_secrets(small, monkeypatch):
    server = Server(small.store, local_unsigned=True)
    assert _call(server, "memory_ask", query="x", cartridge="missing") == ("no such cartridge", True)

    def broken(*args, **kwargs):
        raise RuntimeError(CANARIES["GITHUB"])

    monkeypatch.setattr(Engine, "ask", broken)
    assert _call(server, "memory_ask", query="queue") == ("internal error (RuntimeError)", True)


def test_scopes_hide_other_bundles(small, tmp_path):
    other = vault(tmp_path, {"Merger.md": "# Merger\n\nThe merger codename is marigold.\n"}, name="legal-vault")
    from coldmemory.scope_keys import generate

    keys = {s: generate(tmp_path, s) for s in ("legal", "private")}
    trust = {s: f"{s}={folder / 'trust.pem'}" for s, folder in keys.items()}
    spec.compile_bundle(small.store, "small", [small.source], sign_key=keys["private"] / "sign.pem")
    spec.compile_bundle(small.store, "legal", [other], scope="legal",
                        sign_key=keys["legal"] / "sign.pem", policy={"mosaics": []})
    private = Server(small.store, trust_keys=[trust["private"]])
    legal = Server(small.store, ["legal"], trust_keys=[trust["legal"]])
    assert "legal" not in _call(private, "memory_list_cartridges")[0]
    assert "legal" not in _call(private, "memory_status")[0]
    assert "marigold" not in _call(private, "memory_ask", query="What is the merger codename?")[0]
    assert "marigold" not in _call(private, "memory_locate", topic="merger codename")[0]
    assert _call(private, "memory_ask", query="merger", cartridge="legal") == ("no such cartridge", True)
    assert _call(private, "memory_record_note", title="t", decision="d",
                 source_paths=[f"{other.root}/Merger.md"])[1]
    assert "marigold" in _call(legal, "memory_ask", query="What is the merger codename?")[0]
    both = Server(small.store, ["private", "legal"], trust_keys=trust.values())
    assert "marigold" in _call(both, "memory_ask", query="What is the merger codename?")[0]
    assert "amber" in _call(both, "memory_ask", query="Which queue do we use?")[0]


def test_server_follows_the_live_revision(small):
    server = Server(small.store, local_unsigned=True)
    (small.root / "New.md").write_text("# New\n\nA new note.\n")
    assert "small: STALE" in _call(server, "memory_status")[0]
    spec.compile_bundle(small.store, "small", [small.source])
    assert "small: fresh" in _call(server, "memory_status")[0]


def test_server_checks_a_bundle_once_until_any_of_its_files_change(small, monkeypatch):
    server = Server(small.store, local_unsigned=True)
    real, loads = spec.load, []
    monkeypatch.setattr(spec, "load", lambda *args, **kwargs: loads.append(1) or real(*args, **kwargs))
    for _ in range(3):
        assert "amber" in _call(server, "memory_ask", query="Which queue do we use?")[0]
    assert loads == []
    _same_size_same_mtime(small.bundle.path / "graph.json", "Queue", "Qveue")
    text, failed = _call(server, "memory_ask", query="Which queue do we use?")
    assert failed and "amber" not in text and loads == [1]


def test_replaced_or_removed_trust_key_stops_serving_at_once(small, tmp_path):
    from coldmemory.scope_keys import generate

    key = generate(tmp_path, "private")
    spec.compile_bundle(small.store, "small", [small.source], sign_key=key / "sign.pem")
    server = Server(small.store, trust_keys=[f"private={key / 'trust.pem'}"])
    assert "amber" in _call(server, "memory_ask", query="Which queue do we use?")[0]
    (tmp_path / "other").mkdir()
    shutil.copy(generate(tmp_path / "other", "private") / "trust.pem", key / "trust.pem")
    text, failed = _call(server, "memory_ask", query="Which queue do we use?")
    assert failed and "amber" not in text
    (key / "trust.pem").unlink()
    text, failed = _call(server, "memory_ask", query="Which queue do we use?")
    assert failed and "amber" not in text


def test_key_replaced_while_the_server_starts_is_noticed_before_serving(small, tmp_path, monkeypatch):
    from coldmemory import mcp_server
    from coldmemory.scope_keys import generate

    key = generate(tmp_path, "private")
    (tmp_path / "other").mkdir()
    other = generate(tmp_path / "other", "private")
    spec.compile_bundle(small.store, "small", [small.source], sign_key=key / "sign.pem")
    real = mcp_server.anchors

    def parse_then_rotate(*args):
        trusted = real(*args)
        shutil.copy(other / "trust.pem", key / "trust.pem")
        return trusted

    monkeypatch.setattr(mcp_server, "anchors", parse_then_rotate)
    with pytest.raises(ValueError, match="no memory bundle"):
        Server(small.store, trust_keys=[f"private={key / 'trust.pem'}"])


def test_key_rotated_and_rolled_back_while_it_is_parsed_keeps_the_key_that_was_read(small, tmp_path, monkeypatch):
    from coldmemory import mcp_server
    from coldmemory.scope_keys import generate

    key = generate(tmp_path, "private")
    (tmp_path / "other").mkdir()
    other = generate(tmp_path / "other", "private")
    spec.compile_bundle(small.store, "small", [small.source], sign_key=key / "sign.pem")
    real, kept = mcp_server.anchors, (key / "trust.pem").read_bytes()

    def rotate_parse_and_roll_back(*args):
        shutil.copy(other / "trust.pem", key / "trust.pem")
        try:
            return real(*args)
        finally:
            (key / "trust.pem").write_bytes(kept)

    monkeypatch.setattr(mcp_server, "anchors", rotate_parse_and_roll_back)
    server = Server(small.store, trust_keys=[f"private={key / 'trust.pem'}"])
    assert "amber" in _call(server, "memory_ask", query="Which queue do we use?")[0]


# Recorded notes


def test_recorded_note_waits_for_approval_and_unchanged_sources(small):
    server = Server(small.store, local_unsigned=True)
    text, failed = _call(server, "memory_record_note", title="Queue size", source_paths=[str(small.root / "Queue.md")],
                         decision=f"Cap the indigo queue. password: {CANARIES['WIFI']}")
    queue = small.store / "small/queue.jsonl"
    assert not failed and stat.S_IMODE(queue.stat().st_mode) == 0o600 and leaks(queue.read_text()) == []
    again = _call(server, "memory_record_note", title="Queue size", source_paths=["vault/Queue.md"],
                  decision=f"Cap the indigo queue. password: {CANARIES['WIFI']}")[0]
    assert again == text and len(queue.read_text().splitlines()) == 1

    def rows():
        bundle = spec.compile_bundle(small.store, "small", [small.source])
        return bundle.manifest["counts"], "indigo" in (bundle.path / "train.jsonl").read_text()

    assert rows()[1] is False
    entry = spec.read_queue(small.store, "small")[0]["id"]
    spec.approve(small.store, "small", entry)
    spec.approve(small.store, "small", entry)
    counts, included = rows()
    assert included and counts["approved_notes"] == 1 and len(queue.read_text().splitlines()) == 2
    _tamper(small.root / "Queue.md")
    counts, included = rows()
    assert not included and counts["outdated_approved_notes"] == 1
    with pytest.raises(ValueError, match="no recorded note"):
        spec.approve(small.store, "small", "missing")


@pytest.mark.parametrize("path", ["/etc/passwd", "../Queue.md", "vault/../Queue.md", "vault/Missing.md", "Queue.md"])
def test_recorded_note_needs_indexed_sources(small, path):
    text, failed = _call(Server(small.store, local_unsigned=True), "memory_record_note", title="t", decision="d",
                         source_paths=["vault/Queue.md", path])
    assert failed and "indexed file" in text
    assert not (small.store / "small/queue.jsonl").exists()


# Setup, command line and training plan


@pytest.mark.parametrize("client", hooks_snippet.CLIENTS)
def test_client_config_starts_the_server(small, client):
    text = hooks_snippet.snippet(client, small.store, local_unsigned=True)
    if client == "claude-code":
        import shlex
        words = shlex.split(text)
        assert words[:6] == ["claude", "mcp", "add-json", "--scope", "user", "coldmemory"]
        server = json.loads(words[6])
    elif client in ("codex", "grok"):
        server = tomllib.loads(text)["mcp_servers"]["coldmemory"]
    elif client == "goose":
        import shlex
        body = [line for line in text.splitlines() if line and not line.startswith("#")]
        assert body[0] == "Name: coldmemory" and body[1].startswith("Command: ")
        words = shlex.split(body[1].removeprefix("Command: "))
        assert words[0] == "env" and "=" in words[1]
        k, v = words[1].split("=", 1)
        server = {"command": words[2], "args": words[3:], "env": {k: v}}
    elif client == "openbot":
        fields = [line.split(": ", 1) for line in text.splitlines()]
        assert fields[:2] == [["Name", "coldmemory"], ["Transport", "STDIO"]]
        server = {"command": dict(fields)["Command to launch"],
                  "args": [value for label, value in fields if label.startswith("Argument ")],
                  "env": dict(zip((v for label, v in fields if label.endswith(" key")),
                                  (v for label, v in fields if label.endswith(" value"))))}
    elif client == "opencode":
        entry = json.loads(text)["mcp"]["coldmemory"]
        assert entry["type"] == "local" and entry["enabled"] is True
        server = {"command": entry["command"][0], "args": entry["command"][1:], "env": entry.get("environment", {})}
    else:
        value = json.loads(text)
        server = value["server"] if client == "t3-code" else value["mcpServers"]["coldmemory"]
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
    done = subprocess.run([server["command"], *server["args"]], input=request, capture_output=True, text=True,
                          env=os.environ | server["env"] | {"PYTHONDONTWRITEBYTECODE": "1"}, cwd="/", timeout=30)
    assert json.loads(done.stdout) == {"jsonrpc": "2.0", "id": 1, "result": {}}


@pytest.mark.parametrize("brk", ["\n", "\r"])
def test_openbot_config_refuses_a_line_break(small, brk):
    with pytest.raises(ValueError, match="line break"):
        hooks_snippet.snippet("openbot", small.store / f"two{brk}lines", local_unsigned=True)


def test_command_line(small, capsys):
    common = ["--store", str(small.store), "--id", "small"]
    cli.main(["compile", *common, "--source", f"obsidian:{small.root}"])
    cli.main(["ask", "--local-unsigned", *common, "Which queue do we use?"])
    cli.main(["status", "--local-unsigned", "--store", str(small.store)])
    spec.record_note(small.store, "small", "Title", "Text", [{"key": "vault/Queue.md", "sha256": "0" * 64}])
    cli.main(["queue", *common])
    entry = spec.read_queue(small.store, "small")[0]["id"]
    cli.main(["approve", *common, entry])
    cli.main(["activate", *common, "--revision", spec.load(small.store, "small").revision])
    out = capsys.readouterr().out
    for text in ("3 notes", "amber queue", "small: fresh", f"{entry} waiting", "approved: Title", "live: "):
        assert text in out
    with pytest.raises(SystemExit, match="source must look like"):
        cli.main(["compile", *common, "--source", "other:/tmp"])


@pytest.mark.skipif(train_cartridge is None, reason="open-core build omits train_cartridge.py")
def test_training_dry_runs_start_nothing_remote(small, capsys, monkeypatch):
    real = subprocess.run
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda command, **kw: calls.append(command) or real(command, **kw))
    model = f"C:\\models\\{spec.BASE['revision']}"
    cli.main(["train", "--store", str(small.store), "--id", "small", "--source", f"obsidian:{small.root}",
              "--host", "gpu-host", "--python", "C:\\py\\python.exe", "--model-dir", model,
              "--base-gguf", "C:\\base.gguf", "--llama-source", "C:\\llama", "--llama-server", "C:\\llama-server.exe",
              "--key", "key.pem", "--creator", "owner", "--dry-run"])
    out = capsys.readouterr().out
    assert out.count("would run:") == 3 and "gpu-host" in out and model in out
    assert calls == []

    data = spec.load(small.store, "small").path
    args = ["--data", str(data), "--model-dir", f"/models/{spec.BASE['revision']}", "--base-gguf", "/x",
            "--llama-source", "/x", "--llama-server", "/x", "--out", str(small.store / "out")]
    done = real([sys.executable, "-I", "-B", train_cartridge.__file__, *args, "--dry-run"], capture_output=True,
                text=True)
    assert done.returncode == 0 and "data OK" in done.stdout and not (small.store / "out").exists()
    with pytest.raises(ValueError, match="pinned"):
        train_cartridge.preflight(data, Path("/models/other"))
    _tamper(data / "val.jsonl")
    with pytest.raises(ValueError, match="val.jsonl does not match"):
        train_cartridge.preflight(data, Path(f"/models/{spec.BASE['revision']}"))


@pytest.mark.skipif(train_cartridge is None, reason="open-core build omits train_cartridge.py")
def test_training_command_uploads_only_needed_files_and_attaches(trained, monkeypatch, capsys):
    uploaded, real = [], subprocess.run

    def fake(command, **options):
        if command[0] == "openssl":
            return real(command, **options)
        if command[0] == "scp" and ":" in command[-1]:
            uploaded.extend(sorted(p.name for p in Path(command[-2]).iterdir()))
            assert stat.S_IMODE(Path(command[-2]).stat().st_mode) == 0o700
        elif command[0] == "scp":
            receipt = trained.receipt | {
                "train_sha256": spec.load(trained.store, "small").manifest["files"]["train.jsonl"]}
            shutil.copytree(trained.out, command[-1])
            (Path(command[-1]) / "receipt.json").write_text(json.dumps(receipt))

    monkeypatch.setattr(cli.subprocess, "run", fake)
    cli.main(["train", "--store", str(trained.store), "--id", "small", "--source", f"obsidian:{trained.root}",
              "--host", "h", "--python", "p", "--model-dir", "m", "--base-gguf", "b", "--llama-source", "s",
              "--llama-server", "l", "--key", str(trained.key), "--creator", "owner"])
    assert uploaded == ["memory.json", "train.jsonl", "train_cartridge.py", "val.jsonl"]
    assert "ready but not live" in capsys.readouterr().out
    assert not spec.load(trained.store, "small").trained
    assert not list((trained.store / "small").glob(".train-*"))


# No network


HOOK = """
import sys
def hook(event, args):
    if event.startswith("socket.") and event != "socket.__new__" or event == "subprocess.Popen" and args[0] != "git":
        print("AUDIT", event, args[1:] if event == "socket.connect" else args, file=sys.stderr, flush=True)
sys.addaudithook(hook)
from coldmemory.mcp_server import main
main(sys.argv[1:])
"""


def _audited(store, *options):
    messages = [{"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
                for n, (name, arguments) in enumerate([
                    ("memory_ask", {"query": "Which queue do we use?"}), ("memory_locate", {"topic": "queue"}),
                    ("memory_list_cartridges", {}), ("memory_status", {}),
                    ("memory_record_note", {"title": "t", "decision": "d", "source_paths": ["vault/Queue.md"]})])]
    done = subprocess.run([sys.executable, "-B", "-c", HOOK, "--local-unsigned", "--store", str(store), *options],
                          input="".join(json.dumps(m) + "\n" for m in messages), capture_output=True, text=True,
                          env=os.environ | {"PYTHONPATH": str(PROJECT)}, timeout=60)
    results = [json.loads(line)["result"] for line in done.stdout.splitlines()]
    assert done.returncode == 0 and len(results) == len(TOOLS) and not any(r["isError"] for r in results)
    return [line for line in done.stderr.splitlines() if line.startswith("AUDIT")]


@pytest.mark.parametrize("backend", ["disk", "mock"])
def test_every_tool_runs_without_network_access(small, backend):
    assert _audited(small.store, "--backend", backend) == []


def test_network_check_sees_the_loopback_model_call(trained, llama):
    bundle = _attach(trained)
    spec.activate(trained.store, "small", bundle.revision)
    llama.adapters = [{"id": 0, "path": f"/m/{bundle.revision}/small.cold/adapter.gguf", "scale": 0}]
    events = _audited(trained.store, "--backend", "llama-server", "--url", llama.url)
    connections = [e for e in events if "socket.connect" in e]
    assert connections and all("('127.0.0.1', " in e for e in connections)


def test_package_imports_only_the_standard_library():
    lazy = defaultdict(set)
    for path in (PROJECT / "coldmemory").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and not node.level else []
            for name in names:
                if name.split(".")[0] not in sys.stdlib_module_names:
                    lazy[path.name].add(name.split(".")[0])
    expected = {
        "hybrid.py": {"numpy", "onnxruntime", "tokenizers"},
        "hermes_provider.py": {"agent"},
    }
    if train_cartridge is not None:
        expected["train_cartridge.py"] = {"torch", "peft", "transformers", "gguf"}
    assert lazy == expected


# Benchmark


def test_benchmark_is_reproducible_and_keeps_its_safety_results():
    first, second = run()[0], run()[0]
    assert first == second
    for name, arms in first["sets"].items():
        for label, arm in arms.items():
            if label.startswith("ColdMemory"):
                assert arm["leaked"] == []
                assert arm["warned"] == arm["no-answer total"]
                if name == "cases":
                    assert arm["marked caught"] == arm["marked total"] == 6
                    assert arm["unmarked caught"] == arm["unmarked total"] == 2
        assert arms["Full context"]["leaked"]
    assert first["live_edits"] == {
        "recall shown before edits": 4, "new text returned": 3, "recall shown after edits": 0,
        "deleted file cited": 0, "status reports changes": 1}


def test_r7_stale_date_cannot_displace_current(tmp_path):
    current = CONFLICT.format(date="2024", name="Schedule", value="Friday")
    stale = CONFLICT.format(date="2025", name="Schedule Review", value="Tuesday")
    source = vault(tmp_path, {"Payout Schedule.md": current, "Payout Schedule Review.md":
                    stale.replace("date:", "status: superseded\ndate:")})
    answer = Engine(spec.compile_bundle(tmp_path / "store", "x", [source])).ask("When do we pay couriers?")
    assert "Friday" in answer


def test_r7_netrc_escaped_quote():
    assert scrub(r'machine host login user password "a\"b tail"') == "machine host login user password " + MARK


@pytest.mark.parametrize("claim", ['It says "violet".', "Keep eighteen replicas."])
def test_r7_synthesis_checks_short_quotes_and_numbers(small, claim):
    answer = Engine(small.bundle, CitingBackend(claim, ["vault/Queue.md"])).ask("Which queue do we use?")
    assert "Synthesized Context withheld" in answer


def test_signed_weights_require_the_original_scope_key(trained, tmp_path):
    from coldmemory.scope_keys import generate

    key = generate(tmp_path, "support")
    source = spec.compile_bundle(trained.store, "small", [trained.source], "support",
                                 sign_key=key / "sign.pem", policy={"mosaics": []})
    with pytest.raises(ValueError):
        _attach(trained, revision=source.revision, scope_key=trained.key)
    signed = _attach(trained, revision=source.revision, scope_key=key / "sign.pem")
    spec.activate(trained.store, "small", signed.revision)
    server = Server(trained.store, ["support"], trust_keys=[f"support={key / 'trust.pem'}"])
    assert server.engines["small"].bundle.trained
    assert "amber" in server.memory_ask("Which queue do we use?")
