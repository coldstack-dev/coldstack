"""Regression tests for lazy MCP startup imports, single-bundle ask fast path, and check_rel caching."""

import json
import os
import subprocess
import sys

import pytest

import coldmemory
from coldmemory import demo_cmd, ingest, mcp_server, redact
from coldmemory import cartridge_spec as spec


def test_mcp_server_import_skips_heavy_optional_stdlib_modules(tmp_path):
    heavy = [
        "http.client", "concurrent.futures", "multiprocessing", "subprocess", "shutil", "tempfile",
        "dataclasses", "calendar", "argparse", "coldmemory.ledger",
    ]
    launcher_skip = [
        "http.client", "concurrent.futures", "multiprocessing", "subprocess", "tempfile",
        "dataclasses", "calendar", "argparse", "coldmemory.ledger",
        "coldmemory.init_cmd", "coldmemory.sessions", "coldmemory.demo_cmd", "coldmemory.watch_cmd",
        "coldmemory.doctor",
    ]
    if sys.version_info >= (3, 13):
        heavy.extend(("urllib.parse", "ipaddress"))
        launcher_skip.extend(("urllib.parse", "ipaddress"))
    if sys.version_info >= (3, 14):
        heavy.append("typing")
        launcher_skip.append("typing")
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# Note\n\nQueue uses NATS.\n", encoding="utf-8")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")
    for snippet in (
        "import json, sys, coldmemory.mcp_server; "
        f"print(json.dumps([m for m in {heavy!r} if m in sys.modules]))",
        "import json, sys, coldmemory.__main__; "
        f"print(json.dumps([m for m in {heavy!r} if m in sys.modules]))",
        "import json, sys\n"
        "import coldmemory.__main__ as m\n"
        f"m.main(['mcp', '--store', {str(store)!r}, '--scope', 'private', '--local-unsigned', '--tools', 'memory_ask'])\n"
        f"print(json.dumps([mod for mod in {launcher_skip!r} if mod in sys.modules]))",
    ):
        res = subprocess.run(
            [sys.executable, "-c", snippet],
            input="",
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=True,
        )
        assert json.loads(res.stdout) == []


def test_lazy_exports_and_check_rel_cache_immutability():
    # Public package exports stay discoverable via dir() without pulling in typing,
    # and PEP 562 lazy attributes on coldmemory.redact preserve full API compatibility.
    assert "Citation" in dir(coldmemory) and "parse_citations" in dir(coldmemory)
    assert callable(coldmemory.parse_citations)
    cit = coldmemory.Citation("a.md:1", "current", "ok", True)
    assert isinstance(cit, tuple)
    assert cit.ref == "a.md:1" and cit.is_current is True
    assert coldmemory.Citation.__annotations__ == {
        "ref": str,
        "state": str,
        "quote": str,
        "is_current": bool,
    }
    assert redact._PEM.pattern and redact._TOKENS.pattern and redact._RANDOM.pattern
    assert len(redact._AFTER_PREFIX) >= 1
    assert set(redact._compile_patterns().keys()) == {"_PEM", "_TOKENS", "_AFTER_PREFIX", "_RANDOM"}
    with pytest.raises(AttributeError):
        getattr(redact, "_nonexistent_pattern_xyz")

    # Mutating a list returned by check_rel must not corrupt cached results.
    parts1 = ingest.check_rel("docs/guide.md")
    parts1.append("mutated")
    assert ingest.check_rel("docs/guide.md") == ["docs", "guide.md"]

    # Demo canary uses a non-secret identifier name.
    assert hasattr(demo_cmd, "_CANARY_MARKER")
    assert not hasattr(demo_cmd, "_CANARY_SECRET")


def test_synthesis_catches_first_call_http_exception_after_lazy_import(tmp_path):
    """First-call http.client.HTTPException must be caught even if http.client was not loaded before recall()."""
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# Note\n\n## Decision\n\nPrimary queue uses postgres.\n", encoding="utf-8")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")

    code = f"""
import sys
assert "http.client" not in sys.modules
from coldmemory import mcp_server

srv = mcp_server.Server({str(store)!r}, ["private"], local_unsigned=True, tools=["memory_ask"])
engine = srv.engines["notes"]

class LazyHttpFailBackend:
    label = "lazy-http"
    def recall(self, _query):
        import http.client
        raise http.client.BadStatusLine("broken first call")

engine.backend = LazyHttpFailBackend()
text, reason, cited = engine._synthesis("Primary queue postgres")
assert text == "" and "BadStatusLine" in reason and cited == []
ans = srv.memory_ask("Primary queue postgres")
assert "Primary queue uses postgres" in ans
print("OK")
"""
    res = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert res.stdout.strip() == "OK"


def test_single_bundle_archive_skips_redundant_rank(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# Note\n\n## Decision\n\nPrimary queue uses postgres.\n", encoding="utf-8")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")

    srv = mcp_server.Server(store, ["private"], local_unsigned=True, tools=["memory_ask"])
    engine = srv.engines["notes"]

    def fail_if_ranked(*_a, **_kw):
        raise AssertionError("single-bundle _archive should not invoke redundant rank()")

    engine.rank = fail_if_ranked
    ans = srv.memory_ask("Primary queue postgres")
    assert "Primary queue uses postgres" in ans


def test_ranked_ta_exact_parity_with_full_scan_on_plateaus_and_steps(tmp_path):
    """Exact TA with mandatory-term plateau pruning, dense posting lookup, and galloping must match full scan."""
    from coldmemory import multihop_retriever, verifier

    vault = tmp_path / "vault"
    vault.mkdir()
    domains = ("billing", "search", "auth")
    # Build 210 notes mixing 1-section, 2-section, and 4-section layouts, flat plateaus,
    # stepped share tiers, dense terms (present in every note), and rare IDs.
    for i in range(210):
        dom = domains[i % 3]
        year = 2024 + (i % 3)
        month = (i % 12) + 1
        tier = "retry retry retry" if i % 7 == 0 else ("retry retry" if i % 3 == 0 else "retry")
        if i % 3 == 0:
            body = f"---\ndate: {year}-{month:02d}-15\n---\n# {dom}_{i:04d} port budget {tier}\n"
        elif i % 3 == 1:
            body = (
                f"---\ndate: {year}-{month:02d}-15\n---\n# {dom}_{i:04d}\n\n"
                f"## Decision\n\nService uses port budget {tier} with timeout.\n"
            )
        else:
            body = (
                f"---\ndate: {year}-{month:02d}-15\n---\n# {dom}_{i:04d}\n\n"
                f"## Overview\n\nport budget\n\n## Decision\n\n{tier} escalation\n\n"
                f"## Notes\n\nsecondary port note {i:04d}\n"
            )
        (vault / f"note_{i:04d}.md").write_text(body, encoding="utf-8")

    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "ta-parity", [ingest.Source("obsidian", "vault", str(vault))], "private")
    engine = multihop_retriever.DiskEngine(bundle, verifier.make_backend("disk", bundle))
    engine.refresh()

    queries = [
        "billing_0000 port retry budget",
        "search_0001 port retry budget",
        "auth_0002 port retry budget",
        "billing port budget",
        "retry escalation port",
        "0042 port retry budget",
        "port budget timeout",
        "billing search retry",
        "port retry budget in 2026",
        "billing decision 2025",
    ]
    for q in queries:
        q_terms = list(dict.fromkeys(verifier.terms(q)))
        present = [t for t in q_terms if t in engine._disk_index.postings]
        weights = [engine._idf(t) for t in present]
        t_hint = verifier.parse_temporal_hint(q)
        full = list(engine._ranked_full(present, weights, t_hint))
        for k in (1, 3, 5, 12):
            ta = list(engine._ranked(present, weights, t_hint, top_hint=k))[:k]
            expected = full[:k]
            assert ta == expected, f"mismatch for {q!r} k={k}"

    # Delete-only refresh exercises all_live=False (corpus._removed non-empty, no index rebuild).
    (vault / "note_0000.md").unlink()
    engine.refresh()
    assert engine.corpus._removed == {"vault/note_0000.md"}
    for q in ("billing_0000 port retry budget", "billing port retry budget"):
        q_terms = list(dict.fromkeys(verifier.terms(q)))
        present = [t for t in q_terms if t in engine._disk_index.postings]
        weights = [engine._idf(t) for t in present]
        full = list(engine._ranked_full(present, weights))
        ta = list(engine._ranked(present, weights, top_hint=5))[:5]
        assert ta == full[:5]
    engine.close()

    # Exact floating-point tie-break parity on 132 equal-length 1-section notes with 3 equal-weight terms.
    tie_vault = tmp_path / "tie_vault"
    tie_vault.mkdir()
    for i in range(132):
        (tie_vault / f"n_{i:03d}.md").write_text("# alpha beta gamma\n\nalpha beta gamma\n", encoding="utf-8")
    tie_store = tmp_path / "tie_store"
    tie_bundle = spec.compile_bundle(tie_store, "ta-tie", [ingest.Source("obsidian", "tie", str(tie_vault))], "private")
    tie_eng = multihop_retriever.DiskEngine(tie_bundle, verifier.make_backend("disk", tie_bundle))
    tie_eng.refresh()
    present = list(dict.fromkeys(verifier.terms("alpha beta gamma")))
    weights = [tie_eng._idf(t) for t in present]
    full_tie = list(tie_eng._ranked_full(present, weights))[:5]
    ta_tie = list(tie_eng._ranked(present, weights, top_hint=5))[:5]
    assert ta_tie == full_tie
    assert [k for _, _, k in ta_tie[:2]] == ["tie/n_000.md", "tie/n_001.md"]
    tie_eng.close()


def test_refresh_disk_scandir_and_sig_cache_parity(tmp_path, monkeypatch):
    """os.scandir single-pass walk + DiskIndex note cache must match full scan on edits, deletes, hidden files, and fallback."""
    from coldmemory import disk_index, multihop_retriever, verifier

    vault = tmp_path / "vault"
    (vault / "sub").mkdir(parents=True)
    (vault / "node_modules").mkdir()
    (vault / ".git").mkdir()
    (vault / "a.md").write_text("# Alpha\n\nQueue uses NATS.\n", encoding="utf-8")
    (vault / "sub" / "b.md").write_text("# Beta\n\nCache uses Redis.\n", encoding="utf-8")
    (vault / ".secret.md").write_text("# Hidden\n\nShould be refused.\n", encoding="utf-8")
    (vault / "node_modules" / "skip.md").write_text("# Skip\n\nIgnored.\n", encoding="utf-8")
    (vault / ".git" / "skip.md").write_text("# Skip\n\nIgnored.\n", encoding="utf-8")
    (vault / "link.md").symlink_to(vault / "a.md")

    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "scan-parity", [ingest.Source("obsidian", "vault", str(vault))], "private")
    engine = multihop_retriever.DiskEngine(bundle, verifier.make_backend("disk", bundle))
    engine.refresh()

    assert set(engine.corpus.notes.keys()) == {"vault/a.md", "vault/sub/b.md"}
    assert engine.corpus.skipped["hidden, absolute or parent paths are not allowed"] == 1
    assert engine.corpus.skipped["symlinks are not followed"] == 1
    assert "link.md" not in engine.corpus.allowed
    sigs = engine._disk_index.cached_signatures()
    assert sigs is not None
    with pytest.raises(TypeError):
        sigs["vault/a.md"] = ((0, 0, 0, 0), "tampered")

    # Replacing a note with a symlink to a directory matches os.walk: not seen, recorded in gone.
    target_dir = tmp_path / "external_dir"
    target_dir.mkdir()
    (vault / "sub" / "b.md").unlink()
    (vault / "sub" / "b.md").symlink_to(target_dir)
    (vault / "c.md").write_text("# Gamma\n\nBroker uses Kafka.\n", encoding="utf-8")
    engine.refresh()
    assert set(engine.corpus.notes.keys()) == {"vault/a.md", "vault/c.md"}
    assert "vault/sub/b.md" in engine.corpus.gone

    # Fallback path when vault exceeds _CACHE_NOTE_LIMIT must behave identically.
    monkeypatch.setattr(disk_index.DiskIndex, "_CACHE_NOTE_LIMIT", 1)
    engine._disk_index._sig_cache = None
    engine._disk_index._key_paths_cache = None
    assert engine._disk_index.cached_signatures() is None
    (vault / "a.md").write_text("# Alpha\n\nQueue uses Postgres.\n", encoding="utf-8")
    engine.refresh()
    assert "Postgres" in engine.ask("Queue uses")
    engine.close()


def test_disk_index_uri_quote_matches_urllib():
    from urllib.parse import quote
    from coldmemory import disk_index

    samples = [
        "/tmp/simple/index.sqlite",
        "/tmp/my notes/v1?a=1#frag%20/index.sqlite",
        "/tmp/café/日本語/notes [1].sqlite",
        "/tmp/a_b-c.d~e/file.sqlite",
    ]
    for s in samples:
        assert disk_index._uri_quote(s, safe="/") == quote(s, safe="/")
        assert disk_index._uri_quote(s, safe="") == quote(s, safe="")


def test_fast_parse_args_matches_argparse():
    import argparse

    parser = argparse.ArgumentParser(prog="coldmemory.mcp_server", exit_on_error=False)
    parser.add_argument("--store", required=True)
    parser.add_argument("--scope", action="append")
    parser.add_argument("--backend", choices=("disk", "mock", "llama-server"), default="disk")
    parser.add_argument("--url")
    parser.add_argument("--trust-key", action="append", default=[])
    parser.add_argument("--local-unsigned", action="store_true")
    parser.add_argument("--tools", type=lambda text: text.split(","))

    valid_cases = [
        [
            "--store", "/tmp/s", "--scope", "private", "--scope=orch:ro,auto",
            "--backend", "disk", "--local-unsigned", "--tools", "memory_ask,memory_status",
            "--trust-key", "orch=/tmp/k.pub",
        ],
        ["--store=/tmp/s"],
        ["--store", "/tmp/s", "--backend=mock", "--url", "http://127.0.0.1:8080"],
    ]
    for argv in valid_cases:
        ns = parser.parse_args(argv)
        expected = (
            ns.store, ns.scope or ["private"], ns.backend, ns.url,
            ns.trust_key, ns.local_unsigned, ns.tools,
        )
        assert mcp_server._fast_parse_args(argv) == expected

    for fallback_argv in (
        [],
        ["--help"],
        ["-h"],
        ["--store", "--local-unsigned", "--store", "/tmp/s"],
        ["--store", "/tmp/s", "--backend", "invalid"],
        ["--store", "/tmp/s", "--unknown"],
        ["--store"],
    ):
        assert mcp_server._fast_parse_args(fallback_argv) is None


def test_lightweight_model_classes_parity(tmp_path):
    import copy
    import pickle
    from coldmemory import verifier

    src = ingest.Source("obsidian", "vault", "/tmp/v")
    assert src == ingest.Source("obsidian", "vault", "/tmp/v")
    assert hash(src) == hash(ingest.Source("obsidian", "vault", "/tmp/v"))
    assert copy.copy(src) == src
    assert pickle.loads(pickle.dumps(src)) == src
    with pytest.raises(AttributeError):
        src.label = "other"

    bundle = spec.Bundle(
        "notes",
        "rev1",
        tmp_path / "notes",
        {"sources": [{"kind": "obsidian", "label": "vault", "root": "/tmp/v"}], "cartridge": None},
        {"vault/a.md": {"sha256": "deadbeef"}},
    )
    assert copy.copy(bundle) == bundle
    assert pickle.loads(pickle.dumps(bundle)) == bundle
    assert bundle.sources == [src]
    assert bundle.trained is False
    with pytest.raises(AttributeError):
        bundle.id = "other"

    n1 = ingest.Note("k", src, "a.md", "deadbeef", (1, 2, 3, 4), ["# T"], "T", 1, [], [], [], "active", [], [], [])
    n2 = ingest.Note("k", src, "a.md", "deadbeef", (1, 2, 3, 4), ["# T"], "T", 1, [], [], [], "active", [], [], [])
    n1.links.append("x")
    assert n2.links == []
    assert copy.copy(n1) == n1
    assert pickle.loads(pickle.dumps(n1)) == n1

    hit = verifier.Hit("vault/a.md", (0, "T", 1), 1.5, 1.0)
    assert hit.replaces == ""
    assert hit == verifier.Hit("vault/a.md", (0, "T", 1), 1.5, 1.0, "")
    assert copy.copy(hit) == hit
    assert pickle.loads(pickle.dumps(hit)) == hit
