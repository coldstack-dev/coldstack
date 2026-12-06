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
    heavy = ["http.client", "concurrent.futures", "multiprocessing", "subprocess", "shutil", "tempfile"]
    launcher_skip = [
        "http.client", "concurrent.futures", "multiprocessing", "subprocess", "tempfile",
        "coldmemory.init_cmd", "coldmemory.sessions", "coldmemory.demo_cmd", "coldmemory.watch_cmd",
        "coldmemory.doctor",
    ]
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
