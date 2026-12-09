"""Self-contained live demo: overrides stale logs with a keyed decision, redacts secrets, and proves instant rm forget."""

import json
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import __version__, ledger
from . import cartridge_spec as spec
from .citations import parse_citations
from .ingest import Source
from .mcp_server import Server
from .verifier import NO_MATCH

_CANARY_MARKER = "demo-canary-99887766"


@contextmanager
def _isolated_demo_env(cache_root):
    """Keep all optional caches and fallback tempfiles inside the demo directory and restore os.environ on exit."""
    cache_root.mkdir(mode=0o700, exist_ok=True)
    tmp_sub = cache_root / "tmp"
    tmp_sub.mkdir(mode=0o700, exist_ok=True)
    overrides = {
        "COLDMEMORY_INDEX_CACHE": str(cache_root / "index"),
        "COLDMEMORY_NOTE_CACHE": str(cache_root / "notes"),
        "COLDMEMORY_VECTOR_CACHE": str(cache_root / "vectors"),
        "COLDMEMORY_HYBRID": "off",
        "COLDMEMORY_NO_USAGE_LOG": "1",
        "TMPDIR": str(tmp_sub),
        "TEMP": str(tmp_sub),
        "TMP": str(tmp_sub),
    }
    saved = {k: os.environ.get(k) for k in overrides}
    os.environ.update(overrides)
    try:
        yield
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _build_demo_vault(vault):
    vault.mkdir(mode=0o700)
    for i in range(1, 11):
        (vault / f"log-{i:02d}.md").write_text(
            f"# Ops Log 2026-10-{i:02d}\n\n"
            f"Deploy window: production deploys run Tuesday at 10:00 UTC.\n",
            encoding="utf-8",
        )
    legacy = vault / "legacy-staging.md"
    legacy.write_text(
        "# Legacy Staging\n\n"
        f"Old staging host is kestrel-old-01. api_token: {_CANARY_MARKER}\n",
        encoding="utf-8",
    )
    return legacy


def run(args, *, out=None):
    out = out or sys.stdout
    t_total = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="coldmemory-demo-") as td:
        root = Path(td).resolve()
        vault = root / "vault"
        store = root / "store"
        cache_root = root / "cache"
        store.mkdir(mode=0o700)
        os.chmod(store, 0o700)

        with _isolated_demo_env(cache_root):
            legacy = _build_demo_vault(vault)

            t0 = time.monotonic()
            spec.compile_bundle(store, "demo", [Source("obsidian", "vault", str(vault))], "private")
            compile_ms = (time.monotonic() - t0) * 1000.0

            server = Server(store, ["private"], local_unsigned=True)
            try:
                # 1. Baseline before decision: stale Tuesday logs dominate as [current]
                t1 = time.monotonic()
                before_decision = server.memory_ask("When is the production deploy window?")
                baseline_ms = (time.monotonic() - t1) * 1000.0

                # 2. One Keyed Decision overrides the stale log excerpts + carries --why-not
                ledger.decide(
                    ledger.book(store, "private"),
                    "deploy-window",
                    "Production deploys moved to Friday at 15:00 UTC.",
                    why_not=("Tuesday deploys disrupted mid-sprint reviews.",),
                )
                t2 = time.monotonic()
                after_decision = server.memory_ask("When is the production deploy window?")
                decision_ms = (time.monotonic() - t2) * 1000.0

                # 3. Live file:line quote + automatic secret redaction, then instant rm forget (zero recompile)
                t3 = time.monotonic()
                before_rm = server.memory_ask("What is the old staging host?")
                before_rm_ms = (time.monotonic() - t3) * 1000.0

                legacy.unlink()

                t4 = time.monotonic()
                after_rm = server.memory_ask("What is the old staging host?")
                after_rm_ms = (time.monotonic() - t4) * 1000.0
            finally:
                for engine in server.engines.values():
                    engine.close()

    total_ms = (time.monotonic() - t_total) * 1000.0

    before_cites = parse_citations(before_decision)
    after_cites = parse_citations(after_decision)
    baseline_shows_stale = any("Tuesday at 10:00 UTC" in c.quote and c.is_current for c in before_cites)
    decision_in_force = any(
        "Friday at 15:00 UTC" in c.quote and c.state.startswith("in force") and c.is_current
        for c in after_cites
    )
    stale_demoted = (
        any("Tuesday at 10:00 UTC" in c.quote and not c.is_current and "archive" in c.state for c in after_cites)
        and not any("Tuesday at 10:00 UTC" in c.quote and c.is_current for c in after_cites)
    )
    stale_logs_overridden = (
        baseline_shows_stale
        and decision_in_force
        and stale_demoted
        and "Tuesday deploys disrupted mid-sprint reviews." in after_decision
    )
    secret_redacted = (
        "kestrel-old-01" in before_rm
        and "[REDACTED]" in before_rm
        and _CANARY_MARKER not in before_rm
        and any("legacy-staging.md:" in c.ref for c in parse_citations(before_rm))
    )
    rm_forgotten = (
        "kestrel-old-01" not in after_rm
        and after_rm.startswith(NO_MATCH)
        and not parse_citations(after_rm)
    )
    all_passed = stale_logs_overridden and secret_redacted and rm_forgotten

    summary = {
        "version": __version__,
        "passed": all_passed,
        "stale_logs_overridden": stale_logs_overridden,
        "secret_redacted": secret_redacted,
        "rm_forgotten": rm_forgotten,
        "timings_ms": {
            "compile": round(compile_ms, 1),
            "baseline_ask": round(baseline_ms, 1),
            "decision_ask": round(decision_ms, 1),
            "before_rm_ask": round(before_rm_ms, 1),
            "after_rm_ask": round(after_rm_ms, 1),
            "total": round(total_ms, 1),
        },
    }

    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2), file=out)
        return 0 if all_passed else 1

    print(f"ColdMemory {__version__} live demo (pure stdlib, 0 LLM calls, temporary store, zero files left behind)", file=out)
    print(f"Compiled 11 Markdown notes (10 stale logs + 1 legacy note) in {compile_ms:.1f} ms\n", file=out)

    print("1) Baseline before decision (10 logs repeat 'Tuesday at 10:00 UTC'):", file=out)
    for line in before_decision.splitlines()[:5]:
        print(f"   {line}", file=out)
    print(f"   ({baseline_ms:.1f} ms)\n", file=out)

    print("2) After 1 Keyed Decision (`coldmemory decide deploy-window ... --why-not ...`):", file=out)
    for line in after_decision.splitlines()[:9]:
        print(f"   {line}", file=out)
    print(f"   ({decision_ms:.1f} ms) -> stale logs overridden: {'PASS' if stale_logs_overridden else 'FAIL'}\n", file=out)

    print("3) Live disk quote + automatic secret redaction (`legacy-staging.md`):", file=out)
    for line in before_rm.splitlines()[:4]:
        print(f"   {line}", file=out)
    print(f"   ({before_rm_ms:.1f} ms) -> secret redacted: {'PASS' if secret_redacted else 'FAIL'}\n", file=out)

    print("4) Instant `rm legacy-staging.md` forget (next query, zero recompile):", file=out)
    print(f"   {after_rm.splitlines()[0]}", file=out)
    print(f"   ({after_rm_ms:.1f} ms) -> 0 ghost quotes: {'PASS' if rm_forgotten else 'FAIL'}\n", file=out)

    print(f"All checks {'PASSED' if all_passed else 'FAILED'} in {total_ms:.0f} ms (in-process). Ready for your own notes:", file=out)
    print("  coldmemory init ~/notes --apply && coldmemory doctor", file=out)
    return 0 if all_passed else 1


def register(commands):
    sub = commands.add_parser(
        "demo",
        help="run a self-contained temporary demo (overrides stale logs, redacts secrets, proves instant rm forget)",
    )
    sub.set_defaults(run=run)
    sub.add_argument("--json", action="store_true", help="emit structured JSON proof and timings")
    return sub
