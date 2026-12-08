"""Zero-dependency health check for a local ColdMemory installation and store."""

import json
import shlex
import shutil
import sys
import time
from pathlib import Path

from . import __version__, wiki_preset
from . import cartridge_spec as spec
from .citations import parse_citations
from .init_cmd import _candidate_queries, antigravity_t3_hook_checks, default_store
from .mcp_server import Server
from .verifier import NO_MATCH


def _check_store_dir(store_path):
    if not store_path.exists() and not store_path.is_symlink():
        return False, f"{store_path} does not exist (run: coldmemory init /path/to/notes)"
    try:
        spec._check_private(store_path, directory=True)
    except ValueError as exc:
        return False, f"{store_path}: {exc} (run: chmod 700 {shlex.quote(str(store_path))})"
    return True, f"{store_path} (mode 0700)"


def _failed_bundles_in_scope(store_path, scope, trusted):
    """Return (ident, error) pairs only for bundle dirs targeting `scope` that fail to load."""
    failed = []
    for entry in sorted(store_path.iterdir()):
        if not entry.is_dir() or entry.name.startswith(("_", ".")):
            continue
        cur = entry / "current.json"
        if not cur.is_file():
            continue
        try:
            rev = json.loads(cur.read_text(encoding="utf-8")).get("active") or ""
            manifest_path = entry / rev / "memory.json" if rev else None
            b_scope = json.loads(manifest_path.read_text(encoding="utf-8")).get("scope") if manifest_path and manifest_path.is_file() else None
        except (OSError, ValueError, TypeError):
            b_scope = scope
        if b_scope is not None and b_scope != scope:
            continue
        try:
            spec.load(store_path, entry.name, trusted=trusted)
        except (OSError, ValueError) as exc:
            failed.append((entry.name, str(exc)))
    return failed


def _pick_queries(engines, custom_query):
    if custom_query:
        return [custom_query]
    queries = []
    seen = set()
    for engine in engines.values():
        engine.refresh()
        for q in _candidate_queries(engine.corpus):
            if q and q not in seen:
                seen.add(q)
                queries.append(q)
            if len(queries) >= 5:
                return queries
    return queries


def run(args, *, out=None):
    out = out or sys.stdout
    ok = True

    def report(passed, name, detail):
        nonlocal ok
        if not passed:
            ok = False
        tag = "OK" if passed else "FAIL"
        print(f"[{tag}] {name}: {detail}", file=out)

    py_ok = sys.version_info >= (3, 11)
    report(py_ok, "python", f"{sys.version.split()[0]} (coldmemory {__version__})")

    git_bin = shutil.which("git")
    report(bool(git_bin), "git", git_bin or "not found on PATH (needed for repo: sources)")
    for line in antigravity_t3_hook_checks():
        print(line, file=out)

    store_path = Path(args.store).expanduser() if args.store else default_store()
    store_ok, store_detail = _check_store_dir(store_path)
    report(store_ok, "store", store_detail)
    if not store_ok:
        return 1

    scope = args.scope or "private"
    trust_keys = list(args.trust_key or [])
    local_unsigned = bool(args.local_unsigned) or (scope == "private" and not trust_keys)

    try:
        server = Server(store_path, [scope], trust_keys=trust_keys, local_unsigned=local_unsigned)
        engines = server._engines()
        failed_in_scope = _failed_bundles_in_scope(store_path, scope, server.trusted)
        if failed_in_scope:
            ident, err = failed_in_scope[0]
            report(False, "bundles", f"{ident}: {err}")
            return 1
        if not engines:
            report(False, "bundles", f"no live bundles in {store_path} for scope {scope!r}")
            return 1
        status_text = server.memory_status().strip()
        report(True, "bundles", status_text.splitlines()[0] if status_text else f"{len(engines)} bundle(s) loaded")
    except (OSError, ValueError) as exc:
        report(False, "bundles", str(exc))
        return 1

    # Audit any LLM Wiki (raw/ + wiki/) sources independently of live_query outcome.
    seen_wikis = set()
    for eng in engines.values():
        for src in eng.bundle.sources:
            if src.root not in seen_wikis and wiki_preset.is_llm_wiki_layout(src.root):
                seen_wikis.add(src.root)
                wa = wiki_preset.audit_llm_wiki(src.root)
                stale_n = len(wa["stale_pages"])
                miss_n = len(wa["missing_refs"])
                if stale_n or miss_n:
                    print(
                        f"[WARN] llm_wiki: {wa['root']} has {stale_n} stale wiki page(s) and "
                        f"{miss_n} missing raw/ ref(s) ({wa['verified_refs']} fresh)",
                        file=out,
                    )
                else:
                    report(
                        True,
                        "llm_wiki",
                        f"{wa['raw_files']} raw/, {wa['wiki_pages']} wiki/, "
                        f"{wa['verified_refs']} fresh wiki->raw link(s)",
                    )

    queries = _pick_queries(engines, args.query)
    if not queries:
        report(False, "live_query", "no live source notes available to verify recall")
        return 1

    t0 = time.monotonic()
    last_answer = ""
    try:
        for query in queries:
            for engine in engines.values():
                last_answer = engine.ask(query, 180)
                cites = parse_citations(last_answer) if last_answer and not last_answer.startswith(NO_MATCH) else []
                if cites:
                    elapsed_ms = (time.monotonic() - t0) * 1000.0
                    report(True, "live_query", f"{elapsed_ms:.1f} ms (verified {cites[0].ref})")
                    return 0 if ok else 1
    except (OSError, ValueError) as exc:
        report(False, "live_query", str(exc))
        return 1

    reason = last_answer.splitlines()[0][:90] if last_answer else "empty response"
    report(False, "live_query", f"no verified archive citation returned ({reason})")
    return 1


def register(commands):
    sub = commands.add_parser(
        "doctor",
        help="verify Python, git, 0700 store permissions, bundle health, and one live memory_ask query",
    )
    sub.set_defaults(run=run)
    sub.add_argument("--store", help="store folder (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    sub.add_argument("--scope", default="private", help="scope to check (default: private)")
    sub.add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY")
    sub.add_argument("--local-unsigned", action="store_true",
                     help="check a local private unsigned store (default for private scope without --trust-key)")
    sub.add_argument("--query", help="custom smoke query for live_query check")
    return sub
