"""Incremental one-command refresh for local ColdMemory sessions and unsigned note bundles."""

import json
import os
import sys
import time
from pathlib import Path

from . import __version__, ingest, init_cmd, ledger, wiki_preset
from . import cartridge_spec as spec
from . import sessions as sessions_mod


def _resolved_str(path):
    p = Path(path).expanduser()
    try:
        return str(p.resolve())
    except OSError:
        return str(p.absolute())


def _bundle_sessions_outputs(sources, default_out):
    """Return every session output folder tracked by a bundle's sources."""
    default_resolved = _resolved_str(default_out)
    found = []
    for src in sources:
        if src.kind != "obsidian":
            continue
        root_path = Path(src.root)
        is_session_label = src.label == "sessions" or src.label == "coldmemory-sessions" or src.label.startswith("coldmemory-sessions-")
        if _resolved_str(root_path) == default_resolved or (root_path / ".sessions.sqlite3").is_file() or is_session_label:
            found.append(root_path)
    return found


def _has_retained_signed_or_trained(store_path, bid):
    """True when any retained revision in bundle `bid` is signed (v2+) or carries trained weights."""
    home = store_path / bid
    if not home.is_dir():
        return False
    for entry in home.iterdir():
        if not spec.HEX.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        try:
            rev = spec.load(store_path, bid, entry.name)
        except (OSError, ValueError, KeyError, TypeError):
            return True
        if rev.manifest.get("scope") != "private" or rev.manifest.get("version") != 1 or rev.trained:
            return True
    return False


def _discover_bundle_ids(store_path, requested_id=None):
    if requested_id:
        ident = spec.slug(requested_id)
        if not (store_path / ident).is_dir():
            raise ValueError(f"bundle '{ident}' not found in {store_path}")
        return [ident]
    ids = []
    for entry in sorted(store_path.iterdir()):
        if not spec.SLUG.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        if (entry / "current.json").is_file():
            ids.append(entry.name)
    return ids


def _count_decisions(store_path):
    ledger_dir = store_path / "_ledger" / "private"
    if not ledger_dir.is_dir():
        return 0
    return len(ledger.load(ledger.book(store_path, "private")))


def sync_store(args, *, home=None, env=None):
    """Run one incremental sync pass and return (payload, exit_code) without writing output."""
    started = time.perf_counter()
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)

    store_path = (
        Path(args.store).expanduser().absolute()
        if getattr(args, "store", None)
        else init_cmd.default_store(home=home_dir, env=env)
    )
    if not store_path.exists():
        raise ValueError(
            f"{store_path} does not exist; run 'coldmemory init <vault>' or 'coldmemory init --sessions' first"
        )
    spec._check_private(store_path, directory=True)

    sessions_out_arg = getattr(args, "sessions_out", None)
    explicit_sessions = bool(getattr(args, "sessions", False))
    if sessions_out_arg and not explicit_sessions:
        raise ValueError("--sessions-out requires --sessions")
    default_sessions = init_cmd.default_sessions_out(home=home_dir, env=env)
    explicit_out = (
        Path(sessions_out_arg).expanduser().absolute()
        if sessions_out_arg
        else default_sessions
    )

    requested_id = getattr(args, "id", None)
    bundle_ids = _discover_bundle_ids(store_path, requested_id=requested_id)

    # Discover all tracked sessions output folders, while protecting sources used by signed bundles.
    inspected = []
    session_targets = {}
    signed_roots = set()
    eligible_wiki_roots = {}
    for bid in bundle_ids:
        try:
            bundle = spec.load(store_path, bid)
        except (OSError, ValueError, KeyError, TypeError) as error:
            inspected.append((bid, f"unreadable: {error}"))
            continue
        if bundle.manifest.get("scope") != "private" or bundle.manifest.get("version") != 1:
            for src in bundle.sources:
                signed_roots.add(_resolved_str(src.root))
            inspected.append((bid, "skipped_signed"))
            continue
        for s_out in _bundle_sessions_outputs(bundle.sources, default_sessions):
            session_targets.setdefault(_resolved_str(s_out), s_out)
        if bundle.trained:
            inspected.append((bid, "skipped_trained"))
            continue
        if _has_retained_signed_or_trained(store_path, bid):
            inspected.append((bid, "skipped_retained_signed_or_trained"))
            continue
        for src in bundle.sources:
            rkey = _resolved_str(src.root)
            if rkey not in eligible_wiki_roots and wiki_preset.is_llm_wiki_layout(src.root):
                eligible_wiki_roots[rkey] = src.root
        inspected.append((bid, "ready"))

    if explicit_sessions:
        session_targets.setdefault(_resolved_str(explicit_out), explicit_out)

    # Never mutate any folder that backs a signed bundle.
    for key in list(session_targets):
        if key in signed_roots:
            session_targets.pop(key)

    session_results = []
    if session_targets:
        session_roots = init_cmd.default_session_roots(home=home_dir, env=env)
        for s_out in session_targets.values():
            init_cmd._check_sessions_out(store_path, s_out)
            init_cmd._check_store_outside_sources(
                store_path,
                [ingest.Source("obsidian", "sessions", str(s_out))],
            )
            counts = sessions_mod.ingest(roots=session_roots, out=s_out)
            session_results.append({"out": str(s_out), **counts})

    results = []
    with init_cmd._store_init_lock(store_path):
        for bid, state in inspected:
            if state != "ready":
                results.append({"id": bid, "status": state})
                continue
            home_dir_bundle = spec._home(store_path, bid, create=False)
            with spec._locked(home_dir_bundle):
                live = spec.load(store_path, bid)
                if live.manifest.get("scope") != "private" or live.manifest.get("version") != 1:
                    results.append({"id": bid, "status": "skipped_signed"})
                    continue
                if live.trained:
                    results.append({"id": bid, "status": "skipped_trained"})
                    continue
                if _has_retained_signed_or_trained(store_path, bid):
                    results.append({"id": bid, "status": "skipped_retained_signed_or_trained"})
                    continue
                corpus = ingest.Corpus(live.sources)
                corpus.refresh()
                if not corpus.notes:
                    results.append({
                        "id": bid,
                        "status": "skipped_empty",
                        "revision": live.revision,
                        "notes": 0,
                    })
                    continue
                if init_cmd._bundle_unchanged(store_path, live, corpus):
                    spec.warm_index(live)
                    results.append({
                        "id": bid,
                        "status": "unchanged",
                        "revision": live.revision,
                        "notes": len(corpus.notes),
                    })
                    continue
                updated = spec._compile_bundle_locked(store_path, bid, live.sources, "private", corpus=corpus)
                spec.warm_index(updated)
                results.append({
                    "id": bid,
                    "status": "updated",
                    "previous_revision": live.revision,
                    "revision": updated.revision,
                    "notes": len(corpus.notes),
                })

    wiki_audits = [wiki_preset.audit_llm_wiki(root) for root in eligible_wiki_roots.values()]

    decisions = _count_decisions(store_path)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    primary_sessions = session_results[0] if len(session_results) == 1 else None
    payload = {
        "version": __version__,
        "store": str(store_path),
        "sessions": primary_sessions,
        "session_runs": session_results,
        "bundles": results,
        "wiki_audits": wiki_audits,
        "decisions_in_force": decisions,
        "elapsed_ms": elapsed_ms,
    }
    exit_code = 1 if any(item["status"].startswith("unreadable") for item in results) else 0
    return payload, exit_code


def run(args, *, home=None, env=None, stdout=None):
    watch_mode = bool(getattr(args, "watch", False))
    watch_only_used = any([
        getattr(args, "interval", None) is not None,
        bool(getattr(args, "once", False)),
        getattr(args, "max_cycles", None) is not None,
        bool(getattr(args, "quiet", False)),
    ])
    if watch_only_used and not watch_mode:
        raise ValueError("--interval, --once, --max-cycles, and --quiet require --watch (or use 'coldmemory watch')")
    if watch_mode:
        from . import watch_cmd
        return watch_cmd.run(args, home=home, env=env, stdout=stdout)

    out = sys.stdout if stdout is None else stdout
    payload, exit_code = sync_store(args, home=home, env=env)
    store_path = payload["store"]
    elapsed_ms = payload["elapsed_ms"]
    session_results = payload["session_runs"]
    results = payload["bundles"]
    wiki_audits = payload["wiki_audits"]
    decisions = payload["decisions_in_force"]

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2), file=out)
        return exit_code

    print(f"ColdMemory sync complete ({elapsed_ms:.1f} ms) - store {store_path}", file=out)
    for run_info in session_results:
        print(
            f"  Sessions ({run_info['out']}): {run_info['files']} transcript files scanned "
            f"({run_info['changed']} updated, {run_info['messages']} new messages)",
            file=out,
        )
    if not results:
        print("  Bundles:  none found (run 'coldmemory init <vault>' or 'coldmemory init --sessions')", file=out)
    for item in results:
        bid = item["id"]
        st = item["status"]
        if st == "updated":
            prev = item.get("previous_revision")
            rev_info = f"{prev[:12]} -> {item['revision'][:12]}" if prev else item["revision"][:12]
            print(f"  Bundle {bid}: updated ({item['notes']} notes, rev {rev_info})", file=out)
        elif st == "unchanged":
            print(f"  Bundle {bid}: unchanged ({item['notes']} notes, rev {item['revision'][:12]})", file=out)
        else:
            print(f"  Bundle {bid}: {st}", file=out)
    for wa in wiki_audits:
        for line in wiki_preset.format_wiki_audit_lines(wa):
            print(f"  {line}", file=out)
    print(f"  Ledger:   {decisions} decision(s) in force", file=out)
    return exit_code


def register(commands):
    sub = commands.add_parser(
        "sync",
        help="incrementally refresh Claude Code/Codex sessions and local unsigned bundles in your store",
    )
    sub.set_defaults(run=run)
    sub.add_argument("--store", help="store folder (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    sub.add_argument("--id", help="sync only one bundle ID (default: all local unsigned private bundles)")
    sub.add_argument("--sessions", action="store_true",
                     help="also ingest Claude Code and Codex session transcripts into the sessions folder")
    sub.add_argument("--sessions-out", help="custom folder for redacted session Markdown (requires --sessions)")
    sub.add_argument("--watch", action="store_true",
                     help="keep watching tracked notes and sessions and re-sync automatically on changes")
    sub.add_argument("--interval", type=float, default=None,
                     help="poll interval in seconds when --watch is set (default: 5.0)")
    sub.add_argument("--once", action="store_true",
                     help="with --watch, run one initial watch sync pass and exit")
    sub.add_argument("--max-cycles", type=int, default=None,
                     help="with --watch, stop cleanly after N poll cycles")
    sub.add_argument("--quiet", action="store_true",
                     help="with --watch, suppress startup and up-to-date status lines")
    sub.add_argument("--json", action="store_true", help="emit structured JSON sync summary (NDJSON with --watch)")
    return sub
