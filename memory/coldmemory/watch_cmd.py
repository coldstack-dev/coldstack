"""Lightweight pure-stdlib watcher that re-syncs local ColdMemory notes and sessions on changes."""

from datetime import datetime, timezone
import json
import math
import os
import shutil
import stat
import sys
import time
from pathlib import Path

from . import ingest, init_cmd, redact, sync_cmd, watch_service, wiki_preset
from . import cartridge_spec as spec

DEFAULT_INTERVAL = 5.0
MIN_INTERVAL = 0.1
MAX_REPORTED_CHANGES = 20


def _validate_watch_args(args):
    interval = getattr(args, "interval", None)
    if interval is None:
        interval = DEFAULT_INTERVAL
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not math.isfinite(interval):
        raise ValueError(f"--interval must be a finite number >= {MIN_INTERVAL}")
    if interval < MIN_INTERVAL:
        raise ValueError(f"--interval must be >= {MIN_INTERVAL} seconds")

    once = bool(getattr(args, "once", False))
    max_cycles = getattr(args, "max_cycles", None)
    if max_cycles is not None:
        if isinstance(max_cycles, bool) or not isinstance(max_cycles, int) or max_cycles < 1:
            raise ValueError("--max-cycles must be a positive integer")
        if once and max_cycles > 1:
            raise ValueError("--once cannot be combined with --max-cycles > 1")
    if once:
        max_cycles = 1

    sessions_out_arg = getattr(args, "sessions_out", None)
    explicit_sessions = bool(getattr(args, "sessions", False))
    if sessions_out_arg and not explicit_sessions:
        raise ValueError("--sessions-out requires --sessions")

    return float(interval), max_cycles


def _store_topology_signature(store_path, requested_id):
    """Cheap stat-only signature of store bundle heads and revision folders to avoid reloading unchanged bundles."""
    bundle_ids = sync_cmd._discover_bundle_ids(store_path, requested_id=requested_id)
    sig = []
    for bid in bundle_ids:
        bdir = store_path / bid
        rev_entries = []
        try:
            with os.scandir(bdir) as it:
                for entry in it:
                    if spec.HEX.fullmatch(entry.name) and not entry.is_symlink():
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            rev_entries.append((entry.name, ingest._signature(info)))
        except OSError:
            pass
        rev_entries.sort()
        sig.append((bid, ingest._state(bdir / "current.json"), tuple(rev_entries)))
    return tuple(sig)


def _discover_watch_targets(store_path, *, requested_id, explicit_sessions, explicit_out, home_dir, env):
    """Discover eligible local note sources and session transcript roots without mutating signed roots."""
    bundle_ids = sync_cmd._discover_bundle_ids(store_path, requested_id=requested_id)
    default_sessions = init_cmd.default_sessions_out(home=home_dir, env=env)

    signed_roots = set()
    candidate_note_sources = []
    session_outs = {}

    for bid in bundle_ids:
        try:
            bundle = spec.load(store_path, bid)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if bundle.manifest.get("scope") != "private" or bundle.manifest.get("version") != 1:
            for src in bundle.sources:
                signed_roots.add(sync_cmd._resolved_str(src.root))
            continue
        for s_out in sync_cmd._bundle_sessions_outputs(bundle.sources, default_sessions):
            session_outs.setdefault(sync_cmd._resolved_str(s_out), s_out)
        if bundle.trained or sync_cmd._has_retained_signed_or_trained(store_path, bid):
            continue
        for src in bundle.sources:
            candidate_note_sources.append(src)

    if explicit_sessions:
        session_outs.setdefault(sync_cmd._resolved_str(explicit_out), explicit_out)

    # Match sync_cmd: signed_roots prevents session writes into a signed source,
    # while read-only watching still covers eligible unsigned bundles sharing a root.
    for key in list(session_outs):
        if key in signed_roots:
            session_outs.pop(key)

    note_sources = {}
    for src in candidate_note_sources:
        rkey = sync_cmd._resolved_str(src.root)
        note_sources.setdefault((src.kind, rkey), src)

    session_roots = []
    if session_outs:
        seen_sr = set()
        for root in init_cmd.default_session_roots(home=home_dir, env=env):
            rkey = sync_cmd._resolved_str(root)
            if rkey not in seen_sr:
                seen_sr.add(rkey)
                session_roots.append(root)

    return {
        "bundle_ids": tuple(bundle_ids),
        "note_sources": tuple(note_sources.values()),
        "session_roots": tuple(session_roots),
    }


def _scan_dir_files(root_path, *, suffixes=None, skip_hidden=True, skip_dirs=ingest.SKIP_DIRS):
    """Non-following iterative file scan returning rel_posix -> ingest._signature tuple."""
    snap = {}
    try:
        if root_path.is_symlink() or not root_path.is_dir():
            return snap
    except OSError:
        return snap

    stack = [("", root_path)]
    while stack:
        prefix, folder = stack.pop()
        try:
            with os.scandir(folder) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            if skip_hidden and name.startswith("."):
                continue
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if skip_dirs and name in skip_dirs:
                        continue
                    rel_dir = f"{prefix}{name}/"
                    stack.append((rel_dir, Path(entry.path)))
                elif entry.is_file(follow_symlinks=False):
                    if suffixes is not None and not name.lower().endswith(suffixes):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode):
                        snap[f"{prefix}{name}"] = ingest._signature(info)
            except OSError:
                continue
    return snap


def _lstat_no_follow(root, rel):
    """Stat `rel` beneath `root` without following any intermediate or leaf symlinks."""
    parts = ingest.check_rel(rel)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open(root, dir_flags)
    except OSError:
        return None
    try:
        for part in parts[:-1]:
            child = os.open(part, dir_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(parent)
    return info if stat.S_ISREG(info.st_mode) else None


def _snapshot_note_source(source):
    """Return rel_posix -> signature for all watched files in one note source."""
    root_path = Path(source.root)
    try:
        if root_path.is_symlink() or not root_path.is_dir():
            return {}
    except OSError:
        return {}

    snap = {}
    if source.kind == "repo":
        try:
            candidates = list(ingest._candidates(source))
        except (OSError, ValueError):
            return snap
        for rel in candidates:
            if not rel.lower().endswith(ingest.SUFFIXES):
                continue
            try:
                info = _lstat_no_follow(source.root, rel)
            except ingest.Refused:
                continue
            if info is not None:
                snap[rel] = ingest._signature(info)
    else:
        raw_snap = _scan_dir_files(root_path, suffixes=ingest.SUFFIXES, skip_hidden=True, skip_dirs=ingest.SKIP_DIRS)
        for rel, sig in raw_snap.items():
            try:
                ingest.check_rel(rel)
            except ingest.Refused:
                continue
            snap[rel] = sig

    # Watch raw/ and wiki/ for llm-wiki vaults (including untracked wiki/ pages in repo vaults).
    if wiki_preset.is_llm_wiki_layout(root_path):
        raw_dir = root_path / "raw"
        for rel, sig in _scan_dir_files(raw_dir, suffixes=None, skip_hidden=True, skip_dirs=ingest.SKIP_DIRS).items():
            if redact.scrub(rel) != rel:
                continue
            snap.setdefault(f"raw/{rel}", sig)
        wiki_dir = root_path / "wiki"
        for rel, sig in _scan_dir_files(
            wiki_dir,
            suffixes=(".md", ".markdown"),
            skip_hidden=True,
            skip_dirs=ingest.SKIP_DIRS,
        ).items():
            try:
                ingest.check_rel(f"wiki/{rel}")
            except ingest.Refused:
                continue
            snap.setdefault(f"wiki/{rel}", sig)
    return snap


def _snapshot_targets(store_path, targets):
    """Build a deterministic fingerprint map covering bundle membership, note sources, and session transcripts."""
    fp = {"bundles": targets["bundle_ids"]}
    for bid in targets["bundle_ids"]:
        fp[f"bundle:{bid}"] = ingest._state(store_path / bid / "current.json")
    for src in targets["note_sources"]:
        rkey = sync_cmd._resolved_str(src.root)
        for rel, sig in _snapshot_note_source(src).items():
            fp[f"note:{rkey}/{rel}"] = sig
    for root in targets["session_roots"]:
        expanded = Path(root).expanduser()
        try:
            if not expanded.is_dir():
                continue
            resolved = expanded.resolve()
        except OSError:
            continue
        rkey = str(resolved)
        # Match sessions.ingest(): resolve the root, then walk non-symlink subdirs for *.jsonl.
        for rel, sig in _scan_dir_files(
            resolved,
            suffixes=(".jsonl",),
            skip_hidden=False,
            skip_dirs=(),
        ).items():
            fp[f"session:{rkey}/{rel}"] = sig
    return fp


def _diff_snapshots(old_fp, new_fp):
    changed = []
    for key in sorted(set(old_fp) | set(new_fp)):
        if old_fp.get(key) != new_fp.get(key):
            changed.append(key)
    return changed


def _baseline_after_sync(store_path, pre_fp, targets, session_runs):
    """Keep pre-sync fingerprints for external inputs, refreshing bundle heads and session-out subtrees that sync wrote."""
    baseline = dict(pre_fp)
    for key in list(baseline):
        if key.startswith("bundle:"):
            baseline.pop(key, None)
    baseline["bundles"] = targets["bundle_ids"]
    for bid in targets["bundle_ids"]:
        baseline[f"bundle:{bid}"] = ingest._state(store_path / bid / "current.json")

    synced_outs = [
        Path(sync_cmd._resolved_str(item["out"]))
        for item in session_runs
        if item.get("changed", 0) > 0
    ]
    if not synced_outs:
        return baseline

    for src in targets["note_sources"]:
        rkey = sync_cmd._resolved_str(src.root)
        root_path = Path(rkey)
        affected_prefixes = []
        for s_out in synced_outs:
            if s_out == root_path or root_path.is_relative_to(s_out):
                affected_prefixes.append("")
            elif s_out.is_relative_to(root_path):
                rel_prefix = s_out.relative_to(root_path).as_posix().rstrip("/") + "/"
                affected_prefixes.append(rel_prefix)
        if not affected_prefixes:
            continue

        key_prefixes = tuple(f"note:{rkey}/{p}" for p in affected_prefixes)
        for key in list(baseline):
            if key.startswith(key_prefixes):
                baseline.pop(key, None)

        post_snap = _snapshot_note_source(src)
        for rel, sig in post_snap.items():
            if any(p == "" or rel.startswith(p) for p in affected_prefixes):
                baseline[f"note:{rkey}/{rel}"] = sig
    return baseline


def _stamp():
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _emit_human_cycle(out, payload, *, reason, changed_count, quiet):
    ts = _stamp()
    bundles = payload["bundles"]
    session_runs = payload["session_runs"]
    wiki_audits = payload["wiki_audits"]
    updated = [b for b in bundles if b["status"] == "updated"]
    unreadable = [b for b in bundles if b["status"].startswith("unreadable")]
    sess_changed = [s for s in session_runs if s.get("changed", 0) > 0]
    wiki_alerts = [
        wa for wa in wiki_audits
        if wa.get("stale_pages") or wa.get("missing_refs")
    ]

    if updated or sess_changed or unreadable or wiki_alerts:
        parts = []
        for s in sess_changed:
            parts.append(f"sessions +{s['messages']} msg ({s['changed']} file(s))")
        for b in updated:
            prev = b.get("previous_revision")
            rev = f"{prev[:8]}->{b['revision'][:8]}" if prev else b["revision"][:8]
            parts.append(f"{b['id']} updated ({b['notes']} notes, rev {rev})")
        for b in unreadable:
            parts.append(f"{b['id']} {b['status']}")
        if not parts:
            parts.append(f"{changed_count} change(s) checked")
        print(f"[{ts}] synced ({payload['elapsed_ms']:.1f} ms): {'; '.join(parts)}", file=out)
        for wa in wiki_alerts:
            for line in wiki_preset.format_wiki_audit_lines(wa):
                print(f"[{ts}] WARN {line}", file=out)
        out.flush()
        return

    if not quiet:
        if reason == "startup":
            summary = ", ".join(
                f"{b['id']}: {b['notes']} notes" if "notes" in b else f"{b['id']}: {b['status']}"
                for b in bundles
            ) or "no bundles"
            print(
                f"[{ts}] up to date ({summary}; {payload['decisions_in_force']} decision(s) in force)",
                file=out,
            )
            out.flush()
        elif changed_count:
            print(f"[{ts}] checked {changed_count} change(s): no bundle updates needed ({payload['elapsed_ms']:.1f} ms)",
                  file=out)
            out.flush()


def run(
    args,
    *,
    home=None,
    env=None,
    stdout=None,
    sleep_fn=None,
    platform=None,
    uid=None,
    python=sys.executable,
    argv0=None,
    which=shutil.which,
    runner=None,
):
    if any(
        bool(getattr(args, attr, False))
        for attr in ("install_service", "uninstall_service", "service_status", "dry_run")
    ):
        return watch_service.run(
            args,
            home=home,
            env=env,
            platform=platform,
            uid=uid,
            python=python,
            argv0=argv0,
            which=which,
            runner=runner,
            stdout=stdout,
        )

    out = sys.stdout if stdout is None else stdout
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    sleeper = time.sleep if sleep_fn is None else sleep_fn

    interval, max_cycles = _validate_watch_args(args)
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

    explicit_sessions = bool(getattr(args, "sessions", False))
    sessions_out_arg = getattr(args, "sessions_out", None)
    default_sessions = init_cmd.default_sessions_out(home=home_dir, env=env)
    explicit_out = Path(sessions_out_arg).expanduser().absolute() if sessions_out_arg else default_sessions
    requested_id = getattr(args, "id", None)
    as_json = bool(getattr(args, "json", False))
    quiet = bool(getattr(args, "quiet", False))

    try:
        topo_sig = _store_topology_signature(store_path, requested_id)
        targets = _discover_watch_targets(
            store_path,
            requested_id=requested_id,
            explicit_sessions=explicit_sessions,
            explicit_out=explicit_out,
            home_dir=home_dir,
            env=env,
        )
        watched_roots = len(targets["note_sources"]) + len(targets["session_roots"])
        if not as_json and not quiet:
            print(
                f"ColdMemory watch started (interval {interval:g}s, {watched_roots} root(s), store {store_path}) "
                f"- press Ctrl-C to stop",
                file=out,
            )
            out.flush()

        cycle = 1
        pre_fp = _snapshot_targets(store_path, targets)
        payload, last_exit_code = sync_cmd.sync_store(args, home=home_dir, env=env)
        topo_sig = _store_topology_signature(store_path, requested_id)
        targets = _discover_watch_targets(
            store_path,
            requested_id=requested_id,
            explicit_sessions=explicit_sessions,
            explicit_out=explicit_out,
            home_dir=home_dir,
            env=env,
        )
        baseline_fp = _baseline_after_sync(store_path, pre_fp, targets, payload["session_runs"])

        if as_json:
            event = {
                "event": "sync",
                "cycle": cycle,
                "reason": "startup",
                "changed_count": 0,
                "changed_paths": [],
                "exit_code": last_exit_code,
                **payload,
            }
            print(json.dumps(event), file=out)
            out.flush()
        else:
            _emit_human_cycle(out, payload, reason="startup", changed_count=0, quiet=quiet)

        if max_cycles is not None and cycle >= max_cycles:
            return last_exit_code

        while max_cycles is None or cycle < max_cycles:
            sleeper(interval)
            cycle += 1
            next_topo = _store_topology_signature(store_path, requested_id)
            if next_topo != topo_sig:
                topo_sig = next_topo
                targets = _discover_watch_targets(
                    store_path,
                    requested_id=requested_id,
                    explicit_sessions=explicit_sessions,
                    explicit_out=explicit_out,
                    home_dir=home_dir,
                    env=env,
                )
            cur_fp = _snapshot_targets(store_path, targets)
            changed = _diff_snapshots(baseline_fp, cur_fp)
            if not changed:
                continue

            payload, last_exit_code = sync_cmd.sync_store(args, home=home_dir, env=env)
            topo_sig = _store_topology_signature(store_path, requested_id)
            targets = _discover_watch_targets(
                store_path,
                requested_id=requested_id,
                explicit_sessions=explicit_sessions,
                explicit_out=explicit_out,
                home_dir=home_dir,
                env=env,
            )
            baseline_fp = _baseline_after_sync(store_path, cur_fp, targets, payload["session_runs"])

            if as_json:
                event = {
                    "event": "sync",
                    "cycle": cycle,
                    "reason": "change",
                    "changed_count": len(changed),
                    "changed_paths": [redact.scrub(p) for p in changed[:MAX_REPORTED_CHANGES]],
                    "exit_code": last_exit_code,
                    **payload,
                }
                print(json.dumps(event), file=out)
                out.flush()
            else:
                _emit_human_cycle(out, payload, reason="change", changed_count=len(changed), quiet=quiet)
    except KeyboardInterrupt:
        if not as_json and not quiet:
            print(f"[{_stamp()}] ColdMemory watch stopped", file=out)
            out.flush()
        return 0

    return last_exit_code


def register(commands):
    sub = commands.add_parser(
        "watch",
        help="watch local notes, llm-wiki vaults, and Claude Code/Codex sessions and auto-sync on changes",
    )
    sub.set_defaults(run=run)
    sub.add_argument("--store", help="store folder (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    sub.add_argument("--id", help="watch only one bundle ID (default: all local unsigned private bundles)")
    sub.add_argument("--sessions", action="store_true",
                     help="also watch and ingest Claude Code and Codex session transcripts")
    sub.add_argument("--sessions-out", help="custom folder for redacted session Markdown (requires --sessions)")
    sub.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                     help=f"poll interval in seconds (default: {DEFAULT_INTERVAL}, min: {MIN_INTERVAL})")
    sub.add_argument("--once", action="store_true", help="run one initial watch sync pass and exit")
    sub.add_argument("--max-cycles", type=int, default=None, help="stop cleanly after N poll cycles")
    sub.add_argument("--quiet", action="store_true", help="suppress startup and up-to-date status lines")
    sub.add_argument("--json", action="store_true", help="emit one JSON event line (NDJSON) per sync pass (or JSON for service commands)")
    sub.add_argument("--install-service", action="store_true",
                     help="install and start a user background service (macOS launchd or Linux systemd --user)")
    sub.add_argument("--uninstall-service", action="store_true",
                     help="stop and remove the user background watch service")
    sub.add_argument("--service-status", action="store_true",
                     help="show whether the user background watch service is installed and active")
    sub.add_argument("--dry-run", action="store_true",
                     help="with --install-service or --uninstall-service, preview files and commands without changing anything")
    return sub
