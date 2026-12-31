"""Lightweight pure-stdlib watcher that re-syncs local ColdMemory notes and sessions on changes."""

from datetime import datetime, timedelta, timezone
import json
import math
import os
import shutil
import sqlite3
import stat
import sys
import time
from pathlib import Path

from . import (active_store, ingest, init_cmd, ledger, owner_memory, redact, sync_cmd, t3_ingest, watch_runtime, watch_service,
               wiki_preset, workspace_truth)
from . import cartridge_spec as spec

DEFAULT_INTERVAL = 5.0
MIN_INTERVAL = 0.1
DEBOUNCE = 0.25
MAX_SETTLE = 2.0
MAX_REPORTED_CHANGES = 20
DEFAULT_DIARY_INTERVAL = 60.0
OWNER_ERRORS = (OSError, ValueError, sqlite3.Error)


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

    every = getattr(args, "diary_interval", None)
    if every is not None and (isinstance(every, bool) or not isinstance(every, (int, float))
                              or not math.isfinite(every) or every < 0):
        raise ValueError("--diary-interval must be a finite number >= 0")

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


def _settle(store_path, targets, snapshot, pause):
    """Let a burst of saves go quiet for DEBOUNCE seconds so it becomes one update. A file that never stops changing
    is taken as it is after MAX_SETTLE seconds."""
    deadline = time.monotonic() + MAX_SETTLE
    while time.monotonic() < deadline:
        pause(DEBOUNCE)
        latest = _snapshot_targets(store_path, targets)
        if latest == snapshot:
            break
        snapshot = latest
    return snapshot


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


def _owner_memory_settings(args, store_path, home_dir, env):
    """The owner-memory pass settings, or None when it is off (a store other than the default one, without
    --owner-memory, --t3-db or --belt)."""
    t3_db, belt = getattr(args, "t3_db", None), getattr(args, "belt", None)
    default = (not getattr(args, "store", None)
               or store_path.resolve() == Path(active_store.fallback_store(home_dir, env)).resolve())
    if not (getattr(args, "owner_memory", False) or t3_db or belt or default):
        return None
    every = getattr(args, "diary_interval", None)
    return {
        "folder": ledger.book(store_path, "private"),
        "db": Path(t3_db).expanduser().absolute() if t3_db else t3_ingest.default_t3_db_path(home_dir, env),
        "roots": tuple(init_cmd.default_session_roots(home=home_dir, env=env)) if getattr(args, "sessions", False) else (),
        "belt": Path(belt).expanduser().absolute() if belt else None,
        "diary_interval": DEFAULT_DIARY_INTERVAL if every is None else float(every),
        "diary_at": None,
    }


def _size(path):
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _turn_rows(path, mark):
    """Complete turns.jsonl rows after mark (bytes, lines) as (line number, byte offset, row), and the new mark."""
    size, lines = mark
    try:
        with path.open("rb") as stream:
            stream.seek(size)
            data = stream.read()
    except FileNotFoundError:
        return [], mark
    rows, offset = [], size
    raws = data.split(b"\n")[:-1]
    for number, raw in enumerate(raws, lines + 1):
        start, offset = offset, offset + len(raw) + 1
        try:
            row = json.loads(raw)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("quote"), str):
            rows.append((number, start, row))
    return rows, (offset, lines + len(raws))


def _load_observed(path):
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        return int(state["size"]), int(state["lines"]), [(int(a), int(b)) for a, b in state["queue"]]
    except (OSError, ValueError, KeyError, TypeError):
        return 0, 0, []


def _learn(om, status, tail_span):
    """Observe, oldest first and exactly once, each owner turn the watcher's own ingestion appended: T3 rows and the
    transcript rows ledger.tail wrote this pass (hook rows are observed by the hook). watch-observed.json keeps the
    turns.jsonl offset read so far and the queue of rows not yet observed; a row leaves the queue only after
    observe returns. Turns older than STAGING_DAYS are kept in turns.jsonl but teach no rules."""
    folder = om["folder"]
    turns, path = folder / "turns.jsonl", folder / "watch-observed.json"
    size, lines, queue = _load_observed(path)
    if size > _size(turns):
        size, lines, queue = 0, 0, []
    pending = []
    if queue:
        with turns.open("rb") as stream:
            for line, start in queue:
                stream.seek(start)
                pending.append((line, start, json.loads(stream.readline())))
    rows, (size, lines) = _turn_rows(turns, (size, lines))
    learn_after = datetime.now(timezone.utc) - timedelta(days=owner_memory.STAGING_DAYS)
    for line, start, row in rows:
        if str(row.get("key", "")).startswith("t3:") or tail_span[0] <= start < tail_span[1]:
            when = owner_memory._when(row.get("when"))
            if when is None or when < learn_after:
                status["too_old"] += 1
            else:
                pending.append((line, start, row))
    pending.sort(key=lambda item: (owner_memory._when(item[2].get("when")), item[0]))
    projects = _thread_projects(om["db"], [str(r.get("source", ""))[3:] for *_, r in pending
                                           if str(r.get("source", "")).startswith("t3:")])

    def save(rest):
        ledger._write(path, json.dumps({"size": size, "lines": lines, "queue": [[a, b] for a, b, _ in rest]}))

    save(pending)
    for done, (line, _, row) in enumerate(pending, 1):
        words = owner_memory.clean(row["quote"])
        if owner_memory.UNDO_BARE.match(words) or owner_memory.UNDO_NAMED.match(words):
            save(pending[done:])
            when = owner_memory._when(row.get("when"))
            if any((decided := owner_memory._when(r.decided)) and decided > when
                   for r in owner_memory.rules(folder)):
                status["stale_undo"] += 1
                continue
        outcomes = owner_memory.observe(folder, row["quote"], source=f"turns.jsonl:{line}", when=row.get("when"),
                                        created_by="user", project=projects.get(str(row.get("source", ""))[3:]))
        save(pending[done:])
        status["observed"] += 1
        status["promoted"] += sum(outcome == "promoted" for outcome, _ in outcomes)
        status["retracted"] += sum(outcome == "retracted" for outcome, _ in outcomes)


def _thread_projects(db, thread_ids):
    """{T3 thread id: project key} for every given thread: the repo's project key when its workspace folder exists,
    else the T3 project id, else t3:<thread id>. A T3 turn always has a project, so a boundary said in one thread
    never becomes a global rule."""
    try:
        found = t3_ingest.read_thread_projects(db, thread_ids) if thread_ids and _present(db) else {}
    except OWNER_ERRORS:
        found = {}
    keys, cache = {}, {}
    for thread_id in thread_ids:
        root, project_id = found.get(thread_id, (None, None))
        if root and root not in cache:
            cache[root] = owner_memory.project_key(root) if Path(root).is_absolute() and Path(root).is_dir() else None
        keys[thread_id] = (cache.get(root) if root else None) or project_id or f"t3:{thread_id}"
    return keys


def _diaries(om, status, projects):
    """Rebuild one diary per project key, merging the thread rows of every worktree and clone of that project."""
    errors, groups = status["errors"], {}
    om["active_repos"] = tuple(root for root in projects if Path(root).is_absolute() and Path(root).is_dir())
    for root, threads in projects.items():
        try:
            if not (Path(root).is_absolute() and Path(root).is_dir()):
                continue
        except OSError as error:
            errors[f"diary:{root}"] = str(error)
            continue
        groups.setdefault(owner_memory.project_key(root), (root, []))[1].extend(threads)
    status["diaries"] = 0
    for project, (repo, threads) in groups.items():
        rows = sorted((dict(t, thread_id=t["thread_id"].rsplit(":", 1)[-1][:12]) for t in threads),
                      key=lambda t: t["updated_at"], reverse=True)
        try:
            owner_memory.build_diary(om["folder"], repo, threads=rows, project=project)
            status["diaries"] += 1
        except OWNER_ERRORS as error:
            errors[f"diary:{project}"] = str(error)


def _present(db):
    """True for a regular file; False when it is missing; any other stat error (e.g. permission) is raised."""
    try:
        return stat.S_ISREG(os.stat(db).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _vanished(db, error):
    """True when SQLite could not open the T3 database because it is gone: report it as missing, not as an error."""
    return isinstance(error, sqlite3.OperationalError) and not os.path.lexists(db)


def _owner_memory_pass(om, now):
    """Read new owner turns (T3 and, with --sessions, Claude/Codex transcripts), learn rules from them, refresh the
    owner card and belt block, and rebuild project diaries every diary_interval seconds. Never raises."""
    started = time.perf_counter()
    folder, db = om["folder"], om["db"]
    turns = folder / "turns.jsonl"
    status = {"t3": "missing", "observed": 0, "too_old": 0, "stale_undo": 0, "promoted": 0, "retracted": 0, "card_written": False,
              "diaries": None, "errors": {}}
    errors = status["errors"]
    try:
        ledger._mkdir(folder)
    except OWNER_ERRORS as error:
        errors["ledger"] = str(error)
        status["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
        return status
    try:
        if _present(db):
            status["t3"] = t3_ingest.ingest_t3_sqlite(db, turns, folder / "t3-cursor.json")
    except OWNER_ERRORS as error:
        if not _vanished(db, error):
            errors["t3"] = str(error)
    tail_span = (0, 0)
    if om["roots"]:
        try:
            before = _size(turns)
            ledger.tail(folder, om["roots"])
            tail_span = (before, _size(turns))
        except OWNER_ERRORS as error:
            errors["tail"] = str(error)
    try:
        _learn(om, status, tail_span)
    except OWNER_ERRORS as error:
        errors["observe"] = str(error)
    try:
        if status["promoted"] or status["retracted"] or not owner_memory.card_path(folder).exists():
            card_text, status["card_written"] = owner_memory.write_card(folder), True
        else:
            card_text = owner_memory.card(folder)[0]
        if om["belt"]:
            status["belt_changed"] = owner_memory.sync_belt_block(om["belt"], card_text)
    except OWNER_ERRORS as error:
        errors["card"] = str(error)
    if om["diary_at"] is None or now - om["diary_at"] >= om["diary_interval"]:
        om["diary_at"] = now
        try:
            projects = t3_ingest.read_t3_recent_threads(db, days=owner_memory.DIARY_DAYS) if _present(db) else {}
        except OWNER_ERRORS as error:
            projects = {}
            if not _vanished(db, error):
                errors["threads"] = str(error)
        _diaries(om, status, projects)
    try:
        _live_views_pass(om, now)
    except OWNER_ERRORS as error:
        errors['live_views'] = str(error)
    if error := _workspace_pass(om, now):
        errors['workspace'] = error
    status["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return status


def _local_owner_witness(store, decision):
    import hashlib

    raw = decision.path.read_bytes()
    lines = raw.splitlines(keepends=True)
    quote = lines[decision.line - 1].rstrip(b'\r\n')
    # A legacy file can contain invisible characters. Its witness must still match the original bytes.
    text = quote.decode('utf-8')
    if ledger._visible(text) != decision.quote:
        raise ValueError('ledger changed during synchronization')
    revision = hashlib.sha256(raw).hexdigest()
    native = str(decision.path.resolve())
    eid = hashlib.sha256((native + revision).encode()).hexdigest()
    start = sum(map(len, lines[:decision.line - 1]))
    span = dict(sid=eid, eid=eid, source_path=native, byte_lo=start, byte_hi=start + len(quote),
                line_lo=decision.line, line_hi=decision.line, sha256=hashlib.sha256(quote).hexdigest())
    event = dict(eid=eid, fid='owner-ledger', native_id=native, revision=revision, tier=0,
                 actor_kind='owner', provider='ledger', kind='message', event_time=decision.decided,
                 native_locator=native, text=text,
                 ref=dict(stream_id=decision.key, local_owner_file=True))
    if not store.db.execute('SELECT 1 FROM span JOIN event USING(eid) WHERE sid=? AND eid=?', (eid, eid)).fetchone():
        store.checkpoint(dict(fid='owner-ledger', adapter='ledger', scope='private'), [event], [span])
    return dict(event, ref_json=json.dumps(event['ref'])), text


def _sync_ledger_decisions(store, folder):
    from . import live_cards

    latest = {row['rule_key']: row for row in live_cards.rule_history(store)}
    active = set()
    for decision in ledger.owner_decisions(folder):
        if decision.key == workspace_truth.KEY:
            continue
        key = 'owner-ledger:' + decision.key
        event, quote = _local_owner_witness(store, decision)
        active.add(key)
        previous = latest.get(key)
        if (not previous or previous['rule']['eid'] != event['eid']
                or previous['action'] != 'retire' and previous['rule']['scope'] != 'global'):
            live_cards.record_rule(store, key, event['eid'], quote, scope='global', stream=decision.key,
                                   valid_from=decision.valid_from or None, valid_until=decision.valid_until or None)
    for key, revision in latest.items():
        if key.startswith('owner-ledger:') and key not in active and revision['action'] != 'retire':
            live_cards.retire_rule(store, key, revision['rule']['eid'])


def _sync_owner_rules(store, folder):
    from . import live_cards

    owner_memory.adopt(folder)
    for rule in owner_memory.rules(folder):
        if rule.author == 'provisional' and owner_memory.classify(rule.quote) is None and owner_memory.tentative(rule.quote):
            owner_memory.undo(folder, key=rule.key)
    history = live_cards.rule_history(store)
    latest = {row['rule_key']: row for row in history}
    active = set()
    for rule in sorted(owner_memory.rules(folder), key=lambda rule: rule.decided, reverse=True):
        key = 'owner-memory:' + rule.key
        found = owner_memory.classify(rule.quote)
        scope = 'global' if rule.author == 'owner' or not found or found[0] == 'style' else 'topic'
        event, quote = _local_owner_witness(store, rule)
        active.add(key)
        old = latest.get(key)
        stream = live_cards._stream(dict(event, ref=json.loads(event['ref_json'])))[0]
        if old and (old['action'] == 'retire' or (old['rule']['scope'], old['rule']['stream']) == (
                scope, live_cards._slug(stream))) and old['rule']['eid'] == event['eid']:
            continue
        live_cards.record_rule(store, key, event['eid'], quote, scope=scope, stream=stream)
    for key, revision in latest.items():
        if key.startswith('owner-memory:') and key not in active and revision['action'] != 'retire':
            live_cards.retire_rule(store, key, revision['rule']['eid'])


def _build_archive(store, om, now, views):
    from . import cold_archive

    try:
        cold_archive.build_cold_archive(store, om['folder'] / 'archive.sqlite', now=now, precomputed_views=views)
    except (OSError, ValueError, sqlite3.Error):
        pass


def _refresh_socket(om):
    if om.get('socket'):
        try:
            om['socket'].refresh()
        except (OSError, ValueError, KeyError):
            pass


def _project_roots(db):
    try:
        return t3_ingest.read_project_roots(db) if _present(db) else {}
    except OWNER_ERRORS:
        return {}


def _workspace_pass(om, now):
    """Scan the tracked folders and the repos of recent T3 threads every REFRESH_SECONDS, off the main loop. Returns
    the error of the last finished scan once, or None."""
    import threading

    failed, worker = om.pop("workspace_error", None), om.get("workspace_worker")
    if worker and worker.is_alive() or now - om.get("workspace_at", float("-inf")) < workspace_truth.REFRESH_SECONDS:
        return failed
    roots = om.get("active_repos", ())
    if not roots and not workspace_truth._state(om["folder"])["roots"]:
        return failed

    def scan():
        try:
            workspace_truth.sync(om["folder"].parent.parent, roots)
        except OWNER_ERRORS as error:
            om["workspace_error"] = str(error)
    om["workspace_at"] = now
    om["workspace_worker"] = threading.Thread(target=scan, daemon=True)
    om["workspace_worker"].start()
    return failed


def _live_views_pass(om, now):
    # A stale watcher pass must never publish its pre-control snapshot after a hold.
    ledger._mkdir(om["folder"])
    with ledger._locked(om["folder"] / ".publication"):
        _publish_views(om, now)


def _publish_views(om, now):
    from . import event_log, live_cards
    import threading

    store_path = om['folder'].parent.parent
    store = event_log.EventStore(store_path)
    try:
        if _present(om['db']):
            event_log.ingest_t3_events(store, om['db'])
        for root in om['roots']:
            if Path(root).is_dir():
                for path in Path(root).rglob('*.jsonl'):
                    provider = 'codex' if 'codex' in str(root) else 'claude'
                    event_log.ingest_jsonl_transcript(store, path, provider, ledger_folder=om['folder'])
        files = [*om['folder'].glob('*.md'), *owner_memory.rules_folder(om['folder']).glob('*.md')]
        signature = tuple(sorted((str(path), path.stat().st_mtime_ns, path.stat().st_size) for path in files))
        signature += tuple(str(d.path) for d in ledger.load(om['folder']))
        signature += (live_cards.window_edges_passed(store, datetime.now(timezone.utc)),)
        signature += (store.db.execute('SELECT max(rowid) FROM event').fetchone()[0],)
        elapsed = now - om.get('views_at', float('-inf'))
        if (signature != om.get('views_signature') or elapsed >= om.get('diary_interval', DEFAULT_DIARY_INTERVAL)):
            event_log.scan_reality_paths(store, om.get('reality_paths', ()))
            if om.get('active_repos'):
                event_log.scan_reality_paths(store, om['active_repos'], recursive=False)
            _sync_ledger_decisions(store, om['folder'])
            _sync_owner_rules(store, om['folder'])
            clock = datetime.now(timezone.utc)
            roots = _project_roots(om['db'])
            views = live_cards.resolve_streams(store, clock, project_roots=roots)
            _build_archive(store, om, clock, views)
            live_cards.materialize_views(store, om['folder'] / 'views', now=clock, views=views, project_roots=roots)
            _refresh_socket(om)
            om['views_at'] = now
            om['views_signature'] = signature[:-1] + (store.db.execute('SELECT max(rowid) FROM event').fetchone()[0],)
    finally:
        store.close()
    worker = om.get('github_worker')
    if om.get('github') and now - om.get('github_at', float('-inf')) >= 300 and not (worker and worker.is_alive()):
        def poll():
            background = event_log.EventStore(store_path)
            try:
                live_cards.poll_github_repo_status(background, om.get('repos', ()))
            finally:
                background.close()
        om['github_at'] = now
        om['github_worker'] = threading.Thread(target=poll, daemon=True)
        om['github_worker'].start()


def _owner_memory_news(status):
    return bool(status["observed"] or status["errors"] or status.get("belt_changed"))


def _emit_owner_memory(out, status, *, cycle, as_json, quiet):
    if as_json:
        print(json.dumps({"event": "owner_memory", "cycle": cycle, **status}), file=out)
    elif status["promoted"] or status["retracted"] or (status["errors"] and cycle == 1 and not quiet):
        errors = f"; errors: {', '.join(status['errors'])}" if status["errors"] else ""
        print(f"[{_stamp()}] owner memory: {status['promoted']} rule(s) learned, "
              f"{status['retracted']} undone{errors}", file=out)
    else:
        return
    out.flush()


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
    if getattr(args, "status", False):
        return watch_runtime.report(store_path, bool(getattr(args, "json", False)), out)
    if max_cycles == 1:
        return _watch(args, store_path, interval, max_cycles, home_dir, env, out, sleep_fn, watch_runtime.Stop())
    with watch_runtime.single_instance(store_path), watch_runtime.Stop() as stop:
        if max_cycles is None:
            active_store.save(store_path, home_dir, env)
        return _watch(args, store_path, interval, max_cycles, home_dir, env, out, sleep_fn, stop)


def _watch(args, store_path, interval, max_cycles, home_dir, env, out, sleep_fn, stop):
    explicit_sessions = bool(getattr(args, "sessions", False))
    sessions_out_arg = getattr(args, "sessions_out", None)
    default_sessions = init_cmd.default_sessions_out(home=home_dir, env=env)
    explicit_out = Path(sessions_out_arg).expanduser().absolute() if sessions_out_arg else default_sessions
    requested_id = getattr(args, "id", None)
    as_json = bool(getattr(args, "json", False))
    quiet = bool(getattr(args, "quiet", False))
    om = _owner_memory_settings(args, store_path, home_dir, env)
    socket_server = None
    if om:
        om['reality_paths'] = []
        om['repos'] = tuple(getattr(args, 'github_repo', None) or ())
        om['github'] = bool(getattr(args, 'github', False) or om['repos'])
        if max_cycles != 1:
            from .watch_socket import WatchSocket
            try:
                socket_server = WatchSocket(store_path).start()
                om['socket'] = socket_server
            except OSError:
                pass
    corpora, status = {}, None

    def notice(text):
        if status:
            status.write(status.fields["state"], backend=waiter.backend)
        if as_json:
            print(json.dumps({"event": "notice", "message": redact.scrub(text)}), file=out)
        else:
            print(f"[{_stamp()}] {redact.scrub(text)}", file=out)
        out.flush()

    waiter = watch_runtime.Waiter(interval, stop, sleep_fn=sleep_fn, notice=notice)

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
        if max_cycles != 1:
            status = watch_runtime.Status(store_path, backend=waiter.backend, interval=interval, roots=watched_roots)
            status.write("updating")
        if not as_json and not quiet:
            print(
                f"ColdMemory watch started ({waiter.backend}, interval {interval:g}s, {watched_roots} root(s), "
                f"store {store_path}) - press Ctrl-C to stop",
                file=out,
            )
            out.flush()

        cycle = 1
        pre_fp = _snapshot_targets(store_path, targets)
        payload, last_exit_code = sync_cmd.sync_store(args, home=home_dir, env=env, corpora=corpora)
        synced_at = time.monotonic()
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
        if om:
            om['reality_paths'] = [src.root for src in targets['note_sources']]
        owner_at = time.monotonic()
        owner = _owner_memory_pass(om, owner_at) if om else None
        if status:
            status.write("watching", last_update_at=watch_runtime.now(), last_elapsed_ms=payload["elapsed_ms"], updates=1)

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
            if owner:
                event["owner_memory"] = owner
            print(json.dumps(event), file=out)
            out.flush()
        else:
            _emit_human_cycle(out, payload, reason="startup", changed_count=0, quiet=quiet)
            if owner:
                _emit_owner_memory(out, owner, cycle=cycle, as_json=False, quiet=quiet)

        if max_cycles is not None and cycle >= max_cycles:
            return last_exit_code

        rest = payload["elapsed_ms"] / 1000
        while max_cycles is None or cycle < max_cycles:
            woke = waiter.next([sync_cmd._resolved_str(src.root) for src in targets["note_sources"]])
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
            if om and (not woke or time.monotonic() - owner_at >= interval):
                om['reality_paths'] = [src.root for src in targets['note_sources']]
                owner_at = time.monotonic()
                owner = _owner_memory_pass(om, owner_at)
                if _owner_memory_news(owner):
                    _emit_owner_memory(out, owner, cycle=cycle, as_json=as_json, quiet=quiet)
            cur_fp = _snapshot_targets(store_path, targets)
            if not _diff_snapshots(baseline_fp, cur_fp):
                continue

            # Spend at most half the time updating, however long one update of this vault takes.
            stop.pause(max(0.0, synced_at + rest - time.monotonic()))
            cur_fp = _settle(store_path, targets, cur_fp, stop.pause)
            changed = _diff_snapshots(baseline_fp, cur_fp)
            if not changed:
                continue
            if status:
                status.write("updating")
            try:
                payload, last_exit_code = sync_cmd.sync_store(args, home=home_dir, env=env, corpora=corpora)
            except OWNER_ERRORS as error:
                # A folder renamed mid-walk or a drive that went away: keep the last good state and look again.
                corpora.clear()
                last_exit_code = 1
                if status and status.fields.get("error") != str(error):
                    status.fields["error"] = str(error)
                    notice(f"update failed, will retry: {error}")
                if status:
                    status.write("watching")
                continue
            waiter.changed()
            synced_at, rest = time.monotonic(), payload["elapsed_ms"] / 1000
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
            if status:
                status.write("watching", last_update_at=watch_runtime.now(), last_elapsed_ms=payload["elapsed_ms"],
                             updates=status.fields["updates"] + 1, error=None)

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
        if status:
            status.write("stopped")
        if not as_json and not quiet:
            print(f"[{_stamp()}] ColdMemory watch stopped", file=out)
            out.flush()
        return 0
    finally:
        waiter.close()
        if socket_server:
            socket_server.close()

    status.write("stopped")
    return last_exit_code


def register(commands):
    sub = commands.add_parser(
        "watch",
        help="watch local notes, llm-wiki vaults, and Claude Code/Codex sessions and auto-sync on changes",
    )
    sub.add_argument("--github", action="store_true")
    sub.add_argument("--github-repo", action="append", default=[])
    sub.set_defaults(run=run)
    sub.add_argument("--store", help="store folder, saved as the active store (default: the active store)")
    sub.add_argument("--id", help="watch only one bundle ID (default: all local unsigned private bundles)")
    sub.add_argument("--sessions", action="store_true",
                     help="also watch and ingest Claude Code and Codex session transcripts")
    sub.add_argument("--sessions-out", help="custom folder for redacted session Markdown (requires --sessions)")
    sub.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                     help=f"poll interval in seconds (default: {DEFAULT_INTERVAL}, min: {MIN_INTERVAL}); with the "
                          "watchfiles package installed, file events start an update sooner")
    sub.add_argument("--once", action="store_true", help="run one initial watch sync pass and exit")
    sub.add_argument("--status", action="store_true",
                     help="show whether a watcher is running for this store and its last update (exit code 3 when not)")
    sub.add_argument("--max-cycles", type=int, default=None, help="stop cleanly after N poll cycles")
    sub.add_argument("--quiet", action="store_true", help="suppress startup and up-to-date status lines")
    sub.add_argument("--json", action="store_true", help="emit one JSON event line (NDJSON) per sync pass (or JSON for service commands)")
    sub.add_argument("--owner-memory", action="store_true",
                     help="also keep the owner card and project diaries fresh for a custom --store "
                          "(on by default for the default store)")
    sub.add_argument("--t3-db", metavar="PATH",
                     help="T3 Code state database (default: $COLDMEMORY_T3_DB or ~/.t3/userdata/statev2.sqlite)")
    sub.add_argument("--diary-interval", type=float, default=DEFAULT_DIARY_INTERVAL, metavar="SECONDS",
                     help=f"rebuild project diaries at most this often (default: {DEFAULT_DIARY_INTERVAL:g})")
    sub.add_argument("--belt", metavar="PATH",
                     help="also write the owner card between coldmemory markers in this rules file (e.g. GEMINI.md)")
    sub.add_argument("--install-service", action="store_true",
                     help="install and start a user background service (macOS launchd or Linux systemd --user)")
    sub.add_argument("--uninstall-service", action="store_true",
                     help="stop and remove the user background watch service")
    sub.add_argument("--service-status", action="store_true",
                     help="show whether the user background watch service is installed and active")
    sub.add_argument("--dry-run", action="store_true",
                     help="with --install-service or --uninstall-service, preview files and commands without changing anything")
    return sub
