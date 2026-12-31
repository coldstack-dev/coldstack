"""Zero-daemon local recall-usage receipt & attribution (`coldmemory usage`).

Records which note/decision citations ColdMemory served during `memory_ask` and
`coldmemory hook` into a bounded, symlink-safe local JSONL file
(`$XDG_STATE_HOME/coldmemory/usage.jsonl`, mode `0600`).

Never stores raw prompts, note contents, or secrets; never makes network calls.
Disable completely by setting `COLDMEMORY_NO_USAGE_LOG=1`.
"""

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import citations, redact

MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_READ_BYTES = 4 * 1024 * 1024
MAX_LOG_LINES = 5000
MAX_CITES_PER_EVENT = 32
MAX_CITE_LEN = 256

_DISABLED_VALUES = frozenset({"1", "true", "yes", "on"})
_SYSTEM_TOP_SYMLINKS = frozenset({"bin", "etc", "lib", "lib64", "sbin", "tmp", "var"})
_LINE_SUFFIX_RE = re.compile(r":(\d+(?:-\d+)?)$")
_CTRL_OR_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]")
# Match `push.py` / `hook_cmd.py` bullets:
#   - <key> (YYYY-MM-DD, <path>:<line>): "..."
#   - NEW: <key> (YYYY-MM-DD, <path>:<line>): "..."
#   - <path>:<line>[-<end>]: "..."
_HOOK_DECISION_CITE_RE = re.compile(
    r"^- (?:(?:NEW|CHANGED): )?([a-z0-9][a-z0-9-]{0,63}) \(\d{4}-\d{2}-\d{2}, ([^\s,)\n]+:\d+(?:-\d+)?)\):",
    re.M,
)
_HOOK_CARD_CITE_RE = re.compile(r'^- ".*" \((.+?:\d+)(?:; learned [^)\n]+)?\)(?: \[author: \w+\])?$', re.M)
_HOOK_QUOTE_CITE_RE = re.compile(
    r'^- ([^\s\n].*?:\d+(?:-\d+)?): "',
    re.M,
)


def is_disabled(env=None):
    """Return True when recall-usage logging is opted out via environment."""
    source = os.environ if env is None else env
    raw = str(source.get("COLDMEMORY_NO_USAGE_LOG", "")).strip().lower()
    return raw in _DISABLED_VALUES


def default_log_path(env=None):
    """Return the default local usage log path (`$XDG_STATE_HOME/coldmemory/usage.jsonl`)."""
    source = os.environ if env is None else env
    explicit = str(source.get("COLDMEMORY_USAGE_LOG", "")).strip()
    if explicit:
        return Path(os.path.abspath(os.path.expanduser(explicit)))
    xdg = str(source.get("XDG_STATE_HOME", "")).strip()
    if xdg and os.path.isabs(xdg):
        base = Path(xdg)
    else:
        base = Path.home() / ".local" / "state"
    return Path(os.path.abspath(base / "coldmemory" / "usage.jsonl"))


def _resolve_log_path(log_path=None, env=None):
    if log_path is not None:
        return Path(os.path.abspath(os.path.expanduser(str(log_path))))
    return default_log_path(env)


def _sanitize_cite(ref):
    if not isinstance(ref, str):
        return ""
    cleaned = _CTRL_OR_ANSI_RE.sub("", redact.scrub(ref)).strip()
    if not cleaned or len(cleaned) > MAX_CITE_LEN:
        return ""
    return cleaned


def ref_to_path(ref):
    """Strip trailing `:line` or `:start-end` suffix from a citation reference."""
    if not isinstance(ref, str):
        return ""
    return _LINE_SUFFIX_RE.sub("", ref.strip()).replace("\\", "/")


def extract_cited_refs(text):
    """Extract ordered unique `file:line` citations from a `memory_ask` or `hook` response."""
    if not isinstance(text, str) or not text.strip():
        return []
    base_dir = citations.extract_relative_base(text)
    found = []
    seen = set()

    def _add(raw):
        cite = _sanitize_cite(citations.resolve_relative_ref(raw, base_dir))
        if cite and cite not in seen and len(found) < MAX_CITES_PER_EVENT:
            seen.add(cite)
            found.append(cite)

    for match in re.finditer(r'\[eid:([^\]\n]+)\]', text):
        _add('eid:' + match[1])
    for item in citations.parse_citations(text):
        _add(item.ref)
    for m in _HOOK_DECISION_CITE_RE.finditer(text):
        _add(m.group(2))
    for m in _HOOK_CARD_CITE_RE.finditer(text):
        _add(m.group(1))
    for m in re.finditer(r"^- [^\n]+ \[([^\[\]\n]+\.[a-zA-Z0-9]+:\d+)\]$", text, re.M):
        _add(m[1])
    for m in re.finditer(r"^- (_ledger/[^ \n]+\.md:\d+) decided [a-z0-9-]+ \[", text, re.M):
        _add(m[1])
    for m in _HOOK_QUOTE_CITE_RE.finditer(text):
        _add(m.group(1))
    return found


def _check_owned_regular(fd, expected_mode=0o600):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        raise ValueError("usage log must be a regular file owned by the current user")
    if stat.S_IMODE(st.st_mode) != expected_mode:
        os.fchmod(fd, expected_mode)
    return st


def _open_parent_dirfd(log_path, *, create=False):
    """Walk from `/` to `log_path.parent` using `O_DIRECTORY | O_NOFOLLOW` dirfds (TOCTOU-safe)."""
    parent = log_path.parent
    parts = parent.parts
    if not parts or parts[0] != "/":
        raise ValueError("usage log path must be absolute")
    dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for depth, part in enumerate(parts[1:]):
            if part in ("", "."):
                continue
            if part == "..":
                raise ValueError("usage log path must not contain '..'")
            flags = os.O_RDONLY | os.O_DIRECTORY
            if not (depth == 0 and part in _SYSTEM_TOP_SYMLINKS):
                flags |= os.O_NOFOLLOW
            try:
                next_fd = os.open(part, flags, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise ValueError("refusing to traverse symlinked directory for usage log") from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    try:
                        if stat.S_ISLNK(os.lstat(part, dir_fd=dir_fd).st_mode):
                            raise ValueError("refusing to traverse symlinked directory for usage log") from exc
                    except OSError:
                        pass
                    if exc.errno == errno.ELOOP:
                        raise ValueError("refusing to traverse symlinked directory for usage log") from exc
                raise
            os.close(dir_fd)
            dir_fd = next_fd
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError("usage log parent must be a real directory owned by the current user")
        return dir_fd
    except Exception:
        os.close(dir_fd)
        raise


def _open_lock(dir_fd, log_name, *, nonblocking=False):
    lock_name = f".{log_name}.lock"
    try:
        fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing to use symlinked usage lock file") from exc
        raise
    try:
        _check_owned_regular(fd)
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        fcntl.flock(fd, flags)
    except BlockingIOError:
        os.close(fd)
        return -1
    except Exception:
        os.close(fd)
        raise
    return fd


def _rotate_locked(dir_fd, log_name):
    """Keep the newest valid rows within both MAX_LOG_LINES and MAX_LOG_BYTES // 2 atomically (caller holds lock)."""
    fd = os.open(log_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        st = _check_owned_regular(fd)
        if st.st_size <= MAX_LOG_BYTES:
            return
        offset = max(0, st.st_size - MAX_READ_BYTES)
        with os.fdopen(fd, "rb") as fh:
            if offset > 0:
                fh.seek(offset)
            raw = fh.read(MAX_READ_BYTES)
        fd = -1
    finally:
        if fd >= 0:
            os.close(fd)

    raw_lines = raw.splitlines()
    if offset > 0 and raw_lines:
        raw_lines = raw_lines[1:]

    target_bytes = max(1024, MAX_LOG_BYTES // 2)
    kept_rev = []
    used_bytes = 0
    for line in reversed(raw_lines):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or not isinstance(row.get("cites"), list):
            continue
        row_bytes = len(line) + 1
        if kept_rev and (len(kept_rev) >= MAX_LOG_LINES or used_bytes + row_bytes > target_bytes):
            break
        kept_rev.append(line)
        used_bytes += row_bytes

    kept_rev.reverse()
    payload = (b"\n".join(kept_rev) + b"\n") if kept_rev else b""

    tmp_name = f".{log_name}.{os.getpid()}.tmp"
    try:
        os.unlink(tmp_name, dir_fd=dir_fd)
    except OSError:
        pass
    tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(tmp_fd, "wb") as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_name, log_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def record_recall(
    source,
    store,
    scope,
    refs,
    *,
    log_path=None,
    env=None,
    ts=None,
    nonblocking=False,
    skip_rotate=False,
    provider=None,
    session=None,
    decisions=(),
):
    """Append one compact recall-usage event. Returns the number of recorded citations."""
    if is_disabled(env):
        return 0
    cleaned = []
    seen = set()
    for ref in refs or ():
        cite = _sanitize_cite(ref)
        if cite and cite not in seen and len(cleaned) < MAX_CITES_PER_EVENT:
            seen.add(cite)
            cleaned.append(cite)
    if not cleaned and session is None:
        return 0

    path = _resolve_log_path(log_path, env)
    store_norm = os.path.abspath(os.path.expanduser(str(store))) if store else ""
    event = {
        "ts": int(time.time() if ts is None else ts),
        "source": _CTRL_OR_ANSI_RE.sub("", str(source))[:48],
        "store": _CTRL_OR_ANSI_RE.sub("", store_norm)[:512],
        "scope": _CTRL_OR_ANSI_RE.sub("", str(scope or ""))[:64],
        "cites": cleaned,
    }
    if provider:
        event["provider"] = _CTRL_OR_ANSI_RE.sub("", str(provider))[:48]
    if session is not None:
        event["session"] = hashlib.sha256(f"{provider}\0{session}".encode()).hexdigest()[:32] if session else ""
        event["decision_keys"] = list(dict.fromkeys(filter(None, map(_sanitize_cite, decisions))))[:MAX_CITES_PER_EVENT]
    encoded = (json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

    dir_fd = _open_parent_dirfd(path, create=True)
    try:
        lock_fd = _open_lock(dir_fd, path.name, nonblocking=nonblocking)
        if lock_fd < 0:
            return 0
        try:
            try:
                fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("refusing to write usage log through a symlink") from exc
                raise
            try:
                st = _check_owned_regular(fd)
                os.write(fd, encoded)
                needs_rotate = (not skip_rotate) and (st.st_size + len(encoded) > MAX_LOG_BYTES)
            finally:
                os.close(fd)
            if needs_rotate:
                _rotate_locked(dir_fd, path.name)
        finally:
            os.close(lock_fd)
    finally:
        os.close(dir_fd)
    return len(cleaned)


def record_from_answer(
    source,
    store,
    scope,
    text,
    *,
    log_path=None,
    env=None,
    ts=None,
    nonblocking=False,
    skip_rotate=False,
    provider=None,
    session=None,
):
    """Extract citations from a ColdMemory answer/hook output and record them if logging is enabled."""
    if is_disabled(env):
        return 0
    refs = extract_cited_refs(text)
    decisions = []
    if session is not None:
        decisions = [m[1] for m in _HOOK_DECISION_CITE_RE.finditer(text)]
        inline = False
        for line in text.splitlines():
            if line.startswith("Owner rules (override "):
                inline = True
            elif inline:
                m = re.match(r"- (\.\./)?([a-z0-9][a-z0-9-]*)(?::(\d+))?: ", line)
                if not m:
                    break
                folder = "" if m[1] else "rules/"
                refs.append(f"_ledger/{scope}/{folder}{m[2]}.md:{m[3] or 7}")
        for ref in refs:
            match = re.search(r"(?:^|/)_ledger/[^/]+/(?:rules/)?([a-z0-9][a-z0-9-]*)\.md:\d+$", ref)
            if match:
                decisions.append(match[1])
    return record_recall(
        source,
        store,
        scope,
        refs,
        log_path=log_path,
        env=env,
        ts=ts,
        nonblocking=nonblocking,
        skip_rotate=skip_rotate,
        provider=provider,
        session=session,
        decisions=decisions,
    )


def read_events(*, log_path=None, env=None, since_ts=None, store=None, include_empty=False):
    """Read valid local recall-usage events, optionally filtered by timestamp and store."""
    path = _resolve_log_path(log_path, env)
    try:
        dir_fd = _open_parent_dirfd(path, create=False)
    except FileNotFoundError:
        return []
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except FileNotFoundError:
            return []
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("refusing to read symlinked usage log") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                raise ValueError("usage log must be a regular file owned by the current user")
            offset = max(0, st.st_size - MAX_READ_BYTES)
            with os.fdopen(fd, "rb") as fh:
                if offset > 0:
                    fh.seek(offset)
                raw = fh.read(MAX_READ_BYTES)
            fd = -1
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(dir_fd)

    store_norm = os.path.abspath(os.path.expanduser(str(store))) if store else None
    raw_lines = raw.splitlines()
    if offset > 0 and raw_lines:
        raw_lines = raw_lines[1:]
    events = []
    for line in raw_lines:
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        ev_ts = row.get("ts")
        cites = row.get("cites")
        if type(ev_ts) is not int or not isinstance(cites, list):
            continue
        if since_ts is not None and ev_ts < since_ts:
            continue
        if store_norm is not None:
            ev_store = row.get("store")
            if not isinstance(ev_store, str) or os.path.abspath(ev_store) != store_norm:
                continue
        clean_cites = [c for c in cites if isinstance(c, str) and c]
        if not clean_cites and not (include_empty and "session" in row):
            continue
        events.append({
            "ts": ev_ts,
            "source": str(row.get("source", "")),
            "store": str(row.get("store", "")),
            "scope": str(row.get("scope", "")),
            "cites": clean_cites,
            "session": row.get("session") if isinstance(row.get("session"), str) else "",
            "decision_keys": row["decision_keys"] if isinstance(row.get("decision_keys"), list) else [],
        })
    return events


def note_usage_map(*, log_path=None, env=None, days=None, store=None, now_ts=None):
    """Return `(event_count, {note_path: {'recalls': int, 'last_recalled': int, 'sources': [str]}})`."""
    now = int(time.time() if now_ts is None else now_ts)
    since_ts = None if days is None or days <= 0 else now - int(days) * 86400
    events = read_events(log_path=log_path, env=env, since_ts=since_ts, store=store)
    by_note = {}
    for ev in events:
        # Count each note at most once per recall event so multi-line quotes don't inflate recalls.
        seen_in_event = set()
        for ref in ev["cites"]:
            note_path = ref_to_path(ref)
            if not note_path or note_path in seen_in_event:
                continue
            seen_in_event.add(note_path)
            entry = by_note.get(note_path)
            if entry is None:
                entry = {"recalls": 0, "last_recalled": ev["ts"], "sources": set()}
                by_note[note_path] = entry
            entry["recalls"] += 1
            if ev["ts"] > entry["last_recalled"]:
                entry["last_recalled"] = ev["ts"]
            if ev["source"]:
                entry["sources"].add(ev["source"])
    normalized = {
        k: {"recalls": v["recalls"], "last_recalled": v["last_recalled"], "sources": sorted(v["sources"])}
        for k, v in by_note.items()
    }
    return len(events), normalized


def summarize_usage(*, log_path=None, env=None, days=30, top=10, store=None, now_ts=None):
    """Build a structured recall-usage receipt summary."""
    if days is not None and days < 0:
        raise ValueError("--days must be >= 0")
    if top < 1:
        raise ValueError("--top must be >= 1")
    path = _resolve_log_path(log_path, env)
    now = int(time.time() if now_ts is None else now_ts)
    since_ts = None if not days else now - int(days) * 86400
    events = read_events(log_path=path, env=env, since_ts=since_ts, store=store)
    by_source = defaultdict(int)
    by_note = {}
    total_cites = 0
    for ev in events:
        src = ev["source"] or "unknown"
        by_source[src] += 1
        seen_in_event = set()
        for ref in ev["cites"]:
            total_cites += 1
            note_path = ref_to_path(ref)
            if not note_path or note_path in seen_in_event:
                continue
            seen_in_event.add(note_path)
            entry = by_note.get(note_path)
            if entry is None:
                entry = {"path": note_path, "recalls": 0, "last_recalled": ev["ts"], "sources": set()}
                by_note[note_path] = entry
            entry["recalls"] += 1
            if ev["ts"] > entry["last_recalled"]:
                entry["last_recalled"] = ev["ts"]
            entry["sources"].add(src)

    ranked = sorted(by_note.values(), key=lambda x: (-x["recalls"], -x["last_recalled"], x["path"]))
    top_notes = [
        {
            "path": item["path"],
            "recalls": item["recalls"],
            "last_recalled": item["last_recalled"],
            "last_recalled_iso": datetime.fromtimestamp(item["last_recalled"], tz=timezone.utc).strftime("%Y-%m-%d %H:%MZ"),
            "sources": sorted(item["sources"]),
        }
        for item in ranked[:top]
    ]
    return {
        "log_path": str(path),
        "log_exists": path.exists() and not os.path.islink(path),
        "logging_disabled": is_disabled(env),
        "days": days,
        "store_filter": os.path.abspath(os.path.expanduser(str(store))) if store else None,
        "total_events": len(events),
        "total_citations": total_cites,
        "unique_notes": len(by_note),
        "by_source": dict(sorted(by_source.items())),
        "top_notes": top_notes,
    }


def clear_log(*, log_path=None, env=None):
    """Delete the local usage log safely under the writer lock without following symlinks."""
    path = _resolve_log_path(log_path, env)
    try:
        dir_fd = _open_parent_dirfd(path, create=False)
    except FileNotFoundError:
        return False
    try:
        lock_fd = _open_lock(dir_fd, path.name, nonblocking=False)
        try:
            try:
                st = os.lstat(path.name, dir_fd=dir_fd)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("refusing to remove symlinked usage log")
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                raise ValueError("usage log must be a regular file owned by the current user")
            os.unlink(path.name, dir_fd=dir_fd)
            return True
        finally:
            os.close(lock_fd)
    finally:
        os.close(dir_fd)


def format_receipt(summary, *, markdown=False):
    """Format a human-readable or Markdown recall-usage receipt."""
    window = f"last {summary['days']}d" if summary["days"] else "all time"
    if summary["total_events"] == 0:
        msg = f"ColdMemory usage ({window}): 0 recalls recorded yet ({summary['log_path']})."
        if summary["logging_disabled"]:
            msg += " (COLDMEMORY_NO_USAGE_LOG is set)"
        return msg

    headline = (
        f"ColdMemory usage ({window}): {summary['total_events']} recall(s) served "
        f"{summary['unique_notes']} unique note(s) ({summary['total_citations']} citation(s))."
    )
    if markdown:
        lines = [
            f"### ColdMemory Recall-Usage Receipt (`{window}`)",
            "",
            f"- {headline}",
            "",
            "| Note | Recalls | Last Recalled (UTC) | Sources |",
            "|---|---:|---|---|",
        ]
        for row in summary["top_notes"]:
            p = row["path"].replace("`", "'").replace("|", "\\|")
            srcs = ", ".join(row["sources"])
            lines.append(f"| `{p}` | {row['recalls']} | `{row['last_recalled_iso']}` | {srcs} |")
        return "\n".join(lines)

    lines = [headline, "-" * 78, f"{'RECALLS':>7}  {'LAST RECALLED':<17}  {'SOURCES':<18}  NOTE"]
    for row in summary["top_notes"]:
        srcs = ",".join(row["sources"])[:18]
        lines.append(f"{row['recalls']:>7}  {row['last_recalled_iso']:<17}  {srcs:<18}  {row['path']}")
    return "\n".join(lines)


def run(args, *, out=None):
    out = out or sys.stdout
    if args.clear:
        if args.store:
            raise ValueError("--clear cannot be combined with --store (clears the entire usage log)")
        removed = clear_log(log_path=args.log)
        payload = {"cleared": removed, "log_path": str(_resolve_log_path(args.log))}
        if args.json:
            print(json.dumps(payload, indent=2), file=out)
        else:
            msg = f"Cleared usage log: {payload['log_path']}" if removed else f"No usage log found at {payload['log_path']}"
            print(msg, file=out)
        return 0

    summary = summarize_usage(
        log_path=args.log,
        days=args.days,
        top=args.top,
        store=args.store,
    )
    if args.json:
        print(json.dumps(summary, indent=2), file=out)
    else:
        print(format_receipt(summary, markdown=args.markdown), file=out)
    return 0


def used(args):
    if not args.store:
        raise ValueError("--store must name a store")
    if args.last is not None and args.last < 1:
        raise ValueError("--last must be positive")
    events = [e for e in read_events(log_path=args.log, store=args.store, include_empty=True)
              if e["scope"] == args.scope and e["source"] in
              ("hook_UserPromptSubmit", "hook_SessionStart", "hook_PostCompact")]
    if args.last is not None:
        events = [e for e in events if e["source"] == "hook_UserPromptSubmit"][-args.last:]
    elif events:
        session = events[-1]["session"]
        events = [e for e in events if e["session"] == session] if session else events[-1:]

    def unique(field):
        return list(dict.fromkeys(c for e in events for raw in e[field] if (c := _sanitize_cite(raw))))

    cites, keys = unique("cites"), unique("decision_keys")
    if args.format == "json":
        print(json.dumps(dict(citations=cites, decision_keys=keys, events=len(events), logging_disabled=is_disabled())))
    else:
        print("Memories used (recorded hook injections)")
        if is_disabled():
            print("Logging is disabled. Showing previously recorded events only.")
        if keys:
            print("Decision keys: " + ", ".join(keys))
        for ref in cites:
            print(f"- {ref}")
        if not keys and not cites:
            print("No citations recorded.")
    return 0


def register(subparsers):
    from .active_store import default_store

    receipt = subparsers.add_parser("used", help="show citations and decision keys from the latest hook session")
    receipt.add_argument("--store", default=str(default_store()))
    receipt.add_argument("--scope", default="private")
    receipt.add_argument("--log", help="explicit usage JSONL path")
    receipt.add_argument("--last", type=int, metavar="N", help="last N prompt turns across sessions")
    receipt.add_argument("--format", choices=("text", "json"), default="text")
    receipt.set_defaults(run=used)

    sub = subparsers.add_parser(
        "usage",
        help="show local recall-usage receipt (which notes/decisions agents actually recalled)",
    )
    sub.add_argument("--days", type=int, default=30, help="window in days (0 = all time, default: 30)")
    sub.add_argument("--top", type=int, default=10, help="number of top recalled notes to show (default: 10)")
    sub.add_argument("--store", help="filter events to a specific ColdMemory store path")
    sub.add_argument("--log", help="explicit usage JSONL path (default: $XDG_STATE_HOME/coldmemory/usage.jsonl)")
    sub.add_argument("--clear", action="store_true", help="clear the local usage log")
    sub.add_argument("--markdown", action="store_true", help="print a Markdown receipt table")
    sub.add_argument("--json", action="store_true", help="print machine-readable JSON")
    sub.set_defaults(run=run)
    return sub
