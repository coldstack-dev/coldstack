"""Owner turns from T3 Code's statev2.sqlite into turns.jsonl, plus the canonical owner store.

The database is opened read-only. Changed threads are found first; each one's new user-role messages are then read
through the partial index orchestration_v2_projection_messages_latest_user_idx, never by a global updated_at scan of
the messages table (a full scan of a 23 GB table). Only messages the owner typed (payload createdBy == "user") are
kept; messages sent by agents and relayed turns are dropped. The cursor file holds the newest thread updated_at seen
("last_poll"), per thread the last updated_at read with the message ids read at that exact updated_at, and ("hooks")
which T3 message each id-less hook capture already stood for, so one capture never covers two messages.
"""

import hashlib
import json
import os
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ledger
from .active_store import fallback_store
from .redact import scrub

THREADS_SQL = ("SELECT thread_id, updated_at FROM orchestration_v2_projection_threads "
               "WHERE updated_at >= ? ORDER BY updated_at ASC")
MESSAGES_SQL = ("SELECT message_id, updated_at, payload_json FROM orchestration_v2_projection_messages "
                "WHERE thread_id = ? AND role = 'user' AND updated_at >= ? ORDER BY updated_at ASC, message_id ASC")
RECENT_THREADS_SQL = ("SELECT thread_id, project_id, title, updated_at FROM orchestration_v2_projection_threads "
                      "WHERE updated_at >= ? AND deleted_at IS NULL AND trim(title) != '' AND coalesce(CASE WHEN "
                      "json_valid(payload_json) THEN json_extract(payload_json, '$.lineage.relationshipToParent') END, "
                      "'') != 'subagent' ORDER BY updated_at DESC")
PROJECT_TABLES = ("orchestration_v2_projection_projects", "projection_projects")
STAMP = "%Y-%m-%dT%H:%M:%S.%f"
HOOK_MEMORY = timedelta(days=1)


def default_t3_db_path(home=None, env=None):
    """T3 Code's state database: $COLDMEMORY_T3_DB, else ~/.t3/userdata/statev2.sqlite."""
    env = os.environ if env is None else env
    if env.get("COLDMEMORY_T3_DB"):
        return Path(env["COLDMEMORY_T3_DB"]).expanduser()
    return (Path.home() if home is None else Path(home)) / ".t3" / "userdata" / "statev2.sqlite"


def _connect(db_path):
    return sqlite3.connect(f"{Path(db_path).absolute().as_uri()}?mode=ro", uri=True)


def read_t3_recent_threads(db_path, *, days=5, now=None):
    """{workspace root (or project id when T3 has no projects table): [{thread_id, title, updated_at}, ...]} for
    titled, non-subagent threads updated in the last `days` days, newest first. Reads only the threads and projects
    tables, read-only."""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).astimezone(timezone.utc).strftime(STAMP)[:-3] + "Z"
    db = _connect(db_path)
    try:
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        roots = {}
        for table in (t for t in PROJECT_TABLES if t in tables):
            roots = dict(db.execute(f"SELECT project_id, workspace_root FROM {table} WHERE deleted_at IS NULL"))
            break
        found = {}
        for thread_id, project_id, title, updated in db.execute(RECENT_THREADS_SQL, (since,)):
            found.setdefault(roots.get(project_id) or project_id, []).append(
                {"thread_id": thread_id, "title": title, "updated_at": updated})
    finally:
        db.close()
    return found


def _project_roots(db):
    tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    for table in (t for t in PROJECT_TABLES if t in tables):
        return dict(db.execute(f"SELECT project_id, workspace_root FROM {table}"))
    return {}


def read_project_roots(db_path):
    """{T3 project id: workspace root}, read-only."""
    db = _connect(db_path)
    try:
        return _project_roots(db)
    finally:
        db.close()


def read_thread_projects(db_path, thread_ids):
    """{thread id: (workspace root or None, project id or None)} for the given T3 threads, titled or not, read-only."""
    ids = sorted(set(thread_ids))
    if not ids:
        return {}
    db = _connect(db_path)
    try:
        roots = _project_roots(db)
        marks = ",".join("?" * len(ids))
        rows = db.execute("SELECT thread_id, project_id FROM orchestration_v2_projection_threads "
                          f"WHERE thread_id IN ({marks})", ids).fetchall()
    finally:
        db.close()
    return {thread_id: (roots.get(project_id), project_id) for thread_id, project_id in rows}


def canonical_owner_store(home=None, env=None):
    """The one writable owner store: $XDG_DATA_HOME/coldmemory/owner or ~/.local/share/coldmemory/owner."""
    return Path(fallback_store(home, env)) / "owner"


def migrate_legacy_ledgers(sources, dest):
    """Merge decisions from legacy ledger folders into <dest>/ledger and turn Claude MEMORY.md lines into staging
    candidates in <dest>/staging/claude-memory.jsonl. Each key keeps its newest decision across all sources (ties
    broken by a hash of the words), written once through ledger.decide, which never replaces a newer one in force;
    a rerun changes nothing. Candidates are never promoted here."""
    dest = Path(dest)
    book = dest / "ledger"
    done = {"decisions": 0, "skipped": 0, "candidates": 0}
    newest = {}
    for source in map(Path, sources):
        if source.is_file() and source.name == "MEMORY.md":
            done["candidates"] += _stage_memory_lines(source, dest / "staging")
            continue
        for d in ledger.load(source):
            rank = (ledger._seconds(d.decided), hashlib.sha256(d.quote.encode()).hexdigest())
            if d.key not in newest or rank > newest[d.key][0]:
                newest[d.key] = (rank, d)
    for key, (rank, d) in sorted(newest.items()):
        old = ledger._read(book / f"{key}.md")
        if old and (ledger._seconds(old.decided), hashlib.sha256(old.quote.encode()).hexdigest()) >= rank:
            done["skipped"] += 1
            continue
        new = ledger.decide(book, key, d.quote, source=d.source, author=d.author, decided=d.decided,
                            why_not=d.why_not, locked=d.locked)
        if new is not None and ledger._seconds(new.decided) < ledger._seconds(d.decided):
            new = _restamp(book, new, d.decided)
        changed = new is not None and (old is None or (new.quote, new.decided) != (old.quote, old.decided))
        done["decisions" if changed else "skipped"] += 1
    return done


def _restamp(book, decision, decided):
    """The same words decided again later: carry the later date, so an older decision can never replace it."""
    with ledger._locked(book):
        text = decision.path.read_text(encoding="utf-8")
        ledger._write(decision.path, text.replace(f"\ndecided: {decision.decided}\n", f"\ndecided: {decided}\n", 1))
    return ledger._read(decision.path)


def _stage_memory_lines(memory_md, staging):
    path = staging / "claude-memory.jsonl"
    with ledger._locked(staging):
        seen = {row.get("quote") for row in _rows(path)}
        added = []
        for number, line in enumerate(memory_md.read_text(encoding="utf-8").splitlines(), 1):
            quote = ledger._one_line(line.strip()[1:]) if line.strip()[:1] in ("-", "*") else ""
            if quote and quote not in seen:
                seen.add(quote)
                added.append({"quote": quote, "source": f"{memory_md}:{number}", "status": "candidate"})
        _append(path, added)
    return len(added)


def _rows(path):
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _append(path, rows):
    if not rows:
        return
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as out:
        out.writelines(json.dumps(row) + "\n" for row in rows)


def _utc(stamp):
    when = datetime.fromisoformat(stamp)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _minute_key(text, when, shift=0):
    """Fallback dedupe key for a turn without a message id: sha256 of its normalized text plus its minute."""
    digest = hashlib.sha256(" ".join(scrub(text).lower().split()).encode()).hexdigest()[:16]
    minute = _utc(when).astimezone(timezone.utc) + timedelta(minutes=shift)
    return f"{digest}:{minute.strftime('%Y-%m-%dT%H:%M')}"


def _known_keys(path):
    """Message-id keys already written, and a count of id-less rows (hook captures) per text-and-minute key."""
    keys, keyless = set(), Counter()
    for row in _rows(path):
        if row.get("key"):
            keys.add(row["key"])
        elif row.get("quote") and row.get("when"):
            keyless[_minute_key(row["quote"], row["when"])] += 1
    return keys, keyless


def _load_cursor(path):
    try:
        cursor = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"last_poll": "", "threads": {}, "hooks": {}}
    if not isinstance(cursor, dict) or not isinstance(cursor.get("threads"), dict):
        return {"last_poll": "", "threads": {}, "hooks": {}}
    hooks = cursor.get("hooks") if isinstance(cursor.get("hooks"), dict) else {}
    return {"last_poll": str(cursor.get("last_poll") or ""), "threads": cursor["threads"],
            "hooks": {str(k): v for k, v in hooks.items() if isinstance(v, str)}}


def _since(last_poll, lookback_sec):
    try:
        return (_utc(last_poll) - timedelta(seconds=lookback_sec)).astimezone(timezone.utc).strftime(STAMP)[:-3] + "Z"
    except ValueError:
        return ""


def _thread_cursor(saved, since):
    """(last updated_at, message ids already read at that updated_at); a new thread starts at the poll window."""
    if isinstance(saved, list) and len(saved) == 2 and isinstance(saved[0], str) and isinstance(saved[1], list):
        return saved[0], [str(i) for i in saved[1]]
    return since, []


def ingest_t3_sqlite(db_path, out_turns_path, cursor_path, *, lookback_sec=300):
    """Append the owner's new T3 messages to out_turns_path and advance the cursor. Returns counts only."""
    out_turns_path, cursor_path = Path(out_turns_path), Path(cursor_path)
    cursor = _load_cursor(cursor_path)
    stats = {"threads": 0, "user_rows": 0, "agent_rows": 0, "duplicates": 0, "ingested": 0}
    found = []
    db = _connect(db_path)
    try:
        since = _since(cursor["last_poll"], lookback_sec)
        threads = db.execute(THREADS_SQL, (since,)).fetchall()
        for thread_id, thread_updated in threads:
            stats["threads"] += 1
            cursor["last_poll"] = max(cursor["last_poll"], thread_updated)
            last_ts, seen = _thread_cursor(cursor["threads"].get(thread_id), since)
            for message_id, updated, payload_json in db.execute(MESSAGES_SQL, (thread_id, last_ts)):
                if updated == last_ts and message_id in seen:
                    continue
                if updated != last_ts:
                    last_ts, seen = updated, []
                seen.append(message_id)
                stats["user_rows"] += 1
                try:
                    payload = json.loads(payload_json)
                except ValueError:
                    payload = None
                payload = payload if isinstance(payload, dict) else {}
                text = str(payload.get("text") or "").encode("utf-8", "replace").decode("utf-8").strip()
                if payload.get("createdBy") != "user" or ledger.RELAYED in text:
                    stats["agent_rows"] += 1
                    continue
                if text:
                    when = payload.get("createdAt")
                    try:
                        _utc(when)
                    except (TypeError, ValueError):
                        when = updated
                    found.append((when, thread_id, message_id, text))
            cursor["threads"][thread_id] = [last_ts, seen]
    finally:
        db.close()
    ledger._mkdir(out_turns_path.parent)
    with ledger._locked(out_turns_path.parent):
        known, keyless = _known_keys(out_turns_path) if found else (set(), Counter())
        known |= cursor["hooks"].keys()
        keyless.subtract(cursor["hooks"].values())
        rows = []
        from .memory_control import blocker, skip_capture
        blocks = blocker(out_turns_path.parent)
        for when, thread_id, message_id, text in found:
            if skip_capture(blocks, text):
                continue
            key = f"t3:{message_id}"
            hook_row = next((k for k in (_minute_key(text, when, m) for m in (0, -1, 1)) if keyless[k] > 0),
                            None) if +keyless else None
            if key in known or hook_row:
                if hook_row and key not in known:
                    keyless[hook_row] -= 1
                    cursor["hooks"][key] = hook_row
                    known.add(key)
                stats["duplicates"] += 1
                continue
            known.add(key)
            rows.append({"when": _utc(when).astimezone(timezone.utc).replace(microsecond=0).isoformat(),
                         "quote": scrub(text), "source": f"t3:{thread_id}", "key": key})
        _append(out_turns_path, rows)
        stats["ingested"] = len(rows)
    cursor["hooks"] = _recent_hooks(cursor["hooks"], cursor["last_poll"])
    ledger._mkdir(cursor_path.parent)
    ledger._write(cursor_path, json.dumps(cursor, sort_keys=True))
    return stats


def _recent_hooks(hooks, last_poll):
    try:
        oldest = (_utc(last_poll) - HOOK_MEMORY).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M")
    except ValueError:
        return hooks
    return {key: hook for key, hook in hooks.items() if hook.partition(":")[2] >= oldest}
