"""Copy Claude Code and Codex transcripts into Markdown notes, reading only the bytes appended since the last run.

Memory stays flat however large the transcripts are: files are read line by line from a saved byte offset, and a
line longer than MAX_LINE is skipped without being held. Only user and assistant text is kept, secrets are scrubbed,
and each note part stays under ingest.MAX_BYTES so `compile --source obsidian:<out>` can read it.
"""

import fcntl
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from .ingest import SKIP_DIRS
from .redact import scrub

MAX_LINE = 8 << 20
MAX_TEXT = 1_000_000
MAX_BODY = 256 << 10
PART_BYTES = 512 << 10
HEAD = 4096
TEXT_TYPES = ("text", "input_text", "output_text")
INJECTED_TAGS = ("system-reminder", "command-name", "command-message", "command-args", "command-contents",
                 "local-command-stdout", "local-command-stderr", "local-command-caveat", "bash-input", "bash-stdout",
                 "bash-stderr", "task-notification", "user-prompt-submit-hook", "environment_context",
                 "user_instructions", "turn_aborted")
_INJECTED = re.compile(r"(\s*<(%s)(\s[^>]*)?>.*?</\2>)+\s*" % "|".join(INJECTED_TAGS), re.S)


def default_roots():
    return [Path.home() / ".claude" / "projects", Path.home() / ".codex" / "sessions"]


def default_out():
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "coldmemory-sessions"


def _text(content):
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    return "\n".join(item["text"] for item in content
                     if isinstance(item, dict) and item.get("type") in TEXT_TYPES and isinstance(item.get("text"), str))


def _injected(text):
    return text.startswith("# AGENTS.md instructions") or (
        text.startswith("<") and text.endswith(">") and _INJECTED.fullmatch(text) is not None)


def message(row):
    """(role, timestamp, text) for a Claude Code or Codex user/assistant text message, else None."""
    if not isinstance(row, dict) or row.get("isMeta"):
        return None
    if row.get("type") in ("user", "assistant") and isinstance(row.get("message"), dict):
        role, content = row["type"], row["message"].get("content")
    elif row.get("type") == "response_item" and isinstance(row.get("payload"), dict) \
            and row["payload"].get("type") == "message" and not row["payload"].get("isMeta"):
        role, content = row["payload"].get("role"), row["payload"].get("content")
    else:
        return None
    text = _text(content).strip()
    if role not in ("user", "assistant") or not text or _injected(text):
        return None
    return role, _when(row.get("timestamp")), text


def _when(value):
    try:
        return datetime.fromisoformat(value).isoformat() if isinstance(value, str) and len(value) <= 40 else ""
    except ValueError:
        return ""


def _lines(stream):
    """Yield (line or None, size) for complete lines; stop at a partial last line so the next run retries it."""
    while True:
        line = stream.readline(MAX_LINE)
        if line.endswith(b"\n"):
            yield line, len(line)
            continue
        if len(line) < MAX_LINE:
            return
        size = len(line)
        while not line.endswith(b"\n"):
            line = stream.readline(MAX_LINE)
            if not line:
                return
            size += len(line)
        yield None, size


def _escape(name):
    """Keep names visible to compile (no leading dot) without letting two names collide."""
    if name in SKIP_DIRS:
        return "_p" + name
    return "_" + {".": "d", "_": "u"}[name[0]] + name[1:] if name[:1] in (".", "_") else name


def _note(out, label, root, path, part):
    rel = [_escape(p) for p in path.relative_to(root).parts]
    return out.joinpath(label, *rel, f"{part}.md")


def _forget(out, label, root, path, first=1):
    part = first
    while (note := _note(out, label, root, path, part)).exists():
        note.unlink()
        part += 1


def _render(role, when, text):
    body = scrub(text[:MAX_TEXT]).encode("utf-8", "replace")
    if len(text) > MAX_TEXT or len(body) > MAX_BODY:
        body = body[:MAX_BODY - 13].decode("utf-8", "ignore").encode() + b"\n\n[truncated]"
    return f"## {role}{' · ' + when if when else ''}\n\n".encode() + body + b"\n\n"


def _parse(line, counts):
    """The Markdown for one transcript line, or None."""
    found = None
    if line is None:
        counts["skipped_lines"] += 1
    elif b'"role"' in line:
        try:
            found = message(json.loads(line))
        except ValueError:
            counts["skipped_lines"] += 1
    return _render(*found) if found else None


def _open_part(out, label, root, path, part, part_bytes):
    """Open a note part cut back to its committed size, so a run that stopped early is replayed, not duplicated."""
    target = _note(out, label, root, path, part)
    _mkdir(target.parent)
    note = open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "wb")
    note.truncate(part_bytes)
    note.seek(part_bytes)
    if not part_bytes:
        header = f"# {scrub(path.name)}\n\nsource: {scrub(str(path))}\n\n".encode("utf-8", "replace")
        note.write(header)
        part_bytes = len(header)
    return note, part_bytes


def _mkdir(path):
    if not path.is_dir():
        _mkdir(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)


def _seen(stream, offset):
    """Fingerprint of the first and last 4 KiB already read: an append keeps it, most rewrites change it."""
    first = stream.read(min(offset, HEAD))
    stream.seek(max(offset - HEAD, 0))
    return hashlib.sha256(first + stream.read(offset - stream.tell())).hexdigest()


def _state(out):
    db = sqlite3.connect(out / ".sessions.sqlite3")
    db.execute("CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, mtime INTEGER, seen TEXT, "
               "offset INTEGER, part INTEGER, part_bytes INTEGER)")
    return db


def ingest(roots=None, out=None):
    out = Path(out or default_out()).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.mkdir(mode=0o700, exist_ok=True)
    counts = dict(files=0, changed=0, messages=0, bytes_read=0, skipped_lines=0)
    with open(os.open(out / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(f"another sessions run is writing {out}") from None
        db = _state(out)
        try:
            for root in roots or default_roots():
                root = Path(root).expanduser()
                if not root.is_dir():
                    continue
                root = root.resolve()
                digest = hashlib.sha256(os.fsencode(root)).hexdigest()[:12]
                label = f"{digest}-{_escape(root.name or 'root')}"
                for path in root.rglob("*.jsonl"):
                    if path.is_symlink() or not path.is_file():
                        continue
                    counts["files"] += 1
                    _ingest_file(db, out, label, root, path, counts)
        finally:
            db.close()
    return counts


def _ingest_file(db, out, label, root, path, counts):
    key = _note(out, label, root, path, 1).parent.relative_to(out).as_posix()
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        saved = db.execute("SELECT mtime, seen, offset, part, part_bytes FROM files WHERE path = ?", (key,)).fetchone()
        if saved and saved[0] == info.st_mtime_ns and saved[2] == info.st_size:
            return
        if saved and (info.st_size < saved[2] or _seen(stream, saved[2]) != saved[1]):
            saved = None
        if not saved:
            _forget(out, label, root, path)
        offset, part, part_bytes = saved[2:] if saved else (0, 1, 0)
        counts["changed"] += 1
        note = None
        stream.seek(offset)
        try:
            for line, size in _lines(stream):
                found = _parse(line, counts)
                if found:
                    if part_bytes and part_bytes + len(found) > PART_BYTES:
                        if note:
                            note.close()
                        note, part, part_bytes = None, part + 1, 0
                    if note is None:
                        note, part_bytes = _open_part(out, label, root, path, part, part_bytes)
                    note.write(found)
                    part_bytes += len(found)
                    counts["messages"] += 1
                offset += size
                counts["bytes_read"] += size
        finally:
            if note:
                note.close()
            _forget(out, label, root, path, part + 1)
            stream.seek(0)
            with db:
                db.execute("INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?, ?, ?)",
                           (key, info.st_mtime_ns, _seen(stream, offset), offset, part, part_bytes))
