"""Read-only, export-first ingest connectors. Every record lands in the quarantine scope as untrusted text."""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from coldmemory.redact import scrub

SCOPE = "quarantine"
TRUST = "untrusted"
MAX_BYTES = 5_000_000


def _created_at(path):
    return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")


def record(source, key, text, created_at):
    text = scrub(text)
    ident = hashlib.sha256(f"{source}\0{key}\0{text}".encode()).hexdigest()[:32]
    return {"id": ident, "source": source, "created_at": created_at, "scope": SCOPE, "trust": TRUST, "text": text}


def files(root, suffixes, skip_dirs=()):
    """Yield regular files under root, never following links out of it."""
    root = Path(root).resolve(strict=True)
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in skip_dirs)
        for name in sorted(names):
            path = Path(folder, name)
            if path.suffix.lower() not in suffixes or path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_BYTES:
                continue
            yield path


def read_text(path):
    return path.read_bytes().decode("utf-8", errors="replace")


def markdown(root, source="markdown"):
    root = Path(root).resolve(strict=True)
    for path in files(root, {".md", ".markdown", ".txt"}):
        text = read_text(path)
        if text.strip():
            rel = path.relative_to(root).as_posix()
            yield record(source, rel, f"# {rel}\n\n{text}", _created_at(path))


def obsidian(root):
    yield from markdown(root, "obsidian")


def jsonl(path, field="text"):
    path = Path(path).resolve(strict=True)
    for number, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        text = row.get(field) if isinstance(row, dict) else None
        if isinstance(text, str) and text.strip():
            created = row.get("created_at") if isinstance(row.get("created_at"), str) else _created_at(path)
            yield record("jsonl", f"{path.name}:{number}", text, created)


def _content_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(part["text"] for part in content
                         if isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text")
                         and isinstance(part.get("text"), str))
    return ""


def _chat_turn(row):
    """Return (role, text, timestamp) for a Claude Code or Codex local transcript line, else None."""
    if not isinstance(row, dict):
        return None
    when = row.get("timestamp") if isinstance(row.get("timestamp"), str) else None
    if row.get("type") in ("user", "assistant") and isinstance(row.get("message"), dict):
        message = row["message"]
        return message.get("role", row["type"]), _content_text(message.get("content")), when
    payload = row.get("payload")
    if row.get("type") == "response_item" and isinstance(payload, dict) and payload.get("type") == "message":
        return payload.get("role"), _content_text(payload.get("content")), when
    return None


def chat_export(root, roles=("user",)):
    root = Path(root).resolve(strict=True)
    paths = [root] if root.is_file() else files(root, {".jsonl"})
    for path in paths:
        for number, line in enumerate(read_text(path).splitlines(), 1):
            try:
                turn = _chat_turn(json.loads(line))
            except json.JSONDecodeError:
                continue
            if turn and turn[0] in roles and turn[1].strip():
                yield record(f"chat:{turn[0]}", f"{path.name}:{number}", turn[1], turn[2] or _created_at(path))


CONNECTORS = {"markdown": markdown, "obsidian": obsidian, "jsonl": jsonl, "chat-export": chat_export}
