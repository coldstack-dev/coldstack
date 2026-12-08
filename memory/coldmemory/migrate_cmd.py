"""Move memories from another memory tool into ColdMemory, switch the old tool off, and undo it on request.

`coldmemory migrate --detect` lists what is on this machine and writes nothing. `--from <tool>` snapshots the
tool's files and every client config it edits into <store>/_migrate/<run-id>/ (0700), writes one scrubbed Markdown
note per memory, sends only the owner's own marked words to the ledger, switches the old tool off, and checks
the result with a real search before it switches anything off. `--undo <run-id>` puts every config the run edited
back byte for byte, and `--purge` deletes only the notes that run created and nobody has edited since.

Switching off edits these client configs, and only entries that run the tool itself (its server name, command or
package, never a value in env): ~/.claude.json, ~/.claude/settings.json (MCP, hooks, enabledPlugins),
~/.cursor/mcp.json, ~/.cursor/hooks.json, ~/.codex/config.toml, ~/.codex/hooks.json, both Claude Desktop configs
and ~/.copilot/mcp-config.json. server-memory entries are switched off only when they point at the file that was
imported. Letta is never switched off: no client config runs it, and its own settings are left alone. Each of
Claude Code, Claude Desktop, Cursor and Codex that had the old tool gets ColdMemory switched on in the same edit,
through the writers `coldmemory init --apply` uses, and `--undo` takes that back too."""

import argparse
import contextlib
import hashlib
import json
import os
import random
import re
import shlex
import sqlite3
import sys
import tomllib
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from . import ledger
from .cartridge_spec import _check_private
from .redact import MARK, scrub

TOOLS = ("claude-mem", "server-memory", "mem0", "letta", "basic-memory", "hindsight")
SECRET_NAMES = ("auth.json", "credentials.json", "harbor.env")
GONE_KEYS = ("is_deleted", "isForgotten", "forgotten", "deleted", "archived")
NOTES_BUNDLE, FOLDERS_BUNDLE, NOTES_LABEL = "migrated", "basic-memory", "migrated"
SERVER_MEMORY = ("@modelcontextprotocol/server-memory", "mcp/memory")
NEEDLE = {"claude-mem": "claude-mem", "mem0": "mem0", "basic-memory": "basic-memory", "hindsight": "hindsight"}
CLAUDE_MEM_BODY = ("title", "subtitle", "narrative", "text", "facts", "files_read", "files_modified")
SUMMARY_PARTS = ("request", "investigated", "learned", "completed", "next_steps")


@dataclass
class Plan:
    tool: str
    notes: list = field(default_factory=list)
    read: int = 0
    deleted: int = 0
    in_place: int = 0
    skipped: dict = field(default_factory=dict)
    turns: list = field(default_factory=list)
    model_rules: list = field(default_factory=list)
    files: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    folders: list = field(default_factory=list)
    unreadable: list = field(default_factory=list)
    notices: list = field(default_factory=list)
    gone: list = field(default_factory=list)

    def skip(self, reason, count=1):
        self.skipped[reason] = self.skipped.get(reason, 0) + count

    @property
    def written(self):
        return sum(note["items"] for note in self.notes) + self.in_place


def _home():
    return Path.home()


def _tilde(path):
    path, home = Path(path), _home()
    return f"~/{path.relative_to(home)}" if path.is_relative_to(home) else str(path)


def _gone(record):
    return isinstance(record, dict) and any(record.get(key) not in (None, False, 0, "", "0", "false")
                                            for key in GONE_KEYS)


def _iso(value):
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)) or str(value).isdigit():
        number = float(value)
        return datetime.fromtimestamp(number / 1000 if number > 1e11 else number, timezone.utc).replace(
            microsecond=0).isoformat()
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).replace(
        microsecond=0).isoformat()


def _part(value, fallback="default"):
    """One safe path segment. A name that had to change gets a short hash so two names never share a file."""
    text = str(value or "").strip()
    safe = re.sub(r"[^\w .@+-]+", "-", text).strip(" .-")[:80]
    if not safe:
        return fallback
    return safe if safe == text else f"{safe}-{hashlib.sha256(text.encode()).hexdigest()[:8]}"


def _slug(text, words=6):
    found = re.findall(r"[a-z0-9]+", str(text).lower())[:words]
    return "-".join(found)[:48] or "item"


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _note(plan, rel, source_id, source_ref, created, project, body, fields, *, items=1, extra=None, head=None):
    meta = [*(head or []), f"migrated_from: {plan.tool}", f"source_id: {_json(str(source_id))}",
            f"source_ref: {_json(source_ref)}", f"created: {_json(created)}", f"project: {_json(project)}"]
    meta += [f"{key}: {_json(value) if not isinstance(value, bool) else str(value).lower()}"
             for key, value in (extra or {}).items()]
    meta.append(f"source_fields: {_json(fields)}")
    plan.notes.append({"rel": rel, "text": "---\n" + "\n".join(meta) + "\n---\n" + body.rstrip() + "\n",
                       "items": items, "source_id": str(source_id)})


@contextlib.contextmanager
def _ro(path):
    db = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True)
    try:
        yield db
    finally:
        db.close()


def _is_sqlite(path):
    with open(path, "rb") as stream:
        return stream.read(16) == b"SQLite format 3\x00"


def _rows(db, table):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
        return []
    db.row_factory = sqlite3.Row
    return [dict(row) for row in db.execute(f'SELECT * FROM "{table}" ORDER BY rowid')]


def _loads(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _bullets(value):
    value = _loads(value)
    if value in (None, "", [], {}):
        return []
    return [f"- {item}" for item in value] if isinstance(value, list) else [f"- {value}"]


def _env_path(name, default):
    value = os.environ.get(name, "")
    return Path(value).expanduser() if value else default


def read_claude_mem(plan, source):
    db_path = Path(source) if source else _env_path("CLAUDE_MEM_DATA_DIR", _home() / ".claude-mem") / "claude-mem.db"
    if not db_path.is_file():
        raise ValueError(f"claude-mem database not found: {db_path}")
    plan.files.append(db_path)
    ref = _tilde(db_path)
    with _ro(db_path) as db:
        sessions = {row.get("memory_session_id"): row.get("project") for row in _rows(db, "sdk_sessions")}
        for row in _rows(db, "observations"):
            plan.read += 1
            project = row.get("project") or sessions.get(row.get("memory_session_id")) or "default"
            created = _iso(row.get("created_at") or row.get("created_at_epoch"))
            title = row.get("title") or f"{row.get('type') or 'observation'} {row['id']}"
            if _gone(row):
                plan.deleted += 1
                plan.gone.append(str(row["id"]))
                continue
            rel = f"imported/claude-mem/{_part(project)}/{created[:10] or 'undated'}-{row['id']}-{_slug(title)}.md"
            body = [f"# {title}", ""]
            body += [row["subtitle"], ""] if row.get("subtitle") else []
            for name in ("narrative", "text"):
                body += [str(row[name]), ""] if row.get(name) else []
            if facts := _bullets(row.get("facts")):
                body += ["## Facts", *facts, ""]
            files = [f"- read: {item[2:]}" for item in _bullets(row.get("files_read"))]
            files += [f"- modified: {item[2:]}" for item in _bullets(row.get("files_modified"))]
            body += ["## Files", *files, ""] if files else []
            rest = {k: v for k, v in row.items() if k not in (*CLAUDE_MEM_BODY, "id", "project", "created_at")}
            _note(plan, rel, row["id"], f"{ref}#observations/{row['id']}", created, project, "\n".join(body), rest,
                  extra={"type": row.get("type") or "observation"})
            if row.get("type") == "decision":
                plan.model_rules.append((created, row.get("narrative") or row.get("text") or title,
                                         f"{ref}#observations/{row['id']}"))
        for row in _rows(db, "session_summaries"):
            plan.read += 1
            project = row.get("project") or sessions.get(row.get("memory_session_id")) or "default"
            created = _iso(row.get("created_at") or row.get("created_at_epoch"))
            session = str(row.get("memory_session_id") or "session")
            if _gone(row):
                plan.deleted += 1
                plan.gone.append(f"summary-{row['id']}")
                continue
            rel = (f"imported/claude-mem/{_part(project)}/sessions/"
                   f"{created[:10] or 'undated'}-{_part(session[:24])}-{row['id']}.md")
            body = [f"# Session {session}", ""]
            for name in SUMMARY_PARTS:
                body += [f"## {name.replace('_', ' ').capitalize()}", str(row[name]), ""] if row.get(name) else []
            rest = {k: v for k, v in row.items() if k not in (*SUMMARY_PARTS, "id", "project", "created_at")}
            _note(plan, rel, f"summary-{row['id']}", f"{ref}#session_summaries/{row['id']}", created, project,
                  "\n".join(body), rest, extra={"type": "session-summary"})
        for row in _rows(db, "user_prompts"):
            if row.get("prompt_text") and not _gone(row):
                plan.turns.append((_iso(row.get("created_at") or row.get("created_at_epoch")), row["prompt_text"],
                                   f"{ref}#user_prompts/{row['id']}"))
    plan.notices.append("claude-mem's background worker (127.0.0.1:37700 and up) may still be running. "
                        "ColdMemory did not stop it.")


def _server_memory_files(configs):
    found = []
    for entry in configs:
        env = entry.get("env") or {}
        if value := env.get("MEMORY_FILE_PATH"):
            path = Path(value).expanduser()
            found.append(path if path.is_absolute() else None)
    found = [p for p in found if p]
    home = _home()
    packages = sorted(home.glob(".npm/_npx/*/node_modules/@modelcontextprotocol/server-memory/dist"))
    prefix = os.environ.get("NPM_CONFIG_PREFIX", "")
    for root in ([Path(prefix) / "lib/node_modules"] if prefix else []) + [home / ".npm-global/lib/node_modules"]:
        packages.append(root / "@modelcontextprotocol/server-memory/dist")
    for package in packages:
        found += [package / "memory.jsonl", package / "memory.json"]
    unique = []
    for path in found:
        if path.is_file() and path not in unique:
            unique.append(path)
    return unique


def read_server_memory(plan, source):
    entries = [entry for _, _, entry in _mcp_entries() if _is_server_memory(entry)]
    files = [Path(source)] if source else _server_memory_files(entries)
    if not files or not files[0].is_file():
        raise ValueError("no server-memory file found; pass --source PATH to its memory.jsonl")
    path = files[0]
    plan.notices += [f"another server-memory file was left alone: {_tilde(other)}" for other in files[1:]]
    plan.files.append(path)
    ref = _tilde(path)
    entities, relations, gone = {}, [], {}
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        plan.read += 1
        try:
            record = json.loads(line)
            kind = record["type"]
        except (ValueError, TypeError, KeyError):
            plan.skip("unreadable line")
            plan.unreadable.append(f"{ref}:{number}: {scrub(line)[:400]}")
            continue
        if _gone(record):
            plan.deleted += 1
            if kind == "entity" and record.get("name"):
                gone[record["name"]] = True
        elif kind == "entity" and record.get("name"):
            entity = entities.setdefault(record["name"], {"lines": [], "observations": [], "fields": [], "type": ""})
            entity["lines"].append(number)
            entity["type"] = entity["type"] or record.get("entityType") or "entity"
            entity["observations"] += list(record.get("observations") or [])
            entity["fields"].append({k: v for k, v in record.items()
                                     if k not in ("type", "name", "entityType", "observations")})
        elif kind == "relation" and record.get("from") and record.get("to"):
            relations.append(record)
        else:
            plan.skip("unknown record type")
            plan.unreadable.append(f"{ref}:{number}: {scrub(line)[:400]}")
    for name in gone:
        if name in entities:
            plan.deleted += len(entities.pop(name)["lines"])
        plan.gone.append(name)
    links = {name: [] for name in entities}
    for rel in relations:
        if {rel["from"], rel["to"]} & gone.keys():
            plan.deleted += 1
            continue
        extra = {k: v for k, v in rel.items() if k not in ("type", "from", "to", "relationType")}
        tail = f" {_json(extra)}" if extra else ""
        hits = [name for name in (rel["from"], rel["to"]) if name in links]
        if not hits:
            plan.skip("relation between unknown entities")
            continue
        if rel["from"] in links:
            links[rel["from"]].append(f"- {rel.get('relationType', 'related')} [[{rel['to']}]]{tail}")
        if rel["to"] in links and rel["to"] != rel["from"]:
            links[rel["to"]].append(f"- [[{rel['from']}]] {rel.get('relationType', 'related')} (incoming){tail}")
        entities[hits[0]].setdefault("relations", 0)
        entities[hits[0]]["relations"] += 1
    for name, entity in entities.items():
        body = [f"# {name}", "", f"Type: {entity['type']}", ""]
        body += ["## Observations", *(f"- {o}" for o in entity["observations"]), ""] if entity["observations"] else []
        body += ["## Relations", *links[name], ""] if links[name] else []
        fields = {"lines": entity["lines"], "extra": [f for f in entity["fields"] if f]}
        _note(plan, f"imported/server-memory/{_part(entity['type'])}/{_part(name)}.md", name,
              f"{ref}#entity/{name}", "", entity["type"], "\n".join(body), fields,
              items=len(entity["lines"]) + entity.get("relations", 0))


def _mem0_dir():
    return _env_path("MEM0_DIR", _home() / ".mem0")


def read_mem0(plan, source):
    folder = _mem0_dir()
    config = folder / "config.json"
    user = "default"
    if config.is_file():
        plan.secrets.append(config)
        try:
            user = str(json.loads(config.read_text(encoding="utf-8")).get("user_id") or user)
        except (OSError, ValueError, AttributeError):
            pass
    path = Path(source) if source else folder / "history.db"
    evidence = [] if source or path.is_file() else sorted(folder.glob("*-plugin/evidence.sqlite3"))
    if evidence:
        return _read_mem0_evidence(plan, evidence, user)
    if not path.is_file():
        raise ValueError(f"mem0 history not found: {path}")
    plan.files.append(path)
    ref = _tilde(path)
    with _ro(path) as db:
        rows = _rows(db, "history")
    chains = {}
    for row in sorted(rows, key=lambda r: (str(_iso(r.get("created_at"))), str(r.get("id")))):
        chains.setdefault(row["memory_id"], []).append(row)
    for memory_id, chain in chains.items():
        plan.read += 1
        text, history, gone = None, [], False
        for row in chain:
            event = str(row.get("event") or "").upper()
            if _gone(row) or event == "DELETE":
                gone = True
                continue
            if text is not None and row.get("new_memory") != text:
                history.append(f"- {_iso(row.get('created_at'))} {event}: was {text}")
            text = row.get("new_memory") if row.get("new_memory") is not None else text
        rel = f"imported/mem0/{_part(user)}/{_part(memory_id)}.md"
        if gone or text is None:
            plan.deleted += 1
            plan.gone.append(str(memory_id))
            continue
        body = [str(text), ""] + (["## History", *history, ""] if history else [])
        events = [{k: v for k, v in row.items() if k not in ("old_memory", "new_memory", "memory_id")}
                  for row in chain]
        _note(plan, rel, memory_id,
              f"{ref}#history/{memory_id}", _iso(chain[0].get("created_at")), user, "\n".join(body),
              {"events": events, "old_memory": [r.get("old_memory") for r in chain]})


def _read_mem0_evidence(plan, paths, user):
    plan.notices.append("No mem0 history.db was found, so only memories that mem0 once showed your assistant "
                        "(its local evidence.sqlite3) were imported. The full set lives in mem0's cloud.")
    seen = set()
    for path in paths:
        plan.files.append(path)
        with _ro(path) as db:
            for row in _rows(db, "retrievals"):
                plan.read += 1
                text = row.get("memory_text")
                if not text:
                    plan.skip("empty retrieval")
                    continue
                memory_id = str(row.get("memory_id") or hashlib.sha256(text.encode()).hexdigest()[:16])
                if memory_id in seen:
                    plan.skip("repeat of an earlier retrieval")
                    continue
                seen.add(memory_id)
                rest = {k: v for k, v in row.items() if k != "memory_text"}
                _note(plan, f"imported/mem0/{_part(user)}/{_part(memory_id)}.md", memory_id,
                      f"{_tilde(path)}#retrievals/{memory_id}", _iso(row.get("created_at")), user, str(text), rest)


def _letta_root():
    return _env_path("LETTA_CONFIG_DIR", _home() / ".letta")


def _split_frontmatter(text):
    lines = text.split("\n")
    if lines and lines[0].strip() == "---" and "---" in [line.strip() for line in lines[1:]]:
        end = [line.strip() for line in lines].index("---", 1)
        return lines[1:end], "\n".join(lines[end + 1:])
    return [], text


def read_letta(plan, source):
    root = Path(source) if source else _letta_root()
    if not root.is_dir():
        raise ValueError(f"Letta folder not found: {root}")
    plan.secrets += [secret for name in SECRET_NAMES for secret in root.rglob(name)]
    plan.notices.append("Letta itself was left switched on: ColdMemory does not edit Letta's settings.")
    memories = [p for p in [*root.glob("agents/*/memory"), *root.glob("lc-local-backend/memfs/*/memory")] if p.is_dir()]
    if root.name == "memory":
        memories = [root]
    if not memories:
        raise ValueError(f"no Letta memory folders under {root}")
    for memory in memories:
        agent = memory.parent.name
        for meta in (memory.parent.parent.parent / "agents" / f"{agent}.json", root / "agents" / f"{agent}.json"):
            try:
                agent = json.loads(meta.read_text(encoding="utf-8")).get("name") or agent
                break
            except (OSError, ValueError, AttributeError):
                continue
        v2 = (memory / "MEMORY.md").is_file()
        for path in sorted(memory.rglob("*.md")):
            rel = path.relative_to(memory)
            if any(part.startswith(".") for part in rel.parts) or path.name in SECRET_NAMES:
                continue
            plan.files.append(path)
            plan.read += 1
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                plan.skip("unreadable file")
                continue
            head, body = _split_frontmatter(text)
            meta = dict(line.partition(":")[::2] for line in head)
            note_rel = f"imported/letta/{_part(agent)}/{_part(memory.parent.name)}/{rel.as_posix()}"
            if _gone({k.strip(): v.strip() for k, v in meta.items()}):
                plan.deleted += 1
                plan.gone.append(f"{memory.parent.name}/{rel.as_posix()}")
                continue
            core = (len(rel.parts) == 1) if v2 else rel.parts[0] == "system"
            stat = path.stat()
            _note(plan, note_rel, f"{memory.parent.name}/{rel.as_posix()}",
                  _tilde(path), _iso(stat.st_mtime), agent, body,
                  {"agent_id": memory.parent.name, "layout": "v2" if v2 else "v1"},
                  extra={"core": True} if core else None, head=[line for line in head if line.strip()])
    for messages in [*root.glob("conversations/*/messages.jsonl"),
                     *root.glob("lc-local-backend/conversations/*/messages.jsonl")]:
        plan.files.append(messages)
        for number, line in enumerate(messages.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("role") != "user":
                continue
            content = row.get("content")
            if isinstance(content, list):
                content = "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
            if isinstance(content, str) and content.strip():
                when = _iso(row.get("created_at") or row.get("date") or row.get("timestamp"))
                plan.turns.append((when, content, f"{_tilde(messages)}:{number}"))


def read_basic_memory(plan, source):
    config = _env_path("BASIC_MEMORY_CONFIG_DIR", _home() / ".basic-memory") / "config.json"
    folders = [Path(source)] if source else []
    if not folders and config.is_file():
        plan.files.append(config)
        projects = (json.loads(config.read_text(encoding="utf-8")) or {}).get("projects") or {}
        for value in projects.values():
            path = value.get("path") if isinstance(value, dict) else value
            if path:
                folders.append(Path(path).expanduser())
    if not folders:
        folders = [_env_path("BASIC_MEMORY_HOME", _home() / "basic-memory")]
    for folder in folders:
        if not folder.is_dir():
            plan.notices.append(f"Basic Memory folder not found, left out: {folder}")
            continue
        plan.folders.append(folder.resolve())
        files = [p for p in sorted(folder.rglob("*.md")) if not any(s.startswith(".") for s in p.relative_to(folder).parts)]
        plan.files += files
        plan.read += len(files)
        plan.in_place += len(files)
    if not plan.folders:
        raise ValueError("no Basic Memory folder found; pass --source PATH")


def _hindsight_tables(path):
    tables = {"memory_units": [], "documents": []}

    def add(name, data):
        rows = data
        if isinstance(data, dict):
            for key in tables:
                if isinstance(data.get(key), list):
                    tables[key] += data[key]
            return
        if isinstance(rows, list):
            tables[name] += [r for r in rows if isinstance(r, dict)]

    def parse(name, text):
        try:
            add(name, json.loads(text))
        except ValueError:
            add(name, [json.loads(line) for line in text.splitlines() if line.strip()])

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for member in archive.namelist():
                if member.endswith((".json", ".jsonl")):
                    name = "memory_units" if "memory_unit" in member else "documents" if "document" in member else ""
                    parse(name or "memory_units", archive.read(member).decode("utf-8", "replace"))
    elif _is_sqlite(path):
        with _ro(path) as db:
            for name in tables:
                tables[name] = _rows(db, name)
    else:
        parse("memory_units", path.read_text(encoding="utf-8"))
    return tables


def read_hindsight(plan, source):
    if not source:
        raise ValueError("export your Hindsight bank first (hindsight-admin export-bank --bank <bank> --output "
                         "bank.zip), then pass --source bank.zip")
    path = Path(source)
    if not path.is_file():
        raise ValueError(f"Hindsight export not found: {path}")
    plan.files.append(path)
    tables = _hindsight_tables(path)
    documents = {str(d.get("id")): d for d in tables["documents"]}
    for unit in tables["memory_units"]:
        plan.read += 1
        meta = _loads(unit.get("metadata"))
        if _gone(unit) or _gone(meta):
            plan.deleted += 1
            if unit.get("id") is not None:
                plan.gone.append(str(unit["id"]))
            continue
        if not unit.get("text") or unit.get("id") is None:
            plan.skip("memory unit without text or id")
            continue
        bank = unit.get("bank_id") or "default"
        fields = {k: v for k, v in unit.items() if k not in ("text", "embedding", "id", "bank_id", "created_at")}
        if (doc := documents.get(str(unit.get("document_id")))) is not None:
            fields["document"] = doc
        _note(plan, f"imported/hindsight/{_part(bank)}/{_part(unit['id'])}.md", unit["id"],
              f"{_tilde(path)}#memory_units/{unit['id']}", _iso(unit.get("created_at")), bank, str(unit["text"]),
              fields, extra={"type": unit.get("fact_type") or "fact"})


READERS = {"claude-mem": read_claude_mem, "server-memory": read_server_memory, "mem0": read_mem0,
           "letta": read_letta, "basic-memory": read_basic_memory, "hindsight": read_hindsight}


def client_configs():
    home = _home()
    return [home / ".claude.json", home / ".claude" / "settings.json", home / ".cursor" / "mcp.json",
            home / ".cursor" / "hooks.json", home / ".codex" / "config.toml", home / ".codex" / "hooks.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".copilot" / "mcp-config.json"]


def _parse(path, raw):
    try:
        text = raw.decode("utf-8")
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _load(path):
    try:
        return _parse(path, path.read_bytes())
    except OSError:
        return None


def _servers(path, data):
    return (data.get("mcp_servers") if path.suffix == ".toml" else data.get("mcpServers")) or {}


def _mcp_entries():
    for path in client_configs():
        data = _load(path) if path.is_file() else None
        for name, entry in (_servers(path, data) if data else {}).items():
            if isinstance(entry, dict):
                yield path, name, entry


def _is_server_memory(entry):
    words = [str(entry.get("command", "")), *map(str, entry.get("args") or [])]
    return any(SERVER_MEMORY[0] in word or word == SERVER_MEMORY[1] for word in words)


def _same_memory_file(entry, source):
    """True when this server-memory entry reads source: its MEMORY_FILE_PATH, or the package default without one."""
    value = (entry.get("env") or {}).get("MEMORY_FILE_PATH")
    if not value:
        return source in [p.resolve() for p in _server_memory_files([])]
    path = Path(value).expanduser()
    return path.is_absolute() and path.resolve() == source


def _matches(tool, name, entry, source=None):
    if tool == "server-memory":
        return _is_server_memory(entry) and (source is None or _same_memory_file(entry, source))
    needle = NEEDLE.get(tool)
    words = [name, str(entry.get("command", "")), *map(str, entry.get("args") or [])]
    return bool(needle) and any(needle in word.lower() for word in words)


def _drop_hooks(value, needle):
    """Hook lists with every entry whose command mentions needle removed; groups left empty go too."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            kept = _drop_hooks(item, needle)
            if not (isinstance(item, (list, dict)) and item and not kept):
                out[key] = kept
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, dict) and needle in str(item.get("command", "")).lower():
                continue
            kept = _drop_hooks(item, needle)
            if isinstance(item, dict) and isinstance(item.get("hooks"), list) and item["hooks"] and not kept.get("hooks"):
                continue
            out.append(kept)
        return out
    return value


def _without_servers(data, names):
    servers = {k: v for k, v in (data.get("mcp_servers") or {}).items() if k not in names}
    return {**{k: v for k, v in data.items() if k != "mcp_servers"}, **({"mcp_servers": servers} if servers else {})}


def _toml_without(path, text, names):
    """text with the [mcp_servers.<name>] tables removed, refused unless it parses to exactly the old config
    minus those servers."""
    from .init_cmd import _parse_toml_header_line, _parse_toml_header_path

    out, skipping = [], False
    for line in text.splitlines(keepends=True):
        if header := _parse_toml_header_line(line):
            keys = _parse_toml_header_path(header[1]) or ()
            skipping = len(keys) >= 2 and keys[0] == "mcp_servers" and keys[1] in names
        if not skipping:
            out.append(line)
    new = "".join(out)
    try:
        same = _without_servers(tomllib.loads(new), ()) == _without_servers(tomllib.loads(text), names)
    except ValueError:
        same = False
    if not same:
        raise ValueError(f"could not cleanly remove {', '.join(sorted(names))} from {path}; nothing was changed. "
                         "Remove it by hand, or pass --no-rewire")
    return new


def config_edits(tool, source=None):
    """(path, old bytes, new bytes, what changed) for every client config that runs tool. Each file is read once
    and parsed from those same bytes."""
    if tool == "letta":
        return []
    needle, edits = NEEDLE.get(tool), []
    source = Path(source).resolve() if source else None
    for path in client_configs():
        if not path.is_file() or path.is_symlink():
            continue
        old = path.read_bytes()
        data = _parse(path, old)
        if data is None:
            continue
        names = [name for name, entry in _servers(path, data).items()
                 if isinstance(entry, dict) and _matches(tool, name, entry, source)]
        changes = [f"removed MCP server {name!r}" for name in names]
        if path.suffix == ".toml":
            if names:
                edits.append((path, old, _toml_without(path, old.decode("utf-8"), set(names)).encode("utf-8"),
                              changes))
            continue
        new = dict(data)
        if changes:
            new["mcpServers"] = {n: e for n, e in data["mcpServers"].items() if n not in names}
        if needle and isinstance(data.get("hooks"), (dict, list)):
            hooks = _drop_hooks(data["hooks"], needle)
            if hooks != data["hooks"]:
                new["hooks"] = hooks
                changes.append(f"removed hooks that run {needle}")
        plugins = data.get("enabledPlugins")
        if needle and isinstance(plugins, dict):
            off = [key for key, on in plugins.items() if on and key.lower().startswith(f"{needle}@")]
            if off:
                new["enabledPlugins"] = {**plugins, **{key: False for key in off}}
                changes += [f"switched plugin {key} off" for key in off]
        if changes:
            edits.append((path, old, (json.dumps(new, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), changes))
    return edits


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _mkdir(path):
    for missing in reversed([p for p in (path, *path.parents) if not p.exists()]):
        missing.mkdir(mode=0o700)


def _atomic(path, data, mode=0o600):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.migrate.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _mirror(base, path):
    path, home = Path(path).absolute(), _home()
    rel = path.relative_to(home) if path.is_relative_to(home) else Path("_root", *path.parts[1:])
    return base / rel


def _copy(src, dest):
    _mkdir(dest.parent)
    if _is_sqlite(src):
        tmp = dest.with_name(f".{dest.name}.tmp")
        os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with _ro(src) as source, contextlib.closing(sqlite3.connect(tmp)) as target:
            source.backup(target)
        os.replace(tmp, dest)
    else:
        _atomic(dest, src.read_bytes())
    os.chmod(dest, 0o600)
    data = dest.read_bytes()
    return {"path": str(src), "copy": str(dest), "size": len(data), "sha256": _sha(data)}


def _run_id(base):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run, number = stamp, 1
    while (base / run).exists():
        number += 1
        run = f"{stamp}-{number}"
    return run


def _key(text, used):
    head, sep, tail = text.partition(":")
    if sep and ledger.KEY.fullmatch(head.strip().lower()) and tail.strip():
        return head.strip().lower(), tail
    named = [word for word in re.findall(r"[a-z0-9]+", text.lower()) if word not in ledger.STOP][:8]
    base = "-".join(named)[:60].strip("-") or "rule"
    key, number = base, 1
    while used.get(key, text) != text:
        number += 1
        key = f"{base}-{number}"
    used[key] = text
    return key, text


def ledger_rules(plan, include_model):
    """(when, key, words, why not, source, author) in the order they were said."""
    rules, used = [], {}
    for when, text, ref in sorted(plan.turns, key=lambda t: t[0]):
        if ledger.RELAYED in text:
            continue
        for rest, why_not in ledger.marked(ledger.owner_words(text)):
            key, words = _key(rest, used)
            rules.append((when, key, words, why_not, ref, f"import:{plan.tool}"))
    if include_model:
        for when, text, ref in sorted(plan.model_rules, key=lambda t: t[0]):
            key, words = _key(text, used)
            rules.append((when, key, words, [], ref, f"import:{plan.tool}:model-summary"))
    return sorted(rules, key=lambda r: r[0])


def _prepare_notes(plan, notes_dir):
    redactions, plan_rows = 0, []
    for note in plan.notes:
        text = scrub(note["text"])
        redactions += text.count(MARK) - note["text"].count(MARK)
        data, path = text.encode("utf-8"), notes_dir / note["rel"]
        state = "new" if not path.exists() else "same" if path.read_bytes() == data else "changed"
        plan_rows.append((note["rel"], path, data, state))
    return plan_rows, redactions


def _samples(plan, rows):
    """(name, the exact file search must cite, scrubbed text) for every imported note, or every Basic Memory file."""
    if rows:
        return [(rel, path.resolve(), _split_frontmatter(data.decode("utf-8"))[1]) for rel, path, data, _ in rows]
    found = []
    for path in plan.files:
        folder = next((f for f in plan.folders if f in path.resolve().parents), None)
        if folder:
            found.append((path.resolve().relative_to(folder).as_posix(), path.resolve(),
                          scrub(path.read_text(encoding="utf-8", errors="replace"))))
    return found


def _verify(store, samples, run_id):
    from .recall_cmd import recall

    checked = []
    for rel, path, text in random.Random(run_id).sample(samples, min(5, len(samples))):
        words = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", text) if w.lower() not in ledger.STOP][:12]
        query = " ".join(words) or rel
        try:
            quotes = recall(query, store=str(store), max_words=400)["quotes"]
        except (OSError, ValueError) as error:
            checked.append({"note": rel, "query": query, "cited": False, "error": str(error)})
            continue
        cited = any(Path(q["ref"].rpartition(":")[0]) == path for q in quotes)
        checked.append({"note": rel, "query": query, "cited": cited})
    return checked


def _check_bundle_owner(store, notes_dir):
    from . import cartridge_spec as spec

    if not (store / NOTES_BUNDLE / "current.json").exists():
        return
    roots = [s.root for s in spec.load(store, NOTES_BUNDLE).sources]
    if roots != [str(notes_dir.resolve())]:
        raise ValueError(f"the {NOTES_BUNDLE} bundle in {store} already indexes {', '.join(roots)}; "
                         f"pass --notes {shlex.quote(roots[0])} or use another --store. Nothing was changed")


def _existing_notes(notes_dir, tool):
    """{source_id: [note paths]} for every note an earlier run imported from tool."""
    found, root = {}, notes_dir / "imported" / tool
    for path in sorted(root.rglob("*.md")) if root.is_dir() else ():
        head = path.read_text(encoding="utf-8", errors="replace").split("\n---\n", 1)[0]
        if mark := re.search(r'^source_id: (".*")$', head, re.M):
            found.setdefault(json.loads(mark[1]), []).append(path)
    return found


def _client(path):
    home = _home()
    if path in (home / ".claude.json", home / ".claude" / "settings.json"):
        return "claude"
    if path.parent in (home / ".cursor", home / ".codex"):
        return path.parent.name[1:]
    return "claude-desktop" if path.name == "claude_desktop_config.json" else None


def _with_coldmemory(edits, store):
    """edits plus ColdMemory switched on, through init's own writers, in every client the old tool was taken from."""
    from .init_cmd import _package_root, _preflight_clients

    clients = list(dict.fromkeys(c for path, *_ in edits if (c := _client(path))))
    if not clients:
        return edits, []
    planned = {path: [old, new, list(changes)] for path, old, new, changes in edits}
    for client, _, ops, *_ in _preflight_clients(clients, store, _package_root(), home=_home(), env={})[0]:
        for path, merge, _ in ops:
            if path not in planned:
                old = path.read_bytes() if path.is_file() else None
                planned[path] = [old, old, []]
            text, changed = merge((planned[path][1] or b"").decode("utf-8"))
            if changed:
                planned[path][1] = text.encode("utf-8")
                planned[path][2].append(f"switched ColdMemory on for {client}")
    return [(path, old, new, changes) for path, (old, new, changes) in planned.items() if new != old], clients


def _has_notes(folder):
    return any(folder.rglob("*.md")) if folder.is_dir() else False


def _retire(store, run):
    """Move the migrated bundle, with its revisions and approvals, into the run's private folder."""
    if (store / NOTES_BUNDLE).exists():
        os.replace(store / NOTES_BUNDLE, run / f"retired-bundle-{_run_id(run)}")
        return True
    return False


def _compile_notes(store, notes_dir, run):
    from . import cartridge_spec as spec
    from .ingest import Source

    if not _has_notes(notes_dir):
        return _retire(store, run) and "retired"
    spec.compile_bundle(store, NOTES_BUNDLE, [Source("obsidian", NOTES_LABEL, str(notes_dir.resolve()))])
    return "compiled"


def _folders_sha(plan):
    digest = hashlib.sha256()
    for path in plan.files:
        digest.update(f"{path}\0{_sha(path.read_bytes())}\n".encode())
    return digest.hexdigest()


def _compile(store, plan, notes_dir, changed, run, folders_sha):
    from . import cartridge_spec as spec
    from .ingest import Source

    done = []
    if (plan.notes or plan.gone) and (changed or not (store / NOTES_BUNDLE / "current.json").exists()):
        if state := _compile_notes(store, notes_dir, run):
            done.append(f"{NOTES_BUNDLE} ({state})")
    earlier = _last_manifest(store, plan.tool, run.name) or {}
    if plan.folders and (earlier.get("folders_sha256") != folders_sha
                         or not (store / FOLDERS_BUNDLE / "current.json").exists()):
        labels, sources = set(), []
        for folder in plan.folders:
            label = _slug(folder.name, 8) if _slug(folder.name, 8) not in labels else _slug(str(folder), 12)
            labels.add(label)
            sources.append(Source("obsidian", label, str(folder)))
        spec.compile_bundle(store, FOLDERS_BUNDLE, sources)
        done.append(FOLDERS_BUNDLE)
    return done


def _last_manifest(store, tool, before=None):
    for manifest in sorted((store / "_migrate").glob("*/MANIFEST.json"), reverse=True):
        if manifest.parent.name == before:
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if data.get("tool") == tool and data.get("result", {}).get("ok"):
            return data
    return None


def _earlier_source(store, tool):
    """The data file an earlier run read, for a rerun after that run switched off the config that named it."""
    sources = (_last_manifest(store, tool) or {}).get("sources", [])
    if len(sources) == 1 and Path(sources[0]["path"]).is_file():
        return sources[0]["path"]
    return None


def _cutoff(since):
    try:
        return _iso(datetime.fromisoformat(since.replace("Z", "+00:00")))
    except ValueError:
        raise ValueError(f"--since must be a date like 2026-11-01, not {since!r}") from None


def _store_path(raw):
    from .hook_cmd import default_store

    return Path(raw).expanduser().absolute() if raw else default_store()


def _ensure_store(store):
    if not store.exists():
        _mkdir(store)
    _check_private(store, directory=True)


def _report(result):
    lines = [f"# ColdMemory migration {result['run_id']}", "", f"From: {result['tool']}", ""]
    c = result["counts"]
    lines += [f"- Read: {c['read']}", f"- Written: {c['written']} ({c['notes_new']} new notes, "
              f"{c['notes_changed']} changed, {c['notes_same']} unchanged)",
              f"- Kept in place: {c['in_place']}", f"- Deleted in {result['tool']} and left out: {c['deleted']}",
              f"- Notes removed because they were deleted in {result['tool']}: {c['notes_removed']}",
              f"- Skipped: {c['skipped']}", *(f"  - {k}: {v}" for k, v in result["skipped"].items()),
              f"- Secrets redacted in notes: {c['redactions']}", f"- Ledger decisions written: {c['ledger']}",
              f"- Reconciled: {'yes' if result['reconciled'] else 'NO'}", ""]
    lines += ["## Client configs", *(f"- {e['path']}: {'; '.join(e['changes'])}" for e in result["configs"]), ""]
    lines += ["## Search check", *(f"- {s['note']}: {'cited' if s['cited'] else 'NOT cited'}"
                                   for s in result["verified"]), ""]
    lines += ["## Unreadable lines", *(f"- `{u}`" for u in result["unreadable"]), ""] if result["unreadable"] else []
    lines += ["## Notices", *(f"- {n}" for n in result["notices"]), ""] if result["notices"] else []
    lines += [f"Undo: `{_undo_command(result)}`", ""]
    return "\n".join(lines)


def _undo_command(result):
    return f"coldmemory migrate --undo {result['run_id']} --store {shlex.quote(result['store'])}"


def _summary(result):
    c = result["counts"]
    if result["dry_run"]:
        head = (f"Dry run, nothing written. Would keep {c['written']} of {c['read']} {result['tool']} memories "
                f"({c['notes_new']} new notes, {c['notes_changed']} changed)")
    else:
        head = f"Kept {c['written']} of {c['read']} {result['tool']} memories"
    parts = [head + (f" ({c['deleted']} you had deleted were left out)" if c["deleted"] else "") + "."]
    if c["notes_removed"]:
        parts.append(f"{'Would remove' if result['dry_run'] else 'Removed'} {c['notes_removed']} earlier imported "
                     f"note(s) you have since deleted in {result['tool']}.")
    if c["skipped"]:
        parts.append(f"Skipped {c['skipped']}: " + ", ".join(f"{v} {k}" for k, v in result["skipped"].items()) + ".")
    if c["redactions"]:
        parts.append(f"Hid {c['redactions']} secret(s) in the notes; the originals stay in the private backup.")
    if c["ledger"]:
        parts.append(f"{c['ledger']} rule(s) in your own words "
                     f"{'would go' if result['dry_run'] else 'went'} into your decisions.")
    verb = "Would switch" if result["dry_run"] else "Switched"
    if result["configs"]:
        parts.append(f"{verb} {result['tool']} off in " + ", ".join(e["path"] for e in result["configs"]) + ".")
    if result["wired"]:
        parts.append(f"{verb} ColdMemory on for " + ", ".join(result["wired"]) + ".")
    if result["verified"]:
        good = sum(s["cited"] for s in result["verified"])
        parts.append(f"Search check: {good} of {len(result['verified'])} sampled notes found and cited.")
    parts += result["notices"]
    if not result["dry_run"]:
        parts.append(f"Undo: {_undo_command(result)}")
    return "\n".join(parts)


def migrate(tool, *, store=None, source=None, notes=None, dry_run=False, rewire=True, ledger_from_observations=False,
            since=None):
    store = _store_path(store)
    notes_dir = Path(notes).expanduser().absolute() if notes else store / "_migrated"
    if since and tool == "basic-memory":
        raise ValueError("--since does not apply to basic-memory: its notes stay where they are and are all searched")
    cutoff = _cutoff(since) if since else None
    _check_bundle_owner(store, notes_dir)
    plan = Plan(tool)
    READERS[tool](plan, str(Path(source).expanduser()) if source else _earlier_source(store, tool))
    if cutoff:
        kept = [n for n in plan.notes if not (m := re.search(r'^created: "(.+)"$', n["text"], re.M)) or m[1] >= cutoff]
        plan.skip("older than --since", sum(n["items"] for n in plan.notes) - sum(n["items"] for n in kept))
        plan.notes = kept
        plan.turns = [t for t in plan.turns if t[0] >= cutoff]
        plan.model_rules = [r for r in plan.model_rules if r[0] >= cutoff]
    for folder in plan.folders:
        if store.resolve() == folder or folder in store.resolve().parents:
            raise ValueError(f"the store ({store}) must be outside every source folder ({folder})")
    rels = [n["rel"] for n in plan.notes]
    if clash := next((rel for rel in rels if rels.count(rel) > 1), None):
        raise ValueError(f"two {tool} memories would be written to the same note ({clash}); nothing was written")
    rows, redactions = _prepare_notes(plan, notes_dir)
    live = {n["source_id"]: notes_dir / n["rel"] for n in plan.notes}
    gone = set(plan.gone) - live.keys()
    stale = [path for sid, paths in _existing_notes(notes_dir, tool).items() for path in paths
             if sid in gone or (sid in live and path != live[sid])]
    rules = ledger_rules(plan, ledger_from_observations)
    edits, wired = ([], [])
    if rewire:
        edits, wired = _with_coldmemory(config_edits(tool, plan.files[0] if tool == "server-memory" else None), store)
    counts = {"read": plan.read, "written": plan.written, "in_place": plan.in_place, "deleted": plan.deleted,
              "skipped": sum(plan.skipped.values()), "redactions": redactions, "ledger": 0,
              "notes_removed": len(stale), **{f"notes_{s}": sum(1 for r in rows if r[3] == s)
                                              for s in ("new", "changed", "same")}}
    result = {"tool": tool, "dry_run": dry_run, "store": str(store), "notes_dir": str(notes_dir), "run_id": None,
              "counts": counts, "skipped": dict(plan.skipped), "notices": list(plan.notices),
              "unreadable": list(plan.unreadable), "verified": [], "bundles": [], "ok": True, "wired": wired,
              "configs": [{"path": str(p), "changes": c} for p, _, _, c in edits],
              "reconciled": plan.read == plan.written + plan.deleted + sum(plan.skipped.values())}
    if dry_run:
        counts["ledger"] = len(rules)
        result["notes"] = [n["rel"] for n in plan.notes]
        return result

    _ensure_store(store)
    base = store / "_migrate"
    _mkdir(base)
    _check_private(base, directory=True)
    run_id = _run_id(base)
    run = base / run_id
    run.mkdir(mode=0o700)
    result["run_id"] = run_id
    manifest = {"run_id": run_id, "tool": tool, "created": ledger.now_iso(), "store": str(store),
                "notes_dir": str(notes_dir), "sources": [], "configs": [], "skipped": [], "notes": []}
    for secret in plan.secrets:
        manifest["skipped"].append({"path": str(secret), "skipped": "secret"})
    for path in dict.fromkeys(plan.files):
        if path.name in SECRET_NAMES or path in plan.secrets:
            manifest["skipped"].append({"path": str(path), "skipped": "secret"})
            continue
        manifest["sources"].append(_copy(path, _mirror(run / "source", path)))
    folders_sha = _folders_sha(plan) if plan.folders else None
    manifest["folders_sha256"] = folders_sha
    _atomic(run / "MANIFEST.json", (_json(manifest) + "\n").encode())

    for rel, path, data, state in rows:
        if state != "same":
            _mkdir(path.parent)
            _atomic(path, data)
        if state == "new":
            manifest["notes"].append({"rel": rel, "sha256": _sha(data)})
    for path in stale:
        path.unlink()
    folder = ledger.book(store, "private")
    for when, key, words, why_not, ref, author in rules:
        before = (folder / f"{key}.md").read_bytes() if (folder / f"{key}.md").exists() else None
        decision = ledger.decide(folder, key, words, source=ref, author=author, decided=when or None, why_not=why_not)
        counts["ledger"] += decision.path.read_bytes() != before
    manifest["ledger_keys"] = sorted({r[1] for r in rules})
    _atomic(run / "MANIFEST.json", (_json(manifest) + "\n").encode())

    failure = "" if plan.written else "nothing was imported"
    if not failure:
        try:
            changed = counts["notes_new"] + counts["notes_changed"] + counts["notes_removed"]
            result["bundles"] = _compile(store, plan, notes_dir, changed, run, folders_sha)
        except (OSError, ValueError) as error:
            failure = f"building the search index failed: {error}"
    if not failure:
        result["verified"] = _verify(store, _samples(plan, rows), run_id)
        if not all(s["cited"] for s in result["verified"]):
            failure = "search did not cite every sampled note"
    if failure:
        result["ok"], result["configs"], result["wired"] = False, [], []
        result["notices"].append(f"{tool} was left switched on because {failure}. Nothing was switched off.")
    else:
        _rewire(run, manifest, edits)
    manifest["result"] = {k: result[k] for k in ("counts", "skipped", "reconciled", "verified", "ok")}
    _atomic(run / "MANIFEST.json", (_json(manifest) + "\n").encode())
    _atomic(run / "report.md", _report(result).encode("utf-8"))
    return result


def _rewire(run, manifest, edits):
    """Back up and check every config first, record the plan in MANIFEST.json, and only then write any of them."""
    writes = []
    for path, old, new, changes in edits:
        if (path.read_bytes() if path.is_file() else None) != old:
            raise ValueError(f"{path} changed during the migration; no client config was edited (backups in {run})")
        if old is None:
            entry, mode = {"path": str(path), "copy": None, "size": 0, "sha256": None}, 0o600
        else:
            entry, mode = _copy(path, _mirror(run / "configs", path)), path.stat().st_mode & 0o7777
            if entry["sha256"] != _sha(old):
                raise ValueError(f"{path} changed while it was backed up; no client config was edited")
        manifest["configs"].append({**entry, "after_sha256": _sha(new), "mode": mode, "changes": changes})
        writes.append((path, new, mode))
    _atomic(run / "MANIFEST.json", (_json(manifest) + "\n").encode())
    for path, new, mode in writes:
        _mkdir(path.parent)
        _atomic(path, new, mode)


def undo(run_id, *, store=None, purge=False):
    store = _store_path(store)
    if not re.fullmatch(r"[0-9TZ-]+", run_id or ""):
        raise ValueError(f"not a migration run id: {run_id!r}")
    run = store / "_migrate" / run_id
    _check_private(run, directory=True)
    manifest = json.loads((run / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["sources"] + manifest["configs"]:
        if entry["copy"] and _sha(Path(entry["copy"]).read_bytes()) != entry["sha256"]:
            raise ValueError(f"backup of {entry['path']} does not match MANIFEST.json; nothing was restored")
    backups = []
    for entry in manifest["configs"]:
        path = Path(entry["path"])
        live = _sha(path.read_bytes()) if path.is_file() else None
        if live == entry["sha256"]:
            continue
        if live != entry["after_sha256"]:
            raise ValueError(f"{path} was edited after the migration, so it was not overwritten and nothing was "
                             f"restored. The original is in {entry['copy'] or 'no file: the migration created it'}")
        backups.append((path, Path(entry["copy"]).read_bytes() if entry["copy"] else None, entry["mode"]))
    for path, data, mode in backups:
        if data is None:
            path.unlink()
        else:
            _atomic(path, data, mode)
    purged, kept = 0, 0
    if purge:
        notes_dir = Path(manifest["notes_dir"])
        _check_bundle_owner(store, notes_dir)
        for note in manifest.get("notes", []):
            path = notes_dir / note["rel"]
            if not path.is_file() or notes_dir.resolve() not in path.resolve().parents:
                continue
            if _sha(path.read_bytes()) != note["sha256"]:
                kept += 1
                continue
            path.unlink()
            purged += 1
        if purged:
            _compile_notes(store, notes_dir, run)
    return {"run_id": run_id, "store": str(store), "restored": [str(p) for p, _, _ in backups], "purged": purged,
            "kept_edited": kept, "ledger_keys": manifest.get("ledger_keys", [])}


INSTALLS = {"claude-mem": lambda: _env_path("CLAUDE_MEM_DATA_DIR", _home() / ".claude-mem"), "mem0": _mem0_dir,
            "letta": _letta_root, "basic-memory": lambda: _env_path("BASIC_MEMORY_CONFIG_DIR", _home() / ".basic-memory"),
            "hindsight": lambda: _home() / ".hindsight"}


def detect():
    found = []
    for tool in TOOLS:
        plan, error = Plan(tool), ""
        try:
            READERS[tool](plan, None)
        except (OSError, ValueError, sqlite3.Error) as exc:
            error = str(exc)
        try:
            wiring = [{"path": str(p), "changes": c} for p, _, _, c in config_edits(tool)]
        except ValueError as exc:
            wiring, error = [], error or str(exc)
        install = [path for path in [INSTALLS[tool]()] if path.exists()] if tool in INSTALLS else []
        data = list(dict.fromkeys(plan.files + plan.folders)) or install
        if plan.read or data or wiring:
            found.append({"tool": tool, "items": plan.read, "deleted": plan.deleted, "wiring": wiring,
                          "data": [str(p) for p in data][:5], **({"note": error} if error else {})})
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(prog="coldmemory migrate", description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--detect", action="store_true", help="list memory tools found here; writes nothing")
    mode.add_argument("--from", dest="tool", choices=TOOLS, help="the tool to move memories from")
    mode.add_argument("--undo", metavar="RUN_ID", help="restore every client config a run edited")
    parser.add_argument("--store", help="ColdMemory store (default: ~/.local/share/coldmemory)")
    parser.add_argument("--source", help="the tool's data file or folder, when it is not in the usual place")
    parser.add_argument("--notes", help="folder for imported notes (default: <store>/_migrated)")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and write nothing, not even a backup")
    parser.add_argument("--backup", action="store_true", help="accepted for scripts; the backup is always taken")
    parser.add_argument("--no-rewire", action="store_true", help="leave every client config as it is")
    parser.add_argument("--ledger-from-observations", action="store_true",
                        help="also send the old tool's model-written decisions to the ledger, marked as summaries")
    parser.add_argument("--since", help="only memories created on or after this date (YYYY-MM-DD)")
    parser.add_argument("--purge", action="store_true", help="with --undo, also delete the notes that run wrote")
    parser.add_argument("--json", action="store_true", help="print the result as one JSON object")
    args = parser.parse_args(argv)
    try:
        if args.detect:
            result = detect()
            text = "\n".join(f"{r['tool']}: {r['items']} memories" + (f" ({r['deleted']} deleted)" if r["deleted"] else "")
                             + (f"\n  {r['note']}" if r.get("note") and not r["items"] else "")
                             + "".join(f"\n  wired in {w['path']}" for w in r["wiring"]) for r in result)
            text = text or "No other memory tools found."
        elif args.undo:
            result = undo(args.undo, store=args.store, purge=args.purge)
            text = (f"Restored {len(result['restored'])} client config file(s) from run {args.undo}"
                    + "".join(f"\n  {p}" for p in result["restored"])
                    + (f"\nDeleted {result['purged']} imported note(s)." if args.purge else
                       "\nImported notes were kept; add --purge to delete them.")
                    + (f"\nKept {result['kept_edited']} note(s) edited since the migration." if result["kept_edited"]
                       else "")
                    + (f"\nDecisions it wrote stay in your ledger: {', '.join(result['ledger_keys'])}"
                       if result["ledger_keys"] else ""))
        else:
            result = migrate(args.tool, store=args.store, source=args.source, notes=args.notes, dry_run=args.dry_run,
                             rewire=not args.no_rewire, ledger_from_observations=args.ledger_from_observations,
                             since=args.since)
            text = _summary(result)
    except (OSError, ValueError, sqlite3.Error, zipfile.BadZipFile) as error:
        print(f"coldmemory migrate: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, default=str) if args.json else text)
    return 0 if args.detect or args.undo or (result["reconciled"] and result["ok"]) else 1
