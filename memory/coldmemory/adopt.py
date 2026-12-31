"""Queue native agent notes for review without changing the source notes."""

import hashlib
import json
import os
import re
from pathlib import Path

from . import hook_cmd, init_cmd, proposals
from .cartridge_bridge import _open_dirfd, _open_regular_at

_USER_HEADER = re.compile(r"(?:author|source):[ \t]*(?:user|human)", re.I)
_CODEX = "In ~/.codex/config.toml set both keys under [memories]:\nuse_memories = false\ngenerate_memories = false"


def _has_user_source(body):
    lines = body.splitlines()
    if not lines:
        return False
    if lines[0] == "---":
        try:
            lines = lines[1:lines.index("---", 1)]
        except ValueError:
            return False
    else:
        lines = lines[:1]
    return any(_USER_HEADER.fullmatch(line.rstrip()) or re.fullmatch(r"user citation:[ \t]*\S.*", line, re.I)
               for line in lines)


def _read(folder, name, tool, rel):
    path = str(rel / name)
    if not path.isprintable() or "\\" in path:
        raise ValueError("unsafe file name")
    fd, info = _open_regular_at(folder, name, name, missing_msg="note disappeared")
    with os.fdopen(fd, encoding="utf-8-sig") as stream:
        body = stream.read(proposals.LIMITS["body"] + 1)
    if any((ord(c) < 32 or 127 <= ord(c) <= 159) and c not in "\t\n" for c in body):
        raise ValueError("binary note")
    digest = hashlib.sha256(path.encode()).hexdigest()[:16]
    path = proposals._text(path)
    source = f"{tool}: {path} (mtime_ns: {info.st_mtime_ns})"
    unverified = not _has_user_source(body)
    if unverified:
        source += " [unverified agent note: no user source recorded]"
    title = f"{tool}: {Path(path).stem}"[:proposals.LIMITS["title"]]
    row = proposals._fields(title, body, f"Adopted/{tool}/{digest}.md", source)
    row["provenance"] = dict(tool=tool, relative_path=path, mtime_ns=info.st_mtime_ns, unverified_agent_note=unverified)
    return row


def _folders(tool, root, explicit):
    if explicit:
        yield Path(".")
    if tool == "codex":
        yield Path("memories")
        yield Path("memory")
    else:
        if explicit:
            yield Path("memory")
        fd = _open_dirfd(root, allow_system_top=False)
        try:
            with os.scandir(fd) as entries:
                projects = sorted(e.name for e in entries if e.is_dir(follow_symlinks=False))
            for project in projects:
                yield Path(project) / "memory"
        finally:
            os.close(fd)


def _scan(tool, root, explicit):
    root = root.expanduser()
    if ".." in root.parts:
        raise ValueError("source paths cannot contain '..'")
    try:
        os.close(_open_dirfd(root, allow_system_top=False))
    except FileNotFoundError:
        if explicit:
            raise ValueError("requested memory directory does not exist") from None
        return
    for rel in _folders(tool, root, explicit):
        try:
            folder = _open_dirfd(root / rel, allow_system_top=False)
        except FileNotFoundError:
            continue
        except (ValueError, OSError):
            yield None
            continue
        try:
            for name in sorted(os.listdir(folder)):
                if not name.endswith(".md"):
                    continue
                try:
                    row = _read(folder, name, tool, rel)
                except (ValueError, OSError):
                    yield None
                    continue
                yield row
        finally:
            os.close(folder)


def _disable(path):
    if ".." in path.parts:
        raise ValueError("settings path cannot contain '..'")
    hook_cmd._check_no_symlink_target(path)

    def merge(text):
        if not text.strip() and path.exists():
            raise ValueError("invalid JSON in settings file")
        data = hook_cmd._parse_json_object(text, path)
        if data.get("autoMemoryEnabled") is False:
            return text, False
        data["autoMemoryEnabled"] = False
        return json.dumps(data, indent=2, allow_nan=False) + "\n", True

    return init_cmd._apply_file_cas(path, merge)["status"]


def run(args):
    scope, actor = proposals._grant(args, "read")
    roots = [("claude-code", args.claude_dir), ("codex", args.codex_dir)]
    explicit = any(path for _, path in roots)
    if not explicit:
        roots = [("claude-code", Path.home() / ".claude/projects"), ("codex", Path.home() / ".codex")]
    ids, skipped = [], 0
    for tool, root in roots:
        if root is None:
            continue
        for row in _scan(tool, root, explicit):
            if row is None:
                skipped += 1
                continue
            saved = proposals._submit(args.store, scope, row, actor, args.id)
            ids.append(saved["proposal_id"])
    settings = (args.settings_path or hook_cmd._claude_settings_path(env={})).expanduser()
    status = _disable(settings) if args.disable_native else "dry run"
    guidance = f'Claude Code ({status}) {settings}: "autoMemoryEnabled": false\nCodex (manual): {_CODEX}'
    if args.json:
        print(json.dumps(dict(proposals=ids, skipped=skipped, guidance=guidance)))
    else:
        print(f"{len(ids)} notes matched proposals (including existing), {skipped} skipped. "
              "Review with coldmemory proposals list.")
        print(guidance)
    return 0
