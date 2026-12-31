"""Queue native agent notes for review without changing the source notes."""

import hashlib
import json
import os
import re
from pathlib import Path

from . import hook_cmd, init_cmd, proposals
from .cartridge_bridge import _open_dirfd, _open_regular_at
from .redact import MARK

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
    original_path = path
    path = proposals._text(path)
    source = f"{tool}: {path} (mtime_ns: {info.st_mtime_ns})"
    unverified = not _has_user_source(body)
    if unverified:
        source += " [unverified agent note: no user source recorded]"
    title = f"{tool}: {Path(path).stem}"[:proposals.LIMITS["title"]]
    row = proposals._fields(title, body, f"Adopted/{tool}/{digest}.md", source)
    row["provenance"] = dict(tool=tool, relative_path=path, mtime_ns=info.st_mtime_ns, unverified_agent_note=unverified)
    redactions = max(0, path.count(MARK) - original_path.count(MARK))
    redactions += max(0, row["body"].count(MARK) - body.count(MARK))
    return row, redactions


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


def _scan(tool, root, explicit, counts):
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
            counts["skipped"] += 1
            continue
        try:
            for name in sorted(os.listdir(folder)):
                if not name.endswith(".md"):
                    continue
                counts["files_scanned"] += 1
                try:
                    yield _read(folder, name, tool, rel)
                except (ValueError, OSError):
                    counts["skipped"] += 1
        finally:
            os.close(folder)


def _disable(path, *, dry_run):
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

    if dry_run:
        report, _, _ = init_cmd._preflight_file(path, merge)
        return report["status"]
    return init_cmd._apply_file_cas(path, merge)["status"]


def run(args):
    scope, actor = proposals._grant(args, "read")
    roots = [("claude-code", args.claude_dir), ("codex", args.codex_dir)]
    explicit = any(path for _, path in roots)
    if not explicit:
        roots = [("claude-code", Path.home() / ".claude/projects"), ("codex", Path.home() / ".codex")]
    preview = proposals._snapshot(args.store, scope) if args.dry_run else None
    counts = dict(files_scanned=0, skipped=0, duplicates_skipped=0, redactions=0)
    results = []
    for tool, root in roots:
        if root is None:
            continue
        for row, redactions in _scan(tool, root, explicit, counts):
            saved = proposals._submit(args.store, scope, row, actor, args.id, preview=preview)
            if not args.dry_run:
                results.append(saved["proposal_id"])
            elif saved is row:
                counts["redactions"] += redactions
                results.append({key: value for key, value in row.items() if key != "timestamp"})
            else:
                counts["duplicates_skipped"] += 1
    settings = (args.settings_path or hook_cmd._claude_settings_path(env={})).expanduser()
    status = _disable(settings, dry_run=args.dry_run) if args.disable_native else "dry run"
    guidance = f'Claude Code ({status}) {proposals._line(settings)}: "autoMemoryEnabled": false\nCodex (manual): {_CODEX}'
    as_json = args.json or args.format == "json"
    if args.dry_run:
        counts["would_queue"] = len(results)
        counts["native_settings_would_update"] = int(status in ("would update", "would create"))
        if as_json:
            print(json.dumps(dict(dry_run=True, **counts, proposals=results, guidance=guidance)))
        else:
            print("Dry run. No files written.")
            print(", ".join(f"{key}={value}" for key, value in counts.items()))
            for row in results:
                print(f"\n{row['proposal_id']} {row['title']} -> {row['cartridge']}/{row['target_path']}")
                print(f"  source: {row['source']}\n{row['body']}")
            print(guidance)
    elif as_json:
        print(json.dumps(dict(proposals=results, skipped=counts["skipped"], guidance=guidance)))
    else:
        print(f"{len(results)} notes matched proposals (including existing), {counts['skipped']} skipped. "
              "Review with coldmemory proposals list.")
        print(guidance)
    return 0
