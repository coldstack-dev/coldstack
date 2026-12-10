"""Reversible diet for CLAUDE.md / AGENTS.md: move cold sections into indexed ColdMemory notes (`coldmemory slim`)."""

import hashlib
import json
import math
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from . import ingest, usage

KEEP_MARK = "<!-- coldmemory:keep -->"
BEGIN, END = "<!-- coldmemory:slim:begin -->", "<!-- coldmemory:slim:end -->"
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LINE = re.compile(r":(\d+)(?:-(\d+))?$")


def tokens(text):
    return math.ceil(len(text) / 4)


def parse(text):
    """Split Markdown into a preamble plus level-2 sections, ignoring headings inside code fences."""
    parts = [{"heading": None, "start": 1, "lines": []}]
    fence = None
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        found = _FENCE.match(line)
        if found and fence is None:
            fence = found.group(1)
        elif found and fence and found.group(1)[0] == fence[0] and len(found.group(1)) >= len(fence) \
                and line.strip() == found.group(1):
            fence = None
        elif fence is None and line.startswith("## "):
            parts.append({"heading": line[3:].strip(), "start": number, "lines": []})
        parts[-1]["lines"].append(line)
    for part in parts:
        part["text"] = "".join(part["lines"])
        part["end"] = part["start"] + max(len(part["lines"]), 1) - 1
        part["tokens"] = tokens(part["text"])
    return parts


def _slug(heading, taken):
    base = re.sub(r"[^a-z0-9]+", "-", heading.lower()).strip("-")[:60] or "section"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    taken.add(name)
    return name


def _same(ref_path, target):
    if not ref_path:
        return False
    target = str(target)
    return ref_path == target or (not os.path.isabs(ref_path) and target.endswith("/" + ref_path.lstrip("./")))


def _hits(events, file_path, part, note_path):
    count = 0
    for event in events:
        for ref in event["cites"]:
            path = usage.ref_to_path(ref)
            if _same(path, note_path):
                count += 1
            elif _same(path, file_path) and (found := _LINE.search(ref)):
                first = int(found.group(1))
                last = int(found.group(2) or first)
                if first <= part["end"] and last >= part["start"]:
                    count += 1
    return count


def plan(text, file_path, notes_dir, events, *, min_tokens=80, keep=()):
    parts = parse(text)
    taken = {p.stem for p in Path(notes_dir).glob("*.md")} if Path(notes_dir).is_dir() else set()
    known = any(_same(usage.ref_to_path(ref), file_path) for event in events for ref in event["cites"])
    for part in parts[1:]:
        part["slug"] = _slug(part["heading"], taken)
        part["hits"] = _hits(events, file_path, part, Path(notes_dir) / f"{part['slug']}.md")
        if KEEP_MARK in part["text"]:
            part["reason"] = "marker"
        elif any(p.lower() in part["heading"].lower() for p in keep):
            part["reason"] = "--keep"
        elif part["tokens"] < min_tokens:
            part["reason"] = "small"
        elif part["hits"]:
            part["reason"] = "used"
        elif len(part["text"].encode("utf-8")) + 512 > ingest.MAX_BYTES:
            part["reason"] = "too big to index"
        elif not known:
            part["reason"] = "no usage receipts for this file yet"
        else:
            part["reason"] = "cold"
        part["action"] = "MOVE" if part["reason"] == "cold" else "KEEP"
    parts[0].update(slug=None, hits=0, reason="preamble", action="KEEP")
    return parts


def render(parts):
    kept = [p["text"] for p in parts if p["action"] == "KEEP"]
    moved = [p for p in parts if p["action"] == "MOVE"]
    if not moved:
        return "".join(kept)
    body = "".join(kept)
    if body and not body.endswith("\n"):
        body += "\n"
    if body and not body.endswith("\n\n"):
        body += "\n"
    index = [BEGIN, "## Moved to ColdMemory", "",
             "These sections were moved out of this file. Ask ColdMemory for them (`memory_ask` or "
             "`coldmemory ask \"<question>\"`); answers quote the moved notes with live file:line:", ""]
    index += [f"- {p['heading']}" for p in moved]
    index += ["", "Undo: `coldmemory slim --restore`.", END, ""]
    return body + "\n".join(index)


def _count(text):
    return {"lines": len(text.splitlines()), "tokens": tokens(text)}


def _atomic(path, data, mode=0o600):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _private_dir(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"refusing symlinked folder {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def _target(args):
    if args.file:
        return Path(os.path.abspath(os.path.expanduser(args.file)))
    for name in ("CLAUDE.md", "AGENTS.md"):
        if os.path.lexists(name) and not os.path.islink(name):
            return Path(os.path.abspath(name))
    return None


def _paths(store, file_path, notes_dir):
    key = hashlib.sha256(str(file_path).encode()).hexdigest()[:16]
    bundle_id = f"slim-{key[:12]}"
    notes = Path(os.path.abspath(os.path.expanduser(notes_dir))) if notes_dir else store / "slim-notes" / bundle_id
    return store / "_slim" / f"{key}.json", store / "_slim" / f"{key}.orig.md", notes, bundle_id


def _note(part, file_path, moved_at):
    head = ["---", f"source_file: {json.dumps(str(file_path))}", f"section: {json.dumps(part['heading'])}",
            f"moved_at: {moved_at}", "---", ""]
    text = part["text"] if part["text"].endswith("\n") else part["text"] + "\n"
    return ("\n".join(head) + text).encode("utf-8")


def _write_notes(notes_dir, moved, file_path, now):
    created = []
    try:
        for part in moved:
            path = notes_dir / f"{part['slug']}.md"
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
                created.append(path)
                out.write(_note(part, file_path, now))
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def _compile(store, bundle_id, notes_dir):
    from . import cartridge_spec as spec

    bundle = spec.compile_bundle(store, bundle_id, [ingest.Source("obsidian", "slim", str(notes_dir))])
    try:
        spec.warm_index(bundle)
    except (OSError, ValueError):
        pass


def _report(summary, out):
    head = "applied" if summary["applied"] else "dry run; add --apply to write"
    before, after = summary["before"], summary["after"]
    print(f"coldmemory slim: {summary['file']} ({head})", file=out)
    print(f"before: {before['lines']} lines, ~{before['tokens']} tokens", file=out)
    print(f"after:  {after['lines']} lines, ~{after['tokens']} tokens", file=out)
    print(f"saved:  ~{summary['saved_tokens']} tokens ({summary['saved_pct']}%)", file=out)
    print(f"\n{'ACTION':<7}{'LINES':>10}{'TOKENS':>8}{'HITS':>6}  HEADING (reason)", file=out)
    for row in summary["sections"]:
        span = f"{row['start']}-{row['end']}"
        label = f"{row['heading']} ({row['reason']})" if row["heading"] else "(preamble)"
        print(f"{row['action']:<7}{span:>10}{row['tokens']:>8}{row['hits']:>6}  {label}", file=out)
    if summary["applied"]:
        print(f"\nnotes: {summary['notes_dir']}\nundo:  coldmemory slim --restore {summary['file']}", file=out)


def _keep_copy(file_path, data, mode):
    base = f"{file_path.name}.edited-{time.strftime('%Y%m%d-%H%M%S')}"
    n = 1
    while True:
        kept = file_path.with_name(base if n == 1 else f"{base}-{n}")
        try:
            fd = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            n += 1
            continue
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(kept, mode)
        except BaseException:
            kept.unlink(missing_ok=True)
            raise
        return kept


def _restore(args, file_path, store, out):
    record_path, orig_path, _, _ = _paths(store, file_path, None)
    if not record_path.is_file() or not orig_path.is_file():
        print(f"coldmemory slim: no slim backup for {file_path} in {store}", file=sys.stderr)
        return 1
    record = json.loads(record_path.read_text(encoding="utf-8"))
    original = orig_path.read_bytes()
    if hashlib.sha256(original).hexdigest() != record["sha256"]:
        raise ValueError(f"backup {orig_path} does not match its recorded sha256; nothing restored")
    current = file_path.read_bytes() if file_path.is_file() else None
    if current not in (None, original) and hashlib.sha256(current).hexdigest() != record.get("slim_sha256"):
        kept = _keep_copy(file_path, current, file_path.stat().st_mode & 0o777)
        print(f"coldmemory slim: {file_path} was edited after slimming; your edited copy is saved at {kept}",
              file=sys.stderr)
    _atomic(file_path, original, record.get("mode", 0o644))
    notes_dir = Path(record["notes_dir"])
    for name in record["moved_files"]:
        note = notes_dir / name
        if note.parent == notes_dir and note.is_file() and not note.is_symlink():
            note.unlink()
    if notes_dir.is_dir() and not any(notes_dir.iterdir()):
        notes_dir.rmdir()
    home = store / record["bundle_id"]
    if home.is_dir() and not home.is_symlink():
        shutil.rmtree(home)
    record_path.unlink()
    orig_path.unlink()
    summary = {"file": str(file_path), "restored": True, "sha256": record["sha256"],
               "removed_notes": len(record["moved_files"]), "bundle_id": record["bundle_id"]}
    if args.json:
        print(json.dumps(summary, indent=2), file=out)
    else:
        print(f"coldmemory slim: restored {file_path} byte-for-byte (sha256 {record['sha256'][:12]}), "
              f"removed {len(record['moved_files'])} moved notes and bundle {record['bundle_id']}", file=out)
    return 0


def run(args, *, out=None):
    out = out or sys.stdout
    file_path = _target(args)
    if file_path is None:
        print("coldmemory slim: no CLAUDE.md or AGENTS.md here; pass a file path", file=sys.stderr)
        return 2
    if file_path.is_symlink():
        print(f"coldmemory slim: refusing symlink {file_path}; pass the real file", file=sys.stderr)
        return 2
    store = Path(os.path.abspath(os.path.expanduser(args.store)))
    if args.restore:
        return _restore(args, file_path, store, out)
    if not file_path.is_file():
        print(f"coldmemory slim: {file_path} not found", file=sys.stderr)
        return 2
    if args.days < 0 or args.min_tokens < 0:
        raise ValueError("--days and --min-tokens must be >= 0")
    record_path, orig_path, notes_dir, bundle_id = _paths(store, file_path, args.notes_dir)
    original = file_path.read_bytes()
    text = original.decode("utf-8")
    if record_path.exists() or BEGIN in text:
        record = json.loads(record_path.read_text(encoding="utf-8")) if record_path.exists() else {}
        if record.get("slim_sha256") == hashlib.sha256(original).hexdigest():
            print(f"coldmemory slim: {file_path} is already slimmed; undo with --restore", file=out)
            return 0
        print(f"coldmemory slim: {file_path} already has a slim block or backup; run --restore first "
              "(the original backup is kept)", file=sys.stderr)
        return 1
    since = None if args.days == 0 else int(time.time()) - args.days * 86400
    events = usage.read_events(log_path=args.log, since_ts=since)
    parts = plan(text, file_path, notes_dir, events, min_tokens=args.min_tokens, keep=args.keep or ())
    new_text = render(parts)
    moved = [p for p in parts if p["action"] == "MOVE"]
    before, after = _count(text), _count(new_text)
    saved = before["tokens"] - after["tokens"]
    summary = {
        "file": str(file_path), "applied": False, "before": before, "after": after, "saved_tokens": saved,
        "saved_pct": round(100 * saved / before["tokens"]) if before["tokens"] else 0,
        "store": str(store), "notes_dir": str(notes_dir), "bundle_id": bundle_id,
        "sections": [{k: p[k] for k in ("heading", "action", "reason", "start", "end", "tokens", "hits")}
                     for p in parts],
    }
    if args.apply and moved and (store / bundle_id).exists():
        print(f"coldmemory slim: bundle {bundle_id} already exists in {store}; refusing to replace it",
              file=sys.stderr)
        return 1
    if args.apply and moved:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _private_dir(store)
        _private_dir(store / "_slim")
        _private_dir(notes_dir)
        _write_notes(notes_dir, moved, file_path, now)
        _atomic(orig_path, original)
        record = {"path": str(file_path), "sha256": hashlib.sha256(original).hexdigest(),
                  "mode": file_path.stat().st_mode & 0o777, "notes_dir": str(notes_dir),
                  "moved_files": [f"{p['slug']}.md" for p in moved], "bundle_id": bundle_id, "created_at": now,
                  "slim_sha256": hashlib.sha256(new_text.encode("utf-8")).hexdigest()}
        _atomic(record_path, json.dumps(record, indent=2).encode("utf-8"))
        _compile(store, bundle_id, notes_dir)
        if file_path.read_bytes() != original:
            raise ValueError("file changed during slim; nothing replaced, run --restore")
        _atomic(file_path, new_text.encode("utf-8"), record["mode"])
        summary["applied"] = True
    if args.json:
        print(json.dumps(summary, indent=2), file=out)
    else:
        _report(summary, out)
        if not moved:
            print("\nnothing to move: every section is kept inline", file=out)
    return 0


def register(subparsers):
    from .hook_cmd import default_store

    sub = subparsers.add_parser("slim", help="reversibly move rarely used CLAUDE.md/AGENTS.md sections into "
                                              "indexed ColdMemory notes (dry run unless --apply)")
    sub.add_argument("file", nargs="?", help="default: CLAUDE.md in this folder, else AGENTS.md")
    mode = sub.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="write the slimmed file, notes and backup")
    mode.add_argument("--restore", action="store_true", help="put the original file back byte-for-byte")
    sub.add_argument("--store", default=str(default_store()), help="default: %(default)s")
    sub.add_argument("--notes-dir", help="where moved sections go (default: <store>/slim-notes/<id>)")
    sub.add_argument("--log", help="usage JSONL path (default: $XDG_STATE_HOME/coldmemory/usage.jsonl)")
    sub.add_argument("--days", type=int, default=30, help="usage window in days (0 = all time, default: 30)")
    sub.add_argument("--min-tokens", type=int, default=80, help="keep sections under this many tokens (default: 80)")
    sub.add_argument("--keep", action="append", metavar="PATTERN", help="heading text to always keep (repeatable)")
    sub.add_argument("--json", action="store_true", help="print machine-readable JSON")
    sub.set_defaults(run=run)
    return sub
