"""`coldmemory promote` shares a personal note with a team scope; `coldmemory quarantine` pulls a bad one at once.

Promoted notes live in <store>/team-notes/<scope>/ and compile into the signed bundle promoted-<scope> in the
team store <store>/_team/<scope>, so the owner's own unsigned private store keeps working."""

import json
import os
import re
import shlex
import shutil
import stat
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from . import cartridge_spec as spec
from . import ingest, ledger, redact, scope_keys

HANDLE = re.compile(r"@?[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
FIELDS = ("owner", "review_by", "scope", "promoted_from", "promoted_at", "status")


def notes_dir(store, scope):
    return _private_dir(store, "team-notes", scope)


def team_store(store, scope):
    return Path(store) / "_team" / scope


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _private_dir(store, *parts):
    """store/parts..., made 0700 where missing; refuses a symlink anywhere below the store."""
    path = Path(store)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for part in parts:
        path = path / part
        try:
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                raise ValueError(f"refusing to use {path}: not a plain folder")
        except FileNotFoundError:
            path.mkdir(mode=0o700)
    return path


def _one_line(text):
    return " ".join(redact.scrub(str(text)).split())


def render(meta, body):
    head = [f"{name}: {json.dumps(value) if ':' in value or '#' in value else value}" for name, value in meta.items()]
    return "---\n" + "\n".join(head) + "\n---\n" + body.rstrip("\n") + "\n"


def parse(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    meta, start = ingest.frontmatter(lines)
    return {k: str(v[0] if isinstance(v, list) and v else v) for k, v in meta.items()}, "\n".join(lines[start:])


def _write_new(path, text, force=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise ValueError(f"{path} already exists; pick another note or pass --force") from None
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(text)


def _source(store, source, from_scope, scope):
    """(slug, body, promoted_from) for a Markdown note path or a ledger decision or rule key."""
    path = Path(source).expanduser()
    if path.suffix == ".md" or os.sep in source:
        if path.is_symlink():
            raise ValueError(f"refusing to promote a symlink: {source}")
        if not path.is_file():
            raise ValueError(f"no such note: {source}")
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        meta, start = ingest.frontmatter(lines)
        tags = {str(tag).casefold().lstrip("#") for tag in meta.get("tags", [])}
        if any(str(label).casefold() != scope for label in meta.get("classification", [])) \
                or tags & {"private", "restricted"}:
            raise ValueError(f"{source} is classified or tagged private; it cannot go to {scope}")
        return path.stem, "\n".join(lines[start:]), str(path.resolve())
    folder = ledger.book(store, from_scope)
    found = ledger.active_at(folder).get(source) or ledger.active_at(folder / "rules").get(source)
    if found is None:
        raise ValueError(f"no note file or {from_scope} ledger key named {source!r}")
    lines = [f"# {found.key}", "", found.quote, *(f"why not: {text}" for text in found.why_not)]
    return found.key, "\n".join(lines), f"ledger:{from_scope}/{found.key}"


def reindex(store, scope):
    """Recompile the team bundle from the notes now in team-notes/<scope>; returns the team store."""
    team = _private_dir(store, "_team", scope)
    keys = _private_dir(store, "_keys")
    key = keys / scope / "sign.pem"
    if not key.exists():
        scope_keys.generate(keys, scope)
    notes = notes_dir(store, scope)
    if not any(notes.glob("*.md")):
        shutil.rmtree(team / f"promoted-{scope}", ignore_errors=True)
        return team
    bundle = spec.compile_bundle(team, f"promoted-{scope}", [ingest.Source("obsidian", scope, str(notes))], scope,
                                 sign_key=key, policy={"mosaics": []})
    spec.warm_index(bundle)
    return team


def ask_hint(store, scope):
    trust = Path(store) / "_keys" / scope / "trust.pem"
    return shlex.join(["coldmemory", "ask", "--store", str(team_store(store, scope)), "--scope", scope,
                       "--trust-key", f"{scope}={trust}", "<question>"])


def promote(store, source, scope, owner, review_by, *, from_scope="private", reason="", force=False):
    spec.slug(scope)
    if not owner or not HANDLE.fullmatch(owner):
        raise ValueError("--owner must be a handle such as @dana (letters, digits, . _ -)")
    try:
        date.fromisoformat(review_by)
    except (TypeError, ValueError):
        raise ValueError("--review-by must be a date like 2027-01-31") from None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", review_by):
        raise ValueError("--review-by must be a date like 2027-01-31")
    store = Path(store).expanduser().absolute()
    name, body, origin = _source(store, source, from_scope, scope)
    clean = redact.scrub(body)
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "note"
    meta = dict(owner=owner, review_by=review_by, scope=scope, promoted_from=_one_line(origin),
                promoted_at=_now(), status="active")
    if reason:
        meta["reason"] = _one_line(reason)
    target = notes_dir(store, scope) / f"{slug}.md"
    old = target.read_bytes() if force and target.is_file() and not target.is_symlink() else None
    _write_new(target, render(meta, clean), force)
    try:
        reindex(store, scope)
    except BaseException:
        if old is None:
            target.unlink()
        else:
            target.write_bytes(old)
        raise
    return {"path": str(target), "scope": scope, "owner": owner, "review_by": review_by, "promoted_from": origin,
            "redacted": clean.count(redact.MARK), "ask": ask_hint(store, scope)}


def _named(folder, note):
    name = Path(note).name
    path = folder / (name if name.endswith(".md") else f"{name}.md")
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"no note {path.name} in {folder}")
    return path


def quarantine(store, note, scope, reason="", *, restore=False):
    spec.slug(scope)
    store = Path(store).expanduser().absolute()
    live, held = notes_dir(store, scope), _private_dir(store, "_quarantine", scope)
    if not restore and not reason.strip():
        raise ValueError("--reason is required to quarantine a note")
    source = _named(held if restore else live, note)
    meta, body = parse(source)
    for name in ("quarantine_reason", "quarantined_at"):
        meta.pop(name, None)
    meta["status"] = "active" if restore else "quarantined"
    if not restore:
        meta.update(quarantine_reason=_one_line(reason), quarantined_at=_now())
    target = (live if restore else held) / source.name
    _write_new(target, render(meta, body))
    source.unlink()
    reindex(store, scope)
    return {"path": str(target), "scope": scope, "status": meta["status"], "reason": meta.get("quarantine_reason", "")}


def _run(args):
    try:
        return _report(args)
    except ValueError as error:
        print(f"coldmemory {args.command}: {error}", file=sys.stderr)
        return 2


def _report(args):
    if args.command == "promote":
        result = promote(args.store, args.source, args.to_scope, args.owner, args.review_by,
                         from_scope=args.from_scope, reason=args.reason or "", force=args.force)
        text = (f"promoted to {result['path']} (owner {result['owner']}, review by {result['review_by']}"
                + (f", {result['redacted']} secrets redacted" if result["redacted"] else "") + ")\n"
                f"team agents ask with: {result['ask']}")
    else:
        result = quarantine(args.store, args.note, args.scope, args.reason or "", restore=args.restore)
        text = f"{'restored' if args.restore else 'quarantined'} {result['path']}; the team bundle " \
               + ("serves it again" if args.restore else "no longer serves it")
    print(json.dumps(result, sort_keys=True) if args.json else text)
    return 0


def register(commands):
    from .hook_cmd import default_store

    sub = commands.add_parser("promote", help="share a personal note or ledger key with a team scope, with an owner "
                                              "and a review-by date")
    sub.add_argument("source", help="a Markdown note path, or a ledger decision or rule key")
    sub.add_argument("--to-scope", required=True, help="team scope, such as team-sales")
    sub.add_argument("--owner", required=True, help="who keeps this note true, such as @dana")
    sub.add_argument("--review-by", required=True, help="YYYY-MM-DD; the weekly scorecard flags it after this date")
    sub.add_argument("--from-scope", default="private", help="ledger scope for a key source (default: private)")
    sub.add_argument("--reason")
    sub.add_argument("--force", action="store_true", help="replace an existing promoted note with the same name")
    sub = commands.add_parser("quarantine", help="pull a bad shared note out of a team scope at once (--restore "
                                                 "puts it back)")
    sub.add_argument("note", help="the promoted note's name or path")
    sub.add_argument("--scope", required=True)
    sub.add_argument("--reason")
    sub.add_argument("--restore", "--unquarantine", action="store_true")
    for name in ("promote", "quarantine"):
        commands.choices[name].add_argument("--store", default=str(default_store()), help="default: %(default)s")
        commands.choices[name].add_argument("--json", action="store_true")
        commands.choices[name].set_defaults(run=_run)
