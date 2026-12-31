"""Proposal inbox: read-only agents suggest notes, and only a designated writer merges them into the notes folder.

Proposals live in <store>/_proposals/<scope>/proposals.jsonl (0700 folders, 0600 file), apart from the notes and the
ledger. The file is append-only: one line per proposal, then one line for the approval or rejection that settles it.
Credentials and email addresses are removed before a line is written. Nothing here is searched or quoted until a
writer approves it. An approval adds the note at its target path, recompiles the bundle and records who approved it.
Each proposal keeps the hash of its target file, so an approval is refused when that file changed in the meantime."""

import contextlib
import hashlib
import json
import os
import secrets
import stat
import sys
from pathlib import Path

from . import cartridge_spec as spec
from . import ledger, plain_error, rbac, scope_keys
from .git_ingest import clean
from .ingest import check_rel, read_bytes
from .mcp_server import parse_stack
from .redact import MARK
from .write_receipts import record

FOLDER, FILE = "_proposals", "proposals.jsonl"
LIMITS = {"title": 200, "body": 8000, "target_path": 300, "source": 1000}
MAX_PENDING = 500
UNHASHED = ("proposal_id", "timestamp", "status", "decision")


def _inbox(store, scope, *, create=True):
    home = Path(store).expanduser().absolute()
    spec._check_private(home, directory=True)
    for part in (FOLDER, spec.slug(scope)):
        home = home / part
        if create:
            home.mkdir(mode=0o700, exist_ok=True)
        spec._check_private(home, directory=True)
    return home


def _text(value):
    """value with hidden and control characters gone and secrets redacted, in a form a second pass leaves alone.
    Hidden characters go first, so they cannot split a secret to slip it past the redaction."""
    text = "\n".join(ledger._visible(value).splitlines())
    text = "".join(c for c in text if c in "\n\t" or c.isprintable())
    for _ in range(5):
        text, before = clean(text), text
        if text == before:
            return text.strip()
    raise ValueError("the text could not be redacted safely")


def _line(value):
    return " ".join(_text(str(value)).split())


def _fields(title, body, target_path, source=""):
    """The cleaned words of a proposal, or ValueError for anything that cannot be stored."""
    given = {"title": title, "body": body, "target_path": target_path, "source": source}
    for name, value in given.items():
        if not isinstance(value, str) or len(value) > LIMITS[name]:
            raise ValueError(f"{name} must be text of at most {LIMITS[name]} characters")
    check_rel(target_path)
    if not target_path.endswith(".md") or clean(target_path) != target_path:
        raise ValueError("target_path must be a relative .md path inside the notes folder, with no secret in it")
    row = {"title": _line(title), "body": _text(body), "target_path": target_path,
           "source": _line(source)}
    for name in ("title", "body"):
        if not row[name].replace(MARK, "").strip():
            raise ValueError(f"{name} is empty once secrets are removed")
    return row


def _id(row):
    return hashlib.sha256(spec.encode({k: v for k, v in row.items() if k not in UNHASHED})).hexdigest()[:16]


def _read(home):
    entries = {}
    try:
        spec._check_private(home / FILE)
        lines = (home / FILE).read_text(encoding="utf-8", errors="replace").split("\n")
    except FileNotFoundError:
        return entries
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if isinstance(ident := row.get("proposal_id"), str):
            entries.setdefault(ident, {k: v for k, v in row.items() if k != "decision"} | {"status": "pending"})
            continue
        for verb, status in (("approve", "approved"), ("reject", "rejected")):
            entry = entries.get(row[verb]) if isinstance(row.get(verb), str) else None
            if entry and entry["status"] == "pending":
                entry |= {"status": status, "decision": {k: v for k, v in row.items() if k != verb}}
    return entries


def _sound(row, scope):
    """False for a line edited by hand or written past the checks in propose()."""
    try:
        kept = {name: row[name] for name in LIMITS}
        if "provenance" in row:
            origin = row["provenance"]
            if (origin["tool"] not in ("codex", "claude-code") or type(origin["mtime_ns"]) is not int
                    or type(origin["unverified_agent_note"]) is not bool
                    or _text(origin["relative_path"]) != origin["relative_path"]
                    or set(origin) != {"tool", "mtime_ns", "relative_path", "unverified_agent_note"}):
                return False
        return (_fields(**kept) == kept and row["scope"] == scope and row["proposal_id"] == _id(row)
                and _line(row["actor"]) == row["actor"] and spec.slug(row["cartridge"]) == row["cartridge"]
                and row["timestamp"].isprintable())
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _vault(bundle):
    """The one notes folder a bundle indexes, or None."""
    folders = [s for s in bundle.sources if s.kind == "obsidian"]
    return folders[0] if len(folders) == 1 else None


def _bundle(store, scope, ident="auto"):
    """The bundle in scope whose notes folder takes the note. A bundle in another scope looks like a missing one."""
    root, found = Path(store).expanduser().absolute(), []
    for home in sorted(root.iterdir()):
        if not spec.SLUG.fullmatch(home.name) or ident not in ("auto", home.name):
            continue
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            bundle = spec.load(root, home.name, scopes=(scope,))
            if bundle and _vault(bundle):
                found.append(bundle)
    if not found:
        raise ValueError("no such cartridge with a single notes folder in this scope")
    if len(found) > 1:
        raise ValueError("name the cartridge to add to: " + ", ".join(b.id for b in found))
    return found[0]


def _current(vault, rel):
    try:
        return read_bytes(vault.root, rel)[0]
    except FileNotFoundError:
        return None


def _sha(data):
    return None if data is None else hashlib.sha256(data).hexdigest()


def propose(store, scope, title, body, target_path, source="", *, actor, cartridge="auto"):
    """Add one pending proposal and return it. The notes and the ledger are never written."""
    row = _fields(title, body, target_path, source)
    return _submit(store, scope, row, actor, cartridge)


def _snapshot(store, scope):
    """Read the append-only inbox without creating folders or a lock file."""
    try:
        return _read(_inbox(store, scope, create=False))
    except FileNotFoundError:
        return {}


def _stage(entries, row):
    if known := entries.get(row["proposal_id"]):
        return known
    if "provenance" in row:
        for old in entries.values():
            if (old.get("provenance") and all(old.get(k) == row[k] for k in ("cartridge", "target_path", "body"))
                    and _sound(old, row["scope"])):
                return old
    if sum(e["status"] == "pending" for e in entries.values()) >= MAX_PENDING:
        raise ValueError(f"{MAX_PENDING} proposals are waiting for review; settle some first")
    entries[row["proposal_id"]] = row
    return row


def _submit(store, scope, row, actor, cartridge, *, preview=None):
    bundle = _bundle(store, scope, cartridge)
    row |= {"actor": _line(actor), "scope": scope, "cartridge": bundle.id,
            "base_sha256": _sha(_current(_vault(bundle), row["target_path"]))}
    row |= {"proposal_id": _id(row), "timestamp": ledger.now_iso(), "status": "pending"}
    if preview is not None:
        return _stage(preview, row)
    home = _inbox(store, scope)
    with spec._locked(home):
        saved = _stage(_read(home), row)
        if saved is row:
            spec._append(home, row, FILE)
        return saved


def listing(store, scope):
    home = _inbox(store, scope)
    with spec._locked(home):
        return [row for row in _read(home).values() if _sound(row, scope)]


def _pending(home, scope, ident):
    row = _read(home).get(ident)
    if row is None or not _sound(row, scope):
        raise ValueError("no proposal has that id")
    if row["status"] != "pending":
        raise ValueError(f"proposal {ident} is already {row['status']}")
    return row


def reject(store, scope, ident, reason="", *, actor):
    home = _inbox(store, scope)
    with spec._locked(home):
        _pending(home, scope, ident)
        spec._append(home, {"reject": ident, "timestamp": ledger.now_iso(), "actor": _line(actor),
                            "reason": _line(reason)[:500]}, FILE)
        return _read(home)[ident]


def _put(root, rel, data):
    """Replace root/rel in one step without following a symlink; data None removes it."""
    *folders, name = check_rel(rel)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    folder = os.open(root, flags)
    try:
        for part in folders:
            if data is not None:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=folder)
            inner = os.open(part, flags, dir_fd=folder)
            os.close(folder)
            folder = inner
        if data is None:
            os.unlink(name, dir_fd=folder)
            return
        try:
            mode = stat.S_IMODE(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode)
        except FileNotFoundError:
            mode = 0o600
        temporary = f".proposal-{secrets.token_hex(8)}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fchmod(out.fileno(), mode)
                os.fsync(out.fileno())
            os.replace(temporary, name, src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=folder)
            raise
        os.fsync(folder)
    finally:
        os.close(folder)


def _merged(row, current):
    """(file before, file after) for this proposal. A file that already holds it, left by an approval that was cut
    short, counts as merged; any other change since the proposal is refused."""
    words = f"{row['body']}\n" + (f"\nSource: {row['source']}\n" if row["source"] else "")
    if row["base_sha256"] is None:
        after = (f"---\nsource: approved-proposal\nproposal: {row['proposal_id']}\ncreated_at: {row['timestamp']}\n"
                 f"---\n# {row['title']}\n\n{words}").encode()
        if current in (None, after):
            return None, after
    elif current is not None:
        added = f"\n## {row['title']}\n\n{words}".encode()
        if _sha(current) == row["base_sha256"]:
            return current, current + (b"" if current.endswith(b"\n") else b"\n") + added
        for tail in (added, b"\n" + added):
            if current.endswith(tail) and _sha(current[:-len(tail)]) == row["base_sha256"]:
                return current[:-len(tail)], current
    raise ValueError(f"{row['target_path']} changed after this proposal was written; reject it and ask for a new one")


def approve(store, scope, ident, *, actor, sign_key=None, policy=None):
    """Add the note to its notes folder, recompile the bundle, then mark the proposal approved.

    A signed bundle needs its own scope key. Its other files must still match the signed revision, so one approval
    never signs an edit nobody reviewed."""
    home = _inbox(store, scope)
    with spec._locked(home):
        row = _pending(home, scope, ident)
        with spec._locked(spec._home(store, row["cartridge"])):
            live = _bundle(store, scope, row["cartridge"])
            vault, rel = _vault(live), row["target_path"]
            key = f"{vault.label}/{rel}"
            signed = scope != "private" or live.manifest["version"] == 2
            if live.trained:
                raise ValueError("this cartridge has trained weights; add the note and recompile it yourself")
            if signed:
                if sign_key is None:
                    raise ValueError("this cartridge is signed; pass its --sign-key")
                scope_keys.verify(live.manifest, {scope: scope_keys.public_der(sign_key, private=True)})
            current = _current(vault, rel)
            before, after = _merged(row, current)
            hashes = {k: live.graph[k]["sha256"] for k in live.graph.keys()}
            if signed and hashes.get(key) not in (_sha(before), _sha(after)):
                raise ValueError(f"{rel} is not the signed version; review and recompile it first")

            def verify(candidate, corpus):
                new = {k: candidate.graph[k]["sha256"] for k in candidate.graph.keys()}
                if new.get(key) != _sha(after):
                    raise ValueError(f"{rel} would not be indexed; propose another path")
                if signed and new | {key: ""} != hashes | {key: ""}:
                    raise ValueError("other notes changed since this cartridge was signed; review and recompile first")

            try:
                if current != after:
                    _put(vault.root, rel, after)
                done = spec._compile_bundle_locked(store, live.id, live.sources, scope, sign_key=sign_key if signed
                                                   else None, policy=policy, verify=verify)
            except BaseException:
                # Undo only this attempt's own edit, and never one the live revision already indexes.
                with contextlib.suppress(OSError, ValueError):
                    if (current != after and _current(vault, rel) == after
                            and spec._pointer(spec._home(store, live.id))["active"] == live.revision):
                        _put(vault.root, rel, before)
                raise
        spec._append(home, {"approve": ident, "timestamp": ledger.now_iso(), "actor": _line(actor), "path": key,
                            "sha256": _sha(after), "revision": done.revision}, FILE)
        settled = _read(home)[ident]
    if scope != "public":
        record(ledger.book(store, scope), "approve_proposal", key, "applied")
    spec.warm_index(done)
    return settled


def _grant(args, access):
    """The scope this caller may use and the name to record. A store with an access policy always needs a role."""
    if args.role is None and os.path.lexists(rbac.policy_path(args.store, args.rbac)):
        raise rbac.AccessDeniedError("this store has an access policy; pass --role")
    stack = parse_stack(rbac.role_stack(args.store, args.role, args.rbac, [args.scope], access=access) or [args.scope])
    if len(stack) != 1:
        raise ValueError("pass one --scope")
    if access == "write" and not stack[0].writable:
        raise rbac.AccessDeniedError("access denied" if args.role else f"scope {stack[0].name} is read-only")
    return stack[0].name, args.role or "owner"


def _show(row):
    lines = [f"{row['proposal_id']} {row['status']}: {row['title']}",
             f"  from {row['actor']} at {row['timestamp']} for {row['cartridge']}/{row['target_path']} "
             + ("(new file)" if row["base_sha256"] is None else "(adds to the file)")]
    if row["source"]:
        lines.append(f"  source: {row['source']}")
    if decision := row.get("decision"):
        lines.append(f"  {row['status']} by {_line(decision.get('actor'))} at {_line(decision.get('timestamp'))}"
                     + (f": {_line(decision['reason'])}" if decision.get("reason") else ""))
    return "\n".join(lines)


def run(args):
    action = getattr(args, "action", "propose")
    try:
        scope, actor = _grant(args, "read" if action == "propose" else "write")
    except rbac.AccessDeniedError as error:
        sys.stderr.write(f"coldmemory: {plain_error(error)}\n")
        return 2
    if action == "propose":
        body = sys.stdin.read(LIMITS["body"] + 1) if args.body == "-" else args.body
        found = propose(args.store, scope, args.title, body, args.target_path, args.source, actor=actor,
                        cartridge=args.id)
    elif action == "list":
        found = [row for row in listing(args.store, scope) if args.all or row["status"] == "pending"]
    elif action == "show":
        found = next((row for row in listing(args.store, scope) if row["proposal_id"] == args.proposal), None)
        if found is None:
            raise ValueError("no proposal has that id")
    elif action == "approve":
        policy = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else None
        found = approve(args.store, scope, args.proposal, actor=actor, sign_key=args.sign_key, policy=policy)
    else:
        found = reject(args.store, scope, args.proposal, args.reason, actor=actor)
    if args.json:
        print(json.dumps(found, sort_keys=True))
    elif action == "list":
        print("\n".join(map(_show, found)) or "no proposals to review")
    else:
        print(_show(found) + (f"\n\n{found['body']}" if action == "show" else ""))
    return 0


def register(commands):
    from .hook_cmd import default_store

    def common(sub):
        sub.set_defaults(run=run)
        sub.add_argument("--store", default=str(default_store()), help="default: %(default)s")
        sub.add_argument("--scope", default="private")
        sub.add_argument("--role", help="your role in the access policy (required when the store has one)")
        sub.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
        sub.add_argument("--json", action="store_true")
        return sub

    from . import adopt
    sub = common(commands.add_parser("adopt", help="queue native agent notes for review, preview settings changes",
                                     allow_abbrev=False, description=(
        "Queue Claude Code and Codex Markdown notes as proposals. Preview the import with --dry-run. "
        "Only --disable-native changes Claude Code settings. Codex settings are always manual.")))
    sub.set_defaults(run=adopt.run)
    sub.add_argument("--dry-run", action="store_true", help="show redacted proposals and settings without writing files")
    sub.add_argument("--format", choices=("text", "json"), default="text")
    sub.add_argument("--id", default="auto", help="destination cartridge")
    sub.add_argument("--claude-dir", type=Path, help="Claude projects or memory folder (scan only explicit roots)")
    sub.add_argument("--codex-dir", type=Path, help="Codex home or memory folder (scan only explicit roots)")
    sub.add_argument("--disable-native", action="store_true", help="back up and disable Claude auto-memory")
    sub.add_argument("--settings-path", type=Path, help="override the Claude settings file")
    sub = common(commands.add_parser("propose", help="suggest a note for a writer to review; read access is enough"))
    sub.add_argument("--title", required=True)
    sub.add_argument("--body", required=True, help="the note text, or - to read it from stdin")
    sub.add_argument("--target-path", required=True, help="relative .md path inside the notes folder")
    sub.add_argument("--source", default="", help="where the fact comes from, such as file:line or a link")
    sub.add_argument("--id", default="auto", help="cartridge to add to, when the scope has more than one")
    actions = commands.add_parser("proposals", help="review proposed notes: list, show, approve or reject (needs "
                                                    "write access)").add_subparsers(dest="action", required=True)
    common(actions.add_parser("list", help="proposals waiting for review")).add_argument(
        "--all", action="store_true", help="include approved and rejected ones")
    for name, text in (("show", "print one proposal in full"), ("approve", "add it to the notes and reindex"),
                       ("reject", "turn it down; the notes stay as they are")):
        common(actions.add_parser(name, help=text)).add_argument("proposal", help="proposal id")
    actions.choices["approve"].add_argument("--sign-key", type=Path, help="scope signing key, for a signed cartridge")
    actions.choices["approve"].add_argument("--policy", type=Path, help="release policy JSON for non-private scopes")
    actions.choices["reject"].add_argument("--reason", default="")
