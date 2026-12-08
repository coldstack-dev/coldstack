"""Keyed decision ledger: one owner decision per file, the same key supersedes, `rm` forgets.

Each scope has its own ledger, <store>/_ledger/<scope> (a "book"); the public scope has none. `<key>.md` holds
the decision in force for that key in the owner's words, with secrets redacted and whitespace collapsed to one
line. Updating a key moves the old file to history/ and links the two with supersedes/superseded_by, so a
superseded decision is never served as current. Each option the owner ruled out is one `why not:` line after
the words, so it keeps its own file:line. turns.jsonl keeps each owner turn, with secrets redacted, the
moment it is said, so the query tool finds it at once; short confirmations ("yes, do it") keep the end of the
proposal they answered and feed NOW's 48 hour recent list.
"""

import contextlib
import fcntl
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .cartridge_spec import _check_private
from .redact import scrub

KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
CAPTURE = re.compile(r"^\s*(remember|decided|decision|rule)\s*:\s*(.+)$", re.I | re.M)
WHY_NOT = re.compile(r"^\s*(?:why[ -]?not|rejected)\s*:\s*(.+)$", re.I)
WHY_NOT_LINE = "why not: "
WHY_NOT_MAX = 8
CONFIRM = re.compile(r"^\s*(yes|yep|yeah|ok|okay|go|go ahead|do it|approved|agreed|sounds good|ship it|lgtm|"
                     r"launch it|merge it)\b", re.I)
RELAYED = "sent this message, not the user"
SYSTEM_NOTICES = ("Delegated task ", "Update on pull request #", "Pull request #", "[T3 Code:")
OPENBOT_MESSAGE = "\n--- current message ---\n"
RECENT_SECONDS = 48 * 3600
SAME_TURN_SECONDS = 120
STOP = set("a an and are as at be but by can did do does for from has have how i in is it its me my of on or our "
           "should so that the their them then there this to us was we were what when where which who why will "
           "with would you your now current currently".split())


@dataclass
class Decision:
    key: str
    quote: str
    decided: str
    author: str
    source: str
    supersedes: str
    path: Path
    line: int
    why_not: tuple = ()
    why_not_lines: tuple = ()
    locked: bool = False

    def cite(self, base):
        return f"{os.path.relpath(self.path, base)}:{self.line}"


def book(store, scope="private"):
    """The ledger folder of one scope. Owner decisions are never public."""
    if scope == "public" or not KEY.fullmatch(scope):
        raise ValueError("the ledger is for non-public scopes only")
    return Path(store).expanduser().absolute() / "_ledger" / scope


def store_of(folder):
    return Path(folder).parent.parent


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _mkdir(path):
    for missing in reversed([p for p in (path, *path.parents) if not p.exists()]):
        missing.mkdir(mode=0o700, exist_ok=True)
    _check_private(path, directory=True)


def _write(path, text):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)
    os.replace(tmp, path)


def _one_line(text, limit=1500):
    return " ".join(scrub(text).split())[:limit]


def _read(path):
    """Parse one decision file; None for anything that is not a private regular file in the expected shape."""
    try:
        _check_private(path)
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        return None
    end = lines.index("---", 1)
    meta = dict(line.partition(": ")[::2] for line in lines[1:end])
    body = [(n, text) for n, text in enumerate(lines[end + 1:], end + 2) if text.strip()]
    if not body or not KEY.fullmatch(meta.get("key", "")):
        return None
    rejected = [(n, text[len(WHY_NOT_LINE):]) for n, text in body[1:] if text.startswith(WHY_NOT_LINE)]
    return Decision(meta["key"], body[0][1], meta.get("decided", ""), meta.get("author", "owner"),
                    meta.get("source", ""), meta.get("supersedes", ""), path, body[0][0],
                    tuple(text for _, text in rejected), tuple(n for n, _ in rejected), meta.get("locked") == "true")


def load(folder):
    """Decisions in force, newest first."""
    folder = Path(folder)
    if not folder.is_dir():
        return []
    found = [d for p in folder.glob("*.md") if (d := _read(p)) and d.key == p.stem]
    return sorted(found, key=lambda d: (d.decided, d.key), reverse=True)


def history(folder, key):
    if not KEY.fullmatch(key):
        raise ValueError("no such decision key")
    folder = Path(folder) / "history"
    found = [d for p in folder.glob(f"{key}@*.md") if (d := _read(p))] if folder.is_dir() else []
    return sorted(found, key=lambda d: d.decided, reverse=True)


def _why_not(why_not):
    items = [why_not] if isinstance(why_not, str) else why_not or ()
    found = []
    for item in items:
        text = _one_line(item, 300)
        if text and text not in found:
            found.append(text)
    return tuple(found[:WHY_NOT_MAX])


def decide(folder, key, quote, *, source="", author="owner", decided=None, why_not=(), locked=None):
    """Write the decision for key, with the options the owner ruled out. An existing decision for the key moves to
    history/ and is superseded; the new one carries only its own why_not. Writing what is already in force changes
    nothing. A locked decision wins over the same key in every other scope of a server's stack; with locked left as
    None, a new version keeps the lock of the decision it replaces."""
    key = key.strip().lower()
    if not KEY.fullmatch(key):
        raise ValueError("a decision key is lowercase letters, digits and dashes, at most 64 characters")
    quote = _one_line(quote)
    if not quote:
        raise ValueError("a decision needs the owner's words")
    folder = Path(folder)
    with _locked(folder):
        return _decide(folder, key, quote, source, author, decided, _why_not(why_not), locked)


@contextlib.contextmanager
def _locked(folder):
    _mkdir(folder)
    fd = os.open(folder / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _decide(folder, key, quote, source, author, decided, why_not, locked=None):
    path, supersedes = folder / f"{key}.md", ""
    old = _read(path) if path.exists() else None
    locked = bool(old and old.locked) if locked is None else bool(locked)
    if old and ((old.quote, old.why_not, old.locked) == (quote, why_not, locked) or (decided and _seconds(decided) < _seconds(old.decided))):
        return old
    if old:
        _mkdir(folder / "history")
        supersedes = stamp = f"{key}@{re.sub(r'[^0-9]', '', old.decided)[:14] or int(time.time())}"
        number = 1
        while (folder / "history" / f"{supersedes}.md").exists():
            number += 1
            supersedes = f"{stamp}-{number}"
        text = path.read_text(encoding="utf-8").replace("\n---\n", f"\nsuperseded_by: {key}\n---\n", 1)
        _write(folder / "history" / f"{supersedes}.md", text)
    meta = [f"key: {key}", f"decided: {decided or now_iso()}", f"author: {author}"]
    meta += [f"source: {_one_line(source, 300)}"] if source else []
    meta += [f"supersedes: {supersedes}"] if supersedes else []
    meta += ["locked: true"] if locked else []
    _write(path, "---\n" + "\n".join(meta) + "\n---\n" + "".join(f"{line}\n" for line in
                                                                (quote, *(WHY_NOT_LINE + w for w in why_not))))
    return _read(path)


def forget(folder, key):
    """`rm` for one key. Running sessions get a retraction line on their next turn."""
    if not KEY.fullmatch(key):
        raise ValueError("no such decision key")
    (Path(folder) / f"{key}.md").unlink()


def words(text):
    found = set()
    for word in re.findall(r"[a-z0-9]+(?:\.[0-9]+)?", text.lower()):
        if word not in STOP:
            found.add(word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith("ss") else word)
    return found


def family(folder, d):
    """The content words of a decision and of every version it replaced."""
    return words(" ".join([d.key.replace("-", " "), d.quote, *(old.quote for old in history(folder, d.key))]))


def match(folder, decisions, query, limit=3):
    """Decisions whose words, or the words of a version they replaced, share enough with the query, best first."""
    asked = words(query) - {"not"}
    if not asked:
        return []
    scored = [(len(asked & (family(folder, d) | words(" ".join(d.why_not)))), i, d) for i, d in enumerate(decisions)]
    need = min(2, len(asked))
    return [d for score, _, d in sorted(scored, key=lambda s: (-s[0], s[1])) if score >= need][:limit]


def _turns(folder, last=None):
    """Rows of turns.jsonl with their line numbers; with last, only rows in the final `last` bytes, numbered 0."""
    path = Path(folder) / "turns.jsonl"
    try:
        _check_private(path)
        with path.open("rb") as stream:
            stream.seek(max(os.fstat(stream.fileno()).st_size - last, 0) if last else 0)
            first = 0 if last else 1
            lines = stream.read().decode("utf-8", "ignore").splitlines()
    except (OSError, ValueError):
        return []
    rows = []
    for number, line in enumerate(lines, first):
        try:
            rows.append(dict(json.loads(line), line=number))
        except (ValueError, TypeError):
            continue
    return rows


def recent(folder, seconds=RECENT_SECONDS):
    """Owner confirmations from the last 48 hours with the proposal each answered, newest first."""
    cutoff = datetime.now(timezone.utc).timestamp() - seconds
    return [r for r in _turns(folder)[::-1]
            if r.get("context") and datetime.fromisoformat(r["when"]).timestamp() >= cutoff]


def search_turns(folder, query, limit=3):
    """Owner turns that share enough content words with the query, newest first. Every turn stays searchable."""
    asked = words(query)
    need = min(2, len(asked))
    found = [r for r in _turns(folder)[::-1] if asked and len(asked & words(r["quote"] + " " + r.get("context", ""))) >= need]
    return found[:limit]


def _seconds(when):
    try:
        stamp = datetime.fromisoformat(when)
    except (TypeError, ValueError):
        return 0.0
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp()


def remember_turn(folder, text, *, source="", previous="", when=None):
    """Append one owner turn to turns.jsonl, where the query tool finds it at once. A short confirmation keeps the
    end of the proposal it answered. Returns False for a relayed turn, one this session already recorded with the
    same proposal within two minutes (the hook and the tailer can both see a turn), or one the T3 poll already
    recorded with the same words within two minutes. Writers take the lock."""
    return _remember_turn(folder, text, source, previous, when) == "new"


def _is_relayed(text):
    """True for a turn the owner did not type: a relayed agent message or a T3 system or delegation notice."""
    return RELAYED in text or text.lstrip().startswith(SYSTEM_NOTICES)


def _remember_turn(folder, text, source, previous, when):
    if not text.strip() or _is_relayed(text):
        return "relayed"
    folder = Path(folder)
    row = {"when": when or now_iso(), "quote": scrub(text.strip()), "source": source}
    if len(text) <= 80 and CONFIRM.match(text) and previous.strip():
        row["context"] = _one_line(previous[-400:], 400)
    same, at, words_of = ("quote", "source", "context"), _seconds(row["when"]), lambda q: " ".join(str(q).lower().split())
    with _locked(folder):
        near = [r for r in _turns(folder, last=65536) if abs(_seconds(r.get("when")) - at) <= SAME_TURN_SECONDS]
        if any(all(r.get(k) == row.get(k) for k in same) for r in near):
            return "seen"
        if any(str(r.get("key", "")).startswith("t3:") and words_of(r.get("quote")) == words_of(row["quote"])
               for r in near):
            return "polled"
        fd = os.open(folder / "turns.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as out:
            out.write(json.dumps(row) + "\n")
    return "new"


def owner_words(text):
    """The owner's message without the context OpenBot puts in front of it."""
    return (text or "").rpartition(OPENBOT_MESSAGE)[2]


def marked(text):
    """(words, ruled-out options) for each `remember:`/`decided:`/`decision:`/`rule:` line of a turn. A `why not:`
    or `rejected:` line belongs to the marked line above it."""
    found = []
    for line in text.splitlines():
        if mark := CAPTURE.match(line):
            found.append((mark[2], []))
        elif (why := WHY_NOT.match(line)) and found:
            found[-1][1].append(why[1])
    return found


def capture(folder, text, *, source="", previous="", when=None):
    """Keep one owner turn: append it to turns.jsonl and write each marked line (see marked) as a decision.

    `decided: some-key: words` sets that key; without a key the first content words name it. Messages relayed
    from another agent are not the owner's words and are not kept. A turn already recorded is not applied again,
    and an older turn never replaces a newer decision. A turn the T3 poll recorded first still has its marked lines
    applied, since the poll only keeps the words."""
    text = owner_words(text)
    if _remember_turn(folder, text, source, previous, when) not in ("new", "polled"):
        return []
    written = []
    for rest, why_not in marked(text):
        head, sep, tail = rest.partition(":")
        if sep and KEY.fullmatch(head.strip().lower()) and tail.strip():
            key, quote = head.strip().lower(), tail
        else:
            named = "-".join(sorted(words(rest), key=rest.lower().find)[:5])
            key, quote = re.sub(r"[^a-z0-9]+", "-", named)[:64].strip("-"), rest
        try:
            written.append(decide(folder, key, quote, source=source, decided=when, why_not=why_not))
        except ValueError:
            continue
    return written


def tail(folder, roots=None, every=0):
    """Copy new owner turns from Claude Code and Codex transcripts into turns.jsonl, reading only appended bytes.

    For clients without a per-turn hook. The first run starts at the end of each file (older turns are in the
    sessions archive); files that appear later are read from their start. Turns found in one pass are applied
    oldest first, each with the assistant text before it. With every > 0 it polls that often."""
    from .sessions import _lines, default_roots, message
    folder = Path(folder)
    _mkdir(folder)
    offsets_path = folder / "tail-offsets.json"
    try:
        offsets, first_run = json.loads(offsets_path.read_text(encoding="utf-8")), False
    except (OSError, ValueError):
        offsets, first_run = {}, True
    while True:
        found_turns = []
        for root in roots or default_roots():
            for path in sorted(Path(root).expanduser().rglob("*.jsonl")) if Path(root).expanduser().is_dir() else ():
                if path.is_symlink() or not path.is_file():
                    continue
                key, size = str(path), path.stat().st_size
                start, previous = offsets.get(key, [size if first_run else 0, ""])
                start = start if start <= size else 0
                with path.open("rb") as stream:
                    stream.seek(start)
                    for line, length in _lines(stream):
                        start += length
                        try:
                            found = message(json.loads(line)) if line else None
                        except ValueError:
                            found = None
                        if found and found[0] == "user":
                            found_turns.append((found[1] or now_iso(), path.stem, found[2], previous))
                        elif found:
                            previous = scrub(found[2])[-400:]
                offsets[key] = [start, previous]
        for when, source, text, previous in sorted(found_turns, key=lambda t: t[0]):
            capture(folder, text, source=source, previous=previous, when=when)
        _write(offsets_path, json.dumps(offsets))
        first_run = False
        if every <= 0:
            return len(found_turns)
        time.sleep(every)


def as_dict(d, folder):
    """The JSON shape of one decision, shared by `decide --json`, `recall --json` and the Python API."""
    store = store_of(folder)
    return {"key": d.key, "decided": d.decided, "cite": d.cite(store), "quote": d.quote, "why_not": list(d.why_not),
            "locked": d.locked, "store": str(store), "scope": folder.name}


def main(argv=None):
    import argparse
    from .hook_cmd import default_store

    parser = argparse.ArgumentParser(prog="coldmemory.ledger", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, text, *positional, default_store_ok=False):
        sub = commands.add_parser(name, help=text)
        if default_store_ok:
            sub.add_argument("--store", default=None, help="store folder (default: ~/.local/share/coldmemory)")
        else:
            sub.add_argument("--store", required=True)
        sub.add_argument("--scope", default="private", help="the scope whose ledger to use (not public)")
        for arg in positional:
            sub.add_argument(arg)
        return sub

    sub = command("decide", "record or replace the owner's decision for a key", "key", "text", default_store_ok=True)
    sub.add_argument("--source", default="", help="file:line the words came from")
    sub.add_argument("--why-not", action="append", default=[], metavar="OPTION",
                     help="an option the owner ruled out, with the reason; repeat for each")
    sub.add_argument("--locked", action="store_true",
                     help="an org law: no other scope in a server's stack can override this key")
    sub.add_argument("--json", action="store_true", help="print the recorded decision as one JSON object")
    sub.add_argument("--role", help="refuse unless this role may write --scope in the access policy")
    sub.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
    command("list", "decisions in force, newest first")
    command("forget", "delete a decision (same as rm)", "key")
    command("history", "superseded decisions for a key", "key")
    sub = command("tail", "copy new owner turns from transcripts, for clients without a hook")
    sub.add_argument("--every", type=float, default=0, help="keep polling every N seconds")
    sub.add_argument("root", nargs="*", type=Path, help="default: ~/.claude/projects and ~/.codex/sessions")
    args = parser.parse_args(argv)
    from .rbac import AccessDeniedError, role_stack
    try:
        if args.command == "decide":
            role_stack(args.store or default_store(), args.role, args.rbac, [args.scope], access="write")
    except AccessDeniedError as error:
        sys.stderr.write(f"coldmemory: {error}\n")
        sys.exit(2)
    try:
        folder = book(args.store or default_store(), args.scope)
        if args.command == "decide":
            d = decide(folder, args.key, args.text, source=args.source, why_not=args.why_not, locked=args.locked or None)
            if args.json:
                print(json.dumps(as_dict(d, folder)))
                return
            print(f"{d.key}: {d.quote}" + (" [locked]" if d.locked else "")
                  + (f" (supersedes {d.supersedes})" if d.supersedes else "")
                  + "".join(f"\n  why not: {w}" for w in d.why_not))
        elif args.command == "tail":
            print(f"{tail(folder, args.root or None, args.every)} owner turns read")
        elif args.command == "forget":
            forget(folder, args.key)
            print(f"forgot {args.key}")
        else:
            for d in load(folder) if args.command == "list" else history(folder, args.key):
                print(f"{d.key} {d.decided} {d.cite(store_of(folder))}: {d.quote}"
                      + "".join(f"\n  why not: {w}" for w in d.why_not))
    except (OSError, ValueError) as error:
        sys.exit(f"coldmemory: {error}")


if __name__ == "__main__":
    main()
