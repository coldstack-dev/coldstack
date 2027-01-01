"""Keyed decision ledger: one owner decision per file, the same key supersedes, `rm` forgets.

Each scope has its own ledger, <store>/_ledger/<scope> (a "book"); the public scope has none. `<key>.md` holds
the decision in force for that key in the owner's words, with secrets redacted and whitespace collapsed to one
line. Updating a key moves the old file to history/ and links the two with supersedes/superseded_by, so a
superseded decision is never served as current. Each option the owner ruled out is one `why not:` line after
the words, so it keeps its own file:line. turns.jsonl keeps each owner turn, with secrets redacted, the
moment it is said, so the query tool finds it at once; short confirmations ("yes, do it") keep the end of the
proposal they answered and feed NOW's 48 hour recent list. An optional valid_from/valid_until window (UTC) limits
when a decision is in force; replacing or forgetting a decision closes its window and keeps it in history/.
"""

import contextlib
import contextvars
import fcntl
import functools
import json
import os
import re
import sys
import threading
import time
import unicodedata
from collections import Counter, OrderedDict, namedtuple
from datetime import datetime, timezone
from pathlib import Path

from . import claim_admission
from .cartridge_spec import NotPrivate, _check_private, _torn
from .redact import scrub
from . import plain_error

KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠎​‌‎‏‪-‮"
                       "⁠-⁤⁦-⁩ㅤ﻿ﾠ\U000e0000-\U000e007f]"
                       r"|(?<=[\ufe00-\ufe0f\U000e0100-\U000e01ef\x00-\x22\x24-\x29\x2b-\x2f\x3a-\x7f])"
                       r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
CAPTURE = re.compile(r"^\s*(remember|decided|decision|rule)\s*:\s*(.+)$", re.I | re.M)
WHY_NOT = re.compile(r"^\s*(?:why[ -]?not|rejected)\s*:\s*(.+)$", re.I)
WHY_NOT_LINE = "why not: "
HEADING = re.compile(r"#{1,6}\s")
RULE_LABEL = re.compile(r"\s*(?:[-*]\s+)?(rule|standard)\s*:\s*\S", re.I)
META_LABEL = re.compile(r"\s*(?:[-*]\s+)?(?:source|date|updated|owner|status|added|context|learned|confirmed|created"
                        r"|why)\s*:", re.I)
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
SHORT_PHRASE = 3
SETTLED_NS = 2_000_000_000
KEPT_VAULTS = 32
KEPT_BYTES = 64 << 20
_vaults, _sizes, _vaults_lock = OrderedDict(), {}, threading.Lock()
_WORD = re.compile(r"[^\W_]+")
_TOKEN = re.compile(r"[a-z0-9]+(?:\.[0-9]+)?")
_JOINS = frozenset("after always because before during except if instead never no not only since unless until while".split())
_CLAUSE_END = re.compile(r"[.,;:!?)|\u2013\u2014](?:\W*\s)|\s[-(|\u2013\u2014]|\n")


class Decision(namedtuple(
        "Decision", "key quote decided author source supersedes path line why_not why_not_lines locked valid_from "
                    "valid_until retracted depends retracted_at declared_expiry",
        defaults=((), (), False, "", "", False, (), "", ""))):
    __slots__ = ()

    @property
    def from_git(self):
        return self.key.startswith("git-") and self.source.startswith("git:")

    def provenance(self):
        if self.source and self.declared_expiry:
            return f" [source: {_one_line(self.source, 300)}] [expires: {self.declared_expiry}]"
        return ""

    def cite(self, base):
        return f"{os.path.relpath(self.path, base)}:{self.line}"


class ControlledKeyError(ValueError):
    """A local memory policy prevents this write."""


class StaleWriteError(ValueError):
    """A guarded write named text that is no longer the decision for its key; nothing was written."""

    def __init__(self, key, current):
        self.key, self.current = key, current
        now = (f'"{current.quote}" (decided {current.decided})' if current
               else "nothing in force (it was forgotten, expired or never set)")
        super().__init__(scrub(f"refused: the decision for {key} changed since you read it; it is now {now}. "
                         "Read it again before you replace it."))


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


def _write(path, text, mode=0o600):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            if mode != 0o600:
                out.flush()
                os.fchmod(out.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _visible(text):
    """text without bidi controls, zero-width and tag characters or runs of variation selectors, which can hide or
    reorder what a reader sees. A zero-width joiner stays, since emoji sequences need it, and so does the one
    selector an emoji, keycap or ideograph takes."""
    return text if text.isascii() else INVISIBLE.sub("", text)


def _one_line(text, limit=1500):
    return " ".join(_visible(scrub(text)).split())[:limit]


def _rule_line(body):
    """The (line number, text) that states the rule in a hand-written note: an explicit Rule: line, else a Standard:
    line, else the first line that is not a Source:/Date:/Learned: style label. Bold labels (**Rule:**) count too."""
    said = [row for row in body if not row[1].startswith(WHY_NOT_LINE)] or body
    plain = [re.sub(r"\*\*|__", "", text) for _, text in said]
    for label in ("rule", "standard"):
        for row, text in zip(said, plain):
            found = RULE_LABEL.match(text)
            if found and found[1].lower() == label:
                return row
    return next((row for row, text in zip(said, plain) if not META_LABEL.match(text)), said[0])


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _vault(name):
    """The ledger folder a file is kept with: its own, or the one above rules/ and history/."""
    folder = os.path.dirname(name)
    while os.path.basename(folder) in ("rules", "history"):
        folder = os.path.dirname(folder)
    return folder


def _held(name):
    """What is kept for this file, or None."""
    vault = _vault(name)
    with _vaults_lock:
        if vault not in _vaults:
            return None
        _vaults.move_to_end(vault)
        return _vaults[vault].get(name, (None,))[0]


def _keep(name, value, size):
    """Keep value for this file. All that is kept for one ledger folder is dropped together: the least recently used
    folder first, while there are more than KEPT_VAULTS or they take more than KEPT_BYTES. A value over KEPT_BYTES on
    its own is not kept."""
    vault = _vault(name)
    with _vaults_lock:
        entries = _vaults.setdefault(vault, {})
        _vaults.move_to_end(vault)
        _sizes[vault] = _sizes.get(vault, 0) - entries.pop(name, (None, 0))[1]
        if size <= KEPT_BYTES:
            if _sizes[vault] + size > KEPT_BYTES:
                entries.clear()
                _sizes[vault] = 0
            entries[name] = value, size
            _sizes[vault] += size
        while len(_vaults) > KEPT_VAULTS or sum(_sizes.values()) > KEPT_BYTES:
            del _sizes[_vaults.popitem(last=False)[0]]


def _size(value):
    """The bytes a parsed value takes in memory; what two parts share is counted twice."""
    size, rest = 0, [value]
    while rest:
        value = rest.pop()
        size += sys.getsizeof(value)
        if isinstance(value, dict):
            rest += [*value, *value.values()]
        elif isinstance(value, (tuple, list, set, frozenset)):
            rest += value
    return size


def _kept(path, parse):
    """parse(path, text) for a private file, kept until lstat shows any change to it. The file is checked on every
    call. One changed in the last two seconds is never kept: a second write in the same clock tick could leave its
    times equal."""
    info = _check_private(path)
    name, seen = os.fspath(path), _identity(info)
    held = _held(name)
    if held and held[0] == seen:
        return held[1]
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), encoding="utf-8") as stream:
        value = parse(Path(path), stream.read())
        same = _identity(os.fstat(stream.fileno())) == seen
    if same and time.time_ns() - info.st_ctime_ns > SETTLED_NS:
        _keep(name, (seen, value), _size((name, seen, value)) + 1024)
    return value


def _read(path, controlled=False):
    """Parse one decision file; None for anything that is not a private regular file in the expected shape. A file
    hidden by a memory control is None too, unless controlled."""
    from .memory_control import hidden
    try:
        d = _kept(path, _parse)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return None if d is None or not controlled and hidden(Path(path).parent, d.key, d.source) else d


def _names(folder):
    """The path of every .md file directly in folder; none when there is no such folder."""
    try:
        with os.scandir(folder) as entries:
            return [entry.path for entry in entries if entry.name.endswith(".md")]
    except OSError:
        return []


def _stem(name):
    return os.path.basename(name)[:-3]


def _read_all(names, folder):
    """(name, decision, hidden by a memory control) for each readable decision file of one folder. The controls are
    read once, before the files."""
    from .memory_control import hides
    hidden, found = hides(folder), []
    for name in names:
        try:
            d = _kept(name, _parse)
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if d is not None:
            found.append((name, d, hidden(d.key, d.source)))
    return found


def _parse(path, text):
    lines = text.splitlines()
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        return None
    end = lines.index("---", 1)
    meta = dict(line.partition(": ")[::2] for line in lines[1:end])
    body = [(n, text) for n, text in enumerate(lines[end + 1:], end + 2) if text.strip() and not HEADING.match(text)]
    if not body or not KEY.fullmatch(meta.get("key", "")):
        return None
    rejected = [(n, text[len(WHY_NOT_LINE):]) for n, text in body[1:] if text.startswith(WHY_NOT_LINE)]
    line, quote = _rule_line(body)
    quote = _visible(quote)
    rejected = [(n, _visible(text)) for n, text in rejected]
    # Legacy history only records the effective end, which may be a replacement or removal.
    expiry = meta.get("valid_until" if path.stem == meta["key"] else "declared_expiry", "")
    return Decision(meta["key"], quote, meta.get("decided", ""), meta.get("author", "owner"),
                    meta.get("source", ""), meta.get("supersedes", ""), path, line,
                    tuple(text for _, text in rejected), tuple(n for n, _ in rejected), meta.get("locked") == "true",
                    meta.get("valid_from", ""), meta.get("valid_until", ""), meta.get("retracted") == "true",
                    depends_on(meta.get("depends", "")), meta.get("retracted_at", ""), expiry)


def depends_on(text):
    """The valid decision keys in a `depends:` value, in order; anything that is not a key is ignored."""
    found = []
    for item in re.split(r"[,\s]+", str(text).strip().strip("[]").lower()):
        item = item.strip("'\"")
        if KEY.fullmatch(item) and scrub(item) == item and item not in found:
            found.append(item)
    return tuple(found)


def in_force(d, at, *, since_decided=False):
    """True while at (an aware datetime) is inside the decision's window. With since_decided, a decision without
    valid_from starts when it was decided, which is what a past-date question needs."""
    if since_decided and not d.valid_from and _seconds(d.decided) > at.timestamp():
        return False
    return claim_admission.in_window(d.valid_from, d.valid_until, at)


def load(folder, as_of=None):
    """Decisions in force now, or at as_of (an ISO-8601 time with an offset), newest first. A key whose newest
    version starts later keeps its earlier version from history/ until then; an expired one is left out. With as_of,
    every version in history/ counts and the newest one in force at that moment wins. A history version written
    before windows existed has no valid_until; it ends when the version that names it in supersedes begins."""
    folder = Path(folder)
    if not folder.is_dir():
        return []
    at = datetime.now(timezone.utc) if as_of is None else claim_admission.utc(as_of)
    since = as_of is not None
    current = [d for name, d, hidden in _read_all(_names(folder), folder) if not hidden and d.key == _stem(name)]
    found = {d.key: d for d in current if in_force(d, at, since_decided=since)}
    waiting = {d.key for d in current if d.key not in found and d.valid_from}
    if since or waiting:
        past = [d for key, found_past in past_versions(folder, None if since else waiting).items()
                for d in found_past if d.key == key]
        ended = _ends((*current, *past))
        for d in past:
            if not d.valid_until and _seconds(ended.get(d.path.stem, "")) <= at.timestamp():
                continue
            held = found.get(d.key)
            if in_force(d, at, since_decided=since) and (held is None or _seconds(d.decided) > _seconds(held.decided)):
                found[d.key] = d
    return sorted(found.values(), key=lambda d: (d.decided, d.key), reverse=True)


def owner_decisions(folder):
    """Imported commit messages are searchable evidence, never owner instructions."""
    return [d for d in load(folder) if not d.from_git]


def active_at(folder, as_of=None):
    """{key: decision} in force at as_of (default now)."""
    return {d.key: d for d in load(folder, as_of)}


def past_versions(folder, keys=None):
    """{key: the decisions in the history/ files named after it that no control hides}, for these keys or all."""
    names = [name for name in _names(os.path.join(folder, "history"))
             if keys is None or _stem(name).partition("@")[0] in keys]
    found = {}
    for name, d, hidden in _read_all(names, folder) if names else ():
        if not hidden:
            found.setdefault(_stem(name).partition("@")[0], []).append(d)
    return found


def history(folder, key, past=None):
    """Earlier versions of key, newest first. A caller asking about many keys passes past_versions(folder) as past."""
    if not KEY.fullmatch(key):
        raise ValueError("no such decision key")
    found = (past_versions(folder, (key,)) if past is None else past).get(key, ())
    return sorted((d for d in found if "@" in d.path.name), key=lambda d: d.decided, reverse=True)


def _plain(text):
    return text.lower() if text.isascii() else unicodedata.normalize("NFC", _visible(text)).casefold()


def _phrase(text):
    return " " + " ".join(_WORD.findall(_plain(text))) + " "


def telling(phrase):
    """True when the words of a hidden fact are worth hiding wherever they stand. "Yes", "do it" or a single word of
    one or two letters is not: it would hide text that has nothing to do with the fact."""
    found = phrase.split()
    return len(found) > SHORT_PHRASE or not CONFIRM.fullmatch(phrase.strip()) and any(
        word not in STOP and word not in _JOINS and not CONFIRM.fullmatch(word) and (len(found) > 1 or len(word) > 2)
        for word in found)


def _spans(phrase, said):
    """(start, end) of every place the phrase stands in said; both come from _phrase."""
    at = said.find(phrase)
    while at >= 0:
        yield at, at + len(phrase)
        at = said.find(phrase, at + 1)


def _finder(phrases):
    """A function giving the phrases that stand in said. Each is filed under its rarest word, so a text is compared
    only with phrases it shares that word with."""
    common, filed = Counter(word for phrase in phrases for word in phrase.split()), {}
    for phrase in phrases:
        if found := phrase.split():
            filed.setdefault(min(found, key=common.__getitem__), []).append(phrase)

    def find(said):
        return [phrase for word in filed.keys() & said.split() for phrase in filed[word] if phrase in said]
    find.phrases = phrases
    return find


def _ends_here(text, count):
    """True when the clause ends after the first count words of text, or goes on with a joining word. In "use blue
    storage labels", "use blue" does not end: the next word changes what is blue."""
    text = _plain(text)
    found = list(_WORD.finditer(text))[count - 1:count + 1]
    if len(found) < 2 or found[1][0] in STOP or found[1][0] in _JOINS:
        return True
    return bool(_CLAUSE_END.search(text[found[0].end():found[1].start()]))


def out_of_force(folder, *, controlled=False):
    """A test for text that repeats, word for word, a decision or rule that was replaced, withdrawn, hidden by a memory
    control or has expired; with controlled, only one hidden by a memory control.
    Words inside a quote of one still in force do not count, but the same words elsewhere in the text do. A phrase of
    at most SHORT_PHRASE words counts only where its clause ends, and a single word never, unless a memory control hides
    it: then a telling one counts wherever it stands. The ledger is read on the first test, so making one costs
    nothing."""
    parts = Path(folder), Path(folder) / "rules"

    @functools.cache
    def live():
        return _finder({_phrase(d.quote) for part in parts for d in load(part)})

    @functools.cache
    def versions():
        from .memory_control import policy
        old, firm, rules = set(), set(), policy(folder) if controlled else {}
        if controlled and not rules:
            return None, firm
        for part in parts:
            names = [name for where in (part, part / "history") for name in _names(where)
                     if not controlled or part is not parts[0] or _stem(name).partition("@")[0] in rules]
            for _, d, hidden in _read_all(names, part):
                if not hidden and not controlled:
                    old.add(_phrase(d.quote))
                elif hidden and telling(phrase := _phrase(d.quote)):
                    old.add(phrase)
                    firm.add(phrase)
        return _finder({phrase for phrase in old if phrase in firm or len(phrase.split()) > 1}), firm

    def test(text):
        find, firm = versions()
        repeated = find(said := _phrase(text)) if find else ()
        if not repeated:
            return False
        current = [span for phrase in live()(said) for span in _spans(phrase, said)]
        return any(not any(first <= start and end <= last for first, last in current)
                   and (phrase in firm or len(phrase.split()) > SHORT_PHRASE or _ends_here(text, len(said[:end].split())))
                   for phrase in repeated for start, end in _spans(phrase, said))

    def basis():
        find, firm = versions()
        return (find.phrases, firm, live().phrases) if find else ()
    test.basis = basis
    return test


def chain(folder, d):
    """d, then each earlier version its supersedes pointer names in history/, newest first."""
    versions, seen = [d], set()
    while (name := versions[-1].supersedes) and name not in seen and Path(name).name == name and name[0] != ".":
        seen.add(name)
        old = _read(Path(folder) / "history" / f"{name}.md")
        if old is None:
            break
        versions.append(old)
    return versions


def _why_not(why_not):
    items = [why_not] if isinstance(why_not, str) else why_not or ()
    found = []
    for item in items:
        text = _one_line(item, 300)
        if text and text not in found:
            found.append(text)
    return tuple(found[:WHY_NOT_MAX])


def decide(folder, key, quote, *, source="", author="owner", decided=None, why_not=(), locked=None,
           valid_from=None, valid_until=None, if_current=None, depends=()):
    """Write the decision for key, with the options the owner ruled out. An existing decision for the key moves to
    history/ and is superseded; the new one carries only its own why_not. Writing what is already in force changes
    nothing. A locked decision wins over the same key in every other scope of a server's stack; with locked left as
    None, a new version keeps the lock of the decision it replaces. valid_from/valid_until (ISO-8601 with an offset)
    bound when it is in force; the replaced version's window closes when the new one starts. With if_current set to
    the words the caller last read for key, the write is refused with StaleWriteError, and nothing changes, unless
    those words are still the decision in force for key now. depends names the decision keys this one builds on."""
    from .write_receipts import receipt

    with receipt(folder, "decide", key, applied=False):
        return _checked_decide(folder, key, quote, source, author, decided, why_not, locked, valid_from, valid_until,
                               if_current, depends)


def _checked_decide(folder, key, quote, source, author, decided, why_not, locked, valid_from, valid_until,
                    if_current=None, depends=()):
    key = key.strip()
    key = key.lower() if key.isascii() else key
    if not KEY.fullmatch(key):
        raise ValueError("a decision key is lowercase letters, digits and dashes, at most 64 characters")
    quote = _one_line(quote)
    if not quote:
        raise ValueError("a decision needs the owner's words")
    reason = claim_admission.window_reason(valid_from, valid_until)
    if reason:
        raise ValueError(f"rejected: {reason}")
    window = tuple(claim_admission.utc(v).isoformat() if v else "" for v in (valid_from, valid_until))
    given = ",".join([depends] if isinstance(depends, str) else depends or ())
    links = depends_on(given)
    if any(part and part not in links for part in re.split(r"[,\s]+", given.lower())):
        raise ValueError("depends takes decision keys: lowercase letters, digits and dashes, at most 64 characters")
    folder = Path(folder)
    with _locked(folder):
        from .memory_control import hidden
        if hidden(folder, key, source):
            raise ControlledKeyError("controlled memory key")
        if if_current is not None:
            current = active_at(folder).get(key)
            if current is None or current.quote != _one_line(if_current):
                raise StaleWriteError(key, current)
        return _decide(folder, key, quote, source, author, decided, _why_not(why_not), locked, window, links)


_LOCK_BY = contextvars.ContextVar("ledger_lock_by", default=None)


@contextlib.contextmanager
def lock_by(when):
    """Inside, waiting for a ledger lock past `when` (time.monotonic) raises push.Late. A write that got its lock is
    never cut off."""
    token = _LOCK_BY.set(when)
    try:
        yield
    finally:
        _LOCK_BY.reset(token)


def _wait_for_lock(fd, when):
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= when:
                from .push import Late
                raise Late() from None
            time.sleep(0.005)


@contextlib.contextmanager
def _locked(folder):
    _mkdir(folder)
    fd = os.open(folder / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        when = _LOCK_BY.get()
        if when is None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            _wait_for_lock(fd, when)
        yield
    finally:
        os.close(fd)


def _closed(d, marks, until):
    """The file text of d with marks added and its window closed at until, unless it already ends sooner."""
    lines = d.path.read_text(encoding="utf-8").split("\n")
    end = lines.index("---", 1)
    if d.valid_until and _seconds(d.valid_until) <= _seconds(until):
        until = d.valid_until
    meta = [line for line in lines[1:end] if not line.startswith(("valid_until: ", "declared_expiry: "))] + list(marks)
    if d.declared_expiry:
        meta.append(f"declared_expiry: {d.declared_expiry}")
    return "\n".join(["---", *meta, f"valid_until: {until}", *lines[end:]])


def _ends(versions):
    """{history name: when the version that names it in supersedes begins}."""
    return {d.supersedes: d.valid_from or d.decided for d in versions if d.supersedes}


def _close_history(folder, key, until):
    """Close every earlier version of key whose window still runs past until. A legacy version without valid_until
    runs until the version that superseded it begins."""
    past = history(folder, key)
    current = _read(folder / f"{key}.md")
    ended = _ends((*past, *((current,) if current else ())))
    for d in past:
        end = d.valid_until or ended.get(d.path.stem, "")
        if end and _seconds(end) > _seconds(until):
            _write(d.path, _closed(d, (), until))


def _to_history(folder, d, marks, until):
    _mkdir(folder / "history")
    name = stamp = f"{d.key}@{re.sub(r'[^0-9]', '', d.decided)[:14] or int(time.time())}"
    number = 1
    while (folder / "history" / f"{name}.md").exists():
        number += 1
        name = f"{stamp}-{number}"
    _write(folder / "history" / f"{name}.md", _closed(d, marks, until))
    return name


def _decide(folder, key, quote, source, author, decided, why_not, locked=None, window=("", ""), depends=()):
    path, supersedes = folder / f"{key}.md", ""
    old = _read(path) if path.exists() else None
    locked = bool(old and old.locked) if locked is None else bool(locked)
    source = _one_line(source, 300) if source else ""
    author, decided = _one_line(str(author), 300), _one_line(str(decided)) if decided else decided
    if old and ((old.quote, old.why_not, old.locked, (old.valid_from, old.valid_until), old.depends)
                == (quote, why_not, locked, window, tuple(depends))
                and (not window[1] or old.source == source)
                or (decided and _seconds(decided) < _seconds(old.decided))):
        return old
    decided = decided or now_iso()
    if old:
        start = window[0] or decided
        _close_history(folder, key, start)
        supersedes = _to_history(folder, old, (f"superseded_by: {key}",), start)
    meta = [f"key: {key}", f"decided: {decided}", f"author: {author}"]
    meta += [f"source: {source}"] if source else []
    meta += [f"supersedes: {supersedes}"] if supersedes else []
    meta += ["locked: true"] if locked else []
    meta += [f"valid_from: {window[0]}"] if window[0] else []
    meta += [f"valid_until: {window[1]}"] if window[1] else []
    meta += [f"depends: {', '.join(depends)}"] if depends else []
    _write(path, "---\n" + "\n".join(meta) + "\n---\n" + "".join(f"{line}\n" for line in
                                                                (quote, *(WHY_NOT_LINE + w for w in why_not))))
    from .write_receipts import record

    record(folder, "decide", key, "applied")
    return _read(path)


def control(folder, action, key):
    from .memory_control import apply
    from .write_receipts import receipt

    with receipt(folder, "control", key):
        apply(folder, action, key)


def forget(folder, key, *, when=None):
    """`rm` for one key: it leaves force now and moves to history/ marked retracted with retracted_at, and any
    earlier version still waiting out a scheduled change closes then too; when (ISO-8601 with an offset, or an aware
    datetime) dates the retraction. Running sessions get a retraction line on their next turn."""
    from .write_receipts import receipt

    with receipt(folder, "forget", key):
        _forget(folder, key, when)


def _forget(folder, key, when):
    if not KEY.fullmatch(key):
        raise ValueError("no such decision key")
    folder = Path(folder)
    path = folder / f"{key}.md"
    with _locked(folder):
        from .memory_control import hidden
        if hidden(folder, key):
            raise ValueError("use control forget for a controlled key")
        old = _read(path) if path.exists() else None
        if old is None:
            path.unlink()
            return
        until = claim_admission.utc(when).isoformat() if when else now_iso()
        _close_history(folder, key, until)
        _to_history(folder, old, ("retracted: true", f"retracted_at: {until}"), until)
        path.unlink()


def words(text):
    return {word[:-1] if word[-1] == "s" and len(word) > 3 and word[-2] != "s" else word
            for word in set(_TOKEN.findall(text.lower())) - STOP}


def family(folder, d, past=None):
    """The content words of a decision and of every version it replaced; a retracted one was not replaced."""
    return words(" ".join([d.key.replace("-", " "), d.quote, *(old.quote for old in history(folder, d.key, past)
                                                                if not old.retracted)]))


def match(folder, decisions, query, limit=3):
    """Decisions whose words, or the words of a version they replaced, share enough with the query, best first. When
    the query names someone (Oakridge Law Office), a decision that names others but not them is about someone else,
    and the words shared besides the name must be enough on their own."""
    from .verifier import names_in

    asked = words(query) - {"not"}
    if not asked:
        return []
    named = words(" ".join(names_in(query)))
    topic = asked - named
    scored, past = [], past_versions(folder)
    for i, d in enumerate(decisions):
        said = family(folder, d, past) | words(" ".join(d.why_not))
        if not named or (named & said or not names_in(d.quote)) and len(topic & said) >= min(2, len(topic)):
            scored.append((len(asked & said), i, d))
    need = min(2, len(asked))
    return [d for score, _, d in sorted(scored, key=lambda s: (-s[0], s[1])) if score >= need][:limit]


class _Turn(dict):
    """One row of turns.jsonl. said holds its content words between spaces once a search needed them; judged holds
    (the _token of the memory controls, whether they hide the row) from the last time it was tested; corrects holds
    whether its words correct something once records asked."""
    __slots__ = "said", "judged", "corrects"

    def shared(self, asked):
        """How many of these content words the row holds."""
        if self.said is None:
            text = (self["quote"] + " " + self.get("context", "")).lower()
            if not any(word in text for word in asked):
                return 0
            self.said = f" {' '.join(words(text))} "
        return sum(f" {word} " in self.said for word in asked)

    def copy(self):
        return _turn(self, self.said, self.judged)


def _turn(row, said=None, judged=None):
    turn = _Turn(row)
    turn.said, turn.judged, turn.corrects = said, judged, None
    return turn


def _parse_turns(data, first):
    lines, rows = data.decode("utf-8", "ignore").splitlines(), []
    for number, line in enumerate(lines, first):
        try:
            row = _turn(dict(json.loads(line), line=number))
        except (ValueError, TypeError):
            continue
        if row.get("quote"):
            rows.append(row)
    return rows, len(lines)


def _all_turns(path):
    """Every row of turns.jsonl. The whole file is read each time and only the bytes after the ones already parsed are
    parsed, so rows of an edited, erased or replaced file are never reused. Callers must not change the rows."""
    data, name = path.read_bytes(), f"{path}#turns"
    held, rows, count, size = _held(name) or (b"", [], 0, 0)
    if data == held:
        return rows
    if not held.endswith(b"\n") or not data.startswith(held):
        held, rows, count, size = b"", [], 0, 0
    fresh, more = _parse_turns(data[len(held):], count + 1)
    rows = rows + fresh
    size += sum(map(_row_size, fresh))
    _keep(name, (data, rows, count + more, size), size + len(data) + 1024)
    return rows


def _row_size(row):
    """The bytes a row takes, with room for what a search and the memory controls add to it later."""
    return _size(row) + _size(row["quote"]) + _size(row.get("context")) + 256


def _token(name, basis):
    """An object that stands for this basis for as long as it stays equal, so a verdict on a row keeps no copy of it."""
    held = _held(name)
    if held is None or held[0] != basis:
        held = basis, object()
        _keep(name, held, _size(basis) + 1024)
    return held[1]


def _turns(folder, last=None, wanted=None):
    """Rows of turns.jsonl with their line numbers; with last, only rows in the final `last` bytes, numbered 0 on.
    wanted is a test for the rows a caller needs, run before the slower test for turns a memory control hides."""
    path = Path(folder) / "turns.jsonl"
    try:
        _check_private(path)
        if last:
            with path.open("rb") as stream:
                stream.seek(max(os.fstat(stream.fileno()).st_size - last, 0))
                rows = _parse_turns(stream.read(), 0)[0]
        else:
            rows = _all_turns(path)
    except (OSError, ValueError):
        return []
    from .memory_control import blocker
    blocked, token, found = blocker(folder), None, []
    for row in rows:
        try:
            if wanted is None or wanted(row):
                if token is None:
                    token = _token(f"{path}#basis", blocked.basis())
                if row.judged is None or row.judged[0] is not token:
                    row.judged = token, blocked(row["quote"]) or blocked(row.get("context"))
                if not row.judged[1]:
                    found.append(row.copy())
        except (ValueError, TypeError):
            continue
    return found


def recent(folder, seconds=RECENT_SECONDS):
    """Owner confirmations from the last 48 hours with the proposal each answered, newest first."""
    cutoff = datetime.now(timezone.utc).timestamp() - seconds
    return [r for r in _turns(folder)[::-1]
            if r.get("context") and datetime.fromisoformat(r["when"]).timestamp() >= cutoff]


def search_turns(folder, query, limit=3):
    """The owner turns that share the most content words with the query, at least two, newest first. Controlled turns
    are excluded before ranking."""
    asked = words(query)
    need = min(2, len(asked))
    return best_turns(_turns(folder, wanted=lambda row: row.shared(asked) >= need)[::-1] if asked else [], query, limit)


def best_turns(rows, query, limit=3, names=()):
    """The rows that share the most content words with the query, in their given order; ties keep the earlier row.
    Rows naming one of `names`, such as the client the query asks about, come before rows that do not."""
    asked = words(query)
    if limit is None or len(rows) <= limit:
        return rows
    ranked = sorted(range(len(rows)), key=lambda i: (
        not any(n in rows[i]["quote"].lower() for n in names),
        -rows[i].shared(asked), i))
    return [rows[i] for i in sorted(ranked[:limit])]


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
        from .directives import incognito
        if not incognito(previous):
            row["context"] = _one_line(previous[-400:], 400)
    same, at, words_of = ("quote", "source", "context"), _seconds(row["when"]), lambda q: " ".join(str(q).lower().split())
    with _locked(folder):
        from .memory_control import blocker, skip_capture
        blocked = blocker(folder)
        if skip_capture(blocked, text) or blocked(row.get("context")):
            return "controlled"
        near = _turns(folder, last=65536, wanted=lambda r: abs(_seconds(r.get("when")) - at) <= SAME_TURN_SECONDS)
        if any(all(r.get(k) == row.get(k) for k in same) for r in near):
            return "seen"
        if any(str(r.get("key", "")).startswith("t3:") and words_of(r.get("quote")) == words_of(row["quote"])
               for r in near):
            return "polled"
        fd = os.open(folder / "turns.jsonl", os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as out:
            out.write(("\n" if _torn(fd) else "") + json.dumps(row) + "\n")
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
        if sep and head.isascii() and KEY.fullmatch(head.strip().lower()) and tail.strip():
            key, quote = head.strip().lower(), tail
        else:
            named = "-".join(sorted(words(rest), key=rest.lower().find)[:5])
            key, quote = re.sub(r"[^a-z0-9]+", "-", named)[:64].strip("-"), rest
        if not claim_admission.admit(quote, source_text=text)[0]:
            continue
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
            "locked": d.locked, "store": str(store), "scope": folder.name,
            **({"source": _one_line(d.source, 300), "declared_expiry": d.declared_expiry}
               if d.source and d.declared_expiry else {}),
            **{name: value for name, value in (("valid_from", d.valid_from), ("valid_until", d.valid_until),
                                               ("depends", list(d.depends))) if value}}


def main(argv=None):
    import argparse
    import shlex
    from .hook_cmd import default_store

    parser = argparse.ArgumentParser(prog="coldmemory", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, text, *positional, aliases=(), default_store_ok=False):
        sub = commands.add_parser(name, help=text, aliases=aliases)
        if default_store_ok:
            sub.add_argument("--store", default=None, help="store folder (default: the active store)")
        else:
            sub.add_argument("--store", required=True)
        sub.add_argument("--scope", default="private", help="the scope whose ledger to use (not public)")
        for arg in positional:
            sub.add_argument(arg)
        return sub

    sub = command("control", "control a private decision key")
    sub.add_argument("action", choices=["incognito", "forget", "withhold", "release", "request"])
    sub.add_argument("key", nargs="?")
    sub.add_argument("--role")
    sub.add_argument("--rbac")
    sub = command("decide", "record or replace the owner's decision for a key", "key", "text", default_store_ok=True)
    sub.add_argument("--source", default="", help="file:line the words came from")
    sub.add_argument("--why-not", action="append", default=[], metavar="OPTION",
                     help="an option the owner ruled out, with the reason; repeat for each")
    sub.add_argument("--locked", action="store_true",
                     help="an org law: no other scope in a server's stack can override this key")
    sub.add_argument("--valid-from", metavar="TIME", help="in force from this ISO-8601 time with an offset (UTC)")
    expiry = sub.add_mutually_exclusive_group()
    expiry.add_argument("--expires", metavar="YYYY-MM-DD", help="expire a sourced fact at 00:00 UTC on this date")
    expiry.add_argument("--valid-until", metavar="TIME", help="in force until this ISO-8601 time with an offset (UTC)")
    sub.add_argument("--json", action="store_true", help="print the recorded decision as one JSON object")
    sub.add_argument("--if-current", metavar="TEXT",
                     help="replace only if TEXT is still the decision for key; otherwise refuse and show the current one")
    sub.add_argument("--role", help="refuse unless this role may write --scope in the access policy")
    sub.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
    sub.add_argument("--depends", action="append", default=[], metavar="KEY",
                     help="a decision key this one builds on (comma-separated or repeated); ask flags it when that "
                          "key changes later")
    sub = command("decisions", "decisions in force, newest first", aliases=("list",), default_store_ok=True)
    sub.add_argument("--as-of", metavar="TIME", help="the decisions in force at this ISO-8601 time instead of now")
    command("forget", "delete a decision (same as rm)", "key", default_store_ok=True)
    command("history", "superseded decisions for a key", "key")
    sub = command("tail", "copy new owner turns from transcripts, for clients without a hook")
    sub.add_argument("--every", type=float, default=0, help="keep polling every N seconds")
    sub.add_argument("root", nargs="*", type=Path, help="default: ~/.claude/projects and ~/.codex/sessions")
    args = parser.parse_args(argv)
    if args.command == "forget":
        from .active_store import configured_store
        if args.store is None:
            args.store = configured_store()
        if not args.store:
            parser.error("no active store configured for forget; use --store or run coldmemory init first")
    from .rbac import AccessDeniedError, role_stack
    try:
        if args.command in ("decide", "control"):
            role_stack(args.store or default_store(), args.role, args.rbac, [args.scope], access="write")
    except AccessDeniedError as error:
        sys.stderr.write(f"coldmemory: {plain_error(error)}\n")
        sys.exit(2)
    where = (f" --store {shlex.quote(str(args.store))}" if args.store else "") + (
        f" --scope {args.scope}" if args.scope != "private" else "")
    try:
        folder = book(args.store or default_store(), args.scope)
        times = ((("--valid-from", args.valid_from), ("--valid-until", args.valid_until)) if args.command == "decide"
                 else (("--as-of", args.as_of),) if args.command in ("decisions", "list") else ())
        for flag, value in times:
            if value and claim_admission.window_reason(value):
                raise ValueError(("rejected: invalid_temporal_window: " if args.command == "decide" else "")
                                 + f"{flag} {value!r} is not an ISO-8601 time with a UTC offset, such as "
                                 "2026-11-15T09:00:00Z")
        if args.command == "decide":
            if args.expires is not None:
                if not args.source.strip():
                    raise ValueError("--expires requires --source")
                if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", args.expires) or claim_admission.window_reason(
                        args.expires + "T00:00:00Z"):
                    raise ValueError(f"--expires {args.expires!r} is not a real date as YYYY-MM-DD, such as 2026-11-15")
                args.valid_until = args.expires + "T00:00:00Z"
            d = decide(folder, args.key, args.text, source=args.source, why_not=args.why_not, locked=args.locked or None,
                       valid_from=args.valid_from, valid_until=args.valid_until, if_current=args.if_current,
                       depends=args.depends)
            if args.json:
                print(json.dumps(as_dict(d, folder)))
                return
            print(f"{d.key}: {d.quote}" + (f" [source: {d.source}]" if d.source and d.valid_until else "") + (" [locked]" if d.locked else "")
                  + (f" (supersedes {d.supersedes})" if d.supersedes else "")
                  + (f" [valid {d.valid_from or '...'} to {d.valid_until or '...'}]" if d.valid_from or d.valid_until else "")
                  + "".join(f"\n  why not: {w}" for w in d.why_not))
        elif args.command == "control":
            if args.action == "request":
                from .directives import request
                if args.key or args.scope != "private":
                    raise ValueError("read one private request from stdin")
                print(request(folder, sys.stdin.read()))
                return
            if not args.key:
                raise ValueError("a control key is required")
            control(folder, args.action, args.key)
            print(f"{args.action}: {args.key}")
        elif args.command == "tail":
            print(f"{tail(folder, args.root or None, args.every)} owner turns read")
        elif args.command == "forget":
            try:
                forget(folder, args.key)
            except FileNotFoundError:
                raise ValueError(f"no decision named '{args.key}' is in force; see them with: coldmemory decisions"
                                 f"{where}") from None
            print(f"forgot {args.key}")
        else:
            shown = load(folder, args.as_of) if args.command in ("decisions", "list") else history(folder, args.key)
            for d in shown:
                print(f"{d.key} {d.decided} {d.cite(store_of(folder))}: {d.quote}{d.provenance()}"
                      + "".join(f"\n  why not: {w}" for w in d.why_not))
            if not shown and args.command == "history":
                sys.stderr.write(f"no earlier versions of '{args.key}'\n")
            elif not shown:
                if Path(folder).is_dir():
                    for path in (Path(folder), *Path(folder).glob("*.md")):
                        _check_private(path, directory=path == Path(folder))
                sys.stderr.write(f"no decisions in force{' at ' + args.as_of if args.as_of else ''}; record one with: "
                                 f"coldmemory decide{where} KEY \"TEXT\"\n")
    except (OSError, ValueError) as error:
        fix = ("; ColdMemory only uses a store that is private to you. Fix every file at once with: chmod -R u=rwX,go= "
               f"{shlex.quote(str(args.store or default_store()))}") if isinstance(error, NotPrivate) else ""
        sys.exit(f"coldmemory: {plain_error(error)}{fix}")


if __name__ == "__main__":
    main()
