"""Read the file:line citations that memory_ask, ledger_answer and disk_brief print.

Each citation is two lines: `- <path>:<line>[-<end>] [<state>]` and `  "<quote>"`."""

from collections import namedtuple
import posixpath
import re

REF = r"\S.*?:\d+(?:-\d+)?"
_ITEM = re.compile(rf'^- ({REF})(?: \[([^\]\n]*)\])?\n  "(.*)"$', re.M)
_CURRENT = re.compile(r"(?:current|in force)\b|\d{4}-\d\d-\d\d \d\d:\d\d$")
_STALE_NOTES = re.compile(r"^Stale notes$", re.M)
_RELATIVE_BASE = re.compile(r"^Paths are relative to (.+)$", re.M)
_LINE_SUFFIX = re.compile(r":(\d+(?:-\d+)?)$")

class Citation(namedtuple("_Citation", ("ref", "state", "quote", "is_current"))):
    __slots__ = ()
    ref: str
    state: str
    quote: str
    is_current: bool


def extract_relative_base(text):
    """Return the compaction base directory emitted by `disk_brief`, or empty string."""
    m = _RELATIVE_BASE.search(text or "")
    return m.group(1).strip() if m else ""


def resolve_relative_ref(ref, base_dir):
    """Resolve a compacted relative `path:line` reference against `base_dir`."""
    if not base_dir or not isinstance(ref, str):
        return ref
    m = _LINE_SUFFIX.search(ref)
    if not m:
        return ref
    path_part = ref[: m.start()].replace("\\", "/")
    if not path_part or path_part.startswith("/") or path_part.startswith("_ledger/"):
        return ref
    joined = posixpath.normpath(posixpath.join(base_dir.replace("\\", "/"), path_part))
    return f"{joined}:{m.group(1)}"


def parse_citations(text):
    """Every quoted citation in a brief, in order. A citation is current only when its state says current, in force,
    or is a turn's timestamp, and it is not listed under Stale notes; an archive, stale or missing state is not."""
    stale = _STALE_NOTES.search(text)
    stale_from = stale.start() if stale else len(text)
    return [Citation(m[1], m[2] or "", m[3], m.start() < stale_from and bool(_CURRENT.match(m[2] or "")))
            for m in _ITEM.finditer(text)]
