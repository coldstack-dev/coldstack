"""Raw-log fallback: when indexed recall has no verified match, grep the store's raw logs under <store>/_events/.

Raw logs are JSONL event dumps or session transcripts that were never indexed or were pruned from the index. The
scan is bounded by time and bytes, reads newest files first, and returns file:line quotes with secrets redacted."""

import math
import os
import re
import sys
import time
from pathlib import Path

from .limits import NOTICE, SAFETY_MS

FOLDER = "_events"
SUFFIXES = (".jsonl", ".log", ".md", ".txt")
MAX_BYTES = 8 << 20
MAX_LINE = 4096
BLOCK = 1 << 18
MAX_FILES = 2000
QUOTE_CHARS = 300
_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(.))|"')


def _unescape(text):
    """text with one level of JSON string escapes read; a quote mark ends a string, so it becomes a line break."""
    def plain(found):
        if found[1]:
            return chr(int(found[1], 16))
        return "\n" if found[2] is None or found[2] in "nrtbf" else found[2]
    return _ESCAPE.sub(plain, text).encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _repeats(test, text):
    """True when the text fails the test as written or after reading its escapes, also JSON kept inside JSON."""
    while not test(text):
        text, before = _unescape(text), text
        if text == before:
            return False
    return True


def _files(root, deadline):
    found, folders = [], [root]
    while folders and len(found) < MAX_FILES and time.perf_counter() <= deadline:
        try:
            entries = os.scandir(folders.pop())
        except OSError:
            continue
        with entries:
            for entry in entries:
                if len(found) >= MAX_FILES or time.perf_counter() > deadline:
                    break
                if entry.name.startswith("."):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    folders.append(entry.path)
                elif entry.name.endswith(SUFFIXES) and entry.is_file(follow_symlinks=False):
                    try:
                        found.append((entry.stat().st_mtime, Path(entry.path)))
                    except OSError:
                        pass
    return [path for _, path in sorted(found, reverse=True)]


def _blocks(path, room):
    """(bytes read so far, whole lines) for each block of a file, up to room bytes. A line cut off by room is left out."""
    read = 0
    with open(path, "rb") as handle:
        while read <= room and (block := handle.read(min(BLOCK, room - read + 1))):
            if not block.endswith(b"\n"):
                block += handle.readline(max(room - read - len(block) + 1, 0))
            read += len(block)
            if read > room:
                block = block[:len(block) - (read - room)]
                block = block[:block.rfind(b"\n") + 1]
            yield read, block


def _matches(block, wanted, need):
    """(score, line index, line) for each line of the block that holds at least need of the wanted words and is not
    longer than MAX_LINE."""
    text = block.decode("utf-8", "replace").lower()
    held = [word for word in wanted if word in text]
    if len(held) < need:
        return
    lines = block.split(b"\n")
    last = len(lines) - 1
    for index, line in enumerate(text.split("\n")):
        score = 0
        for word in held:
            score += word in line
        if score >= need and len(lines[index]) < MAX_LINE:
            yield score, index, lines[index] + (b"\n" if index < last else b"")


def search(store, query, *, limit=3, budget_ms=SAFETY_MS, max_bytes=MAX_BYTES):
    """Up to limit {"ref", "quote"} hits whose line holds most of the query's terms, best first."""
    from . import ledger
    from .redact import scrub
    from .verifier import terms

    if limit <= 0:
        return []
    outdated = ledger.out_of_force(ledger.book(Path(store).expanduser(), "private"))
    wanted = sorted(set(terms(query)))
    root = Path(store).expanduser().absolute() / FOLDER
    if not wanted or not root.is_dir():
        return []
    need = max(min(2, len(wanted)), math.ceil(len(wanted) * 0.6))
    deadline = time.perf_counter() + budget_ms / 1000
    read, seen, best = 0, 0, []
    for path in _files(root, deadline):
        number, done = 1, 0
        try:
            for done, block in _blocks(path, max_bytes - read):
                for score, index, raw in _matches(block, wanted, need):
                    if time.perf_counter() > deadline:
                        break
                    seen += 1
                    if (len(best) < limit or score > best[-1][0]) and not _repeats(
                            outdated, scrub(raw.decode("utf-8", "replace"))):
                        best = sorted([*best, (score, -seen, path, number + index, raw)], reverse=True)[:limit]
                if time.perf_counter() > deadline:
                    break
                number += block.count(b"\n")
        except OSError:
            pass
        read += done
        if read > max_bytes or time.perf_counter() > deadline:
            break
    if time.perf_counter() > deadline:
        print(NOTICE, file=sys.stderr)
    return [{"ref": f"{path.relative_to(root.parent)}:{number}",
             "quote": scrub(" ".join(raw.decode("utf-8", "replace").split()))[:QUOTE_CHARS]}
            for _, _, path, number, raw in best]


def render(hits):
    lines = ["Raw log matches (unindexed, read from disk now; verify before relying on them):"]
    for hit in hits:
        lines += [f"- {hit['ref']}", f'  "{hit["quote"]}"']
    return "\n".join(lines)
