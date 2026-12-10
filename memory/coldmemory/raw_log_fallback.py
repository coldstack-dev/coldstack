"""Raw-log fallback: when indexed recall has no verified match, grep the store's raw logs under <store>/_events/.

Raw logs are JSONL event dumps or session transcripts that were never indexed or were pruned from the index. The
scan is bounded by time and bytes, reads newest files first, and returns file:line quotes with secrets redacted."""

import math
import os
import time
from pathlib import Path

FOLDER = "_events"
SUFFIXES = (".jsonl", ".log", ".md", ".txt")
BUDGET_MS = 50.0
MAX_BYTES = 8 << 20
MAX_LINE = 4096
MAX_FILES = 2000
QUOTE_CHARS = 300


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


def search(store, query, *, limit=3, budget_ms=BUDGET_MS, max_bytes=MAX_BYTES):
    """Up to limit {"ref", "quote"} hits whose line holds most of the query's terms, best first."""
    from .redact import scrub
    from .verifier import terms

    wanted = sorted(set(terms(query)))
    root = Path(store).expanduser().absolute() / FOLDER
    if not wanted or not root.is_dir():
        return []
    need = max(min(2, len(wanted)), math.ceil(len(wanted) * 0.6))
    deadline = time.perf_counter() + budget_ms / 1000
    read, hits = 0, []
    for path in _files(root, deadline):
        try:
            with open(path, "rb") as handle:
                number, skipping = 1, False
                while raw := handle.readline(MAX_LINE):
                    read += len(raw)
                    if read > max_bytes or time.perf_counter() > deadline:
                        break
                    ended = raw.endswith(b"\n")
                    whole = not skipping and (ended or len(raw) < MAX_LINE)
                    line = raw.decode("utf-8", "replace").lower() if whole else ""
                    score = sum(word in line for word in wanted)
                    if score >= need:
                        hits.append((score, -len(hits), path, number, raw))
                    skipping, number = not ended, number + ended
        except OSError:
            continue
        if read > max_bytes or time.perf_counter() > deadline:
            break
    hits.sort(reverse=True)
    return [{"ref": f"{path.relative_to(root.parent)}:{number}",
             "quote": scrub(" ".join(raw.decode("utf-8", "replace").split()))[:QUOTE_CHARS]}
            for _, _, path, number, raw in hits[:limit]]


def render(hits):
    lines = ["Raw log matches (unindexed, read from disk now; verify before relying on them):"]
    for hit in hits:
        lines += [f"- {hit['ref']}", f'  "{hit["quote"]}"']
    return "\n".join(lines)
