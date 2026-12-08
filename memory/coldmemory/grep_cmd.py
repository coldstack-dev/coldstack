"""Exact literal or bounded regex search over the live notes of a ColdMemory store (GrepMem, arXiv:2611.25123).

`coldmemory grep "<pattern>"` and `coldmemory.grep("<pattern>")` read every current note from disk now, so a removed
file never matches. Scopes, trust keys and the unsigned default are resolved as `coldmemory recall` resolves them.
Superseded and archived notes are skipped unless include_superseded is set."""

import hashlib
import json
import re
import signal
import sys
import threading
import time
from pathlib import Path

from .ingest import Refused, read_bytes
from .redact import scrub

MAX_PATTERN = 256
MAX_REGEX_LINE = 4096
SCAN_SECONDS = 2.0
TEXT_CHARS = 500
NO_BUNDLE = "no memory bundle is available"

_GROUP = r"\((?:[^()\\]|\\.)*"
_RISKY = re.compile("|".join((
    _GROUP + r"[+*}](?:[^()\\]|\\.)*\)[+*{]",
    _GROUP + r"\|(?:[^()\\]|\\.)*\)[+*{]",
    r"\\[1-9]|\(\?P=|\(\?<?[=!]",
)))
_QUOTED = re.compile(r'"([^"\n]{2,200})"|`([^`\n]{2,200})`')
_EXTENSIONS = {"py", "ts", "tsx", "js", "jsx", "md", "json", "toml", "yaml", "yml", "rs", "go", "sh", "txt", "sql",
               "c", "h", "cpp", "java", "rb", "lock", "cfg", "ini", "env"}
_CONSTANT = re.compile(r"[A-Z][A-Z0-9]{5,}")
_HEX = re.compile(r"[0-9a-f]{7,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _code_like(word):
    if len(word) < 3 or not any(c.isalnum() for c in word):
        return False
    if "_" in word or "::" in word or (word.startswith("--") and word[2:3].isalnum()):
        return True
    if "/" in word:
        bare = word.replace("/", "")
        if word.startswith(("/", "~/", "./")) or word.count("/") >= 2:
            return True
        if not bare.isdigit() and not (bare.isalpha() and (bare.islower() or bare.isupper())):
            return True
    if is_constant(word):
        return True
    stem, dot, ext = word.rpartition(".")
    if dot and stem and ext.lower() in _EXTENSIONS:
        return True
    lower = word.lower()
    return bool(_HEX.fullmatch(lower)) and any(c.isdigit() for c in lower) and any(c.isalpha() for c in lower)


def is_constant(word):
    return bool(_CONSTANT.fullmatch(word))


def exact_pattern(literal):
    """A regex for literal that does not match inside a longer identifier."""
    def edge(char):
        return char.isalnum() or char == "_"

    return re.compile(("(?<![A-Za-z0-9_])" if edge(literal[0]) else "") + re.escape(literal)
                      + ("(?![A-Za-z0-9_])" if edge(literal[-1]) else ""))


def exact_literals(query):
    """The exact code-like strings in a query: quoted literals, snake_case and CONSTANT names, --flags, paths,
    file names, :: names, hex hashes and UUIDs. Ordinary words give none."""
    found = [a or b for a, b in _QUOTED.findall(query)]
    for word in _QUOTED.sub(" ", query).split():
        word = word.strip("()[]{}<>,;!?'\"").rstrip(".:")
        if _code_like(word):
            found.append(word)
    return list(dict.fromkeys(found))


def _matcher(pattern, regex, ignore_case):
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("grep needs a non-empty pattern")
    if len(pattern) > MAX_PATTERN:
        raise ValueError(f"pattern is longer than {MAX_PATTERN} characters")
    if not regex:
        if ignore_case:
            folded = pattern.casefold()
            return lambda line: folded in line.casefold()
        return lambda line: pattern in line
    if _RISKY.search(pattern):
        raise ValueError("pattern has a nested or alternating quantifier, a backreference or a lookaround, "
                         "and could run for a very long time")
    try:
        compiled = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as error:
        raise ValueError(f"invalid regex: {error}") from None
    return lambda line: compiled.search(line) is not None


def _live_lines(engine, note):
    """The note's lines read from disk now, or None when the file is gone or no longer has its signed bytes."""
    try:
        data = read_bytes(note.source.root, note.rel)[0]
    except (OSError, Refused):
        return None
    pinned = engine.corpus.pinned
    if pinned is not None:
        then = pinned.get(note.key)
        if then is None or then["sha256"] != hashlib.sha256(data).hexdigest():
            return None
    text = scrub(data.decode("utf-8-sig", "replace").replace("\r\n", "\n"))
    return text.removesuffix("\n").split("\n")


class _OutOfTime(Exception):
    pass


def _out_of_time(*_):
    raise _OutOfTime()


def _within(seconds, scan, alarm):
    """Run scan and say whether it ran out of time. With alarm on the main thread a SIGALRM also stops one slow regex
    match; the earlier handler and timer are put back."""
    alarm = alarm and hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
    if alarm:
        handler = signal.signal(signal.SIGALRM, _out_of_time)
        earlier, started = signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.001)), time.monotonic()
    try:
        try:
            scan()
        finally:
            if alarm:
                signal.setitimer(signal.ITIMER_REAL, 0)
    except _OutOfTime:
        return True
    finally:
        if alarm:
            signal.signal(signal.SIGALRM, signal.SIG_DFL if handler is None else handler)
            if earlier[0]:
                signal.setitimer(signal.ITIMER_REAL, max(earlier[0] - (time.monotonic() - started), 0.001), earlier[1])
    return False


def _clip(rows):
    return [row[:TEXT_CHARS] for row in rows]


def grep_store(pattern, *, store=None, scope=None, regex=False, ignore_case=False, max_matches=25,
               context_lines=0, count_only=False, include_superseded=False, trust_key=(), local_unsigned=False,
               require_signed=False, role=None, rbac_policy=None):
    """Every line of a live note that holds pattern, as {pattern, regex, count, matched, matches, truncated,
    timed_out, skipped_long_lines, elapsed_ms}. count counts every matching line scanned; matches keeps the first
    max_matches of them. truncated is set when the scan budget ran out or a regex skipped an over-long line."""
    from .mcp_server import Server, resolve_unsigned
    from . import rbac
    from .recall_cmd import _store

    started = time.perf_counter()
    matches_line = _matcher(pattern, regex, ignore_case)
    for name, value, high in (("max_matches", max_matches, 1000), ("context_lines", context_lines, 10)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
            raise ValueError(f"{name} must be an integer between 0 and {high}")
    store = _store(store)
    if not Path(store).is_dir():
        raise ValueError(f"store folder not found: {store}")
    stack = rbac.role_stack(store, role, rbac_policy, scope) or [scope or "private"]
    trust_key = [trust_key] if isinstance(trust_key, str) else list(trust_key)
    if role is not None:
        trust_key = rbac.keys_for(stack, trust_key)
    unsigned = resolve_unsigned(store, stack, trust_key, local_unsigned, require_signed)
    result = {"pattern": scrub(pattern), "regex": bool(regex), "count": 0, "matched": False, "matches": [],
              "truncated": False, "skipped_long_lines": 0}
    try:
        server = Server(store, stack, trust_keys=trust_key, local_unsigned=unsigned)
        tiers = [server._in(names) for names in server._tiers()]
    except ValueError as error:
        if str(error) != NO_BUNDLE or not unsigned:
            raise
        tiers = []
    deadline = time.monotonic() + SCAN_SECONDS

    def scan():
        for engine in (engine for tier in tiers if not result["count"] for engine in tier):
            engine.refresh()
            notes = engine.corpus.notes
            for key in list(notes):
                note = notes[key]
                if note.stale and not include_superseded:
                    continue
                lines = _live_lines(engine, note)
                if lines is None:
                    continue
                state = None
                for number, line in enumerate(lines):
                    if time.monotonic() > deadline:
                        raise _OutOfTime()
                    if regex and len(line) > MAX_REGEX_LINE:
                        result["skipped_long_lines"] += 1
                        continue
                    if not matches_line(line):
                        continue
                    result["count"] += 1
                    if count_only or len(result["matches"]) >= max_matches:
                        continue
                    state = state or engine._state(key)
                    result["matches"].append({
                        "ref": f"{note.path}:{number + 1}", "file": note.path, "line": number + 1, "state": state,
                        "is_current": not note.stale, "text": line[:TEXT_CHARS],
                        "context_before": _clip(lines[max(0, number - context_lines):number]),
                        "context_after": _clip(lines[number + 1:number + 1 + context_lines]),
                    })

    result["timed_out"] = _within(SCAN_SECONDS, scan, alarm=regex)
    result["truncated"] = result["timed_out"] or result["skipped_long_lines"] > 0
    result["matched"] = result["count"] > 0
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return result


def _text(result):
    lines = []
    for match in result["matches"]:
        number = match["line"]
        for offset, row in enumerate(match["context_before"], number - len(match["context_before"])):
            lines.append(f"{match['file']}-{offset}- {row}")
        lines.append(f"{match['ref']} [{match['state']}] {match['text']}")
        for offset, row in enumerate(match["context_after"], number + 1):
            lines.append(f"{match['file']}-{offset}- {row}")
    shown = len(result["matches"])
    if result["count"] > shown:
        lines.append(f"({result['count'] - shown} more matching lines not shown; raise --max-matches)")
    if result["skipped_long_lines"]:
        lines.append(f"({result['skipped_long_lines']} lines longer than {MAX_REGEX_LINE} characters were not searched "
                     "with the regex)")
    if result["timed_out"]:
        lines.append(f"(results are partial: the {SCAN_SECONDS:g}s scan budget ran out)")
    return "\n".join(lines) or "no match"


def main(argv=None):
    import argparse

    from .rbac import AccessDeniedError

    parser = argparse.ArgumentParser(prog="coldmemory grep", description=__doc__)
    parser.add_argument("pattern")
    parser.add_argument("--store", help="store folder (default: ~/.local/share/coldmemory)")
    parser.add_argument("--scope", help="scope to search (default: private, or every scope --role may read)")
    parser.add_argument("--role", help="search only the scopes this role may read in the access policy")
    parser.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
    parser.add_argument("--regex", "-E", action="store_true", help=f"bounded regex (at most {MAX_PATTERN} characters)")
    parser.add_argument("--ignore-case", "-i", action="store_true")
    parser.add_argument("--count", "-c", action="store_true", help="print only the number of matching lines")
    parser.add_argument("--max-matches", type=int, default=25)
    parser.add_argument("--context", "-C", type=int, default=0, metavar="N", help="lines of context around a match")
    parser.add_argument("--include-superseded", action="store_true", help="also search archived and stale notes")
    parser.add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY")
    parser.add_argument("--local-unsigned", action="store_true",
                        help="default for a lone private scope with no trust key and no signed bundle in the store")
    parser.add_argument("--require-signed", "--signed", action="store_true",
                        help="never fall back to the unsigned private default")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)
    try:
        result = grep_store(args.pattern, store=args.store, scope=args.scope, regex=args.regex,
                            ignore_case=args.ignore_case, max_matches=args.max_matches, context_lines=args.context,
                            count_only=args.count, include_superseded=args.include_superseded,
                            trust_key=args.trust_key, local_unsigned=args.local_unsigned,
                            require_signed=args.require_signed, role=args.role, rbac_policy=args.rbac)
    except AccessDeniedError as error:
        sys.stderr.write(f"coldmemory: {scrub(str(error))}\n")
        return 2
    except (OSError, ValueError) as error:
        sys.exit(f"coldmemory: {scrub(str(error))}")
    if args.json:
        print(json.dumps(result))
    elif args.count:
        print(result["count"])
    else:
        print(_text(result))
    return 0 if result["matched"] else 1


if __name__ == "__main__":
    main()
