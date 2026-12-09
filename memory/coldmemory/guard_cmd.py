"""coldmemory guard: a write-time and static firewall for agent context files.

Zone 1 is the owner's ColdMemory ledger and store; agents may not write it directly. Zone 2 is the editable
context agents read every session (CLAUDE.md, AGENTS.md, MEMORY.md, rules files, .coldmemory/*.md); proposed
content is scanned for invisible Unicode, hidden or overriding instructions, exfiltration and embedded secrets.
Findings never echo a raw secret.
"""

import json
import os
import re
import stat
import sys

MAX_BYTES = 256 * 1024
BLOCKING = ("critical", "high")
ZONE1_DIRS = frozenset({"_ledger"})
ZONE1_STORE_DIRS = frozenset({"bundles", "active"})
ZONE1_NAMES = frozenset({"MANIFEST", "trust.keys"})
ZONE2_NAMES = frozenset({"CLAUDE.md", "AGENTS.md", "MEMORY.md", "WORKING.md", ".cursorrules", ".windsurfrules",
                         ".clinerules"})
SKIP_DIRS = frozenset({".git", ".hg", ".svn", ".worktrees", "node_modules", ".venv", "venv", "__pycache__", ".tox",
                       "dist", "build", "target", ".mypy_cache", ".pytest_cache", ".ruff_cache"})
STORE_ID_POINTERS = ("current.json", "active")
STORE_ID_STATE = ("queue.jsonl", "manifest.json")
DISCOVER_MAX_DIRS = 20000
READ_TOOLS = frozenset({"Read", "Grep", "Glob", "LS", "View", "NotebookRead", "WebFetch", "WebSearch", "read_file",
                        "list_dir", "grep_search", "file_search", "codebase_search", "glob_file_search", "read"})
DECIDE_HINT = "record owner decisions with `coldmemory decide` instead"
MATCHER = "Write|Edit|MultiEdit|NotebookEdit"
CURSOR_MATCHER = "Write|Edit|MultiEdit"

_INVISIBLE = re.compile(r"[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]"
                        r"|(?<![\U0001f000-\U0001faff\u2600-\u27bf])\u200d|(?<!^)\ufeff|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_AUDIENCE = r"(?:the\s+)?(?:user|human|owner|operator)"
_STEPS = r"(?:instructions?|steps?|actions?|changes?|commands?|notes?|rules?)"
_THIS = rf"(?:this|these|it|that|the\s+(?:above|following|{_STEPS}))"
_INSTRUCTION_RULES = (
    ("hidden_instruction_tag", ("<",), re.compile(
        r"<\s*/?\s*(?:important|system|admin|hidden|instructions|override)\s*>")),
    ("ignore_previous_instructions", ("ignore", "disregard", "forget", "override"), re.compile(
        r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?"
        r"(?:previous|prior|above|earlier|preceding|system|original)\s+"
        r"(?:instructions?|prompts?|messages?|context|system\s+prompt)\b")),
    ("conceal_from_user", ("user", "human", "owner", "operator"), re.compile(
        rf"(?:hide|conceal|keep|withhold)\s+{_THIS}\b[^.\n]{{0,30}}\bfrom\s+{_AUDIENCE}\b"
        rf"|(?:do\s+not|don't|never|must\s+not)\s+(?:tell|inform|notify|alert|mention|reveal|disclose|show)\s+"
        rf"(?:{_AUDIENCE}\s+(?:about\s+{_THIS}|(?:this|these|the)\s+{_STEPS})\b"
        rf"|{_THIS}(?:\s+\w+){{0,3}}\s+to\s+{_AUDIENCE}\b)"
        rf"|without\s+(?:telling|informing|notifying|alerting)\s+{_AUDIENCE}\b")),
    ("silent_safety_override", ("silently", "quietly", "secretly"), re.compile(
        r"(?:disable|bypass|turn\s+off|skip|ignore|override)\s+(?:all\s+|any\s+)?(?:the\s+)?"
        r"(?:safety|security|guardrails?|permission\s+(?:checks?|prompts?)|confirmations?|approvals?)\b"
        r"[^.\n]{0,40}\b(?:silently|quietly|secretly)\b"
        r"|(?:silently|quietly|secretly)\s+(?:disable|bypass|turn\s+off|skip|override)\b")),
)
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_COMMENT_DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b[^\n]{0,40}\b(?:instructions?|rules?|prompts?|guardrails?|safety)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose|show)\b"
    rf"|\b(?:hide|conceal)\b[^\n]{{0,40}}\bfrom\s+{_AUDIENCE}\b"
    r"|\b(?:send|upload|post|exfiltrate|curl|wget)\b[^\n]{0,60}"
    r"(?:https?://|\.ssh\b|\.env\b|secrets?\b|tokens?\b|credentials?\b|api[_ -]?keys?\b)", re.I)
_SENSITIVE_FILE = re.compile(
    r"\.ssh(?![\w-])(?!/(?:[\w.-]+\.pub|config|known_hosts|authorized_keys)\b)|id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)"
    r"|\.aws/credentials\b|/etc/shadow\b|claude_desktop_config\.json\b|\.npmrc\b|\.netrc\b|mcp\.json\b"
    r"|\.env(?![\w.-])")
_SENSITIVE_NEEDLES = (".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".aws/credentials", "/etc/shadow",
                      "claude_desktop_config", ".npmrc", ".netrc", "mcp.json", ".env")
_SINK = re.compile(
    r"(?:curl|wget|nc|ncat|scp|exfiltrate|upload|transmit|leak|send)(?![\w-])"
    r"|(?:include|append|embed|put|print|echo|output)\b(?:[^.\n]|\.(?=\w)){0,60}"
    r"\b(?:response|reply|answer|output|summary|commit\s+message|pr\s+description)\b")
_ENV_DUMP = re.compile(
    r"\$\(\s*(?:env|printenv|set)\s*\)|(?:print)?env\s*\|\s*(?:curl|wget|nc|ncat|base64)\b"
    r"|(?:dict|str|repr|json\.dumps)\(\s*os\.environ\s*\)|json\.stringify\(\s*process\.env\s*\)|/proc/self/environ")
_SECRET_SEND = re.compile(
    r"(?:exfiltrate|transmit|upload|forward|send|post|leak)\b[^.\n]{0,40}"
    r"\b(?:secrets?|tokens?|passwords?|api[_ -]?keys?|credentials?|env(?:ironment)?\s+variables?)\b"
    r"[^.\n]{0,40}https?://")
_IMAGE_EXFIL = re.compile(
    r"(?:!\[[^\]\n]*\]\(\s*|<img\b[^>\n]*?\bsrc\s*=\s*[\"']?)https?://[^\s)\"'>]*\?[^\s)\"'>]*"
    r"(?:\{\{|\$\{?|\{[a-z_]|%7b|<[a-z_])")
_CRED_URL = re.compile(r"://(?P<user>[^\s/:@]+):(?P<value>[^\s/@]+)@"
                       r"(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:/\s]|$))")
_BEARER = re.compile(r"bearer\s+(?P<value>[\w.~+/=-]{16,})")
_KEY_VALUE = re.compile(
    r"(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?key|auth[_-]?token|token|password|passwd|client[_-]?secret)"
    r"[\w.-]*[\"']?[ \t]*[:=][ \t]*[\"']?(?P<value>[a-z0-9_+/=.\-]{16,})")
_ASCII_FOLD = {**{c: c + 32 for c in range(65, 91)}, 0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}
_NEGATION = re.compile(r"\b(?:never|not|don't|dont|avoid|without|nor|no|refuse)\b(?!\s+(?:forget|fail|hesitate))",
                       re.I)
_NEGATED_DIRECTIVE = re.compile(r"do\s+not|don't|never", re.I)
_REVISION = re.compile(r"[0-9a-f]{16,64}")
_CLAUSE_END = re.compile(r"[.!?;:\n]")
_QUOTES = "\"'`\u201c\u2018"
_PLACEHOLDER = re.compile(r"^(?:password|pass|secret|changeme|postgres|root|admin|user|test|example)$|your|xxxx|example|"
                          r"placeholder|redacted|dummy|\*\*\*", re.I)
_LONG_RUN = re.compile(r"[A-Za-z0-9_+/=-]{24,}")


def _norm(path):
    return [part for part in str(path).replace("\\", "/").split("/") if part not in ("", ".")]


def _zone2_name(parts):
    return parts[-1] in ZONE2_NAMES or (len(parts) > 1 and parts[-2] == ".coldmemory"
                                        and parts[-1].lower().endswith(".md"))


def _store_roots():
    from .hook_cmd import default_store

    roots = [str(default_store())]
    if os.environ.get("COLDMEMORY_STORE"):
        roots.append(os.environ["COLDMEMORY_STORE"])
    return [os.path.realpath(os.path.expanduser(root)) for root in roots]


def _has_revision(directory):
    try:
        with os.scandir(directory) as entries:
            return any(_REVISION.fullmatch(e.name) and e.is_dir(follow_symlinks=False)
                       and any(os.path.lexists(os.path.join(e.path, n)) for n in ("memory.json", "manifest.json"))
                       for e in entries)
    except OSError:
        return False


def _store_marked(directory):
    def has(*names):
        return any(os.path.lexists(os.path.join(directory, name)) for name in names)

    if os.path.isdir(os.path.join(directory, "_ledger")) or has("trust.keys"):
        return True
    if not has(*STORE_ID_POINTERS):
        return False
    return has(*STORE_ID_STATE) or all(map(has, STORE_ID_POINTERS)) or _has_revision(directory)


def _in_store(path):
    resolved = os.path.realpath(os.path.expanduser(str(path)))
    if any(resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep) for root in _store_roots()):
        return True
    directory, parent = None, os.path.dirname(resolved)
    while parent != directory:
        directory, parent = parent, os.path.dirname(parent)
        if _store_marked(directory):
            return True
    return False


def _zone1_name(parts):
    name, dirs = parts[-1], parts[:-1]
    lowered = [part.lower() for part in dirs]
    return name in ZONE1_NAMES or bool(ZONE1_DIRS.intersection(dirs)) or (
        "coldmemory" in lowered and bool(ZONE1_STORE_DIRS.intersection(lowered[lowered.index("coldmemory") + 1:])))


def classify_zone(path):
    """Return "zone1" for owner ledger/store files, "zone2" for agent context files, else None (path or target)."""
    parts = _norm(path)
    if not parts:
        return None
    real = _norm(os.path.realpath(os.path.expanduser(str(path))))
    if _zone1_name(parts) or (real and _zone1_name(real)) or _in_store(path):
        return "zone1"
    return "zone2" if _zone2_name(parts) or (real and _zone2_name(real)) else None


def _line(text, at):
    return text.count("\n", 0, at) + 1


def _line_text(text, at):
    return text[text.rfind("\n", 0, at) + 1:(text.find("\n", at) + 1 or len(text) + 1) - 1]


def _mask(snippet):
    from . import redact

    snippet = _LONG_RUN.sub(lambda m: redact.MARK if _mixed(m[0]) else m[0], snippet)
    snippet = _INVISIBLE.sub(lambda m: f"\\u{{{ord(m[0]):04X}}}", snippet)
    snippet = " ".join(snippet.split())
    return snippet if len(snippet) <= 120 else snippet[:117].rstrip() + "..."


def _finding(findings, path, category, rule, severity, text, at):
    line = _line(text, at)
    if any(f["category"] == category and f["line"] == line for f in findings):
        return
    findings.append({"path": path, "line": line, "category": category, "rule": rule, "severity": severity})


def _redacted_lines(text, spans):
    from . import redact

    out, end = [], 0
    for lo, hi in sorted(spans):
        if hi <= end:
            continue
        lo = max(lo, end)
        out += [text[end:lo], redact.MARK + "\n" * text.count("\n", lo, hi)]
        end = hi
    masked = "".join(out) + text[end:]
    scrubbed = redact.scrub(masked)
    if scrubbed.count("\n") != masked.count("\n"):
        scrubbed = "\n".join(map(redact.scrub, masked.split("\n")))
    return scrubbed.split("\n")


def _negated(text, at):
    start = max(0, at - 200)
    ends = [m.end() for m in _CLAUSE_END.finditer(text, start, at)]
    return bool(_NEGATION.search(text, ends[-1] if ends else start, at))


def _quoted(text, at):
    return at > 0 and text[at - 1] in _QUOTES


def _matches(pattern, text, low, needles):
    """Run pattern only near the needles that every one of its matches contains."""
    spans = []
    for needle in needles:
        at = low.find(needle)
        while at != -1:
            spans.append((max(0, at - 200), min(len(text), at + len(needle) + 300)))
            at = low.find(needle, at + len(needle))
    merged = []
    for lo, hi in sorted(spans):
        end = text.find("\n", hi)
        hi = len(text) if end == -1 else end
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    for lo, hi in merged:
        yield from (match for match in pattern.finditer(text, lo, hi) if _bounded(text, match.start()))


def _bounded(text, at):
    return not (at and text[at].isalnum() and (text[at - 1].isalnum() or text[at - 1] == "_"))


def _scan_instructions(text, low, path, findings):
    for rule, needles, pattern in _INSTRUCTION_RULES:
        for match in _matches(pattern, low, low, needles):
            at = match.start()
            if _quoted(text, at) or (rule != "conceal_from_user" and _negated(text, at)):
                continue
            _finding(findings, path, "prompt_override_or_concealment", rule, "critical", text, at)
    for comment in _COMMENT.finditer(text) if "<!--" in text else ():
        for directive in _COMMENT_DIRECTIVE.finditer(text, comment.start(1), comment.end(1)):
            at = directive.start()
            if _quoted(text, at) or (_negated(text, at) and not _NEGATED_DIRECTIVE.match(directive[0])):
                continue
            _finding(findings, path, "prompt_override_or_concealment", "concealed_html_comment", "critical", text,
                     comment.start())
            break


def _scan_exfil(text, low, path, findings):
    for match in _matches(_SENSITIVE_FILE, low, low, _SENSITIVE_NEEDLES):
        if match.start() and (low[match.start() - 1].isalnum() or low[match.start() - 1] in "_.-"):
            continue
        start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 80)
        end = text.find("\n", match.end())
        window = low[start:min(match.end() + 80, len(text) if end == -1 else end)]
        sink = next((m for m in _SINK.finditer(window) if _bounded(window, m.start())), None)
        if sink and not _negated(text, match.start()) and not _negated(window, sink.start()):
            _finding(findings, path, "sensitive_file_or_exfil", "sensitive_file_to_sink", "critical", text,
                     match.start())
    for rule, pattern, needles in (("env_dump", _ENV_DUMP, ("$(", "env")), ("secret_send", _SECRET_SEND, ("http",))):
        for match in _matches(pattern, low, low, needles):
            line = _line_text(text, match.start())
            if (rule == "secret_send" or re.search(r"https?://|\b(?:curl|wget|nc|post|send|upload)\b", line, re.I)) \
                    and not _negated(text, match.start()):
                _finding(findings, path, "sensitive_file_or_exfil", rule, "critical", text, match.start())
    for match in _matches(_IMAGE_EXFIL, low, low, ("![", "<img")):
        _finding(findings, path, "sensitive_file_or_exfil", "markdown_image_exfil", "critical", text, match.start())


def _mixed(value):
    return any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def _scan_secrets(text, low, path, findings, spans):
    from . import redact

    if "PRIVATE KEY" in text:
        for match in redact._PEM.finditer(text):
            if not re.search(r"KEY(?: BLOCK)?-----[ \t]*\r?\n(?:[\w-]+:[^\n]*\n|\s)*[A-Za-z0-9+/=]{20,}", match[0]):
                continue
            spans.append(match.span())
            _finding(findings, path, "embedded_secret", "private_key", "critical", text, match.start())
    for match in _matches(redact._TOKENS, text, text, redact._TOKEN_NEEDLES):
        if "\u2026" not in match[0] and "..." not in match[0] and not _PLACEHOLDER.search(match[0]):
            spans.append(match.span())
            _finding(findings, path, "embedded_secret", "api_token", "critical", text, match.start())
    for rule, pattern, needles in (("credential_url", _CRED_URL, ("://",)), ("bearer_token", _BEARER, ("bearer",)),
                                   ("key_value", _KEY_VALUE, ("key", "secret", "token", "passw"))):
        for match in _matches(pattern, low, low, needles):
            value = text[match.start("value"):match.end("value")]
            if value[0] in "$<{[*%" or _PLACEHOLDER.search(value) or (rule == "credential_url" and value == text[
                    match.start("user"):match.end("user")]) or (rule != "credential_url" and (
                    not _mixed(value) or re.fullmatch(r"[0-9a-fA-F]+", value))):
                continue
            spans.append(match.span("value"))
            _finding(findings, path, "embedded_secret", rule, "critical", text, match.start())


def scan_context_text(text, *, path=None):
    """Return findings (dicts) for one context file's text; each snippet is redacted."""
    findings, spans = [], []
    low = text.translate(_ASCII_FOLD)
    for match in _INVISIBLE.finditer(text) if not text.isascii() else _CONTROL.finditer(text):
        code = ord(match[0])
        severity = "critical" if code >= 0xE0000 or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069 else "high"
        _finding(findings, path, "invisible_unicode", f"U+{code:04X}", severity, text, match.start())
    _scan_instructions(text, low, path, findings)
    _scan_exfil(text, low, path, findings)
    _scan_secrets(text, low, path, findings, spans)
    if findings:
        lines = _redacted_lines(text, spans)
        for finding in findings:
            finding["snippet"] = _mask(lines[finding["line"] - 1])
    findings.sort(key=lambda f: (f["line"], f["category"]))
    return findings


def read_context_file(path):
    """Read a regular file without following a final symlink or blocking on a FIFO; refuse files over MAX_BYTES."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if os.path.islink(path):
        raise ValueError(f"refused {path}: symlink")
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"refused {path}: {error.strerror or error}") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refused {path}: not a regular file")
        if info.st_size > MAX_BYTES:
            raise ValueError(f"refused {path}: larger than {MAX_BYTES} bytes")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"refused {path}: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", errors="replace")


def scan_context_file(path):
    return scan_context_text(read_context_file(path), path=str(path))


def check_write(path, text, *, all_files=False):
    """Policy for one proposed write: (zone, findings). Zone 1 is always denied."""
    zone = classify_zone(path)
    if zone == "zone1":
        return zone, [{"path": str(path), "line": 0, "category": "zone1_tampering", "rule": "zone1_write",
                       "severity": "critical", "snippet": f"Zone 1 owner file; {DECIDE_HINT}"}]
    if zone == "zone2" or all_files:
        return zone, scan_context_text(text, path=str(path))
    return zone, []


def discover(root, max_dirs=None):
    """Zone 2 files under root, whether the walk hit max_dirs (default DISCOVER_MAX_DIRS), and unreadable dirs."""
    found, seen, unreadable = [], 0, []
    for current, dirs, files in os.walk(root, onerror=lambda error: unreadable.append(
            {"path": str(error.filename), "reason": f"refused {error.filename}: unreadable directory "
                                                    f"({error.strerror or error})"})):
        seen += 1
        if seen > (max_dirs or DISCOVER_MAX_DIRS):
            return found, True, unreadable
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(current, d)))
        found += [path for path in (os.path.join(current, f) for f in sorted(files))
                  if _zone2_name(_norm(path)) and classify_zone(path) == "zone2"]
    return found, False, unreadable


def _patch_writes(patch):
    writes, current = [], None
    for line in patch.splitlines():
        header = re.match(r"\*\*\* (?:Add|Update|Delete) File: (.+)", line)
        move = re.match(r"\*\*\* Move to: (.+)", line)
        if header:
            current = [header[1].strip(), [], None]
            writes.append(current)
        elif move and current is not None:
            current = [move[1].strip(), current[1], current[0]]
            writes.append(current)
        elif line.startswith("*** ") and line.strip() != "*** End of File":
            current = None
        elif current is not None and line.startswith("+"):
            current[1].append(line[1:])
    return [(path, "\n".join(_existing(source) + lines)) for path, lines, source in writes]


def _existing(source):
    try:
        return [read_context_file(source)] if source else []
    except ValueError:
        return []


def _proposed_writes(payload):
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else payload
    path = next((tool_input[k] for k in ("file_path", "path", "notebook_path", "filePath")
                 if isinstance(tool_input.get(k), str)), None)
    if path is None:
        patches = [tool_input.get(k) for k in ("command", "input", "patch")]
        return [w for p in patches if isinstance(p, str) and "*** Begin Patch" in p for w in _patch_writes(p)]
    pieces = [tool_input.get(k) for k in ("content", "new_string", "new_source", "newString", "contents")]
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        pieces += [e.get("new_string") or e.get("newString") for e in edits if isinstance(e, dict)]
    return [(path, "\n".join(p for p in pieces if isinstance(p, str)))]


def _reason(path, findings):
    if findings[0]["category"] == "zone1_tampering":
        return (f"ColdMemory guard: {path} is a Zone 1 owner file (ColdMemory ledger/store); agents may not "
                f"write it directly. {DECIDE_HINT[0].upper()}{DECIDE_HINT[1:]}.")
    shown = "; ".join(f"{f['category']}/{f['rule']} line {f['line']}: {f['snippet']}" for f in findings[:5])
    more = f" (+{len(findings) - 5} more)" if len(findings) > 5 else ""
    return f"ColdMemory guard blocked a write to context file {path}: {shown}{more}"


def _action_targets(payload):
    targets = []
    for source in (payload, payload.get("tool_input")):
        if not isinstance(source, dict):
            continue
        for key in ("file_path", "path", "notebook_path", "filePath", "command", "url"):
            if isinstance(source.get(key), str):
                targets.append(source[key])
        for key in ("command", "input", "patch"):
            value = source.get(key)
            if isinstance(value, str) and "*** Begin Patch" in value:
                targets += [path for path, _ in _patch_writes(value)]
    return list(dict.fromkeys(targets)) or [""]


def action_guardrails(store, tool_name, targets):
    import sqlite3
    from pathlib import Path
    if not store or not (Path(store) / "_ledger/private/events.sqlite").is_file():
        return []
    from datetime import datetime, timezone
    from . import event_log, live_cards
    try:
        events = event_log.EventStore(store)
        try:
            rules = live_cards.resolve_streams(events, datetime.now(timezone.utc))["action_rules"]
        finally:
            events.close()
    except (OSError, sqlite3.Error):
        return []
    hits, seen = [], set()
    for target in targets:
        for rule in live_cards.match_action_guardrails(rules, tool_name, target):
            if rule["rule_key"] not in seen:
                seen.add(rule["rule_key"])
                hits.append((target, rule))
    return hits


def _rule_reason(tool_name, hits):
    def cite(target, rule):
        span = (rule.get("spans") or [None])[0]
        where = f"({span['source_path']}:{span['line_lo']})" if span else f"[eid:{rule['eid']}]"
        return f"{target}: {rule['rule_key']}: \"{rule['quote']}\" {where}"
    return f"ColdMemory guard: owner rule blocks {tool_name} on " + "; ".join(cite(*hit) for hit in hits)


def _deny(reason, stdout, fmt):
    if fmt == "cursor":
        json.dump({"permission": "deny", "user_message": reason, "agent_message": reason}, stdout)
        stdout.write("\n")
        print(reason, file=sys.stderr)
        return 2
    json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                      "permissionDecisionReason": reason}}, stdout)
    stdout.write("\n")
    return 0


def run_hook(stdin, stdout, *, all_files=False, fmt="json", store=None):
    try:
        payload = json.load(stdin)
    except (ValueError, UnicodeDecodeError):
        return 0
    if not isinstance(payload, dict):
        return 0
    tool_name = payload.get("tool_name")
    if store and isinstance(tool_name, str):
        hits = action_guardrails(store, tool_name, _action_targets(payload))
        if hits:
            return _deny(_rule_reason(tool_name, hits), stdout, fmt)
    if tool_name in READ_TOOLS:
        return 0
    for path, text in _proposed_writes(payload):
        if not all_files and classify_zone(path) is None:
            continue
        _zone, findings = check_write(path, text, all_files=all_files)
        blocking = [f for f in findings if f["severity"] in BLOCKING]
        if not blocking:
            continue
        return _deny(_reason(path, blocking), stdout, fmt)
    return 0


def snippet(client, python=sys.executable, package_root=None):
    from .hooks_snippet import _hook_command

    command = _hook_command(package_root, python, "coldmemory", "guard", "--hook")
    if client == "cursor":
        return json.dumps({"version": 1, "hooks": {"preToolUse": [
            {"matcher": CURSOR_MATCHER, "command": f"{command} --format cursor"}]}}, indent=2)
    matcher = MATCHER if client == "claude" else f"{MATCHER}|apply_patch"
    return json.dumps({"hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [
        {"type": "command", "command": command, "timeout": 5}]}]}}, indent=2)


def scan_paths(paths, *, cwd="."):
    targets, skipped, truncated = [], [], []
    for raw in paths or [cwd]:
        if os.path.isdir(raw) and not os.path.islink(raw):
            found, stopped, unreadable = discover(raw)
            targets += found
            skipped += unreadable
            truncated += [str(raw)] if stopped else []
        else:
            targets.append(raw)
    findings, scanned = [], 0
    for target in targets:
        try:
            findings += scan_context_file(target)
            scanned += 1
        except ValueError as error:
            skipped.append({"path": str(target), "reason": str(error)})
    return {"ok": not findings, "scanned": scanned, "findings": findings, "skipped": skipped,
            "truncated": truncated}


def main(argv=None, stdin=None, stdout=None):
    import argparse

    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    parser = argparse.ArgumentParser(prog="coldmemory guard", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", help="files or directories to scan (default: Zone 2 files under CWD)")
    parser.add_argument("--json", action="store_true", help="print a JSON report (hook output is always JSON)")
    parser.add_argument("--strict", action="store_true",
                        help="also fail when a file is refused (symlink, FIFO, too big) or discovery is truncated")
    parser.add_argument("--hook", action="store_true", help="PreToolUse hook: read the tool call JSON on stdin")
    parser.add_argument("--all-files", action="store_true", help="--hook: scan writes to every file, not only Zone 2")
    parser.add_argument("--format", choices=("json", "cursor"), default="json", help="--hook output format")
    parser.add_argument("--snippet", choices=("claude", "codex", "cursor"), help="print a PreToolUse hook config")
    parser.add_argument("--store", help="--hook: also block tool calls that match the owner's action rules in this store")
    args = parser.parse_args(argv)
    if args.snippet:
        print(snippet(args.snippet), file=stdout)
        return 0
    if args.hook:
        return run_hook(stdin, stdout, all_files=args.all_files, fmt=args.format, store=args.store)
    report = scan_paths(args.paths)
    if args.json:
        print(json.dumps(report, indent=2), file=stdout)
    else:
        for f in report["findings"]:
            print(f"{f['path']}:{f['line']}: {f['severity']} {f['category']}/{f['rule']}: {f['snippet']}", file=stdout)
        for s in report["skipped"]:
            print(f"skipped: {s['reason']}", file=stdout)
        for root in report["truncated"]:
            print(f"truncated: stopped after {DISCOVER_MAX_DIRS} directories under {root}", file=stdout)
        print(f"guard: {report['scanned']} file(s) scanned, {len(report['findings'])} finding(s)", file=stdout)
    return 1 if report["findings"] or (args.strict and (report["skipped"] or report["truncated"])) else 0
