"""One-command ColdMemory onboarding: compile a local store, verify a live quote, and wire detected clients."""

from contextlib import contextmanager
import copy
from datetime import date, datetime, time as dt_time, timezone
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import site
import stat
import sys
import sysconfig
import time
import tomllib

from . import cartridge_spec as spec
from . import hooks_snippet, ingest, verifier, wiki_preset
from . import sessions as sessions_mod
from .multihop_retriever import DiskEngine
from .verifier import NO_MATCH, make_backend

DEFAULT_ID = "notes"
DEFAULT_TOOLS = "memory_ask"
AUTO_CLIENTS = ("claude", "claude-desktop", "cursor", "windsurf", "opencode", "t3code", "codex", "openbot", "hermes", "grok")
ALL_CLIENTS = AUTO_CLIENTS
CLIENT_ALIASES = {
    "claude-code": "claude",
    "claudecode": "claude",
    "claudedesktop": "claude-desktop",
    "claude_desktop": "claude-desktop",
    "t3-code": "t3code",
    "t3_code": "t3code",
}
HERMES_FILES = ("__init__.py", "plugin.yaml")
_TOKEN = re.compile(r"[a-z0-9]+")
_URL = re.compile(r"https?://\S+")
_RULE_HINT = re.compile(r"\b(?:rules?|decisions?|polic(?:y|ies)|constraints?)\b", re.I)
_ARCHIVE_CITE = re.compile(r"^- (?P<path>.+?):\d+(?:-\d+)? \[current\]$", re.M)


def default_store(home=None, env=None):
    """Default local owner store under XDG_DATA_HOME or ~/.local/share/coldmemory."""
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    xdg = env.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".local" / "share"
    return (base / "coldmemory").absolute()


def default_sessions_out(home=None, env=None):
    """Default redacted Markdown output folder for Claude Code and Codex session transcripts."""
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    xdg = env.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".local" / "share"
    return (base / "coldmemory-sessions").absolute()


def default_session_roots(home=None, env=None):
    """Default local Claude Code and Codex transcript directories."""
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    return [home_dir / ".claude" / "projects", _codex_home(home_dir, env) / "sessions"]


def _count_session_files(roots):
    total = 0
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("*.jsonl"):
            if not path.is_symlink() and path.is_file():
                total += 1
    return total


def _codex_home(home_dir, env):
    configured = env.get("CODEX_HOME", "").strip()
    return Path(configured).expanduser() if configured else home_dir / ".codex"


def _grok_home(home_dir, env):
    configured = env.get("GROK_HOME", "").strip()
    return Path(configured).expanduser() if configured else home_dir / ".grok"


def _hermes_home(home_dir, env):
    configured = env.get("HERMES_HOME", "").strip()
    return Path(configured).expanduser() if configured else home_dir / ".hermes"


def _claude_desktop_dir(home_dir, env):
    if sys.platform == "darwin":
        return home_dir / "Library" / "Application Support" / "Claude"
    xdg = env.get("XDG_CONFIG_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".config"
    return base / "Claude"


def _windsurf_dir(home_dir):
    return home_dir / ".codeium" / "windsurf"


def _opencode_dir(home_dir, env):
    xdg = env.get("XDG_CONFIG_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".config"
    return base / "opencode"


def _t3code_userdata_dir(home_dir, env):
    t3_home = env.get("T3_HOME", "")
    base = Path(t3_home) if t3_home and Path(t3_home).is_absolute() else home_dir / ".t3"
    return base / "userdata"


def _invokes_coldmemory(command):
    """`coldmemory ...`, `python* [flags] -m coldmemory...`, a coldmemory `fast_hook.py`, or a script under a coldmemory folder or named coldmemory*."""
    try:
        argv = shlex.split(command)
    except ValueError:
        argv = command.split()
    while argv and (argv[0] == "env" or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", argv[0])):
        argv = argv[1:]
    if len(argv) > 1 and Path(argv[0]).name in ("sh", "bash", "zsh") and not argv[1].startswith("-"):
        argv = argv[1:]
    if not argv:
        return False
    program = Path(argv[0])
    if program.name.startswith("python"):
        args = argv[1:]
        while args and re.fullmatch(r"-[BEIOPRSbdqsuvx]+", args[0]):
            args = args[1:]
        if len(args) > 1 and args[0] == "-m":
            return args[1].split(".")[0] == "coldmemory"
        return bool(args) and Path(args[0]).name == "fast_hook.py" and "coldmemory" in Path(args[0]).parts
    return program.name.startswith("coldmemory") or "coldmemory" in program.parts[:-1]


def _runs_coldmemory(hooks):
    return isinstance(hooks, list) and any(
        isinstance(h, dict) and h.get("type", "command") == "command" and isinstance(h.get("command"), str)
        and _invokes_coldmemory(h["command"]) for h in hooks)


def antigravity_t3_hook_checks(home=None, env=None):
    """`coldmemory doctor` lines for each Antigravity-in-T3 provider dir; none when T3 has no Antigravity provider.
    T3 starts Antigravity with --gemini-dir <provider dir>, so only <provider dir>/config/hooks.json is read."""
    env = os.environ if env is None else env
    root = _t3code_userdata_dir(Path.home() if home is None else Path(home), env) / "providers" / "antigravity"
    if not root.is_dir():
        return []
    lines = []
    for provider in sorted(p for p in root.iterdir() if p.is_dir()):
        path = provider / "config" / "hooks.json"
        try:
            hooks = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            hooks = None
        entry = hooks.get("coldmemory") if isinstance(hooks, dict) else None
        if isinstance(entry, dict) and all(_runs_coldmemory(entry.get(event)) for event in ("SessionStart", "PreInvocation")):
            lines.append(f"[OK] antigravity_t3_hooks: {path}")
        else:
            lines.append(f"[WARN] antigravity_t3_hooks: no ColdMemory hooks in {path}; T3 runs Antigravity with "
                         "--gemini-dir, so ~/.gemini/config/hooks.json is never read. Add a \"coldmemory\" entry "
                         "with SessionStart and PreInvocation command hooks to this file.")
    return lines


def _package_root():
    return Path(__file__).resolve().parent.parent


def _hermes_source_dir():
    candidates = [
        _package_root() / "integrations" / "hermes" / "coldmemory",
        Path(sysconfig.get_path("data")) / "share" / "coldmemory" / "integrations" / "hermes" / "coldmemory",
        Path(sys.prefix) / "share" / "coldmemory" / "integrations" / "hermes" / "coldmemory",
    ]
    user_base = site.getuserbase()
    if user_base:
        candidates.append(Path(user_base) / "share" / "coldmemory" / "integrations" / "hermes" / "coldmemory")
    for path in candidates:
        if all((path / name).is_file() for name in HERMES_FILES):
            return path
    return None


def _resolve_sources(raw_sources):
    sources = []
    seen_labels = {}
    for raw in raw_sources:
        kind, sep, _ = raw.partition(":")
        if sep and kind in ingest.KINDS:
            src = ingest.parse_source(raw)
        else:
            path = Path(raw).expanduser()
            if not path.exists():
                raise ValueError(f"folder not found: {raw}")
            if not path.is_dir():
                raise ValueError(f"expected a folder of notes, not a file: {raw}")
            resolved = path.resolve(strict=True)
            src = ingest.Source("obsidian", resolved.name, str(resolved))
        if src.label in seen_labels:
            if seen_labels[src.label] == (src.kind, src.root):
                continue
            raise ValueError(f"two sources share the folder name '{src.label}'; pass distinct folders")
        seen_labels[src.label] = (src.kind, src.root)
        sources.append(src)
    if not sources:
        raise ValueError("pass at least one notes folder")
    return sources


def _check_store_outside_sources(store_path, sources):
    resolved_store = store_path.resolve(strict=False)
    for src in sources:
        root = Path(src.root).resolve(strict=False)
        if root == resolved_store or root in resolved_store.parents or root == store_path or root in store_path.parents:
            raise ValueError(f"the store ({store_path}) must be outside every source folder ({src.root})")


def _check_sessions_out(store_path, sessions_out):
    if sessions_out.is_symlink():
        raise ValueError(f"refusing symlinked sessions folder: {sessions_out}")
    resolved_store = store_path.resolve(strict=False)
    resolved_out = sessions_out.resolve(strict=False)
    if resolved_store == resolved_out or resolved_store in resolved_out.parents or resolved_out in resolved_store.parents:
        raise ValueError(f"sessions folder ({sessions_out}) and store ({store_path}) must not overlap")


def _check_notion_out(store_path, notion_out):
    if notion_out.is_symlink():
        raise ValueError(f"refusing symlinked Notion mirror folder: {notion_out}")
    resolved_store = store_path.resolve(strict=False)
    resolved_out = notion_out.resolve(strict=False)
    if resolved_store == resolved_out or resolved_store in resolved_out.parents or resolved_out in resolved_store.parents:
        raise ValueError(f"Notion mirror folder ({notion_out}) and store ({store_path}) must not overlap")


def _ensure_private_store(store_path):
    if not store_path.exists():
        store_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(store_path, 0o700)
    try:
        spec._check_private(store_path, directory=True)
    except ValueError as error:
        raise ValueError(f"{store_path}: {error} (run: chmod 700 {shlex.quote(str(store_path))})") from error


@contextmanager
def _store_init_lock(store_path):
    """Serialize concurrent init calls against one store so two vaults never claim the same bundle ID."""
    lock_path = store_path / ".init.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def _source_signature(sources):
    return [(s.kind, s.root) for s in sources]


def _inspect_bundle(store_path, ident, sources):
    home = store_path / ident
    if not home.exists() and not home.is_symlink():
        return "free", None
    if not home.is_dir() or home.is_symlink():
        return "collision", None
    # An empty private directory with at most a regular lock file (e.g. after a rejected candidate verify) has no live bundle.
    try:
        spec._check_private(home, directory=True)
        entries = list(home.iterdir())
    except (OSError, ValueError):
        return "collision", None
    if not entries or (len(entries) == 1 and entries[0].name == "lock" and not entries[0].is_symlink() and entries[0].is_file()):
        return "free", None
    try:
        bundle = spec.load(store_path, ident)
    except (OSError, ValueError, KeyError, TypeError):
        return "collision", None
    if (bundle.manifest.get("scope") == "private" and bundle.manifest.get("version") == 1
            and _source_signature(bundle.sources) == _source_signature(sources)):
        return "same", bundle
    return "collision", bundle


def _resolve_bundle_id(store_path, requested_id, sources, *, force=False, default_id=DEFAULT_ID):
    if requested_id is not None:
        ident = spec.slug(requested_id)
        status, existing = _inspect_bundle(store_path, ident, sources)
        if status in ("free", "same"):
            return ident, status, existing
        if force:
            home = store_path / ident
            if home.exists() and (not home.is_dir() or home.is_symlink()):
                raise ValueError(f"cannot overwrite non-directory path: {home}")
            return ident, "overwrite", existing
        owner_hint = ""
        if existing is not None:
            roots = ", ".join(s.root for s in existing.sources)
            owner_hint = f" (currently points to {roots})"
        raise ValueError(
            f"bundle ID '{ident}' already exists in {store_path}{owner_hint}; "
            "choose another --id or pass --force to overwrite"
        )

    base = default_id
    if store_path.is_dir():
        for candidate in (base, *[p.name for p in sorted(store_path.iterdir()) if spec.SLUG.fullmatch(p.name)]):
            status, existing = _inspect_bundle(store_path, candidate, sources)
            if status == "same":
                return candidate, "same", existing
    status, _ = _inspect_bundle(store_path, base, sources)
    if status == "free":
        return base, "free", None
    for index in range(2, 10000):
        candidate = f"{base}-{index}"
        status, _ = _inspect_bundle(store_path, candidate, sources)
        if status == "free":
            return candidate, "suffixed", None
    raise ValueError(f"could not pick an unused bundle ID under {store_path}; pass --id explicitly")


def _bundle_unchanged(store_path, existing_bundle, corpus):
    """True when the existing bundle already matches disk notes and approved queue entries (caller holds bundle lock)."""
    if any(spec.freshness(existing_bundle, corpus).values()):
        return False
    graph = corpus.graph()
    approved, outdated = [], 0
    for entry in spec._read_queue(store_path / existing_bundle.id):
        if not entry["approved"]:
            continue
        if all(graph.get(s["key"], {}).get("sha256") == s["sha256"]
               and not corpus.notes[s["key"]].stale for s in entry["sources"]):
            approved.append(entry)
        else:
            outdated += 1
    counts = existing_bundle.manifest["counts"]
    if len(approved) != counts["approved_notes"] or outdated != counts.get("outdated_approved_notes", 0):
        return False
    if approved:
        expected_groups = {hashlib.sha256(f"approved:{e['id']}".encode()).hexdigest()[:16] for e in approved}
        val_path = existing_bundle.path / "val.jsonl"
        try:
            present = set()
            for line in val_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                grp = json.loads(line).get("group")
                if grp in expected_groups:
                    present.add(grp)
        except (OSError, ValueError):
            return False
        if present != expected_groups:
            return False
    return True


def _find_unchanged_revision(store_path, bundle_id, sources, corpus):
    """Return an existing staged revision (excluding active/previous pointers) matching sources, disk notes and queue."""
    home = store_path / bundle_id
    if not home.is_dir():
        return None
    state = spec._pointer(home)
    excluded = {rev for rev in (state.get("active"), state.get("previous")) if rev}
    candidates = []
    for entry in home.iterdir():
        if not spec.HEX.fullmatch(entry.name) or entry.name in excluded or not entry.is_dir():
            continue
        try:
            rev = spec.load(store_path, bundle_id, entry.name)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if (rev.manifest.get("scope") == "private" and rev.manifest.get("version") == 1
                and _source_signature(rev.sources) == _source_signature(sources)
                and _bundle_unchanged(store_path, rev, corpus)):
            candidates.append(rev)
    if not candidates:
        return None
    return max(candidates, key=lambda b: (b.manifest.get("built_at", 0), b.revision))


def _candidate_queries(corpus):
    """Build deterministic verification queries using the verifier's own searchable token vocabulary."""
    def priority(note):
        has_rule = bool(ingest.decision_section(note) or _RULE_HINT.search(f"{note.rel} {note.title}"))
        return (note.stale, not has_rule, note.key)

    def collect_tokens(lines, *, skip_fences):
        words = []
        in_fence = ""
        for line in lines:
            cleaned = (_URL.sub(" ", line) if skip_fences else line).strip()
            if skip_fences and cleaned.startswith(("```", "~~~")):
                marker = cleaned[:3]
                if not in_fence:
                    in_fence = marker
                elif in_fence == marker:
                    in_fence = ""
                continue
            if skip_fences and (in_fence or not cleaned or cleaned.startswith("---")):
                continue
            if not cleaned:
                continue
            if cleaned.startswith("#"):
                cleaned = cleaned.lstrip("#").strip()
                if not cleaned:
                    continue
            for token in _TOKEN.findall(cleaned.lower()):
                if token not in verifier.STOP and token not in words:
                    words.append(token)
                if len(words) >= 6:
                    return words
        return words

    ordered = sorted(corpus.notes.values(), key=priority)
    queries = []
    seen = set()

    def add_words(words):
        if words:
            query = " ".join(words[:5])
            if query not in seen:
                seen.add(query)
                queries.append(query)

    for note in ordered:
        sample_lines = [note.title, *note.aliases, *note.tags]
        section = ingest.decision_section(note)
        if section:
            sample_lines.extend(note.lines[section[0]:section[2]])
        for _, heading, _ in note.sections:
            if heading:
                sample_lines.append(heading)
        sample_lines.extend(note.lines[note.body_start:])
        add_words(collect_tokens(sample_lines, skip_fences=True))
        if len(queries) >= 5:
            return queries

    # Fallback to the verifier's exact searchable content (including fenced blocks and URLs).
    for note in ordered:
        searchable_lines = [note.title, *note.aliases, *note.tags]
        fence_headers = []
        for begin, heading, end in note.sections:
            if heading:
                searchable_lines.append(heading)
            for line in note.lines[begin:end]:
                if line.strip().startswith(("```", "~~~")):
                    fence_headers.append(line)
                else:
                    searchable_lines.append(line)
        words = collect_tokens(searchable_lines, skip_fences=False)
        if not words and fence_headers:
            words = collect_tokens(fence_headers, skip_fences=False)
        add_words(words)
        if len(queries) >= 5:
            return queries
    return queries or ["notes"]


def _extract_verified_preview(answer, bundle, corpus):
    """Return preview lines for the first exact [current] citation matching candidate bundle.graph and live disk."""
    if answer.startswith(NO_MATCH):
        return None
    lines = answer.split("\n")
    rel_prefix = ""
    header = []
    for line in lines:
        if line.startswith("Verified Sources"):
            header.append(line)
        elif line.startswith("Paths are relative to "):
            rel_prefix = line[len("Paths are relative to "):].strip()
            header.append(line)
        elif line.startswith("- "):
            break
    by_path = {note.path: note for note in corpus.notes.values()}
    by_key = {note.key: note for note in corpus.notes.values()}
    for i, line in enumerate(lines):
        match = _ARCHIVE_CITE.match(line)
        if not match:
            continue
        cited = match.group("path")
        note = by_path.get(os.path.join(rel_prefix, cited)) if rel_prefix else by_path.get(cited)
        if note is None:
            note = by_key.get(cited)
        if note is None:
            note = next((n for p, n in by_path.items() if p.endswith("/" + cited)), None)
        if note is None:
            continue
        expected_sha = bundle.graph.get(note.key, {}).get("sha256")
        if not expected_sha or expected_sha != note.sha256:
            continue
        try:
            disk_sha = spec.sha256_file(Path(note.path))
        except OSError:
            continue
        if disk_sha != expected_sha:
            continue
        block = [line]
        j = i + 1
        while j < len(lines) and lines[j].startswith("  "):
            block.append(lines[j])
            j += 1
        return [*header, *block][:6]
    return None


class _SmokeVerificationError(Exception):
    def __init__(self, query, bundle_id, revision):
        super().__init__(query)
        self.query = query
        self.bundle_id = bundle_id
        self.revision = revision


def _verify_candidate(bundle, corpus, custom_query=None):
    """Run the archive verifier directly against a candidate bundle before activating or pruning history."""
    engine = DiskEngine(bundle, make_backend("disk", bundle, None))
    queries = [custom_query] if custom_query else _candidate_queries(corpus)
    last_query, last_preview = queries[0], []
    for query in queries:
        archive_answer = engine.ask(query, 180)
        preview = _extract_verified_preview(archive_answer, bundle, corpus)
        last_query = query
        if preview is not None:
            return query, preview, True
    return last_query, last_preview, False


def _normalize_client(name):
    key = name.strip().lower()
    key = CLIENT_ALIASES.get(key, key)
    if key not in ALL_CLIENTS:
        valid = ", ".join(["auto", "none", *ALL_CLIENTS])
        raise ValueError(f"unknown client '{name}'; choose from: {valid}")
    return key


def detect_clients(home=None, env=None, which=shutil.which):
    """Detect installed local AI coding clients without modifying anything."""
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    codex_dir = _codex_home(home_dir, env)
    hermes_dir = _hermes_home(home_dir, env)
    detected = []
    if (home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file() or bool(which("claude")):
        detected.append("claude")
    if _claude_desktop_dir(home_dir, env).is_dir():
        detected.append("claude-desktop")
    if (home_dir / ".cursor").is_dir() or bool(which("cursor")):
        detected.append("cursor")
    if _windsurf_dir(home_dir).is_dir() or bool(which("windsurf")):
        detected.append("windsurf")
    if _opencode_dir(home_dir, env).is_dir() or bool(which("opencode")):
        detected.append("opencode")
    if _t3code_userdata_dir(home_dir, env).is_dir():
        detected.append("t3code")
    if codex_dir.is_dir() or bool(which("codex")):
        detected.append("codex")
    if (home_dir / ".config" / "OpenBot").is_dir() or (home_dir / ".openbot").is_dir() or bool(which("openbot")):
        detected.append("openbot")
    if hermes_dir.is_dir() or bool(which("hermes")):
        detected.append("hermes")
    if _grok_home(home_dir, env).is_dir() or bool(which("grok")):
        detected.append("grok")
    return detected


def resolve_clients(spec_str, home=None, env=None, which=shutil.which):
    raw = (spec_str or "auto").strip().lower()
    if raw == "none":
        return []
    if raw == "auto":
        return detect_clients(home=home, env=env, which=which)
    ordered = []
    for part in raw.split(","):
        if not part.strip():
            continue
        client = _normalize_client(part)
        if client not in ordered:
            ordered.append(client)
    return ordered


def _mcp_server_config(store_path, package_root, python=sys.executable):
    return hooks_snippet.server_config(
        store_path, package_root=package_root, python=python,
        scope="private", local_unsigned=True, tools=DEFAULT_TOOLS,
    )


def _push_hooks_dict(store_path, package_root, python=sys.executable):
    return json.loads(
        hooks_snippet.push_hooks(store_path, package_root=package_root, python=python,
                                 scope="private", local_unsigned=True)
    )["hooks"]


def _has_unquoted_expansion(command):
    """True if command contains command substitution (` or $()) outside single quotes, or unquoted newline/CR."""
    quote = None
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and command[i + 1] in ("\n", "\r"):
                return True
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
            elif ch == "`" or command.startswith("$(", i):
                return True
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in ("\n", "\r") or ch == "`" or command.startswith("$(", i):
            return True
        i += 1
    return False


def _strip_shell_comment(command):
    """Strip a POSIX shell comment starting with unquoted # at word start, preserving embedded # and quoted newlines.

    Returns None when an unquoted newline/CR appears (which acts as a POSIX shell command separator)."""
    quote = None
    word_start = True
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            word_start = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and command[i + 1] in ("\n", "\r"):
                return None
            word_start = False
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
            word_start = False
            i += 1
            continue
        if ch in ("\n", "\r"):
            return None
        if ch == "#" and word_start:
            if "\n" in command[i:] or "\r" in command[i:]:
                return None
            return command[:i]
        if ch in ("'", '"'):
            quote = ch
            word_start = False
        elif ch.isspace() or ch in (";", "&", "|", "("):
            word_start = True
        else:
            word_start = False
        i += 1
    return command


_REDIR_OPS = frozenset({"<", "<<", "<<-", "<<<", "<&", "<>", ">", ">>", ">&", ">|", "&>", "&>>"})
_MULTI_SHELL_OPS = ("<<<", "<<-", "&>>", "&&", "||", ";;", "|&", "<<", ">>", "<&", ">&", "<>", ">|", "&>")
_SINGLE_SHELL_OPS = frozenset({";", "&", "|", "(", ")", "<", ">"})
_PYTHON_INTERP = re.compile(r"^(?:python(?:\d+(?:\.\d+)*t?)?|pypy(?:\d+(?:\.\d+)*)?)(?:\.exe)?$", re.I)
_STANDARD_HOOK_KEYS = frozenset({"type", "command", "timeout"})
_STANDARD_MATCHER_KEYS = frozenset({"matcher", "hooks"})


def _tokenize_shell_with_ops(command):
    """Tokenize POSIX shell text into (text, is_operator) tuples, preserving quote vs operator boundaries."""
    tokens = []
    buf = []
    has_word = False
    i, n = 0, len(command)

    def flush():
        nonlocal has_word
        if has_word:
            tokens.append(("".join(buf), False))
            buf.clear()
            has_word = False

    while i < n:
        ch = command[i]
        if ch.isspace():
            flush()
            i += 1
            continue
        if ch == "'":
            has_word = True
            end = command.find("'", i + 1)
            if end < 0:
                raise ValueError("unterminated single quote")
            buf.append(command[i + 1:end])
            i = end + 1
            continue
        if ch == '"':
            has_word = True
            i += 1
            while i < n and command[i] != '"':
                if command[i] == "\\" and i + 1 < n and command[i + 1] in ('"', "\\", "$", "`", "\n"):
                    if command[i + 1] != "\n":
                        buf.append(command[i + 1])
                    i += 2
                else:
                    buf.append(command[i])
                    i += 1
            if i >= n:
                raise ValueError("unterminated double quote")
            i += 1
            continue
        if ch == "\\":
            has_word = True
            if i + 1 < n:
                if command[i + 1] != "\n":
                    buf.append(command[i + 1])
                i += 2
            else:
                raise ValueError("trailing backslash")
            continue
        matched_op = next((op for op in _MULTI_SHELL_OPS if command.startswith(op, i)), None)
        if matched_op is not None:
            flush()
            tokens.append((matched_op, True))
            i += len(matched_op)
            continue
        if ch in _SINGLE_SHELL_OPS:
            flush()
            tokens.append((ch, True))
            i += 1
            continue
        has_word = True
        buf.append(ch)
        i += 1
    flush()
    return tokens


def _command_is_signed(args_list):
    """True unless an existing ColdMemory command/args list explicitly uses private local-unsigned mode.

    Matches argparse's unambiguous prefix abbreviations (e.g. --tr... for --trust-key, --sc... for --scope,
    --l... for --local-unsigned) and fails closed when local-unsigned is absent."""
    if not isinstance(args_list, list):
        return True
    has_local_unsigned = False
    for idx, raw in enumerate(args_list):
        tok = str(raw)
        flag, eq, val = tok.partition("=")
        if flag.startswith("--"):
            if len(flag) >= 4 and "--trust-key".startswith(flag):
                return True
            if len(flag) >= 4 and "--scope".startswith(flag):
                scope_val = val if eq else (str(args_list[idx + 1]) if idx + 1 < len(args_list) else "")
                if scope_val != "private":
                    return True
            if len(flag) >= 3 and "--local-unsigned".startswith(flag) and not eq:
                has_local_unsigned = True
    return not has_local_unsigned


def _split_coldmemory_hook_tokens(tokens):
    """Return (kind, has_custom_env, hook_args) for a standalone coldmemory.push/brief command, else None."""
    if not tokens:
        return None
    i = 0
    has_custom_env = False
    while i < len(tokens):
        tok = tokens[i]
        if Path(tok).name == "env":
            i += 1
            while i < len(tokens):
                arg = tokens[i]
                if arg == "--":
                    i += 1
                    break
                if arg in ("-u", "--unset", "-C", "--chdir") and i + 1 < len(tokens):
                    has_custom_env = True
                    i += 2
                elif (arg in ("-i", "--ignore-environment", "-0", "--null")
                      or arg.startswith(("-u", "--unset=", "-C", "--chdir="))):
                    has_custom_env = True
                    i += 1
                elif arg.startswith("-"):
                    return None
                elif "=" in arg and not arg.startswith("="):
                    if arg.partition("=")[0] != "PYTHONPATH":
                        has_custom_env = True
                    i += 1
                else:
                    break
            continue
        if "=" in tok and not tok.startswith("="):
            if tok.partition("=")[0] != "PYTHONPATH":
                has_custom_env = True
            i += 1
            continue
        break
    rest = tokens[i:]
    if not rest:
        return None
    prog = Path(rest[0]).name
    if prog == "coldmemory" and len(rest) >= 2 and rest[1] in ("brief", "hook"):
        return rest[1], has_custom_env, rest[2:]
    if _PYTHON_INTERP.fullmatch(prog):
        j = 1
        while j < len(rest) and rest[j].startswith("-"):
            flag = rest[j]
            mod_flag = re.fullmatch(r"-[bBdEhiIOqRsSuv]*m(.*)", flag)
            if mod_flag:
                if mod_flag.group(1):
                    mod, next_idx = mod_flag.group(1), j + 1
                elif j + 1 < len(rest):
                    mod, next_idx = rest[j + 1], j + 2
                else:
                    return None
                if mod in ("coldmemory.push", "coldmemory.hook_cmd"):
                    return ("hook" if mod == "coldmemory.hook_cmd" else "push"), has_custom_env, rest[next_idx:]
                if mod == "coldmemory" and next_idx < len(rest) and rest[next_idx] in ("brief", "hook"):
                    return rest[next_idx], has_custom_env, rest[next_idx + 1:]
                return None
            if flag in ("-W", "-X", "--check-hash-based-pycs") and j + 1 < len(rest):
                j += 2
            elif re.fullmatch(r"-[bBdEhiIOqRsSuv]+", flag) or flag.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                j += 1
            else:
                return None
        if j < len(rest) and Path(rest[j]).name == 'fast_hook.py' and Path(rest[j]).parent.name == 'coldmemory':
            return 'hook', has_custom_env, rest[j + 1:]
    return None


def _tokens_are_coldmemory_hook(tokens):
    return _split_coldmemory_hook_tokens(tokens) is not None


def _hook_args_are_customized(tokens):
    """True when a standalone ColdMemory hook carries custom env vars or extra CLI arguments (e.g. --deadline)."""
    parsed = _split_coldmemory_hook_tokens(tokens)
    if parsed is None:
        return True
    _, has_custom_env, hook_args = parsed
    if has_custom_env:
        return True
    i = 0
    while i < len(hook_args):
        flag, eq, val = str(hook_args[i]).partition("=")
        if len(flag) >= 4 and "--store".startswith(flag):
            if eq:
                i += 1
            elif i + 1 < len(hook_args):
                i += 2
            else:
                return True
        elif len(flag) >= 4 and "--scope".startswith(flag):
            scope_val = val if eq else (str(hook_args[i + 1]) if i + 1 < len(hook_args) else None)
            if scope_val != "private":
                return True
            i += 1 if eq else 2
        elif len(flag) >= 3 and "--local-unsigned".startswith(flag) and not eq:
            i += 1
        elif len(flag) >= 5 and "--max-tokens".startswith(flag):
            tok_val = val if eq else (str(hook_args[i + 1]) if i + 1 < len(hook_args) else None)
            if tok_val != "150":
                return True
            i += 1 if eq else 2
        elif flag == "--format":
            if (val if eq else (str(hook_args[i + 1]) if i + 1 < len(hook_args) else None)) != "cursor":
                return True
            i += 1 if eq else 2
        else:
            return True
    return False


def _mcp_entry_is_customized(entry):
    """True unless an existing stdio MCP entry is a standard local-unsigned Python `-m coldmemory.mcp_server` launcher."""
    if not isinstance(entry, dict):
        return True
    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or not _PYTHON_INTERP.fullmatch(Path(cmd).name):
        return True
    args_list = entry.get("args")
    if not isinstance(args_list, list):
        return True
    i = 0
    saw_module = False
    while i < len(args_list) and str(args_list[i]).startswith("-"):
        flag = str(args_list[i])
        mod_flag = re.fullmatch(r"-[bBdEhiIOqRsSuv]*m(.*)", flag)
        if mod_flag:
            if mod_flag.group(1):
                mod, next_idx = mod_flag.group(1), i + 1
            elif i + 1 < len(args_list):
                mod, next_idx = str(args_list[i + 1]), i + 2
            else:
                return True
            if mod != "coldmemory.mcp_server":
                return True
            i = next_idx
            saw_module = True
            break
        if flag in ("-W", "-X", "--check-hash-based-pycs") and i + 1 < len(args_list):
            i += 2
        elif re.fullmatch(r"-[bBdEhiIOqRsSuv]+", flag) or flag.startswith(("-W", "-X", "--check-hash-based-pycs=")):
            i += 1
        else:
            return True
    if not saw_module:
        return True
    while i < len(args_list):
        flag, eq, val = str(args_list[i]).partition("=")
        if len(flag) >= 4 and "--store".startswith(flag):
            if eq:
                i += 1
            elif i + 1 < len(args_list):
                i += 2
            else:
                return True
        elif len(flag) >= 4 and "--scope".startswith(flag):
            scope_val = val if eq else (str(args_list[i + 1]) if i + 1 < len(args_list) else None)
            if scope_val != "private":
                return True
            i += 1 if eq else 2
        elif len(flag) >= 3 and "--local-unsigned".startswith(flag) and not eq:
            i += 1
        elif len(flag) >= 3 and "--backend".startswith(flag):
            backend_val = val if eq else (str(args_list[i + 1]) if i + 1 < len(args_list) else None)
            if backend_val != "disk":
                return True
            i += 1 if eq else 2
        elif len(flag) >= 4 and "--tools".startswith(flag):
            tools_val = val if eq else (str(args_list[i + 1]) if i + 1 < len(args_list) else None)
            if tools_val != DEFAULT_TOOLS:
                return True
            i += 1 if eq else 2
        else:
            return True
    return False


def _parse_standalone_hook(command):
    """Classify a hook command as ('standalone', tokens), ('redirected', tokens), or ('other', None).

    Only recognizes supported standalone ColdMemory invocations (coldmemory.push or coldmemory brief)
    with optional trailing shell comment or simple redirections; compound, wrapped and unrelated hooks stay intact."""
    if not isinstance(command, str) or not command.strip():
        return "other", None
    cleaned = _strip_shell_comment(command)
    if cleaned is None or not cleaned.strip() or _has_unquoted_expansion(cleaned):
        return "other", None
    try:
        toks = _tokenize_shell_with_ops(cleaned)
    except ValueError:
        return "other", None
    words = []
    has_redir = False
    i = 0
    while i < len(toks):
        tok, is_op = toks[i]
        if is_op:
            if tok in _REDIR_OPS:
                has_redir = True
                if words and words[-1].isdigit():
                    words.pop()
                i += 2
                continue
            return "other", None
        words.append(tok)
        i += 1
    if not _tokens_are_coldmemory_hook(words):
        return "other", None
    return ("redirected" if has_redir else "standalone"), words


def _is_coldmemory_hook_command(command):
    """True only when command is a clean standalone invocation of coldmemory.push or coldmemory brief."""
    kind, _ = _parse_standalone_hook(command)
    return kind == "standalone"


def _hook_is_customized(entry, item, *, expected_matcher=None):
    """True when a ColdMemory hook carries custom metadata (matcher restriction, 'if' condition, or custom timeout)."""
    if any(k not in _STANDARD_MATCHER_KEYS for k in entry):
        return True
    actual_matcher = entry.get("matcher")
    if actual_matcher != expected_matcher:
        return True
    if not isinstance(item, dict):
        return True
    if any(k not in _STANDARD_HOOK_KEYS for k in item):
        return True
    if item.get("type", "command") != "command":
        return True
    if "timeout" in item and item["timeout"] not in (5, 30):
        return True
    return False


def _strip_coldmemory_hooks(entry, *, force=False, path=None, expected_commands=(), expected_matcher=None):
    """Return (remaining_entry_or_None, had_coldmemory_hook) without dropping unrelated commands in a matcher."""
    if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
        return entry, False
    kept = []
    removed = False
    for item in entry["hooks"]:
        cmd = item.get("command") if isinstance(item, dict) else None
        if isinstance(cmd, str) and cmd in expected_commands:
            if not force and _hook_is_customized(entry, item, expected_matcher=expected_matcher):
                raise ValueError(
                    f"{path}: existing ColdMemory hook has custom settings (matcher, 'if' condition, or timeout); "
                    "update it manually or pass --force to replace it"
                )
            removed = True
            continue
        kind, tokens = _parse_standalone_hook(cmd)
        if kind == "standalone":
            if not force and _command_is_signed(tokens):
                raise ValueError(
                    f"{path}: existing ColdMemory hook uses a signed/custom scope; pass --force to replace it"
                )
            if not force and (_hook_is_customized(entry, item, expected_matcher=expected_matcher)
                              or _hook_args_are_customized(tokens)):
                raise ValueError(
                    f"{path}: existing ColdMemory hook has custom settings or arguments "
                    "(matcher, 'if' condition, timeout, env, or CLI flags such as --deadline); "
                    "update it manually or pass --force to replace it"
                )
            removed = True
        elif kind == "redirected":
            raise ValueError(
                f"{path}: existing ColdMemory hook uses shell redirection and cannot be rewritten automatically; "
                "update or remove it manually"
            )
        else:
            kept.append(item)
    if not removed:
        return entry, False
    if not kept:
        return None, True
    return {**entry, "hooks": kept}, True


_REMOTE_ONLY_KEYS = frozenset({
    "url", "type", "bearer_token_env_var", "http_headers", "env_http_headers", "headers",
    "scopes", "oauth_resource",
})


def _is_remote_mcp_entry(entry):
    if not isinstance(entry, dict):
        return False
    transport = entry.get("type")
    return "url" in entry or (transport is not None and transport != "stdio")


def _merge_json_mcp(existing_text, server_cfg, path, *, force=False):
    if existing_text.strip():
        try:
            data = json.loads(existing_text)
        except ValueError as error:
            raise ValueError(f"{path} is not valid JSON: {error}") from error
        if not isinstance(data, dict):
            raise ValueError(f"{path} must contain a JSON object")
    else:
        data = {}
    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError(f"{path}: 'mcpServers' must be a JSON object")
    existing_cm = servers.get("coldmemory")
    if isinstance(existing_cm, dict):
        if _is_remote_mcp_entry(existing_cm):
            if not force:
                raise ValueError(
                    f"{path}: existing mcpServers.coldmemory uses a non-stdio/remote transport; "
                    "pass --force to replace it with local stdio"
                )
            base_cm = {k: v for k, v in existing_cm.items() if k not in _REMOTE_ONLY_KEYS}
        elif not force and _command_is_signed(existing_cm.get("args", [])):
            raise ValueError(
                f"{path}: existing mcpServers.coldmemory uses a signed/custom scope; pass --force to replace it"
            )
        elif (not force
              and not (existing_cm.get("command") == server_cfg["command"]
                       and existing_cm.get("args") == server_cfg["args"])
              and _mcp_entry_is_customized(existing_cm)):
            raise ValueError(
                f"{path}: existing mcpServers.coldmemory uses a custom launcher or arguments "
                "(e.g. wrapper command, --backend, --url, or --tools); update it manually or pass --force to replace it"
            )
        else:
            base_cm = existing_cm
        existing_env = base_cm.get("env") if isinstance(base_cm.get("env"), dict) else {}
        if not force:
            for key in server_cfg["env"]:
                val = existing_env.get(key)
                if isinstance(val, dict) and val.get("valueRedacted") is True:
                    raise ValueError(
                        f"{path}: existing mcpServers.coldmemory has a valueRedacted secret placeholder for {key!r}; "
                        "update it manually or pass --force to replace it"
                    )
        merged_env = {**existing_env, **server_cfg["env"]}
        merged_cm = {**base_cm, **server_cfg, "env": merged_env}
    else:
        merged_cm = dict(server_cfg)
    if existing_cm == merged_cm and existing_text.strip():
        return existing_text, False
    servers["coldmemory"] = merged_cm
    return json.dumps(data, indent=2) + "\n", True


_OPENCODE_REMOTE_KEYS = frozenset({
    "url", "headers", "oauth", "bearer_token_env_var", "http_headers", "env_http_headers",
    "scopes", "oauth_resource",
})


_OPENCODE_1X_SERVER_KEYS = frozenset({"type", "command", "url"})


def _is_opencode_v2_servers_map(value):
    """True when `mcp.servers` looks like an OpenCode 2.x nested server map rather than a 1.x server named 'servers'."""
    if not isinstance(value, dict):
        return False
    if any(k in value for k in _OPENCODE_1X_SERVER_KEYS):
        return False
    return bool(value) and all(isinstance(v, dict) for v in value.values())


def _validate_existing_opencode_entry(existing_cm, desired, path, *, force=False):
    """Validate an existing OpenCode 1.x `mcp.coldmemory` entry before merging/overriding."""
    if isinstance(existing_cm, dict):
        transport = existing_cm.get("type")
        is_remote = "url" in existing_cm or (transport is not None and transport != "local")
        if is_remote:
            if not force:
                raise ValueError(
                    f"{path}: existing mcp.coldmemory uses a non-local/remote transport; "
                    "pass --force to replace it with local stdio"
                )
            return {k: v for k, v in existing_cm.items() if k not in _OPENCODE_REMOTE_KEYS}
        if existing_cm.get("enabled") is False and not force:
            raise ValueError(
                f"{path}: existing mcp.coldmemory is explicitly disabled (enabled=false); "
                "pass --force to re-enable it"
            )
        cmd_list = existing_cm.get("command")
        if cmd_list is not None:
            if not isinstance(cmd_list, list) or not cmd_list or not all(isinstance(x, str) for x in cmd_list):
                if not force:
                    raise ValueError(
                        f"{path}: existing mcp.coldmemory has a custom/non-list command; "
                        "update it manually or pass --force to replace it"
                    )
            else:
                if not force and _command_is_signed(cmd_list[1:]):
                    raise ValueError(
                        f"{path}: existing mcp.coldmemory uses a signed/custom scope; pass --force to replace it"
                    )
                synthesized = {"command": cmd_list[0], "args": cmd_list[1:]}
                if not force and cmd_list != desired["command"] and _mcp_entry_is_customized(synthesized):
                    raise ValueError(
                        f"{path}: existing mcp.coldmemory uses a custom launcher or arguments "
                        "(e.g. wrapper command, --backend, --url, or --tools); update it manually or pass --force to replace it"
                    )
        return existing_cm
    if existing_cm is not None and not force:
        raise ValueError(f"{path}: existing mcp.coldmemory is not a JSON object; pass --force to replace it")
    return None


def _check_opencode_lower_precedence_siblings(sibling_paths, desired, *, force=False):
    """Inspect lower-precedence OpenCode config files so we do not silently override disabled/custom entries."""
    for sib in sibling_paths:
        if sib is None or not (sib.is_file() or sib.is_symlink()):
            continue
        if sib.is_symlink():
            raise ValueError(f"refusing symlinked OpenCode config file: {sib}")
        try:
            raw = sib.read_text(encoding="utf-8")
            data = json.loads(raw) if raw.strip() else {}
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        mcp = data.get("mcp")
        if not isinstance(mcp, dict):
            continue
        if _is_opencode_v2_servers_map(mcp.get("servers")):
            raise ValueError(
                f"{sib}: 'mcp.servers' uses OpenCode 2.x layout while ColdMemory auto-wires OpenCode 1.x "
                "'mcp.coldmemory'; merge ColdMemory into your config manually"
            )
        if "coldmemory" in mcp:
            _validate_existing_opencode_entry(mcp.get("coldmemory"), desired, sib, force=force)


def _merge_opencode_json(
    existing_text,
    server_cfg,
    path,
    *,
    force=False,
    jsonc_path=None,
    lower_siblings=(),
):
    if jsonc_path is not None and jsonc_path != path and (jsonc_path.is_file() or jsonc_path.is_symlink()):
        raise ValueError(
            f"{jsonc_path} exists and takes precedence over {path} in OpenCode; "
            f"merge 'coldmemory snippet opencode' into {jsonc_path} manually"
        )
    if existing_text.strip():
        try:
            data = json.loads(existing_text)
        except ValueError as error:
            if path.suffix == ".jsonc":
                raise ValueError(
                    f"{path} contains JSONC comments or non-JSON syntax that cannot be auto-edited safely; "
                    f"merge 'coldmemory snippet opencode' into {path} manually"
                ) from error
            raise ValueError(f"{path} is not valid JSON: {error}") from error
        if not isinstance(data, dict):
            raise ValueError(f"{path} must contain a JSON object")
    else:
        data = {}
    mcp = data.get("mcp")
    if mcp is None:
        mcp = {}
        data["mcp"] = mcp
    elif not isinstance(mcp, dict):
        raise ValueError(f"{path}: 'mcp' must be a JSON object")
    if _is_opencode_v2_servers_map(mcp.get("servers")):
        raise ValueError(
            f"{path}: 'mcp.servers' uses OpenCode 2.x layout while ColdMemory auto-wires OpenCode 1.x "
            "'mcp.coldmemory'; merge ColdMemory into your config manually"
        )
    desired = hooks_snippet.opencode_server_config(server_cfg)
    existing_cm = mcp.get("coldmemory")
    if existing_cm is None and lower_siblings:
        _check_opencode_lower_precedence_siblings(lower_siblings, desired, force=force)
    base_cm = _validate_existing_opencode_entry(existing_cm, desired, path, force=force)
    if base_cm is not None:
        existing_env = base_cm.get("environment") if isinstance(base_cm.get("environment"), dict) else {}
        merged_env = {**existing_env, **desired.get("environment", {})}
        merged_cm = {**base_cm, **desired}
        if merged_env:
            merged_cm["environment"] = merged_env
    else:
        merged_cm = dict(desired)
    if existing_cm == merged_cm and existing_text.strip():
        return existing_text, False
    mcp["coldmemory"] = merged_cm
    return json.dumps(data, indent=2) + "\n", True


def _merge_json_hooks(existing_text, desired_hooks, path, *, force=False):
    if existing_text.strip():
        try:
            data = json.loads(existing_text)
        except ValueError as error:
            raise ValueError(f"{path} is not valid JSON: {error}") from error
        if not isinstance(data, dict):
            raise ValueError(f"{path} must contain a JSON object")
    else:
        data = {}
    hooks = data.get("hooks")
    if hooks is None:
        hooks = {}
        data["hooks"] = hooks
    elif not isinstance(hooks, dict):
        raise ValueError(f"{path}: 'hooks' must be a JSON object")
    expected_commands = {
        item["command"]
        for entries in desired_hooks.values()
        for entry in entries
        for item in entry.get("hooks", [])
        if isinstance(item, dict) and isinstance(item.get("command"), str)
    }
    changed = not existing_text.strip()
    for event, desired_entries in desired_hooks.items():
        current = hooks.get(event)
        if current is None:
            current = []
        elif not isinstance(current, list):
            raise ValueError(f"{path}: 'hooks.{event}' must be a JSON list")
        first_idx = None
        kept = []
        expected_matcher = next(
            (e.get("matcher") for e in desired_entries if isinstance(e, dict) and "matcher" in e),
            None,
        )
        for item in current:
            remainder, had_cm = _strip_coldmemory_hooks(
                item, force=force, path=path, expected_commands=expected_commands, expected_matcher=expected_matcher
            )
            if had_cm and first_idx is None:
                first_idx = len(kept)
            if remainder is not None:
                kept.append(remainder)
        if first_idx is None:
            updated = kept + list(desired_entries)
        else:
            updated = kept[:first_idx] + list(desired_entries) + kept[first_idx:]
        if updated != current or event not in hooks:
            hooks[event] = updated
            changed = True
    if not changed:
        return existing_text, False
    return json.dumps(data, indent=2) + "\n", True


def _toml_equal(a, b):
    """NaN-safe structural equality for parsed TOML objects."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return (math.isnan(a) and math.isnan(b)) or a == b
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_toml_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_toml_equal(x, y) for x, y in zip(a, b))
    return a == b


def _toml_value(value):
    """Serialize a parsed TOML value back to valid inline TOML."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return hooks_snippet._toml_str(value)
    if isinstance(value, (datetime, date, dt_time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(f"{hooks_snippet._toml_key(k)} = {_toml_value(v)}" for k, v in value.items())
        return "{ " + items + " }" if items else "{}"
    raise ValueError(f"unsupported TOML value type: {type(value).__name__}")


def _lookup_path(mapping, path):
    cur = mapping
    for part in path:
        if not isinstance(cur, dict) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def _render_codex_toml_block(server_cfg, extra_paths=None):
    text = hooks_snippet.codex_toml(server_cfg) + "\n"
    if extra_paths:
        for path, val in extra_paths:
            dotted = ".".join(hooks_snippet._toml_key(part) for part in path)
            text += f"{dotted} = {_toml_value(val)}\n"
    return text


def _without_coldmemory_mcp(parsed):
    """Deep-copy a parsed Codex config without mcp_servers.coldmemory so we can prove nothing else changed."""
    cloned = copy.deepcopy(parsed)
    servers = cloned.get("mcp_servers")
    if isinstance(servers, dict):
        servers.pop("coldmemory", None)
        if not servers:
            cloned.pop("mcp_servers", None)
    return cloned


def _parse_toml_header_line(line):
    """Return (is_array, raw_header) if line is a TOML [table] or [[array.table]] header, else None.

    Properly skips brackets inside quoted keys such as [[skills."config[legacy]"]]."""
    s = line.lstrip()
    if not s.startswith("["):
        return None
    is_array = s.startswith("[[")
    i = 2 if is_array else 1
    n = len(s)
    start = i
    while i < n:
        ch = s[i]
        if ch == '"':
            i += 1
            while i < n:
                if s[i] == "\\":
                    i += 2
                elif s[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and s[i] != "'":
                i += 1
            i += 1
            continue
        if ch == "#":
            return None
        if ch == "]":
            if is_array:
                if i + 1 < n and s[i + 1] == "]":
                    rest = s[i + 2:].strip()
                    if not rest or rest.startswith("#"):
                        return True, s[start:i].strip()
                return None
            rest = s[i + 1:].strip()
            if not rest or rest.startswith("#"):
                return False, s[start:i].strip()
            return None
        i += 1
    return None


def _parse_toml_header_path(raw_header):
    """Parse a TOML table header into its unescaped key tuple using tomllib."""
    try:
        parsed = tomllib.loads(f"[{raw_header}]\n")
    except Exception:
        return None
    keys = []
    node = parsed
    while isinstance(node, dict) and len(node) == 1:
        key, node = next(iter(node.items()))
        keys.append(key)
    return tuple(keys)


def _toml_bracket_delta(line, delim):
    """Return (net_bracket_delta, next_multiline_delim), ignoring brackets inside TOML strings and comments."""
    delta = 0
    i, n = 0, len(line)
    while i < n:
        if delim is None:
            ch = line[i]
            if ch == "#":
                break
            if line.startswith('"""', i):
                delim = '"""'
                i += 3
                continue
            if line.startswith("'''", i):
                delim = "'''"
                i += 3
                continue
            if ch == '"':
                i += 1
                while i < n:
                    if line[i] == "\\":
                        i += 2
                    elif line[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                continue
            if ch == "'":
                i += 1
                while i < n and line[i] != "'":
                    i += 1
                i += 1
                continue
            if ch in ("[", "{"):
                delta += 1
            elif ch in ("]", "}"):
                delta -= 1
            i += 1
        elif delim == '"""':
            if line[i] == "\\":
                i += 2
                continue
            if line.startswith('"""', i):
                run = 3
                while i + run < n and line[i + run] == '"':
                    run += 1
                if run <= 5:
                    delim = None
                i += run
                continue
            i += 1
        else:  # '''
            if line.startswith("'''", i):
                run = 3
                while i + run < n and line[i + run] == "'":
                    run += 1
                if run <= 5:
                    delim = None
                i += run
                continue
            i += 1
    return delta, delim


def _split_toml_kv(line):
    """Split a TOML key = value line at the first unquoted '=' (handling quoted keys containing '=')."""
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                elif line[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and line[i] != "'":
                i += 1
            i += 1
            continue
        if ch == "#":
            return None, None
        if ch == "=":
            return line[:i].strip(), line[i + 1:]
        i += 1
    return None, None


def _toml_trailing_comment(text, start_ml=None):
    """Return any trailing TOML comment (with preceding horizontal whitespace, without newline) outside strings."""
    i, n = 0, len(text)
    ml = start_ml
    while i < n:
        if ml is not None:
            if ml == '"""' and text[i] == "\\":
                i += 2
                continue
            if text.startswith(ml, i):
                i += 3
                ml = None
                continue
            i += 1
            continue
        ch = text[i]
        if text.startswith('"""', i):
            ml = '"""'
            i += 3
        elif text.startswith("'''", i):
            ml = "'''"
            i += 3
        elif ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif ch == "'":
            i += 1
            while i < n and text[i] != "'":
                i += 1
            i += 1
        elif ch == "#":
            start = i
            while start > 0 and text[start - 1] in " \t":
                start -= 1
            return text[start:].rstrip("\r\n")
        else:
            i += 1
    return ""


def _codex_server_is_disabled(toml_text):
    """True when the parsed Codex TOML explicitly sets mcp_servers.coldmemory.enabled = false."""
    if not toml_text or not toml_text.strip():
        return False
    try:
        data = tomllib.loads(toml_text)
    except Exception:
        return False
    servers = data.get("mcp_servers")
    cm = servers.get("coldmemory") if isinstance(servers, dict) else None
    return isinstance(cm, dict) and cm.get("enabled") is False


def _grok_list_disables_server(toml_text):
    try:
        listed = tomllib.loads(toml_text or "").get("disabled_mcp_servers")
    except Exception:
        return False
    return isinstance(listed, list) and "coldmemory" in listed


def _merge_codex_toml(existing_text, server_cfg, path, *, force=False):
    parsed_before = {}
    existing_cm = None
    extra_before = {}
    replacing_remote = False
    desired_cfg = dict(server_cfg)
    if existing_text.strip():
        try:
            parsed_before = tomllib.loads(existing_text)
        except Exception as error:
            raise ValueError(f"{path} is not valid TOML: {error}") from error
        servers = parsed_before.get("mcp_servers")
        if servers is not None and not isinstance(servers, dict):
            raise ValueError(f"{path}: 'mcp_servers' must be a TOML table")
        existing_cm = servers.get("coldmemory") if isinstance(servers, dict) else None
        if existing_cm is not None and not isinstance(existing_cm, dict):
            raise ValueError(f"{path}: 'mcp_servers.coldmemory' must be a TOML table")
        if isinstance(existing_cm, dict):
            replacing_remote = _is_remote_mcp_entry(existing_cm)
            if replacing_remote and not force:
                raise ValueError(
                    f"{path}: existing [mcp_servers.coldmemory] uses a non-stdio/remote transport; "
                    "pass --force to replace it with local stdio"
                )
            if not replacing_remote and not force and _command_is_signed(existing_cm.get("args", [])):
                raise ValueError(
                    f"{path}: existing [mcp_servers.coldmemory] uses a signed/custom scope; pass --force to replace it"
                )
            if (not replacing_remote and not force
                    and not (existing_cm.get("command") == server_cfg["command"]
                             and existing_cm.get("args") == server_cfg["args"])
                    and _mcp_entry_is_customized(existing_cm)):
                raise ValueError(
                    f"{path}: existing [mcp_servers.coldmemory] uses a custom launcher or arguments "
                    "(e.g. wrapper command, --backend, --url, or --tools); update it manually or pass --force to replace it"
                )
            existing_env = existing_cm.get("env") if isinstance(existing_cm.get("env"), dict) else {}
            desired_cfg = {**server_cfg, "env": {**existing_env, **server_cfg["env"]}}
            if not replacing_remote:
                extra_before = {k: v for k, v in existing_cm.items() if k not in ("command", "args", "env")}
                if all(existing_cm.get(k) == desired_cfg[k] for k in ("command", "args", "env")):
                    return existing_text, False
            else:
                # Forced remote conversion strips remote-only keys while preserving sibling env and transport-independent options.
                extra_before = {
                    k: v for k, v in existing_cm.items()
                    if k not in ("command", "args", "env") and k not in _REMOTE_ONLY_KEYS
                }

    managed_root_keys = ({"command", "args", "env"} | _REMOTE_ONLY_KEYS) if replacing_remote else {"command", "args", "env"}
    managed_subtables = ({"env"} | _REMOTE_ONLY_KEYS) if replacing_remote else {"env"}

    def _collect_inline_extra(paths):
        items = []
        for rel_path in paths:
            val, found = _lookup_path(extra_before, rel_path)
            if found:
                items.append((rel_path, val))
        return items

    block = _render_codex_toml_block(desired_cfg)
    if not existing_text.strip():
        updated = block
    else:
        # Split strictly on TOML LF/CRLF newlines so UTF-8 paths containing U+2028/U+2029 stay intact.
        lines = re.findall(r"[^\n]*(?:\n|$)", existing_text)[:-1]
        out = []
        skip_mode = None  # None | "root" | "subtable"
        current_table = ()
        inserted = False
        multiline = None
        preserved_extra_lines = []
        inline_extra_paths = []
        skipping_managed_key = False
        inline_servers_out_idx = None
        bracket_depth = 0
        outer_bracket_depth = 0
        for line in lines:
            hdr = _parse_toml_header_line(line) if (multiline is None and outer_bracket_depth == 0) else None
            if hdr is not None:
                if skip_mode == "root" and preserved_extra_lines:
                    out.extend(preserved_extra_lines)
                    preserved_extra_lines = []
                is_array, raw_header = hdr
                header_path = _parse_toml_header_path(raw_header)
                key_path = header_path if not is_array else None
                current_table = header_path or (("__array__",),)
                if key_path and len(key_path) >= 2 and key_path[:2] == ("mcp_servers", "coldmemory"):
                    if len(key_path) == 2:
                        if not inserted:
                            out.append(_render_codex_toml_block(desired_cfg, extra_paths=_collect_inline_extra(inline_extra_paths)))
                            inline_extra_paths.clear()
                            inserted = True
                        skip_mode = "root"
                        skipping_managed_key = False
                        inline_servers_out_idx = None
                        bracket_depth = 0
                        continue
                    if key_path[2] in managed_subtables:
                        # Skip managed subtable (e.g. env, http_headers) without prematurely inserting root table.
                        skip_mode = "subtable"
                        skipping_managed_key = False
                        inline_servers_out_idx = None
                        bracket_depth = 0
                        continue
                if skip_mode is not None and out and out[-1].strip():
                    out.append("\n")
                skip_mode = None
                skipping_managed_key = False
                inline_servers_out_idx = None
                bracket_depth = 0
            if skip_mode is None:
                # Handle inline `coldmemory = { ... }` (or dotted `mcp_servers.coldmemory = { ... }`) assignments.
                stripped = line.strip()
                if skipping_managed_key:
                    delta, next_ml = _toml_bracket_delta(line, multiline)
                    bracket_depth += delta
                    if next_ml is None and bracket_depth <= 0:
                        if inline_servers_out_idx is not None:
                            trailing = _toml_trailing_comment(line, start_ml=multiline)
                            if trailing:
                                out[inline_servers_out_idx] = out[inline_servers_out_idx][:-1] + trailing + "\n"
                            inline_servers_out_idx = None
                        skipping_managed_key = False
                        bracket_depth = 0
                elif (hdr is None and multiline is None and outer_bracket_depth == 0
                      and stripped and not stripped.startswith("#")):
                    key_part, rhs = _split_toml_kv(line)
                    kv_path = _parse_toml_header_path(key_part) if key_part else None
                    full_path = (*current_table, *kv_path) if kv_path else ()
                    if full_path == ("mcp_servers",):
                        # Top-level inline `mcp_servers = { ... }` cannot be extended with `[mcp_servers.coldmemory]`.
                        updated_servers = {
                            k: v for k, v in (parsed_before.get("mcp_servers") or {}).items() if k != "coldmemory"
                        }
                        updated_servers["coldmemory"] = {**desired_cfg, **extra_before}
                        indent = line[:len(line) - len(line.lstrip(" \t"))]
                        delta, next_ml = _toml_bracket_delta(rhs, None)
                        bracket_depth = delta
                        if next_ml is not None or bracket_depth > 0:
                            out.append(f"{indent}mcp_servers = {_toml_value(updated_servers)}\n")
                            inline_servers_out_idx = len(out) - 1
                            skipping_managed_key = True
                        else:
                            trailing = _toml_trailing_comment(rhs)
                            out.append(f"{indent}mcp_servers = {_toml_value(updated_servers)}{trailing}\n")
                        inserted = True
                    elif (current_table in ((), ("mcp_servers",))
                          and len(full_path) >= 2 and full_path[:2] == ("mcp_servers", "coldmemory")):
                        if len(full_path) == 2:
                            for k in extra_before:
                                if (k,) not in inline_extra_paths:
                                    inline_extra_paths.append((k,))
                        elif full_path[2] not in managed_root_keys:
                            rel_path = full_path[2:]
                            if rel_path not in inline_extra_paths:
                                inline_extra_paths.append(rel_path)
                        delta, next_ml = _toml_bracket_delta(rhs, None)
                        bracket_depth = delta
                        if next_ml is not None or bracket_depth > 0:
                            skipping_managed_key = True
                    else:
                        out.append(line)
                else:
                    out.append(line)
            elif skip_mode == "root":
                stripped = line.strip()
                if skipping_managed_key:
                    delta, next_ml = _toml_bracket_delta(line, multiline)
                    bracket_depth += delta
                    if next_ml is None and bracket_depth <= 0:
                        skipping_managed_key = False
                        bracket_depth = 0
                elif multiline is None and outer_bracket_depth == 0 and stripped and not stripped.startswith("#"):
                    key_part, rhs = _split_toml_kv(line)
                    key_path = _parse_toml_header_path(key_part) if key_part else None
                    top_key = key_path[0] if key_path else None
                    if key_part is not None and top_key in managed_root_keys:
                        delta, next_ml = _toml_bracket_delta(rhs, None)
                        bracket_depth = delta
                        if next_ml is not None or bracket_depth > 0:
                            skipping_managed_key = True
                    else:
                        preserved_extra_lines.append(line)
                elif stripped or preserved_extra_lines:
                    preserved_extra_lines.append(line)
            if hdr is None:
                delta, next_ml = _toml_bracket_delta(line, multiline)
                outer_bracket_depth = max(0, outer_bracket_depth + delta)
                multiline = next_ml
        if skip_mode == "root" and preserved_extra_lines:
            out.extend(preserved_extra_lines)
        if not inserted:
            if out and not out[-1].endswith("\n"):
                out[-1] = out[-1] + "\n"
            if out and out[-1].strip():
                out.append("\n")
            out.append(_render_codex_toml_block(desired_cfg, extra_paths=_collect_inline_extra(inline_extra_paths)))
        updated = "".join(out)

    try:
        verified = tomllib.loads(updated)
    except Exception as error:
        raise ValueError(
            f"could not safely update {path} (conflicting mcp_servers.coldmemory entry): {error}"
        ) from error
    updated_cm = verified.get("mcp_servers", {}).get("coldmemory")
    if not isinstance(updated_cm, dict) or not all(updated_cm.get(k) == desired_cfg[k] for k in ("command", "args", "env")):
        raise ValueError(f"could not verify updated [mcp_servers.coldmemory] in {path}")
    extra_after = {k: v for k, v in updated_cm.items() if k not in ("command", "args", "env")}
    if replacing_remote and any(k in extra_after for k in _REMOTE_ONLY_KEYS):
        raise ValueError(f"could not remove all remote transport keys from [mcp_servers.coldmemory] in {path}")
    if not _toml_equal(extra_before, extra_after):
        raise ValueError(
            f"refusing to drop custom options in [mcp_servers.coldmemory] of {path}; pass --force to replace it"
        )
    if not _toml_equal(_without_coldmemory_mcp(parsed_before), _without_coldmemory_mcp(verified)):
        raise ValueError(f"refusing to rewrite {path}: unrelated TOML settings would have changed")
    return updated, updated != existing_text


def _unique_backup_path(path):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.coldmemory-bak-{stamp}")
    if not candidate.exists():
        return candidate
    for idx in range(1, 1000):
        numbered = path.with_name(f"{path.name}.coldmemory-bak-{stamp}-{idx}")
        if not numbered.exists():
            return numbered
    raise ValueError(f"could not allocate backup path for {path}")


def _file_snapshot(path, *, locked_fd=None):
    if locked_fd is not None:
        st = os.fstat(locked_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to edit non-regular config file: {path}")
        os.lseek(locked_fd, 0, os.SEEK_SET)
        chunks = []
        while chunk := os.read(locked_fd, 65536):
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        raw_text = raw_bytes.decode("utf-8")
        return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, raw_bytes), raw_bytes, raw_text, stat.S_IMODE(st.st_mode)
    if path.is_symlink():
        raise ValueError(f"refusing to edit symlinked config file: {path}")
    if not path.exists():
        return None, b"", "", 0o600
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to edit non-regular config file: {path}")
    raw_bytes = path.read_bytes()
    raw_text = raw_bytes.decode("utf-8")
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, raw_bytes), raw_bytes, raw_text, stat.S_IMODE(st.st_mode)


@contextmanager
def _lock_existing_file(path):
    """Hold an exclusive advisory lock on an existing regular config file across read -> backup -> replace."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        yield None
        return
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"refusing to edit symlinked config file: {path}") from error
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to edit non-regular config file: {path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def _create_backup_file(path, before_bytes, mode):
    """Atomically allocate and write a unique timestamped backup file owned by this attempt."""
    for _ in range(100):
        candidate = _unique_backup_path(path)
        try:
            bak_fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        except FileExistsError:
            continue
        try:
            with os.fdopen(bak_fd, "wb") as bak_stream:
                bak_stream.write(before_bytes)
                bak_stream.flush()
                os.fsync(bak_stream.fileno())
            os.chmod(candidate, mode)
            return candidate
        except Exception:
            candidate.unlink(missing_ok=True)
            raise
    raise ValueError(f"could not create unique backup file for {path}")


def _preflight_file(path, merge_fn, *, max_attempts=5):
    """Read, lock, and merge one target file once; returns (preview_report, cached_preflight, new_text)."""
    for _ in range(max_attempts):
        with _lock_existing_file(path) as locked_fd:
            before_sig, _, before_text, _ = _file_snapshot(path, locked_fd=locked_fd)
            if (locked_fd is None) != (before_sig is None):
                continue
            new_text, changed = merge_fn(before_text)
            status = "unchanged" if not changed else ("would update" if before_sig is not None else "would create")
            cached = (before_sig, new_text, changed)
            return {"path": path, "status": status, "backup": None}, cached, new_text
    with _lock_existing_file(path) as locked_fd:
        before_sig, _, before_text, _ = _file_snapshot(path, locked_fd=locked_fd)
        new_text, changed = merge_fn(before_text)
        status = "unchanged" if not changed else ("would update" if before_sig is not None else "would create")
        cached = (before_sig, new_text, changed) if (locked_fd is None) == (before_sig is None) else None
        return {"path": path, "status": status, "backup": None}, cached, new_text


def _apply_file_cas(path, merge_fn, *, preflight=None, max_attempts=5):
    """Merge and atomically replace a config file with a timestamped backup.

    Reuses a preflight snapshot when the file has not changed on disk; re-merges under
    the lock if the file changed since preflight. Uses atomic no-replace creation (os.link)
    for absent files, advisory flock on existing files, and atomic O_EXCL backups."""
    cached = preflight
    for _ in range(max_attempts):
        with _lock_existing_file(path) as locked_fd:
            before_sig, before_bytes, before_text, mode = _file_snapshot(path, locked_fd=locked_fd)
            if (locked_fd is None) != (before_sig is None):
                cached = None
                continue
            if locked_fd is not None:
                try:
                    path_st = os.lstat(path)
                except FileNotFoundError:
                    cached = None
                    continue
                if not stat.S_ISREG(path_st.st_mode):
                    raise ValueError(f"refusing to edit non-regular config file: {path}")
                if path_st.st_ino != before_sig[0]:
                    cached = None
                    continue
            if cached is not None and cached[0] == before_sig and not getattr(merge_fn, "_always_recheck", False):
                _, new_text, changed = cached
            else:
                new_text, changed = merge_fn(before_text)
            cached = None
            if not changed:
                return {"path": path, "status": "unchanged", "backup": None, "_text": new_text}
            new_bytes = new_text.encode("utf-8")
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.coldmemory-{os.getpid()}.tmp")
            backup = None
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(new_bytes)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(tmp, mode)
                if before_sig is None:
                    # Atomic no-replace creation: if a concurrent writer created path first, retry the merge.
                    try:
                        os.link(tmp, path)
                    except FileExistsError:
                        tmp.unlink(missing_ok=True)
                        continue
                    tmp.unlink(missing_ok=True)
                    return {
                        "path": path, "status": "created", "backup": None, "_text": new_text,
                        "_rollback": (path, "created", None, new_bytes, mode, None),
                    }
                backup = _create_backup_file(path, before_bytes, mode)
                now_sig, _, _, _ = _file_snapshot(path)
                if now_sig != before_sig:
                    tmp.unlink(missing_ok=True)
                    backup.unlink(missing_ok=True)
                    backup = None
                    continue
                os.replace(tmp, path)
                return {
                    "path": path, "status": "updated", "backup": backup, "_text": new_text,
                    "_rollback": (path, "updated", backup, new_bytes, mode, before_bytes),
                }
            except Exception:
                tmp.unlink(missing_ok=True)
                if backup is not None:
                    backup.unlink(missing_ok=True)
                raise
    raise ValueError(f"{path} changed repeatedly during update; retry after concurrent edits finish")


@contextmanager
def _client_apply_lock(lock_path):
    """Serialize paired config updates for one client so MCP and hooks never point at different stores."""
    if lock_path is None:
        yield
        return
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to lock non-regular file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _finalize_client_report(client, summary, files, notes, file_texts):
    final_summary = summary
    final_notes = list(notes)
    if client in ("codex", "grok"):
        name = "Codex" if client == "codex" else "Grok"
        for path, text in file_texts:
            if path.name == "config.toml" and _codex_server_is_disabled(text):
                final_summary = (
                    "1-tool MCP (memory_ask, 234 tok) configured but DISABLED (enabled = false preserved)"
                    + (" + push hooks written (run /hooks in Codex to trust)" if client == "codex" else "")
                )
                final_notes.insert(
                    0,
                    f"Warning: [mcp_servers.coldmemory] is disabled (enabled = false preserved in {path}); "
                    f"set enabled = true to enable memory_ask in {name}.",
                )
                break
            if client == "grok" and path.name == "config.toml" and _grok_list_disables_server(text):
                final_summary = "1-tool MCP (memory_ask, 234 tok) configured but DISABLED (disabled_mcp_servers preserved)"
                final_notes.insert(
                    0,
                    f"Warning: disabled_mcp_servers in {path} lists coldmemory; "
                    "run `grok mcp enable coldmemory` to enable memory_ask in Grok.",
                )
                break
    return {"client": client, "summary": final_summary, "files": files, "notes": final_notes}


def _preflight_clients(clients, store_path, package_root, *, force=False, home=None, env=None, python=sys.executable,
                       hooks=True):
    """Build the client plan and preflight every target file once, returning (plan_entries, preview_reports).

    With hooks False, only MCP configs are written: no push hooks for Claude Code or Codex, no Cursor hook."""
    from . import hook_cmd

    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    server_cfg = _mcp_server_config(store_path, package_root, python=python)
    push_hooks = _push_hooks_dict(store_path, package_root, python=python)
    cursor_command = hook_cmd.cursor_config(store_path, local_unsigned=True, package_root=package_root,
                                            python=python)["hooks"][hook_cmd.CURSOR_EVENT][0]["command"]

    plans = []
    for client in clients:
        if client == "claude":
            mcp_path = home_dir / ".claude.json"
            settings_path = home_dir / ".claude" / "settings.json"
            plans.append((
                "claude",
                "1-tool MCP (memory_ask, 234 tok) + compaction-proof push hooks (automatic)" if hooks
                else "1-tool MCP (memory_ask, 234 tok); hooks skipped (--no-hooks)",
                [
                    (mcp_path, lambda text, p=mcp_path: _merge_json_mcp(text, server_cfg, p, force=force)),
                    *([(settings_path, lambda text, p=settings_path: _merge_json_hooks(text, push_hooks, p, force=force))]
                      if hooks else []),
                ],
                [],
                home_dir / ".claude" / ".coldmemory.lock",
            ))
        elif client == "claude-desktop":
            desktop_dir = _claude_desktop_dir(home_dir, env)
            mcp_path = desktop_dir / "claude_desktop_config.json"
            plans.append((
                "claude-desktop",
                "1-tool MCP (memory_ask, 234 tok) in Claude Desktop config (restart Claude Desktop to activate)",
                [(mcp_path, lambda text, p=mcp_path: _merge_json_mcp(text, server_cfg, p, force=force))],
                [],
                desktop_dir / ".coldmemory.lock",
            ))
        elif client == "cursor":
            cursor_dir = home_dir / ".cursor"
            mcp_path = cursor_dir / "mcp.json"
            cursor_hooks = cursor_dir / "hooks.json"
            if hooks:
                hook_cmd._check_no_symlink_target(cursor_hooks)
            plans.append((
                "cursor",
                "1-tool MCP (memory_ask, 234 tok) in Cursor global ~/.cursor/mcp.json"
                + (" + auto-recall beforeSubmitPrompt hook in ~/.cursor/hooks.json" if hooks else "; hooks skipped (--no-hooks)"),
                [
                    (mcp_path, lambda text, p=mcp_path: _merge_json_mcp(text, server_cfg, p, force=force)),
                    *([(cursor_hooks, lambda text, p=cursor_hooks: hook_cmd.merge_cursor_hooks(
                        text, cursor_command, p, force=force))] if hooks else []),
                ],
                [],
                cursor_dir / ".coldmemory.lock",
            ))
        elif client == "windsurf":
            windsurf_dir = _windsurf_dir(home_dir)
            mcp_path = windsurf_dir / "mcp_config.json"
            plans.append((
                "windsurf",
                "1-tool MCP (memory_ask, 234 tok) in Windsurf ~/.codeium/windsurf/mcp_config.json (refresh MCP in Cascade)",
                [(mcp_path, lambda text, p=mcp_path: _merge_json_mcp(text, server_cfg, p, force=force))],
                [],
                windsurf_dir / ".coldmemory.lock",
            ))
        elif client == "t3code":
            t3_dir = _t3code_userdata_dir(home_dir, env)
            settings_path = t3_dir / "settings.json"
            plans.append((
                "t3code",
                f"1-tool MCP (memory_ask, 196 compact o200k tok) in T3 Code {settings_path} (enable Settings -> Labs -> MCP gateway)",
                [(settings_path, lambda text, p=settings_path: _merge_json_mcp(text, server_cfg, p, force=force))],
                [],
                t3_dir / ".coldmemory.lock",
            ))
        elif client == "opencode":
            opencode_dir = _opencode_dir(home_dir, env)
            json_path = opencode_dir / "opencode.json"
            jsonc_path = opencode_dir / "opencode.jsonc"
            legacy_config = opencode_dir / "config.json"
            # If opencode.jsonc exists (OpenCode 1.x creates a schema-only opencode.jsonc by default),
            # target it directly so JSON-compatible files work cleanly while commented JSONC is refused safely.
            if jsonc_path.is_file() or jsonc_path.is_symlink():
                mcp_path = jsonc_path
                lower_siblings = (legacy_config, json_path)
            else:
                mcp_path = json_path
                lower_siblings = (legacy_config,)

            def _merge_opencode(text, p=mcp_path, jp=jsonc_path, sibs=lower_siblings):
                return _merge_opencode_json(
                    text, server_cfg, p, force=force, jsonc_path=jp, lower_siblings=sibs
                )

            _merge_opencode._always_recheck = True
            plans.append((
                "opencode",
                f"1-tool MCP (memory_ask, 234 tok) in OpenCode 1.x {mcp_path.name} (mcp.coldmemory)",
                [(mcp_path, _merge_opencode)],
                [],
                opencode_dir / ".coldmemory.lock",
            ))
        elif client == "codex":
            codex_dir = _codex_home(home_dir, env)
            toml_path = codex_dir / "config.toml"
            hooks_path = codex_dir / "hooks.json"
            plans.append((
                "codex",
                "1-tool MCP (memory_ask, 234 tok) + push hooks written (run /hooks in Codex to trust)" if hooks
                else "1-tool MCP (memory_ask, 234 tok); hooks skipped (--no-hooks)",
                [
                    (toml_path, lambda text, p=toml_path: _merge_codex_toml(text, server_cfg, p, force=force)),
                    *([(hooks_path, lambda text, p=hooks_path: _merge_json_hooks(text, push_hooks, p, force=force))]
                      if hooks else []),
                ],
                [
                    "In Codex, run /hooks once to review and trust the new or updated hooks before they activate.",
                ] if hooks else [],
                codex_dir / ".coldmemory.lock",
            ))
        elif client == "grok":
            grok_dir = _grok_home(home_dir, env)
            grok_toml = grok_dir / "config.toml"
            plans.append((
                "grok",
                "1-tool MCP (memory_ask, 234 tok); Grok loads its instructions natively (no hooks)",
                [(grok_toml, lambda text, p=grok_toml: _merge_codex_toml(text, server_cfg, p, force=force))],
                [
                    "Grok's session, prompt and compact hooks cannot inject model context, so no hooks are written; "
                    "the MCP initialize instructions ground every session.",
                ],
                grok_dir / ".coldmemory.lock",
            ))
        elif client == "openbot":
            form = hooks_snippet.snippet("openbot", store_path, package_root=package_root, python=python,
                                         scope="private", local_unsigned=True, tools=DEFAULT_TOOLS)
            openbot_notes = [
                "Manual step required - in OpenBot Desktop (Settings -> MCP servers -> Connect to a custom MCP), paste:",
                *[f"  {line}" for line in form.splitlines()],
            ]
            if "claude" in clients:
                openbot_notes.append(
                    f"OpenBot Claude agents automatically reuse push hooks from {home_dir / '.claude' / 'settings.json'}."
                )
            else:
                openbot_notes.append(
                    "Optional: also include --clients claude,openbot --apply if your OpenBot Claude agents use ~/.claude/settings.json push hooks."
                )
            plans.append((
                "openbot",
                "Desktop MCP form fields (memory_ask; manual paste in OpenBot UI)",
                [],
                openbot_notes,
                None,
            ))
        elif client == "hermes":
            hermes_dir = _hermes_home(home_dir, env)
            src_dir = _hermes_source_dir()
            dest_dir = hermes_dir / "plugins" / "coldmemory"
            hermes_ops = []
            if src_dir is not None:
                for name in HERMES_FILES:
                    src_text = (src_dir / name).read_text(encoding="utf-8")
                    dest_file = dest_dir / name
                    hermes_ops.append((dest_file, lambda current, desired=src_text: (desired, current != desired)))
            plans.append((
                "hermes",
                "Native Hermes MemoryProvider plugin (files copied; env + config.yaml manual step remaining)",
                hermes_ops,
                [
                    "Manual step remaining - set in your Hermes environment and config:",
                    f"  export COLDMEMORY_STORE={shlex.quote(str(store_path))}",
                    "  export COLDMEMORY_SCOPE=private",
                    "  export COLDMEMORY_LOCAL_UNSIGNED=1",
                    "  unset COLDMEMORY_TRUST_KEY  # clear any previous signed-store trust key",
                    f"  export PYTHONPATH={shlex.quote(str(package_root))}${{PYTHONPATH:+:$PYTHONPATH}}  # keep ahead of $HERMES_HOME/plugins (even when installed, never put $HERMES_HOME/plugins first on PYTHONPATH)",
                    f"  # in {hermes_dir / 'config.yaml'}:",
                    "  memory:",
                    "    provider: coldmemory",
                ],
                hermes_dir / ".coldmemory.lock" if hermes_ops else None,
            ))

    preflighted = []
    preview_reports = []
    for client, summary, ops, notes, lock_path in plans:
        if client == "hermes" and not ops:
            files = [{"path": _hermes_home(home_dir, env) / "plugins" / "coldmemory",
                      "status": "source plugin files not found", "backup": None}]
            preflighted.append((client, summary, [], notes, files, None))
            preview_reports.append({"client": client, "summary": summary, "files": files, "notes": notes})
        else:
            op_plans = []
            files = []
            file_texts = []
            for path, merge_fn in ops:
                item, cached, new_text = _preflight_file(path, merge_fn)
                files.append(item)
                file_texts.append((path, new_text))
                op_plans.append((path, merge_fn, cached))
            preflighted.append((client, summary, op_plans, notes, None, lock_path))
            preview_reports.append(_finalize_client_report(client, summary, files, notes, file_texts))
    return preflighted, preview_reports


def _rollback_client_write(path, status, backup, written_bytes, mode, prev_bytes):
    """Restore one file written during a failed paired client update if it still holds this run's exact bytes."""
    try:
        with _lock_existing_file(path) as locked_fd:
            if locked_fd is None:
                return False
            cur_sig, cur_bytes, _, _ = _file_snapshot(path, locked_fd=locked_fd)
            path_st = os.lstat(path)
            if not stat.S_ISREG(path_st.st_mode) or path_st.st_ino != cur_sig[0]:
                return False
            if cur_bytes != written_bytes:
                return False
            if status == "created":
                now_sig, now_bytes, _, _ = _file_snapshot(path)
                if now_sig != cur_sig or now_bytes != written_bytes:
                    return False
                path.unlink()
                return True
            tmp = path.with_name(f".{path.name}.coldmemory-rb-{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(prev_bytes)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(tmp, mode)
                now_sig, now_bytes, _, _ = _file_snapshot(path)
                if now_sig != cur_sig or now_bytes != written_bytes:
                    tmp.unlink(missing_ok=True)
                    return False
                os.replace(tmp, path)
            except Exception:
                tmp.unlink(missing_ok=True)
                raise
            if backup is not None:
                backup.unlink(missing_ok=True)
            return True
    except (OSError, ValueError):
        return False


def _apply_preflighted_clients(preflighted):
    """Apply a preflighted client plan, serializing paired config updates per client.

    Reuses cached merges when files are unchanged on disk. If a later file in a client's
    paired update fails, restores earlier files written for that client when they still hold
    this run's exact bytes, and reports any remaining modified files and their backup paths."""
    reports = []
    completed = []
    for client, summary, op_plans, notes, static_files, lock_path in preflighted:
        file_texts = []
        if static_files is not None:
            files = static_files
        else:
            files = []
            client_written = []
            rolled_back = []
            unrolled = []
            try:
                with _client_apply_lock(lock_path if op_plans else None):
                    try:
                        for path, merge_fn, cached in op_plans:
                            item = _apply_file_cas(path, merge_fn, preflight=cached)
                            rb = item.pop("_rollback", None)
                            text = item.pop("_text", "")
                            files.append(item)
                            file_texts.append((path, text))
                            if rb is not None:
                                client_written.append(rb)
                    except (OSError, ValueError):
                        for rb in reversed(client_written):
                            if _rollback_client_write(*rb):
                                rolled_back.append(rb[0])
                            else:
                                unrolled.append((rb[0], rb[1], rb[2]))
                        unrolled.reverse()
                        raise
            except (OSError, ValueError) as error:
                remaining = completed + unrolled
                notes_err = []
                if rolled_back:
                    notes_err.append("rolled back " + ", ".join(str(p) for p in rolled_back))
                if remaining:
                    detail = "; ".join(
                        f"{st} {p}" + (f" (backup: {bak})" if bak else "")
                        for p, st, bak in remaining
                    )
                    notes_err.append(f"earlier client files already modified: {detail}")
                if notes_err:
                    raise ValueError(f"{error} ({'; '.join(notes_err)})") from error
                raise
            for rb in client_written:
                completed.append((rb[0], rb[1], rb[2]))
        reports.append(_finalize_client_report(client, summary, files, notes, file_texts))
    return reports


def _format_source_args(sources):
    return " ".join(shlex.quote(f"{s.kind}:{s.root}") for s in sources)


def _fresh_note_path(folder):
    base = Path(folder)
    candidate = base / "first-note.md"
    if not os.path.lexists(candidate):
        return candidate
    for idx in range(2, 1000):
        numbered = base / f"first-note-{idx}.md"
        if not os.path.lexists(numbered):
            return numbered
    return base / f"first-note-{os.getpid()}.md"


def _format_retry_flags(args):
    parts = []
    if getattr(args, "sessions", False):
        parts.append("--sessions")
    if getattr(args, "sessions_out", None):
        parts += ["--sessions-out", shlex.quote(str(args.sessions_out))]
    if getattr(args, "notion", False):
        parts.append("--notion")
    if getattr(args, "notion_out", None):
        parts += ["--notion-out", shlex.quote(str(args.notion_out))]
    if getattr(args, "notion_token_env", None):
        parts += ["--notion-token-env", shlex.quote(str(args.notion_token_env))]
    for db_id in getattr(args, "notion_database_id", None) or []:
        parts += ["--notion-database-id", shlex.quote(str(db_id))]
    if args.store:
        parts += ["--store", shlex.quote(str(args.store))]
    if args.id:
        parts += ["--id", shlex.quote(str(args.id))]
    if args.clients and args.clients != "auto":
        parts += ["--clients", shlex.quote(str(args.clients))]
    if args.force:
        parts.append("--force")
    if args.dry_run:
        parts.append("--dry-run")
    elif args.apply:
        parts.append("--apply")
    if args.query:
        parts += ["--query", shlex.quote(str(args.query))]
    return (" " + " ".join(parts)) if parts else ""


def _cli_invocation(*, python=sys.executable, argv0=None, env=None, which=shutil.which):
    """Return a copy-pasteable ColdMemory CLI command matching the active entrypoint or interpreter."""
    prog = (sys.argv[0] if sys.argv else "") if argv0 is None else argv0
    if prog and Path(prog).name == "coldmemory":
        if os.sep in prog:
            return shlex.quote(prog)
        if which(prog, path=(env or os.environ).get("PATH", "")):
            return shlex.quote(prog)
    sibling = Path(python).with_name("coldmemory")
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return shlex.quote(str(sibling))
    return f"{shlex.quote(str(python))} -m coldmemory"


def _empty_vault_message(sources, skipped, args, *, cli="coldmemory"):
    folders = ", ".join(s.root for s in sources)
    target_file = _fresh_note_path(sources[0].root)
    lines = [
        f"ColdMemory found 0 readable notes in {folders}.",
        f"Indexed extensions: {', '.join(ingest.SUFFIXES)} (hidden files/folders and symlinks are skipped).",
    ]
    if skipped:
        reasons = ", ".join(f"{count} {reason}" for reason, count in sorted(skipped.items()))
        lines.append(f"Skipped files: {reasons}.")
    lines += [
        "",
        "Add a first note (without overwriting existing files) and re-run:",
        f"  (set -o noclobber; printf '# First Note\\n\\n## Decision\\n\\nUse UTC timestamps everywhere.\\n' > {shlex.quote(str(target_file))})",
    ]
    if sources[0].kind == "repo":
        lines.append(f"  git -C {shlex.quote(sources[0].root)} add {shlex.quote(target_file.name)}")
    lines.append(f"  {cli} init {_format_source_args(sources)}{_format_retry_flags(args)}")
    return "\n".join(lines)


def _empty_sessions_message(session_roots, args, *, cli="coldmemory"):
    checked = ", ".join(str(r) for r in session_roots)
    return "\n".join([
        f"ColdMemory found 0 readable Claude Code or Codex session transcripts in {checked}.",
        "Start a Claude Code or Codex session (or pass a Markdown folder to index instead), then re-run:",
        f"  {cli} init{_format_retry_flags(args)}",
    ])


def _empty_notion_message(notion_out, args, *, cli="coldmemory"):
    return "\n".join([
        f"ColdMemory found 0 shared Notion pages or databases to sync into {notion_out}.",
        "In Notion, open a page or database, click '...' -> Connections, share it with your integration, then re-run:",
        f"  {cli} init{_format_retry_flags(args)}",
    ])


def _obsidian_vaults(sources, forced):
    def marked(root):
        config = Path(root) / ".obsidian"
        return config.is_dir() and not config.is_symlink()
    return [src.root for src in sources if src.kind == "obsidian" and (forced or marked(src.root))]


def _build_live_cards(store_path, vaults):
    from . import cold_archive, event_log, live_cards, obsidian_vault
    folder = store_path / "_ledger" / "private"
    store = event_log.EventStore(store_path)
    try:
        notes = sum(obsidian_vault.scan_obsidian_vault(store, root)["files_scanned"] for root in vaults)
        views = live_cards.resolve_streams(store)
        archive = cold_archive.build_cold_archive(store, folder / "archive.sqlite", precomputed_views=views)
        views = live_cards.materialize_views(store, folder / "views", views=views)
    finally:
        store.close()
    return dict(vaults=len(vaults), notes=notes, hot_cards=len(views["streams"]),
                indexed_streams=archive["cards"], archived_streams=archive["archived_cards"])


def run(args, *, home=None, env=None, python=sys.executable, which=shutil.which, stdout=None, stderr=None,
        notion_client=None):
    started = time.perf_counter()
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    cli = _cli_invocation(python=python, env=env, which=which)
    store_path = (Path(args.store).expanduser().absolute()
                  if args.store else default_store(home=home_dir, env=env))
    use_sessions = bool(getattr(args, "sessions", False))
    sessions_out_arg = getattr(args, "sessions_out", None)
    use_notion = bool(getattr(args, "notion", False))
    notion_out_arg = getattr(args, "notion_out", None)
    notion_token_env = getattr(args, "notion_token_env", None)
    raw_notion_db_ids = getattr(args, "notion_database_id", None)
    notion_database_ids = list(raw_notion_db_ids or [])
    preset = getattr(args, "preset", None)
    if sessions_out_arg and not use_sessions:
        raise ValueError("--sessions-out requires --sessions")
    if (notion_out_arg or notion_token_env or raw_notion_db_ids is not None) and not use_notion:
        raise ValueError("--notion-out, --notion-token-env, and --notion-database-id require --notion")
    raw_vaults = list(getattr(args, "vault", None) or [])
    if not raw_vaults and not use_sessions and not use_notion:
        raise ValueError("pass at least one notes folder, or pass --sessions or --notion to index live sources")

    vault_sources = _resolve_sources(raw_vaults) if raw_vaults else []
    wiki_audits = []
    if preset == "llm-wiki":
        if not vault_sources:
            raise ValueError("--preset llm-wiki requires at least one vault folder containing raw/ and wiki/")
        for src in vault_sources:
            if not wiki_preset.is_llm_wiki_layout(src.root):
                raise ValueError(
                    f"{src.root} does not match --preset llm-wiki (expected raw/ and wiki/ subdirectories)"
                )
            wiki_audits.append(wiki_preset.audit_llm_wiki(src.root))
    else:
        for src in vault_sources:
            if wiki_preset.is_llm_wiki_layout(src.root):
                wiki_audits.append(wiki_preset.audit_llm_wiki(src.root))
    sessions_out = None
    session_roots = None
    sessions_label = "sessions"
    notion_out = None
    notion_label = "notion"
    used_labels = {s.label for s in vault_sources}
    check_sources = list(vault_sources)
    if use_sessions:
        sessions_out = (
            Path(sessions_out_arg).expanduser().absolute()
            if sessions_out_arg
            else default_sessions_out(home=home_dir, env=env)
        )
        session_roots = default_session_roots(home=home_dir, env=env)
        candidates = ("sessions", "coldmemory-sessions", *(f"coldmemory-sessions-{i}" for i in range(2, 1000)))
        sessions_label = next(name for name in candidates if name not in used_labels)
        used_labels.add(sessions_label)
        _check_sessions_out(store_path, sessions_out)
        check_sources.append(ingest.Source("obsidian", sessions_label, str(sessions_out)))
    parsed_notion_db_ids = None
    if use_notion:
        from . import notion_sync
        parsed_notion_db_ids = notion_sync._parse_database_ids(raw_notion_db_ids)
        notion_out = (
            Path(notion_out_arg).expanduser().absolute()
            if notion_out_arg
            else notion_sync.default_notion_out(home=home_dir, env=env)
        )
        candidates = ("notion", "coldmemory-notion", *(f"coldmemory-notion-{i}" for i in range(2, 1000)))
        notion_label = next(name for name in candidates if name not in used_labels)
        used_labels.add(notion_label)
        _check_notion_out(store_path, notion_out)
        check_sources.append(ingest.Source("notion", notion_label, str(notion_out)))
    _check_store_outside_sources(store_path, check_sources)

    if store_path.exists():
        try:
            spec._check_private(store_path, directory=True)
        except ValueError as error:
            raise ValueError(f"{store_path}: {error} (run: chmod 700 {shlex.quote(str(store_path))})") from error

    clients = resolve_clients(args.clients, home=home_dir, env=env, which=which)
    package_root = _package_root()

    # Single-pass preflight of client configs BEFORE refreshing notes or touching the store.
    preflighted_plan, preview_reports = _preflight_clients(
        clients, store_path, package_root, force=args.force, home=home_dir, env=env, python=python,
        hooks=not getattr(args, "no_hooks", False),
    )

    if use_notion and not vault_sources and not use_sessions:
        default_id = "notion"
    elif use_sessions and not vault_sources and not use_notion:
        default_id = "sessions"
    else:
        default_id = DEFAULT_ID

    obsidian_vaults = _obsidian_vaults(vault_sources, bool(getattr(args, "obsidian", False)))

    if args.dry_run:
        dry_sources = list(vault_sources)
        session_file_count = _count_session_files(session_roots) if use_sessions else 0
        notion_dry = None
        if use_sessions:
            dry_sources.append(ingest.Source("obsidian", sessions_label, str(sessions_out)))
        if use_notion:
            from . import notion_sync
            notion_dry = notion_sync.sync_notion(
                notion_out,
                token_env=notion_token_env,
                dry_run=True,
                database_ids=parsed_notion_db_ids,
                client=notion_client,
                env=env,
                home=home_dir,
            )
            dry_sources.append(ingest.Source("notion", notion_label, str(notion_out)))
        bundle_id, id_state, _ = _resolve_bundle_id(
            store_path, args.id, dry_sources, force=args.force, default_id=default_id
        )
        existing_dry_sources = [s for s in dry_sources if Path(s.root).is_dir()]
        note_count = 0
        if existing_dry_sources:
            corpus = ingest.Corpus(existing_dry_sources)
            corpus.cache = None  # Never write note cache files during --dry-run.
            corpus.refresh()
            note_count = len(corpus.notes)
            skipped = corpus.skipped
        else:
            skipped = {}
        notion_ready = (notion_dry["added"] + notion_dry["updated"] + notion_dry["unchanged"]) if notion_dry else 0
        if note_count == 0 and session_file_count == 0 and notion_ready == 0:
            if use_notion and not vault_sources and not use_sessions:
                print(_empty_notion_message(notion_out, args, cli=cli), file=err)
            elif use_sessions and not vault_sources:
                print(_empty_sessions_message(session_roots, args, cli=cli), file=err)
            else:
                print(_empty_vault_message(dry_sources, skipped, args, cli=cli), file=err)
            return 1
        elapsed = time.perf_counter() - started
        print(f"ColdMemory dry run ({elapsed:.2f}s) - no store or client files were written", file=out)
        print(f"  Store:   {store_path} (0700)", file=out)
        print(f"  Bundle:  {bundle_id} ({note_count} readable notes, {id_state})", file=out)
        if use_sessions:
            print(f"  Sessions: {session_file_count} transcript file(s) ready to ingest -> {sessions_out}", file=out)
        if notion_dry is not None:
            print(
                f"  Notion:  {notion_ready} page(s) ready to sync "
                f"({notion_dry['added']} to add, {notion_dry['updated']} to update, "
                f"{notion_dry['unchanged']} unchanged, {notion_dry['retired']} to remove) -> {notion_out}",
                file=out,
            )
        for src in dry_sources:
            print(f"  Source:  {src.kind}:{src.root}", file=out)
        if obsidian_vaults:
            print(f"  Obsidian: {len(obsidian_vaults)} vault(s) would get live cards and a cold archive", file=out)
        for wa in wiki_audits:
            for line in wiki_preset.format_wiki_audit_lines(wa):
                print(f"  {line}", file=out)
        _print_client_reports(preview_reports, apply_changes=False, dry_run=True, sources=vault_sources,
                              store_path=store_path, bundle_id=bundle_id, clients_arg=args.clients, force=args.force,
                              query=args.query, use_sessions=use_sessions, sessions_out_arg=sessions_out_arg,
                              use_notion=use_notion, notion_out_arg=notion_out_arg,
                              notion_token_env=notion_token_env, notion_database_ids=notion_database_ids,
                              cli=cli, out=out)
        return 0

    session_counts = None
    notion_counts = None
    sources = list(vault_sources)
    if use_sessions:
        session_counts = sessions_mod.ingest(roots=session_roots, out=sessions_out)
        sources.append(ingest.Source("obsidian", sessions_label, str(sessions_out.resolve())))
        _check_store_outside_sources(store_path, sources)
    if use_notion:
        from . import notion_sync
        notion_counts = notion_sync.sync_notion(
            notion_out,
            token_env=notion_token_env,
            dry_run=False,
            database_ids=parsed_notion_db_ids,
            client=notion_client,
            env=env,
            home=home_dir,
        )
        sources.append(ingest.Source("notion", notion_label, str(notion_out.resolve())))
        _check_store_outside_sources(store_path, sources)

    initial_corpus = None
    if not store_path.exists():
        initial_corpus = ingest.Corpus(sources)
        initial_corpus.refresh()
        if not initial_corpus.notes:
            if use_notion and not vault_sources and not use_sessions:
                print(_empty_notion_message(notion_out, args, cli=cli), file=err)
            elif use_sessions and not vault_sources:
                print(_empty_sessions_message(session_roots, args, cli=cli), file=err)
            else:
                print(_empty_vault_message(sources, initial_corpus.skipped, args, cli=cli), file=err)
            return 1

    _ensure_private_store(store_path)
    verified_result = {}

    def verify_before_activate(candidate, locked_corpus):
        q, ans, ok = _verify_candidate(candidate, locked_corpus, custom_query=args.query)
        if not ok:
            raise _SmokeVerificationError(q, candidate.id, candidate.revision)
        verified_result["query"] = q
        verified_result["answer"] = ans

    empty_skipped = None
    with _store_init_lock(store_path):
        bundle_id, id_state, existing_bundle = _resolve_bundle_id(
            store_path, args.id, sources, force=args.force, default_id=default_id
        )
        reused_revision = False
        bundle = None
        active_bundle = None
        home = spec._home(store_path, bundle_id, create=True)
        try:
            # Reuse the pre-store scan for a brand-new free bundle; otherwise do a single locked corpus walk.
            # Lock files (.init.lock and <bundle>/lock) are never unlinked so concurrent waiters always share the same inode.
            with spec._locked(home):
                if initial_corpus is not None and id_state == "free":
                    corpus = initial_corpus
                else:
                    corpus = ingest.Corpus(sources)
                    corpus.refresh()
                if not corpus.notes:
                    empty_skipped = dict(corpus.skipped)
                else:
                    if id_state in ("same", "overwrite") and existing_bundle is not None:
                        live = spec.load(store_path, bundle_id)
                        same_live = (
                            live.manifest.get("scope") == "private"
                            and live.manifest.get("version") == 1
                            and _source_signature(live.sources) == _source_signature(sources)
                        )
                        if same_live and _bundle_unchanged(store_path, live, corpus):
                            bundle = live
                            active_bundle = live
                            reused_revision = True
                            verify_before_activate(bundle, corpus)
                        elif live.trained and (same_live or args.force) and (
                                staged := _find_unchanged_revision(store_path, bundle_id, sources, corpus)) is not None:
                            bundle = staged
                            active_bundle = live
                            reused_revision = True
                            verify_before_activate(bundle, corpus)
                    if bundle is None:
                        bundle = spec._compile_bundle_locked(
                            store_path, bundle_id, sources, "private",
                            allow_overwrite=args.force, verify=verify_before_activate, corpus=corpus,
                        )
                        active_bundle = spec.load(store_path, bundle_id)
        except _SmokeVerificationError as failed:
            rev_dir = store_path / failed.bundle_id / failed.revision
            if rev_dir.exists():
                state = spec._pointer(store_path / failed.bundle_id)
                if state.get("active") == failed.revision:
                    disposition = f"Existing active revision {failed.revision[:12]} remains on disk"
                else:
                    disposition = f"Pre-existing staged revision {failed.revision[:12]} remains on disk"
            else:
                disposition = f"New unactivated candidate revision {failed.revision[:12]} was discarded before activation"
            print(
                f"coldmemory init: live verification failed - query {failed.query!r} returned no verified file:line quote "
                f"from bundle '{failed.bundle_id}'. {disposition} and client configs were not modified.",
                file=err,
            )
            return 1
        except verifier.Changing:
            print(
                f"coldmemory init: notes in bundle '{bundle_id}' kept changing during live verification; "
                "no candidate was activated and client configs were not modified. Wait for edits to settle and retry.",
                file=err,
            )
            return 1
    if empty_skipped is not None:
        if use_notion and not vault_sources and not use_sessions:
            print(_empty_notion_message(notion_out, args, cli=cli), file=err)
        elif use_sessions and not vault_sources:
            print(_empty_sessions_message(session_roots, args, cli=cli), file=err)
        else:
            print(_empty_vault_message(sources, empty_skipped, args, cli=cli), file=err)
        return 1

    query, answer = verified_result["query"], verified_result["answer"]
    staged_only = active_bundle.revision != bundle.revision
    live = None
    if obsidian_vaults and staged_only:
        live = dict(error="bundle staged, not active")
    elif obsidian_vaults:
        try:
            live = _build_live_cards(store_path, obsidian_vaults)
        except (OSError, ValueError, sqlite3.Error) as error:
            live = dict(error=str(error))
    apply_deferred = bool(args.apply and staged_only)
    reports = _apply_preflighted_clients(preflighted_plan) if (args.apply and not apply_deferred) else preview_reports
    elapsed = time.perf_counter() - started

    counts = active_bundle.manifest["counts"]
    if staged_only:
        reason = "live trained revision unchanged" if active_bundle.trained else "active revision changed concurrently"
        print(f"ColdMemory staged revision compiled in {elapsed:.2f}s ({reason})", file=out)
    else:
        print(f"ColdMemory ready in {elapsed:.2f}s", file=out)
    print(f"  Store:   {store_path} (0700)", file=out)
    if session_counts is not None:
        print(
            f"  Sessions: {session_counts['files']} transcript files scanned "
            f"({session_counts['changed']} updated, {session_counts['messages']} new messages)",
            file=out,
        )
    if notion_counts is not None:
        print(
            f"  Notion:  {notion_counts['added']} added, {notion_counts['updated']} updated, "
            f"{notion_counts['unchanged']} unchanged, {notion_counts['retired']} removed -> {notion_counts['out']}",
            file=out,
        )
    if staged_only:
        label = "active trained rev kept" if active_bundle.trained else "active rev differs"
        note_tag = (
            f" ({label}; revision {bundle.revision[:12]} staged - "
            f"run '{cli} activate --store {shlex.quote(str(store_path))} --id {bundle_id} "
            f"--revision {bundle.revision}' to switch)"
        )
    elif reused_revision:
        note_tag = " (reused unchanged revision)"
    elif id_state == "same":
        note_tag = " (recompiled existing bundle)"
    elif id_state == "suffixed":
        note_tag = f" (auto-picked to avoid colliding with '{default_id}')"
    else:
        note_tag = ""
    print(f"  Bundle:  {bundle_id} ({counts['notes']} notes, active rev {active_bundle.revision[:12]}){note_tag}",
          file=out)
    if live and "error" in live:
        print(f"  Obsidian: live cards skipped ({live['error']})", file=out)
    elif live:
        print(f"  Obsidian: {live['notes']} notes from {live['vaults']} vault(s) -> {live['hot_cards']} live cards, "
              f"{live['indexed_streams']} streams indexed, {live['archived_streams']} archived for wake-on-demand",
              file=out)
    for wa in wiki_audits:
        for line in wiki_preset.format_wiki_audit_lines(wa):
            print(f"  {line}", file=out)
    print(file=out)
    if staged_only:
        print(f"Staged check (verified archive quote from staged rev {bundle.revision[:12]} for {query!r}; not yet active):",
              file=out)
    else:
        print(f"Live check (verified archive quote for {query!r}):", file=out)
    for line in answer:
        print(f"  {line}", file=out)
    _print_client_reports(reports, apply_changes=(args.apply and not apply_deferred), dry_run=False,
                          sources=vault_sources, store_path=store_path, bundle_id=bundle_id,
                          clients_arg=args.clients, force=args.force, query=args.query,
                          deferred_revision=(bundle.revision if apply_deferred else None),
                          use_sessions=use_sessions, sessions_out_arg=sessions_out_arg,
                          use_notion=use_notion, notion_out_arg=notion_out_arg,
                          notion_token_env=notion_token_env, notion_database_ids=notion_database_ids,
                          cli=cli, out=out)
    return 0


def _print_client_reports(reports, *, apply_changes, dry_run, sources, store_path, bundle_id, clients_arg,
                          force=False, query=None, deferred_revision=None, use_sessions=False,
                          sessions_out_arg=None, use_notion=False, notion_out_arg=None,
                          notion_token_env=None, notion_database_ids=None, cli="coldmemory", out=None):
    src_parts = []
    if sources:
        src_parts.append(_format_source_args(sources))
    if use_sessions:
        src_parts.append("--sessions")
        if sessions_out_arg:
            src_parts.append(f"--sessions-out {shlex.quote(str(sessions_out_arg))}")
    if use_notion:
        src_parts.append("--notion")
        if notion_out_arg:
            src_parts.append(f"--notion-out {shlex.quote(str(notion_out_arg))}")
        if notion_token_env:
            src_parts.append(f"--notion-token-env {shlex.quote(str(notion_token_env))}")
        for db_id in notion_database_ids or []:
            src_parts.append(f"--notion-database-id {shlex.quote(str(db_id))}")
    src_args = " ".join(src_parts)
    clients_flag = f" --clients {shlex.quote(clients_arg)}" if clients_arg and clients_arg != "auto" else ""
    force_flag = " --force" if force else ""
    query_flag = f" --query {shlex.quote(query)}" if query else ""
    print(file=out)
    if not reports:
        if clients_arg and clients_arg.strip().lower() == "none":
            print("Clients: skipped (--clients none).", file=out)
            return
        print("Clients: none detected automatically.", file=out)
        hint_clients = clients_flag or " --clients claude,codex"
        print(f"  Wire later: {cli} init {src_args} "
              f"--store {shlex.quote(str(store_path))} --id {bundle_id}{hint_clients}{force_flag}{query_flag} --apply", file=out)
        return
    if deferred_revision:
        heading = "Clients deferred (staged revision not yet active - no client config edited):"
    else:
        heading = "Clients:" if apply_changes else "Clients detected (preview - no client config edited):"
    print(heading, file=out)
    any_pending = False
    for report in reports:
        print(f"  [{report['client']}] {report['summary']}", file=out)
        for item in report["files"]:
            bak = f" (backup: {item['backup']})" if item["backup"] else ""
            print(f"    {item['status']}: {item['path']}{bak}", file=out)
            if item["status"].startswith("would "):
                any_pending = True
        for note in report["notes"]:
            print(f"    {note}", file=out)
    if deferred_revision:
        print(file=out)
        print("Next: activate the staged revision first, then apply client configs:", file=out)
        print(f"  {cli} activate --store {shlex.quote(str(store_path))} --id {bundle_id} "
              f"--revision {deferred_revision}", file=out)
        print(f"  {cli} init {src_args} --store {shlex.quote(str(store_path))} --id {bundle_id}"
              f"{clients_flag}{force_flag}{query_flag} --apply", file=out)
    elif not apply_changes and (any_pending or dry_run):
        print(file=out)
        print("Next: run with --apply to write supported client configs safely (backups created first):", file=out)
        print(f"  {cli} init {src_args} --store {shlex.quote(str(store_path))} --id {bundle_id}"
              f"{clients_flag}{force_flag}{query_flag} --apply",
              file=out)


def register(commands):
    sub = commands.add_parser(
        "init",
        help="compile a local private store, verify one live quote, and preview or wire detected clients",
    )
    sub.set_defaults(run=run)
    sub.add_argument("vault", nargs="*", help="notes folder(s), or kind:/path (obsidian:/..., notion:/..., repo:/...)")
    sub.add_argument("--sessions", action="store_true",
                     help="ingest local Claude Code (~/.claude/projects) and Codex (~/.codex/sessions) transcripts")
    sub.add_argument("--sessions-out",
                     help="folder for redacted session Markdown (default: $XDG_DATA_HOME/coldmemory-sessions; requires --sessions)")
    sub.add_argument("--notion", action="store_true",
                     help="sync shared Notion pages and databases into a local mirror folder and index them")
    sub.add_argument("--notion-out",
                     help="folder for synced Notion Markdown (default: $XDG_DATA_HOME/coldmemory-notion; requires --notion)")
    sub.add_argument("--notion-token-env",
                     help="environment variable holding your Notion integration token (requires --notion)")
    sub.add_argument("--notion-database-id", action="append",
                     help="sync only specific Notion database ID(s) (repeatable; requires --notion)")
    sub.add_argument("--preset", choices=("llm-wiki",),
                     help="vault layout preset (llm-wiki: validates raw/ + wiki/ + CLAUDE.md and flags stale wiki pages)")
    sub.add_argument("--obsidian", action="store_true",
                     help="build live cards and a cold archive from the vault(s); automatic when a folder has .obsidian/")
    sub.add_argument("--store", help="store folder (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    sub.add_argument("--id", help=f"bundle ID (default: {DEFAULT_ID}, auto-suffixed on collision)")
    sub.add_argument("--force", action="store_true",
                     help="overwrite an existing --id for different sources/signing mode; with --apply, also replace signed, remote, or customized ColdMemory entries in selected clients")
    sub.add_argument("--clients", default="auto",
                     help="auto (default), none, or comma-separated: claude,claude-desktop,cursor,windsurf,opencode,t3code,codex,openbot,hermes,grok")
    mode = sub.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true",
                      help="write detected client configs with timestamped backups (close running clients first)")
    mode.add_argument("--dry-run", action="store_true", help="preview store and client actions without writing files")
    sub.add_argument("--query", help="custom smoke-test query for the live memory_ask verification")
    sub.add_argument("--no-hooks", action="store_true",
                     help="wire only the MCP server: no auto-recall hooks for Claude Code, Codex or Cursor")
    return sub
