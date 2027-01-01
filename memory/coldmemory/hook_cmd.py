"""Zero-forget auto-recall hook for Claude Code, Codex, Cursor, OpenCode, and T3 Code.

Reads a hook event JSON on stdin (UserPromptSubmit, SessionStart, PostCompact, PreCompact; Antigravity's
SessionStart and PreInvocation with --format antigravity) or a direct --prompt query, skips trivial replies in milliseconds with zero tokens, and injects verified live
file:line pointers with a default budget of 150 tokens plus standing rules so an agent cannot forget to check
ColdMemory after compaction. Cursor's beforeSubmitPrompt event counts as UserPromptSubmit. Non-empty output
ends with a one-line meter that fits inside the same cap (--no-meter drops it).
"""

import json
import os
import re
import signal
import sys
import time

from .active_store import default_store, resolve
from .limits import HOOK_SECONDS, NOTICE, UNSAVED, WATCHER_SECONDS, noted

DEFAULT_MAX_TOKENS = 150
DEFAULT_DEADLINE = HOOK_SECONDS
TAP_SECONDS = HOOK_SECONDS / 2
COLD_HOOK_DEADLINE_MS = HOOK_SECONDS * 900
# Seconds fast_hook already used before it called main; they count toward the same deadline.
spent_before = 0.0
HOOK_CLIENTS = ("claude-code", "codex", "cursor", "opencode", "t3code", "all")
FORMATS = ("json", "text", "cursor", "antigravity", "claude", "codex")
_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
CLEAN_SLATE_PREFIX = re.compile(r"^\s*(?:/clean-slate\b|clean slate:|brainstorm mode:)", re.I)
_VALID_EVENTS = ("UserPromptSubmit", "SessionStart", "PostCompact", "PreCompact")
CURSOR_EVENT = "beforeSubmitPrompt"
METER = "[ColdMemory: {tokens} tok | {quotes} quote(s) | {decisions} decision(s)]"
_QUOTE_LINE = re.compile(r'^- \S.*?:\d+(?:-\d+)?: "', re.M)
_DECISION_LINE = re.compile(r"^- (?:NEW: |CHANGED: )?[a-z0-9][a-z0-9-]* \(\d{4}-\d\d-\d\d, ", re.M)


def _claude_settings_path(home=None, env=None):
    from pathlib import Path

    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    configured = env.get("CLAUDE_CONFIG_DIR", "").strip()
    base = Path(configured).expanduser() if configured else home_dir / ".claude"
    return base / "settings.json"


def _codex_hooks_path(home=None, env=None):
    from pathlib import Path

    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    configured = env.get("CODEX_HOME", "").strip()
    base = Path(configured).expanduser() if configured else home_dir / ".codex"
    return base / "hooks.json"


def _cursor_hooks_path(home=None):
    from pathlib import Path

    return (Path.home() if home is None else Path(home)) / ".cursor" / "hooks.json"


def _store_args(store, *, scope="private", trust_key=None, local_unsigned=False, max_tokens=DEFAULT_MAX_TOKENS):
    from pathlib import Path
    from .hooks_snippet import _store_args as snippet_store_args

    if scope == "public":
        raise ValueError("hook scope cannot be 'public'; use 'private' or a non-public scope")
    if not (40 <= int(max_tokens) <= 1000):
        raise ValueError("--max-tokens must be between 40 and 1000")
    if local_unsigned is None and scope == "private" and not trust_key:
        args = ["--store", str(Path(store).expanduser().absolute()), "--scope", scope]
    else:
        args = snippet_store_args(store, scope, trust_key, bool(local_unsigned))
    if max_tokens != DEFAULT_MAX_TOKENS:
        args = [*args, "--max-tokens", str(int(max_tokens))]
    return args


def hook_command(store, *, scope="private", trust_key=None, local_unsigned=False,
                 max_tokens=DEFAULT_MAX_TOKENS, package_root=None, python=sys.executable):
    """Build the standalone command string for ColdMemory's zero-forget auto-recall hook."""
    import shlex
    from pathlib import Path

    root = package_root or Path(__file__).resolve().parent.parent
    args = _store_args(store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned, max_tokens=max_tokens)
    fast = Path(root) / 'coldmemory/fast_hook.py'
    if fast.is_file():
        return shlex.join([python, '-I', '-S', str(fast), *args])
    return shlex.join(["env", f"PYTHONPATH={root}", python, "-m", "coldmemory", "hook", *args])


def hook_config(store, *, scope="private", trust_key=None, local_unsigned=False,
                max_tokens=DEFAULT_MAX_TOKENS, pre_compact=False, package_root=None, python=sys.executable):
    """Build the Claude Code / Codex hooks dict (SessionStart, PostCompact, UserPromptSubmit, optional PreCompact)."""
    command = hook_command(
        store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
        max_tokens=max_tokens, package_root=package_root, python=python,
    )
    entry = {"hooks": [{"type": "command", "command": command, "timeout": 5}]}
    hooks = {
        "SessionStart": [{"matcher": "startup|resume|clear|compact", **entry}],
        "PostCompact": [entry],
        "UserPromptSubmit": [entry],
    }
    if pre_compact:
        hooks["PreCompact"] = [entry]
    return {"hooks": hooks}


def cursor_config(store, *, scope="private", trust_key=None, local_unsigned=False,
                  max_tokens=DEFAULT_MAX_TOKENS, package_root=None, python=sys.executable):
    """Build Cursor's user hooks.json content: one beforeSubmitPrompt hook that answers in Cursor's format."""
    command = hook_command(
        store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
        max_tokens=max_tokens, package_root=package_root, python=python,
    )
    return {"version": 1, "hooks": {CURSOR_EVENT: [{"command": f"{command} --format cursor"}]}}


def render_snippet(client, store, *, scope="private", trust_key=None, local_unsigned=False,
                   max_tokens=DEFAULT_MAX_TOKENS, pre_compact=False, package_root=None, python=sys.executable):
    """Render ready-to-use auto-recall hook configuration for a target client."""
    import shlex
    from pathlib import Path

    cfg = hook_config(
        store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
        max_tokens=max_tokens, pre_compact=pre_compact, package_root=package_root, python=python,
    )
    if client in ("claude-code", "codex"):
        return json.dumps(cfg, indent=2)
    if client == "cursor":
        return json.dumps(cursor_config(
            store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
            max_tokens=max_tokens, package_root=package_root, python=python,
        ), indent=2)
    if client == "opencode":
        root = str(package_root or Path(__file__).resolve().parent.parent)
        fast = Path(root) / 'coldmemory/fast_hook.py'
        launcher = ["-I", "-S", str(fast)] if fast.is_file() else ["-m", "coldmemory", "hook"]
        launcher_args = ', '.join(json.dumps(arg) for arg in launcher)
        cmd = hook_command(
            store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
            max_tokens=max_tokens, package_root=package_root, python=python,
        )
        return (
            "// OpenCode plugin: save as .opencode/plugins/coldmemory-auto-recall.ts\n"
            "// Runs deterministic ColdMemory auto-recall (150 tokens plus standing rules) before each user turn.\n"
            'import { execFileSync } from "node:child_process";\n\n'
            "export const ColdMemoryAutoRecall = async () => ({\n"
            '  "experimental.chat.messages.transform": async (_input: unknown, output: { messages: Array<{ info: { role: string }; parts: Array<{ type: string; text?: string }> }> }) => {\n'
            '    const last = [...output.messages].reverse().find((m) => m.info.role === "user");\n'
            '    const prompt = last?.parts.filter((p) => p.type === "text").map((p) => p.text ?? "").join("\\n").trim();\n'
            "    if (!prompt) return;\n"
            "    try {\n"
            f"      const recall = execFileSync({json.dumps(python)}, [\n"
            f"        {launcher_args}, \"--format\", \"text\", \"--prompt\", prompt,\n"
            + "".join(f"        {json.dumps(tok)},\n" for tok in _store_args(
                store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned, max_tokens=max_tokens
            ))
            + f"      ], {{ encoding: \"utf8\", timeout: 5000, env: {{ ...process.env, PYTHONPATH: {json.dumps(root)} }} }}).trim();\n"
            '      if (recall && last) last.parts.unshift({ type: "text", text: recall });\n'
            "    } catch {}\n"
            "  },\n"
            "});\n"
            f"// Equivalent shell command: {cmd} --format text --prompt \"<user prompt>\"\n"
        )
    if client == "t3code":
        install_argv = [
            "coldmemory", "hook", "--install", "--client", "all",
            *_store_args(store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned, max_tokens=max_tokens),
        ]
        if pre_compact:
            install_argv.append("--pre-compact")
        return (
            "# T3 Code auto-recall:\n"
            "# Install into Claude Code and Codex native hook configs so Claude Code and Codex threads\n"
            "# launched from T3 Code receive zero-forget auto-recall:\n"
            f"#   {shlex.join(install_argv)}\n\n"
            + json.dumps(cfg, indent=2)
        )
    if client == "all":
        parts = [
            f"# Claude Code (~/.claude/settings.json)\n{json.dumps(cfg, indent=2)}",
            f"# Codex (~/.codex/hooks.json)\n{json.dumps(cfg, indent=2)}",
            "# Cursor (~/.cursor/hooks.json)\n" + render_snippet(
                "cursor", store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
                max_tokens=max_tokens, package_root=package_root, python=python,
            ),
            render_snippet(
                "opencode", store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
                max_tokens=max_tokens, pre_compact=pre_compact, package_root=package_root, python=python,
            ),
        ]
        return "\n\n".join(parts)
    raise ValueError(f"unknown client: {client!r}")


def _check_no_symlink_target(path):
    """Refuse symlinked config files or symlinked ancestor directories."""
    from pathlib import Path

    path = Path(path).expanduser().absolute()
    if path.is_symlink():
        raise ValueError(f"refusing symlinked hook config file: {path}")
    darwin_sys = {"/var", "/tmp"} if sys.platform == "darwin" else set()
    cur = path.parent
    while True:
        if str(cur) not in darwin_sys and cur.is_symlink():
            raise ValueError(f"refusing symlinked config directory: {cur}")
        if cur == cur.parent:
            break
        cur = cur.parent


def _parse_json_object(raw, path):
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError as err:
        raise ValueError(f"{path}: invalid JSON ({err})") from err
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a top-level JSON object")
    return data


def _merge_hooks_file(path, new_hooks, *, force=False):
    from . import init_cmd

    _check_no_symlink_target(path)
    expected_cmds = {
        item["command"]
        for entries in new_hooks.values()
        for entry in entries
        for item in entry.get("hooks", ())
        if isinstance(item, dict) and isinstance(item.get("command"), str)
    }
    expected_matchers = {
        "SessionStart": "startup|resume|clear|compact",
        "PostCompact": None,
        "UserPromptSubmit": None,
        "PreCompact": None,
    }

    def merge_fn(existing_text):
        data = _parse_json_object(existing_text, path)
        hooks = data.get("hooks")
        if hooks is None:
            hooks = {}
        elif not isinstance(hooks, dict):
            raise ValueError(f"{path}: 'hooks' must be a JSON object")
        else:
            hooks = dict(hooks)
        for event, entries in new_hooks.items():
            existing = hooks.get(event, [])
            if not isinstance(existing, list):
                raise ValueError(f"{path}: hooks.{event} must be a JSON array")
            kept = []
            for entry in existing:
                rem, _ = init_cmd._strip_coldmemory_hooks(
                    entry, force=force, path=path,
                    expected_commands=expected_cmds,
                    expected_matcher=expected_matchers.get(event),
                )
                if rem is not None:
                    kept.append(rem)
            kept.extend(entries)
            hooks[event] = kept
        data["hooks"] = hooks
        rendered = json.dumps(data, indent=2) + "\n"
        return rendered, rendered != existing_text

    init_cmd._apply_file_cas(path, merge_fn)
    return path


def _hook_tokens_are_signed(tokens):
    """True when a `coldmemory hook` command explicitly requests signed/non-private mode."""
    from . import init_cmd

    if not init_cmd._command_is_signed(tokens):
        return False
    scope = "private"
    i = 0
    while i < len(tokens):
        tok = str(tokens[i])
        flag, eq, val = tok.partition("=")
        if flag.startswith("--"):
            if len(flag) >= 4 and ("--trust-key".startswith(flag) or "--require-signed".startswith(flag)
                                   or "--signed".startswith(flag)):
                return True
            if len(flag) >= 4 and "--scope".startswith(flag):
                scope = val if eq else (str(tokens[i + 1]) if i + 1 < len(tokens) else "")
                if not eq:
                    i += 1
        i += 1
    return scope != "private"


def _strip_only_hook_cmd(entry, *, force=False, path=None, expected_matcher=None):
    """Strip only standalone `coldmemory hook` / `coldmemory.hook_cmd` items; keep `coldmemory.push` and `brief` intact."""
    from . import init_cmd

    if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
        return entry, False
    kept = []
    removed = False
    for item in entry["hooks"]:
        cmd = item.get("command") if isinstance(item, dict) else None
        kind, tokens = init_cmd._parse_standalone_hook(cmd)
        parsed = init_cmd._split_coldmemory_hook_tokens(tokens) if tokens else None
        if parsed is not None and parsed[0] == "hook":
            if kind == "redirected":
                raise ValueError(
                    f"{path}: existing ColdMemory hook uses shell redirection and cannot be removed automatically; "
                    "remove it manually"
                )
            if not force and _hook_tokens_are_signed(tokens):
                raise ValueError(
                    f"{path}: existing ColdMemory hook uses a signed/custom scope; pass --force to remove it"
                )
            if not force and (init_cmd._hook_is_customized(entry, item, expected_matcher=expected_matcher)
                              or init_cmd._hook_args_are_customized(tokens)):
                raise ValueError(
                    f"{path}: existing ColdMemory hook has custom settings or arguments; "
                    "remove it manually or pass --force to remove it"
                )
            removed = True
        else:
            kept.append(item)
    if not removed:
        return entry, False
    if not kept:
        return None, True
    return {**entry, "hooks": kept}, True


def _remove_hooks_file(path, *, force=False):
    from . import init_cmd

    if not path.exists() and not path.is_symlink():
        return False
    _check_no_symlink_target(path)
    expected_matchers = {
        "SessionStart": "startup|resume|clear|compact",
        "PostCompact": None,
        "UserPromptSubmit": None,
        "PreCompact": None,
    }

    def merge_fn(existing_text):
        data = _parse_json_object(existing_text, path)
        hooks = data.get("hooks")
        if not isinstance(hooks, dict):
            return existing_text, False
        changed = False
        new_hooks = dict(hooks)
        for event in _VALID_EVENTS:
            entries = new_hooks.get(event)
            if not isinstance(entries, list):
                continue
            kept = []
            for entry in entries:
                rem, removed = _strip_only_hook_cmd(
                    entry, force=force, path=path,
                    expected_matcher=expected_matchers.get(event),
                )
                if removed:
                    changed = True
                if rem is not None:
                    kept.append(rem)
            if kept:
                new_hooks[event] = kept
            else:
                new_hooks.pop(event, None)
        if not changed:
            return existing_text, False
        if new_hooks:
            data["hooks"] = new_hooks
        else:
            data.pop("hooks", None)
        return json.dumps(data, indent=2) + "\n", True

    result = init_cmd._apply_file_cas(path, merge_fn)
    return result["status"] != "unchanged"


def _cursor_entries(data, path):
    hooks = data.get("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{path}: 'hooks' must be a JSON object")
    entries = hooks.get(CURSOR_EVENT, [])
    if not isinstance(entries, list):
        raise ValueError(f"{path}: hooks.{CURSOR_EVENT} must be a JSON array")
    return dict(hooks), entries


def _without_coldmemory_cursor_hooks(entries, *, force, path):
    """Cursor entries are flat {"command": ...} items; each one gets the Claude/Codex safety checks."""
    kept, removed = [], False
    for entry in entries:
        rest, had = _strip_only_hook_cmd({"hooks": [entry]}, force=force, path=path)
        removed = removed or had
        if rest is not None:
            kept.append(entry)
    return kept, removed


def merge_cursor_hooks(existing_text, command, path, *, force=False):
    """Cursor hooks.json text with exactly one ColdMemory beforeSubmitPrompt hook; returns (text, changed)."""
    _check_no_symlink_target(path)
    data = _parse_json_object(existing_text, path)
    hooks, entries = _cursor_entries(data, path)
    kept, _ = _without_coldmemory_cursor_hooks(entries, force=force, path=path)
    hooks[CURSOR_EVENT] = [*kept, {"command": command}]
    data = {"version": data.get("version", 1), **data, "hooks": hooks}
    rendered = json.dumps(data, indent=2) + "\n"
    return rendered, rendered != existing_text


def _merge_cursor_file(path, command, *, force=False):
    from . import init_cmd

    _check_no_symlink_target(path)
    init_cmd._apply_file_cas(path, lambda text: merge_cursor_hooks(text, command, path, force=force))
    return path


def _remove_cursor_file(path, *, force=False):
    from . import init_cmd

    if not path.exists() and not path.is_symlink():
        return False
    _check_no_symlink_target(path)

    def merge_fn(existing_text):
        data = _parse_json_object(existing_text, path)
        hooks, entries = _cursor_entries(data, path)
        kept, removed = _without_coldmemory_cursor_hooks(entries, force=force, path=path)
        if not removed:
            return existing_text, False
        if kept:
            hooks[CURSOR_EVENT] = kept
        else:
            hooks.pop(CURSOR_EVENT, None)
        data["hooks"] = hooks
        return json.dumps(data, indent=2) + "\n", True

    return init_cmd._apply_file_cas(path, merge_fn)["status"] != "unchanged"


def _target_paths(client, *, home=None, env=None):
    from pathlib import Path

    home_dir = Path.home() if home is None else Path(home)
    if client == "claude-code":
        return [("claude-code", _claude_settings_path(home_dir, env))]
    if client == "codex":
        return [("codex", _codex_hooks_path(home_dir, env))]
    if client == "cursor":
        return [("cursor", _cursor_hooks_path(home_dir))]
    if client in ("all", "t3code"):
        return [
            ("claude-code", _claude_settings_path(home_dir, env)),
            ("codex", _codex_hooks_path(home_dir, env)),
            *([("cursor", _cursor_hooks_path(home_dir))] if client == "all" else []),
        ]
    raise ValueError(f"--install/--uninstall supports claude-code, codex, cursor, t3code, or all (got {client!r}); "
                     "use --print for opencode")


def install_hooks(client, store, *, scope="private", trust_key=None, local_unsigned=False,
                  max_tokens=DEFAULT_MAX_TOKENS, pre_compact=False, force=False,
                  home=None, env=None, package_root=None, python=sys.executable):
    """Safely merge ColdMemory auto-recall hooks into Claude Code, Codex and/or Cursor config files."""
    from pathlib import Path

    home_dir = Path.home() if home is None else Path(home)
    options = dict(scope=scope, trust_key=trust_key, local_unsigned=local_unsigned, max_tokens=max_tokens,
                   package_root=package_root, python=python)
    cfg = hook_config(store, pre_compact=pre_compact, **options)["hooks"]
    updated = []
    for name, path in _target_paths(client, home=home_dir, env=env):
        if name == "cursor":
            _merge_cursor_file(path, cursor_config(store, **options)["hooks"][CURSOR_EVENT][0]["command"], force=force)
        else:
            _merge_hooks_file(path, cfg, force=force)
        updated.append((name, path))
    return updated


def uninstall_hooks(client, *, force=False, home=None, env=None):
    """Remove only standalone ColdMemory hooks from Claude Code, Codex and/or Cursor config files."""
    from pathlib import Path

    home_dir = Path.home() if home is None else Path(home)
    removed = []
    for name, path in _target_paths(client, home=home_dir, env=env):
        remove = _remove_cursor_file if name == "cursor" else _remove_hooks_file
        if remove(path, force=force):
            removed.append((name, path))
    return removed


def _scope_allowed(scope, trust_keys, local_unsigned):
    if scope == "public" or not _SCOPE_RE.fullmatch(scope):
        return False
    if local_unsigned:
        return scope == "private" and not trust_keys
    if not trust_keys:
        return False
    allowed = os.environ.get("COLD_ALLOWED_SCOPES", "public").split(",")
    return scope in allowed


def _run_stateless_prompt(store, scope, trust_keys, local_unsigned, prompt, *,
                          max_tokens=DEFAULT_MAX_TOKENS, skip_trivial=True, packet_tokens=None, receipt=True):
    from functools import partial
    from . import ledger, push

    folder = ledger.book(store, scope)
    archive = partial(push.open_archive, store, scope, trust_keys, local_unsigned)
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}
    delta = "" if skip_trivial and push.is_trivial_prompt(prompt) else push.turn(
        folder, state, ledger.owner_words(prompt), archive,
        capture=False, budget=max_tokens, skip_trivial=skip_trivial, owner=False,
    )
    head = push.owner_layers(folder, state, None)[0] if folder.exists() else ""
    return push.packet(head, delta, packet_tokens, receipt) if head else delta


def _cold_hook_deadline_ms():
    raw = os.environ.get("COLDMEMORY_COLD_HOOK_DEADLINE_MS", "")
    try:
        value = float(raw)
    except ValueError:
        return COLD_HOOK_DEADLINE_MS
    return value if 1.0 <= value <= COLD_HOOK_DEADLINE_MS else COLD_HOOK_DEADLINE_MS


def _time_left_ms(limit=None):
    """limit (the router's own by default), or 90% of what is left on the hook's timer when that is less."""
    limit = _cold_hook_deadline_ms() if limit is None else limit
    return min(limit, signal.getitimer(signal.ITIMER_REAL)[0] * 900) if hasattr(signal, "getitimer") else limit


def _with_deadline(deadline, fn):
    from . import push

    has_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    prev_handler = None
    if has_alarm:
        prev_handler = signal.signal(signal.SIGALRM, push._late)
        signal.setitimer(signal.ITIMER_REAL, deadline)
    try:
        return fn()
    finally:
        if has_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prev_handler)


def _tap_shoulder(archive, prompt, context, seconds=TAP_SECONDS, folder=None):
    """The tap_shoulder whisper. Once `seconds` runs out, only the earlier owner turns; once the hook's own deadline
    runs out, ''."""
    from . import push, tap_shoulder

    def find():
        return tap_shoulder.whisper(tap_shoulder.engines(archive()), prompt, context, folder)
    if not (hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")):
        return find()
    left = signal.getitimer(signal.ITIMER_REAL)[0]
    if left and left <= seconds:
        try:
            return find()
        except push.Late:
            return ""
    started = time.monotonic()
    handler = signal.signal(signal.SIGALRM, push._late)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return find()
    except push.Late:
        signal.setitimer(signal.ITIMER_REAL, max(0.001, left - (time.monotonic() - started)) if left else 0)
        try:
            return "" if tap_shoulder.quiet(prompt) else tap_shoulder.said_block(folder, prompt, context)
        except push.Late:
            return ""
    finally:
        signal.setitimer(signal.ITIMER_REAL, max(0.001, left - (time.monotonic() - started)) if left else 0)
        signal.signal(signal.SIGALRM, handler)


def _provider(args, event=None, env=None):
    env = os.environ if env is None else env
    event = event or {}
    fmt = args.format
    if fmt in ('antigravity', 'claude', 'codex'):
        return fmt
    hint = str(event.get('provider') or event.get('client') or '').casefold()
    if 'antigravity' in hint or 'invocationNum' in event or 'conversationId' in event:
        return 'antigravity'
    if 'claude' in hint:
        return 'claude'
    if 'codex' in hint or env.get('CODEX_THREAD_ID') or env.get('CODEX_SESSION_ID'):
        return 'codex'
    return 'claude'


def _record_hook_usage(event_name, store, scope, text, provider="json", env=None, *, session=""):
    env = os.environ if env is None else env
    if event_name not in ("UserPromptSubmit", "SessionStart", "PostCompact"):
        return
    if env.get("COLDMEMORY_NO_USAGE_LOG", "").strip().lower() in ("1", "true", "yes", "on"):
        return
    try:
        from . import usage
        usage.record_from_answer(f"hook_{event_name or 'turn'}", store, scope, text, nonblocking=True,
                                 skip_rotate=True, provider=provider, env=env, session=session)
    except Exception:
        pass


def clean_slate_env(env=None):
    env = os.environ if env is None else env
    return env.get("COLDMEMORY_CLEAN_SLATE", "").strip().casefold() in ("1", "true", "yes", "on")


def _clean_slate_prompt(prompt):
    return bool(CLEAN_SLATE_PREFIX.match(prompt or ""))


def _local_unsigned(args):
    """--local-unsigned as given, else the zero-flag owner default (see cartridge_spec.local_default)."""
    from .cartridge_spec import local_default

    if args.local_unsigned and args.require_signed:
        raise ValueError("--local-unsigned and --require-signed cannot be combined")
    return args.local_unsigned or local_default(args.store, [args.scope], args.trust_key, args.require_signed)


def meter(text):
    """The one-line context meter for a non-empty recall."""
    from .push import tokens

    return METER.format(tokens=tokens(text), quotes=len(_QUOTE_LINE.findall(text)),
                        decisions=len(_DECISION_LINE.findall(text)))


def _metered_hook(args, stdin_text=None):
    """Run the hook inside --max-tokens minus room for the meter, then append the meter if it fits (PreCompact omitted)."""
    from .push import tokens

    limit = args.max_tokens
    if not (40 <= limit <= 1000):
        raise ValueError("--max-tokens must be between 40 and 1000")
    reserve = tokens(METER.format(tokens=1000, quotes=99, decisions=999)) + 1
    args.hook_limit = limit
    args.card_handled = False
    args.compact_event = False
    metered = not args.no_meter
    if metered:
        args.max_tokens = max(12, limit - reserve)
    try:
        name, text = _execute_hook(args, stdin_text, _min_tokens=12 if metered else 40)
    finally:
        args.max_tokens = limit
        args.hook_limit = None
    if metered and not args.card_handled and text and name != "PreCompact" and "| L1:" not in text.rpartition("\n")[2]:
        with_meter = f"{text}\n{meter(text)}"
        meter_limit = min(limit, 150) if (name == "PostCompact" or getattr(args, "compact_event", False)) else limit
        if tokens(with_meter) <= meter_limit:
            text = with_meter
    return name, text


def _emit(name, text, fmt):
    if fmt == "antigravity":
        print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": text}}]} if text else {}))
    elif fmt == "cursor":
        print(json.dumps({"continue": True, **({"additional_context": text} if text else {})}))
    elif not text:
        return
    elif fmt == "text":
        print(text)
    elif name == "PreCompact":
        print(json.dumps({"systemMessage": text}))
    else:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": name, "additionalContext": text}}))


def _run(args):
    fmt = args.format or ("text" if args.prompt is not None else "json")
    try:
        name, text = _metered_hook(args)
    except (OSError, ValueError) as error:
        sys.stderr.write(f"coldmemory hook: {error}\n")
        if fmt not in ("cursor", "antigravity"):
            return 2
        name, text = "", ""
    _emit(name, text, fmt)
    return 0


def _views_state(args):
    if args.scope != "private" or not args.local_unsigned:
        return None
    folder = os.path.join(args.store, "_ledger", "private")
    try:
        with open(os.path.join(folder, "views", 'streams.json'), encoding='utf-8') as stream:
            streams = json.load(stream)
        with open(os.path.join(folder, "views", 'owner-card-global.txt'), encoding='utf-8') as stream:
            owner = stream.read().strip()
        if owner or any(card.get('state') == 'active' for card in streams.values()):
            return "live"
    except (OSError, ValueError, AttributeError):
        pass
    spare = ("archive.sqlite", "missed_hunts.sqlite")
    return "archive" if any(os.path.isfile(os.path.join(folder, name)) for name in spare) else None


def _has_views(args):
    return _views_state(args) is not None
    root = os.path.join(args.store, "_ledger", "private", "views")
    try:
        with open(os.path.join(root, 'streams.json'), encoding='utf-8') as stream:
            streams = json.load(stream)
        with open(os.path.join(root, 'owner-card-global.txt'), encoding='utf-8') as stream:
            owner = stream.read().strip()
        archive = os.path.isfile(os.path.join(args.store, "_ledger", "private", "archive.sqlite"))
        return bool(owner or archive or any(card.get('state') == 'active' for card in streams.values()))
    except (OSError, ValueError, AttributeError):
        return False


watch_socket_tried = False


def _watcher_listening(store):
    """False when no watcher has published a socket for this store, or fast_hook already asked it, so the hook skips the socket client."""
    if watch_socket_tried:
        return False
    root = os.path.join(os.path.realpath(store), "_ledger", "private")
    return any(os.path.exists(os.path.join(root, name)) for name in ("watch.sock", "watch.sock.path"))


def _pending_ledger(folder, session):
    from . import owner_memory

    try:
        marker = (folder / 'views/streams.json').stat().st_mtime_ns
    except FileNotFoundError:
        return bool(owner_memory.rules(folder))
    paths = [*folder.glob('*.md'), *owner_memory.rules_folder(folder).glob('*.md'),
             owner_memory.card_path(folder), owner_memory.rules_folder(folder), folder / 'history']
    return any(path.exists() and path.stat().st_mtime_ns > marker for path in paths)


def _owner_text(folder, session):
    from datetime import datetime, timezone
    from . import card_router, owner_memory
    view = folder / "views/owner-card-global.txt"
    if view.is_file() and not _pending_ledger(folder, session):
        return card_router.owner_in_force(*card_router.load_owner(view.parent), datetime.now(timezone.utc)).strip()
    return owner_memory.card(folder)[0] if folder.exists() else ""


def _day_packet(args, folder, session, day):
    """The owner card, then the records of the asked day (or the honest recorded range), within the hook budget."""
    from . import card_router, day_lookup, live_cards
    from .push import tokens

    limit = min(getattr(args, "hook_limit", None) or args.max_tokens, 495)
    events = args.scope == "private" and bool(args.local_unsigned) and not args.trust_key
    body = day_lookup.lines_for(day, day_lookup.records(args.store, [args.scope], events=events))
    owner = _owner_text(folder, session).splitlines()
    receipt_room = tokens("[ColdMemory: 495 tok | L0:99 rules | L1:0 streams | L2:0 cards | day: 999 records]") + 1
    card_router._fit_owner(owner, limit - receipt_room)

    def render(kept):
        rules = card_router._rule_count(line for line in owner if line.startswith(("- ", live_cards.OWNER_MORE)))
        text = "\n".join(owner + kept)
        found = sum(line.startswith("- ") for line in kept)
        receipt = f"[ColdMemory: 0 tok | L0:{rules} rules | L1:0 streams | L2:0 cards | day: {found} records]"
        for _ in range(3):
            receipt = re.sub(r": \d+ tok", f": {tokens(text + chr(10) + receipt)} tok", receipt, count=1)
        return (text + "\n" if text else "") + receipt

    if owner:
        limit = max(limit, tokens(render([])))
    text = render(day_lookup.fit(body, lambda kept: tokens(render(kept)) <= limit))
    return text if tokens(text) <= limit else ""


def _with_cards(args, folder, event, name, prompt, text, limited):
    """While the live views lag behind a new rule or decision, the ledger packet goes out first. When it recalled no
    quote, the cards of the last views fill the room it left."""
    from . import card_router, owner_memory, push

    if (name not in ("UserPromptSubmit", "SessionStart") or any(map(push._L3_QUOTE.match, text.splitlines()))
            or name == "UserPromptSubmit" and push.is_trivial_prompt(prompt)):
        return text
    body, _, last = text.rpartition("\n")
    counted = re.match(r"\[ColdMemory: \d+ tok \| L1:(\d+) rules", last)
    body = body if counted else text
    limit = min(getattr(args, "hook_limit", None) or args.max_tokens, 150 if args.compact_event else 495)
    rules = [line for line in body.splitlines() if owner_memory._CARD_KEY.search(line)]
    if rules:
        limit = owner_memory.context_limit(rules, limit, card_router.CARD_ROOM)
    kind = "turn" if name == "UserPromptSubmit" else "post_compact" if args.compact_event else "session_start"

    def unfinished():
        whole = noted(body)
        return f"{whole}\n" + re.sub(r": \d+ tok", f": {push.tokens(whole)} tok", last, count=1) if counted else whole

    if push.tokens(unfinished()) > limit:
        return text

    def cards():
        extra, cold_ms = {}, _time_left_ms()
        if (folder / "views/streams.json").is_file():
            snapshot = card_router.load_views(folder / "views", with_seen_links=False)
            snapshot.pop("version")
            snapshot.update(owner="", owner_entries=[], owner_all=[], briefs={}, world="", ledger="")
        else:
            snapshot = card_router.empty_snapshot()
            spare, hunts = folder / "archive.sqlite", folder / "missed_hunts.sqlite"
            if spare.is_file():
                extra["archive_path"] = spare
            if hunts.is_file():
                extra["missed_hunt_path"] = hunts
        return card_router.route_snapshot(snapshot, prompt, cwd=push._project_dir(event), turn_kind=kind,
                                          max_tokens=limit - push.tokens(body) - 1, deadline_ms=cold_ms,
                                          verify_cap_ms=cold_ms, **extra)
    try:
        lines = limited(cards).splitlines()
    except push.Late:
        return unfinished()
    except (OSError, ValueError):
        return text
    late = NOTICE in lines
    found, _, receipt = "\n".join(line for line in lines if line != NOTICE).rpartition("\n")
    if late:
        text = unfinished()
    if not found:
        return text
    if late:
        body = noted(body)
    if not counted:
        return f"{body}\n{found}"
    receipt = receipt.replace("L0:0 rules", f"L0:{counted[1]} rules")
    for _ in range(3):
        total = push.tokens(f"{body}\n{found}\n{receipt}")
        receipt = re.sub(r": \d+ tok", f": {total} tok", receipt, count=1)
    return f"{body}\n{found}\n{receipt}" if total <= limit else text


def _execute_hook(args, stdin_text=None, *, _min_tokens=40):
    if args.deadline is None:
        args.deadline = DEFAULT_DEADLINE
    if not (_min_tokens <= args.max_tokens <= 1000):
        raise ValueError("--max-tokens must be between 40 and 1000")
    if not (0.01 <= args.deadline <= 30.0):
        raise ValueError("--deadline must be between 0.01 and 30.0 seconds")
    if args.prompt is None:
        args.deadline = min(args.deadline, HOOK_SECONDS)

    from . import push

    begun = time.monotonic()
    end = begun + args.deadline - spent_before
    # Checking trust and saving the prompt get at least a second, however short --deadline is, within the host's limit.
    save_by = max(end, begun + min(1.0, HOOK_SECONDS - spent_before))
    saving = args.capture if args.prompt is not None else not args.no_capture

    def limited(fn):
        return _with_deadline(max(0.001, end - time.monotonic()), fn)

    try:
        args.local_unsigned = _with_deadline(max(0.001, save_by - time.monotonic()), lambda: _local_unsigned(args))
    except push.Late:
        args.card_handled = True
        name = args.event
        if args.prompt is None:
            try:
                name = push._event_name(json.loads(sys.stdin.read() if stdin_text is None else stdin_text))
            except (ValueError, AttributeError):
                name = "UserPromptSubmit"
        return name, UNSAVED if saving and name in ("UserPromptSubmit", "PreCompact") else NOTICE

    if not _scope_allowed(args.scope, args.trust_key, args.local_unsigned):
        if args.prompt is not None:
            raise ValueError(
                f"scope {args.scope!r} requires --local-unsigned (private only) or --trust-key with COLD_ALLOWED_SCOPES"
            )
        return "", ""

    if args.local_unsigned and args.scope == 'private' and os.path.isfile(os.path.join(args.store, '_ledger/private/views/streams.json')):
        args.packet_tokens = min(getattr(args, "hook_limit", None) or args.max_tokens, 495)
    direct_prompt = args.prompt is not None
    clean_slate = getattr(args, "clean_slate", False) or clean_slate_env()
    if direct_prompt:
        if not os.path.exists(os.path.expanduser(args.store)):
            raise ValueError(f"store folder not found: {args.store}")
        event_name = args.event
        if event_name != "UserPromptSubmit" and args.session is None:
            raise ValueError(f"--event {event_name} with --prompt requires an explicit --session ID")
        clean_slate = clean_slate or _clean_slate_prompt(args.prompt)
        if event_name == "UserPromptSubmit" and args.session is None and not args.capture and not clean_slate and not _has_views(args):
            from . import push

            try:
                text = limited(
                    lambda: _run_stateless_prompt(
                        args.store, args.scope, args.trust_key, args.local_unsigned, args.prompt,
                        max_tokens=args.max_tokens,
                        skip_trivial=not args.no_skip_trivial,
                        packet_tokens=getattr(args, "packet_tokens", None), receipt=not args.no_meter,
                    ),
                )
            except push.Late:
                return event_name, NOTICE
            _record_hook_usage(event_name, args.store, args.scope, text, _provider(args))
            return event_name, text
        event = {
            "hook_event_name": event_name,
            "session_id": args.session or "cli",
            "prompt": args.prompt,
        }
        capture_enabled = bool(args.capture)
    else:
        raw = sys.stdin.read() if stdin_text is None else stdin_text
        try:
            event = json.loads(raw or "{}")
        except ValueError:
            return "", ""
        if not isinstance(event, dict):
            return "", ""
        capture_enabled = not args.no_capture

    from functools import partial
    from . import ledger, push

    archive = partial(push.open_archive, args.store, args.scope, args.trust_key, args.local_unsigned)

    try:
        folder = ledger.book(args.store, args.scope)
        provider = _provider(args, event)
        if provider == "antigravity":
            event = push.antigravity_event(folder, event)
            if event is None:
                return "", ""
        name = push._event_name(event)
        session = push.session_of(event)
        args.compact_event = name == "PostCompact" or (
            name == "SessionStart" and (event.get("source") or event.get("trigger")) == "compact"
        )
        raw_prompt = event.get("prompt")
        prompt_str = raw_prompt if isinstance(raw_prompt, str) else ""

        # Pre-capture fast exit only when capture is disabled (so confirmations like "yes" are never lost).
        if (
            not capture_enabled
            and name == "UserPromptSubmit"
            and not args.no_skip_trivial
            and push.is_trivial_prompt(ledger.owner_words(prompt_str))
        ):
            state = push._load_state(push._state_path(folder, session))
            if not state.get("owe_now") and not state.get("ever") and not folder.exists():
                _record_hook_usage(name, args.store, args.scope, "", provider, session=session)
                return name, ""

        # Complete atomic ledger capture BEFORE arming the deadline timer so SIGALRM never splits a turn write.
        try:
            with ledger.lock_by(save_by):
                if capture_enabled and name == "UserPromptSubmit":
                    push.record(
                        folder, prompt_str, source=session,
                        previous=push._previous_assistant(event.get("transcript_path")),
                        project=lambda: push.project_of(folder, event),
                    )
                elif capture_enabled and name == "PreCompact":
                    from . import wip_state
                    push.save_marked(folder, event.get("transcript_path"), session)
                    wip_state.capture_precompact(folder, event, session=session)
        except push.Late:
            args.card_handled = True
            return name, UNSAVED

        if clean_slate or _clean_slate_prompt(prompt_str):
            from . import card_router
            owner = _owner_text(folder, session)
            is_post_compact = name == "PostCompact" or (name == "SessionStart" and event.get("source") == "compact")
            cs_cap = 150 if is_post_compact else 495
            text = card_router._clean_slate(owner, min(getattr(args, "hook_limit", None) or args.max_tokens, cs_cap))
            args.card_handled = True
            if args.no_meter and text.rpartition('\n')[2].startswith('[ColdMemory:'):
                text = text.rpartition('\n')[0]
            _record_hook_usage(name, args.store, args.scope, text, provider, session=session)
            return name, text

        from . import day_lookup
        day = day_lookup.parse(ledger.owner_words(prompt_str)) if name == "UserPromptSubmit" else None
        if day:
            text = limited(lambda: _day_packet(args, folder, session, day))
            args.card_handled = True
            if args.no_meter and text.rpartition('\n')[2].startswith('[ColdMemory:'):
                text = text.rpartition('\n')[0]
            _record_hook_usage(name, args.store, args.scope, text, provider, session=session)
            return name, text

        views_state = _views_state(args)
        if views_state and name != "PreCompact" and not _pending_ledger(folder, session):
            from . import card_router
            kind = {"SessionStart": "session_start", "PostCompact": "post_compact"}.get(name, "turn")
            if name == "SessionStart" and event.get("source") == "compact":
                kind = "post_compact"
            state_path = push._state_path(folder, session)
            state = push._load_state(state_path)
            if not state.get("cards_seen") and kind == "turn":
                kind = "first_turn"
            request = dict(prompt=prompt_str, cwd=push._project_dir(event), turn_kind=kind,
                           max_tokens=min(getattr(args, "hook_limit", None) or args.max_tokens, 495))
            context = ""
            if name == "UserPromptSubmit":
                from . import tap_shoulder
                context = tap_shoulder.recent(event, state)
                tap_shoulder.remember(state, prompt_str)
            if kind == "post_compact":
                from . import wip_state
                tasks = wip_state.open_tasks(folder, cwd=push._project_dir(event), session=session)
                if tasks:
                    request["open_tasks"] = tasks
            def deliver():
                text = None
                if _watcher_listening(args.store):
                    from . import watch_socket
                    wait_ms = min(WATCHER_SECONDS, args.deadline / 2) * 1000
                    asked = dict(request, deadline_ms=wait_ms * 0.9)
                    if name == "UserPromptSubmit":
                        asked["context"] = context
                    text = watch_socket.query_watch_socket(args.store, asked, timeout_ms=wait_ms)
                if text is not None:
                    return text
                started = time.monotonic()
                tap_ms = _time_left_ms(TAP_SECONDS * 1000)
                whisper = (_tap_shoulder(archive, prompt_str, context, folder=folder)
                           if name == "UserPromptSubmit" and request["max_tokens"] >= 300 else "")
                if (time.monotonic() - started) * 1000 >= tap_ms:
                    whisper = noted(whisper)
                cold_ms = _time_left_ms()
                spare, hunts = folder / "archive.sqlite", folder / "missed_hunts.sqlite"
                return card_router.route_prompt(
                    folder / "views", **request, archive_path=spare if spare.is_file() else None,
                    missed_hunt_path=hunts if hunts.is_file() else None, deadline_ms=cold_ms,
                    verify_cap_ms=cold_ms, whisper=whisper)
            text = limited(deliver)
        else:
            text = None
        if text or text is not None and views_state == "live":
            args.card_handled = True
            if args.no_meter and text.rpartition('\n')[2].startswith('[ColdMemory:'):
                text = text.rpartition('\n')[0]
            state["cards_seen"] = True
            if event.get("turn"):
                state["turn"] = event["turn"]
            push._save_state(state_path, state)
            _record_hook_usage(name, args.store, args.scope, text, provider, session=session)
            return name, text

        ev_name, text = limited(
            lambda: push.handle(
                folder, event, archive, captured=True,
                refresh_context=provider == "antigravity" or name == "PostCompact" or event.get("source") == "compact",
                turn_tokens=args.max_tokens, now_tokens=args.max_tokens,
                skip_trivial=not args.no_skip_trivial, cap_combined=True,
                l3_deadline=(args.deadline if getattr(args, "explicit_deadline", False) else push.L3_DEADLINE)
                if args.format == "antigravity" else None,
                packet_tokens=getattr(args, "packet_tokens", None), receipt=not args.no_meter,
            ),
        )
        if views_state and text:
            text = _with_cards(args, folder, event, ev_name, ledger.owner_words(prompt_str), text, limited)
        _record_hook_usage(ev_name, args.store, args.scope, text, provider, session=session)
        return ev_name, text
    except push.Late:
        args.card_handled = True
        return name, NOTICE
    except (OSError, ValueError, AttributeError, TypeError):
        if direct_prompt:
            raise
        return "", ""


class _FastArgs:
    __slots__ = (
        "store", "scope", "trust_key", "local_unsigned", "max_tokens", "deadline",
        "prompt", "event", "session", "capture", "no_capture", "no_skip_trivial", "format",
        "no_meter", "require_signed", "packet_tokens", "explicit_deadline", "hook_limit", "card_handled",
        "clean_slate", "compact_event",
    )

    def __init__(self, store, scope, trust_key, local_unsigned, max_tokens, deadline,
                 prompt, event, session, capture, no_capture, no_skip_trivial, fmt,
                 no_meter=False, require_signed=False, clean_slate=False):
        self.store = store
        self.scope = scope
        self.trust_key = trust_key
        self.local_unsigned = local_unsigned
        self.max_tokens = max_tokens
        self.deadline = deadline
        self.prompt = prompt
        self.event = event
        self.session = session
        self.capture = capture
        self.no_capture = no_capture
        self.no_skip_trivial = no_skip_trivial
        self.format = fmt
        self.no_meter = no_meter
        self.require_signed = require_signed
        self.hook_limit = None
        self.card_handled = False
        self.clean_slate = clean_slate
        self.compact_event = False


def _fast_parse_exec_args(argv):
    """Fast-path CLI parser for hot hook invocations without importing argparse/pathlib; return None to fall back."""
    store = None
    scope = "private"
    trust_keys = []
    local_unsigned = False
    max_tokens = DEFAULT_MAX_TOKENS
    deadline = None
    prompt = None
    event = "UserPromptSubmit"
    session = None
    capture = False
    no_capture = False
    no_skip_trivial = False
    no_meter = False
    require_signed = False
    clean_slate = False
    fmt = None
    i, n = 0, len(argv)
    while i < n:
        arg = argv[i]
        if arg == "--local-unsigned":
            local_unsigned = True
            i += 1
            continue
        if arg == "--capture":
            capture = True
            i += 1
            continue
        if arg == "--no-capture":
            no_capture = True
            i += 1
            continue
        if arg == "--no-skip-trivial":
            no_skip_trivial = True
            i += 1
            continue
        if arg == "--no-meter":
            no_meter = True
            i += 1
            continue
        if arg == "--clean-slate":
            clean_slate = True
            i += 1
            continue
        if arg in ("--require-signed", "--signed"):
            require_signed = True
            i += 1
            continue
        if arg.startswith("--") and "=" in arg:
            opt, val = arg.split("=", 1)
            i += 1
        elif arg in ("--store", "--scope", "--trust-key", "--max-tokens", "--deadline",
                     "--prompt", "--event", "--session", "--format"):
            if i + 1 >= n:
                return None
            opt, val = arg, argv[i + 1]
            if val.startswith("-"):
                return None
            i += 2
        else:
            return None
        if opt == "--store":
            store = val
        elif opt == "--scope":
            scope = val
        elif opt == "--trust-key":
            trust_keys.append(val)
        elif opt == "--max-tokens":
            try:
                max_tokens = int(val)
            except ValueError:
                return None
        elif opt == "--deadline":
            try:
                deadline = float(val)
            except ValueError:
                return None
        elif opt == "--prompt":
            prompt = val
        elif opt == "--event":
            if val not in _VALID_EVENTS:
                return None
            event = val
        elif opt == "--session":
            session = val
        elif opt == "--format":
            if val not in FORMATS:
                return None
            fmt = val
        else:
            return None
    if capture and no_capture:
        return None
    if store is None:
        store = resolve()
    if deadline is None:
        deadline = DEFAULT_DEADLINE
    return _FastArgs(
        store, scope, trust_keys, local_unsigned, max_tokens, deadline,
        prompt, event, session, capture, no_capture, no_skip_trivial, fmt,
        no_meter=no_meter, require_signed=require_signed, clean_slate=clean_slate,
    )


def build_parser():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(
        prog="coldmemory hook",
        description="Zero-forget auto-recall hook for Claude Code, Codex, Cursor, OpenCode, and T3 Code.",
    )
    parser.add_argument("--store", default=str(default_store()),
                        help="ColdMemory store folder (default: the active store)")
    parser.add_argument("--scope", default="private", help="ledger and archive scope (default: private)")
    parser.add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY",
                        help="trust key for a signed scope")
    parser.add_argument("--local-unsigned", action="store_true",
                        help="serve the owner's local unsigned private store (the default for --scope private with no "
                             "trust key and no signed bundle in the store)")
    parser.add_argument("--require-signed", "--signed", action="store_true",
                        help="never fall back to the unsigned private default")
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                        help=f"token budget for optional context (default: {DEFAULT_MAX_TOKENS}). "
                             "Standing owner rules always ship in full")
    parser.add_argument("--deadline", type=float, default=None,
                        help=f"fail-open timeout in seconds (default: {DEFAULT_DEADLINE}, also the maximum for stdin hooks); "
                             "with --format antigravity it also bounds L3 quotes, which otherwise get 0.45")
    parser.add_argument("--prompt", help="run direct auto-recall for a prompt string instead of reading hook JSON on stdin")
    parser.add_argument("--event", choices=_VALID_EVENTS, default="UserPromptSubmit",
                        help="hook event name when using --prompt (default: UserPromptSubmit)")
    parser.add_argument("--session", help="session ID for seen-set deduplication with --prompt")
    parser.add_argument("--capture", action="store_true", help="with --prompt: also record the prompt to the ledger")
    parser.add_argument("--no-capture", action="store_true", help="do not write prompts to the ledger")
    parser.add_argument("--no-skip-trivial", action="store_true", help="do not skip short/filler prompts")
    parser.add_argument("--no-meter", action="store_true",
                        help="do not end non-empty output with the one-line context meter")
    parser.add_argument("--clean-slate", action="store_true",
                        help="emit only standing owner rules, no stream cards (also COLDMEMORY_CLEAN_SLATE=1)")
    parser.add_argument("--format", choices=FORMATS, default=None,
                        help="output format (default: json for stdin hook events, text for --prompt; "
                             "cursor for Cursor's beforeSubmitPrompt hook; antigravity for Antigravity's "
                             "SessionStart and PreInvocation hooks)")
    parser.add_argument("--print", dest="print_config", action="store_true",
                        help="print auto-recall hook config/plugin for --client without editing files")
    parser.add_argument("--install", action="store_true",
                        help="safely install ColdMemory auto-recall hooks for --client")
    parser.add_argument("--uninstall", action="store_true",
                        help="remove ColdMemory auto-recall hooks for --client")
    parser.add_argument("--client", choices=HOOK_CLIENTS, default="claude-code",
                        help="target client for --print/--install/--uninstall (default: claude-code)")
    parser.add_argument("--pre-compact", action="store_true",
                        help="with --print/--install: also include the PreCompact checkpoint hook")
    parser.add_argument("--force", action="store_true",
                        help="with --install/--uninstall: replace or remove customized/signed ColdMemory hooks")
    parser.add_argument("--home", type=Path, help=argparse.SUPPRESS)
    return parser


def main(argv=None):
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    explicit = any(a == "--max-tokens" or a.startswith("--max-tokens=") for a in raw_argv)
    explicit_deadline = any(a == "--deadline" or a.startswith("--deadline=") for a in raw_argv)
    fast = _fast_parse_exec_args(raw_argv)
    if fast is not None:
        fast.packet_tokens = fast.max_tokens if explicit else None
        fast.explicit_deadline = explicit_deadline
        return _run(fast)

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    args.packet_tokens = args.max_tokens if explicit else None
    args.explicit_deadline = explicit_deadline
    modes = sum(bool(x) for x in (args.print_config, args.install, args.uninstall))
    if modes > 1:
        parser.error("choose at most one of --print, --install, or --uninstall")
    if modes and args.prompt is not None:
        parser.error("--prompt cannot be combined with --print, --install, or --uninstall")
    if args.capture and args.no_capture:
        parser.error("--capture and --no-capture cannot be combined")
    if args.local_unsigned and args.require_signed:
        parser.error("--local-unsigned and --require-signed cannot be combined")

    trust_single = args.trust_key[0] if len(args.trust_key) == 1 else None
    if modes and len(args.trust_key) > 1:
        parser.error("--print/--install accepts at most one --trust-key")

    try:
        mode_unsigned = args.local_unsigned
        if modes and not args.uninstall and not args.local_unsigned and _local_unsigned(args):
            mode_unsigned = None
        if args.print_config:
            print(render_snippet(
                args.client, args.store, scope=args.scope, trust_key=trust_single,
                local_unsigned=mode_unsigned, max_tokens=args.max_tokens,
                pre_compact=args.pre_compact,
            ))
            return 0
        if args.install:
            updated = install_hooks(
                args.client, args.store, scope=args.scope, trust_key=trust_single,
                local_unsigned=mode_unsigned, max_tokens=args.max_tokens,
                pre_compact=args.pre_compact, force=args.force, home=args.home,
            )
            for name, path in updated:
                print(f"installed ColdMemory auto-recall hooks ({name}): {path}")
            return 0
        if args.uninstall:
            removed = uninstall_hooks(args.client, force=args.force, home=args.home)
            if not removed:
                print("no ColdMemory hooks found to remove")
            for name, path in removed:
                print(f"removed ColdMemory hooks ({name}): {path}")
            return 0
    except (OSError, ValueError) as error:
        sys.stderr.write(f"coldmemory hook: {error}\n")
        return 2
    return _run(args)


if __name__ == "__main__":
    raise SystemExit(main())
