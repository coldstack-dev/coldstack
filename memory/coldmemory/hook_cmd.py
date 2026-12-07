"""Zero-forget auto-recall hook for Claude Code, Codex, Cursor, OpenCode, and T3 Code.

Reads a hook event JSON on stdin (UserPromptSubmit, SessionStart, PostCompact, PreCompact) or a direct
--prompt query, skips trivial replies in milliseconds with zero tokens, and injects verified live
file:line pointers within a tight token cap (default 150 tokens) so an agent cannot forget to check
ColdMemory after compaction. Cursor's beforeSubmitPrompt event counts as UserPromptSubmit. Non-empty output
ends with a one-line meter that fits inside the same cap (--no-meter drops it).
"""

import json
import os
import re
import signal
import sys

DEFAULT_MAX_TOKENS = 150
DEFAULT_DEADLINE = 1.5
DEFAULT_PROMPT_DEADLINE = 2.0
HOOK_CLIENTS = ("claude-code", "codex", "cursor", "opencode", "t3code", "all")
FORMATS = ("json", "text", "cursor")
_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_VALID_EVENTS = ("UserPromptSubmit", "SessionStart", "PostCompact", "PreCompact")
CURSOR_EVENT = "beforeSubmitPrompt"
METER = "[ColdMemory: {tokens} tok | {quotes} quote(s) | {decisions} decision(s)]"
_QUOTE_LINE = re.compile(r'^- \S.*?:\d+(?:-\d+)?: "', re.M)
_DECISION_LINE = re.compile(r"^- (?:NEW: |CHANGED: )?[a-z0-9][a-z0-9-]* \(\d{4}-\d\d-\d\d, ", re.M)


def default_store(home=None, env=None):
    """Default local owner store under XDG_DATA_HOME or ~/.local/share/coldmemory."""
    from pathlib import Path

    env = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    xdg = env.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home_dir / ".local" / "share"
    return (base / "coldmemory").absolute()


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
        cmd = hook_command(
            store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned,
            max_tokens=max_tokens, package_root=package_root, python=python,
        )
        return (
            "// OpenCode plugin: save as .opencode/plugins/coldmemory-auto-recall.ts\n"
            "// Runs deterministic ColdMemory auto-recall (<150 tokens) before each user turn.\n"
            'import { execFileSync } from "node:child_process";\n\n'
            "export const ColdMemoryAutoRecall = async () => ({\n"
            '  "experimental.chat.messages.transform": async (_input: unknown, output: { messages: Array<{ info: { role: string }; parts: Array<{ type: string; text?: string }> }> }) => {\n'
            '    const last = [...output.messages].reverse().find((m) => m.info.role === "user");\n'
            '    const prompt = last?.parts.filter((p) => p.type === "text").map((p) => p.text ?? "").join("\\n").trim();\n'
            "    if (!prompt) return;\n"
            "    try {\n"
            f"      const recall = execFileSync({json.dumps(python)}, [\n"
            f"        \"-m\", \"coldmemory\", \"hook\", \"--format\", \"text\", \"--prompt\", prompt,\n"
            + "".join(f"        {json.dumps(tok)},\n" for tok in _store_args(
                store, scope=scope, trust_key=trust_key, local_unsigned=local_unsigned, max_tokens=max_tokens
            ))
            + f"      ], {{ encoding: \"utf8\", timeout: 1000, env: {{ ...process.env, PYTHONPATH: {json.dumps(root)} }} }}).trim();\n"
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
                          max_tokens=DEFAULT_MAX_TOKENS, skip_trivial=True):
    from functools import partial
    from . import ledger, push

    if skip_trivial and push.is_trivial_prompt(prompt):
        return ""
    folder = ledger.book(store, scope)
    archive = partial(push.open_archive, store, scope, trust_keys, local_unsigned)
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}
    return push.turn(
        folder, state, ledger.owner_words(prompt), archive,
        capture=False, budget=max_tokens, skip_trivial=skip_trivial,
    )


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


def _record_hook_usage(event_name, store, scope, text):
    if not text or event_name == "PreCompact":
        return
    if os.environ.get("COLDMEMORY_NO_USAGE_LOG", "").strip().lower() in ("1", "true", "yes", "on"):
        return
    try:
        from . import usage
        usage.record_from_answer(f"hook_{event_name or 'turn'}", store, scope, text, nonblocking=True, skip_rotate=True)
    except Exception:
        pass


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
    metered = not args.no_meter
    if metered:
        args.max_tokens = max(12, limit - reserve)
    try:
        name, text = _execute_hook(args, stdin_text, _min_tokens=12 if metered else 40)
    finally:
        args.max_tokens = limit
    if metered and text and name != "PreCompact":
        with_meter = f"{text}\n{meter(text)}"
        if tokens(with_meter) <= limit:
            text = with_meter
    return name, text


def _emit(name, text, fmt):
    if fmt == "cursor":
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
        if fmt != "cursor":
            return 2
        name, text = "", ""
    _emit(name, text, fmt)
    return 0


def _execute_hook(args, stdin_text=None, *, _min_tokens=40):
    if args.deadline is None:
        args.deadline = DEFAULT_PROMPT_DEADLINE if args.prompt is not None else DEFAULT_DEADLINE
    if not (_min_tokens <= args.max_tokens <= 1000):
        raise ValueError("--max-tokens must be between 40 and 1000")
    if not (0.01 <= args.deadline <= 30.0):
        raise ValueError("--deadline must be between 0.01 and 30.0 seconds")

    from . import push

    try:
        args.local_unsigned = _with_deadline(args.deadline, lambda: _local_unsigned(args))
    except push.Late:
        return "", ""

    if not _scope_allowed(args.scope, args.trust_key, args.local_unsigned):
        if args.prompt is not None:
            raise ValueError(
                f"scope {args.scope!r} requires --local-unsigned (private only) or --trust-key with COLD_ALLOWED_SCOPES"
            )
        return "", ""

    direct_prompt = args.prompt is not None
    if direct_prompt:
        if not os.path.exists(os.path.expanduser(args.store)):
            raise ValueError(f"store folder not found: {args.store}")
        event_name = args.event
        if event_name != "UserPromptSubmit" and args.session is None:
            raise ValueError(f"--event {event_name} with --prompt requires an explicit --session ID")
        if event_name == "UserPromptSubmit" and args.session is None and not args.capture:
            from . import push

            try:
                text = _with_deadline(
                    args.deadline,
                    lambda: _run_stateless_prompt(
                        args.store, args.scope, args.trust_key, args.local_unsigned, args.prompt,
                        max_tokens=args.max_tokens, skip_trivial=not args.no_skip_trivial,
                    ),
                )
            except push.Late:
                return event_name, ""
            _record_hook_usage(event_name, args.store, args.scope, text)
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
        name = push._event_name(event)
        session = push.session_of(event)
        folder = ledger.book(args.store, args.scope)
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
                return name, ""

        # Complete atomic ledger capture BEFORE arming the deadline timer so SIGALRM never splits a turn write.
        if capture_enabled and name == "UserPromptSubmit":
            ledger.capture(
                folder, prompt_str, source=session,
                previous=push._previous_assistant(event.get("transcript_path")),
            )
        elif capture_enabled and name == "PreCompact":
            push.save_marked(folder, event.get("transcript_path"), session)

        ev_name, text = _with_deadline(
            args.deadline,
            lambda: push.handle(
                folder, event, archive, captured=True,
                turn_tokens=args.max_tokens, now_tokens=args.max_tokens,
                skip_trivial=not args.no_skip_trivial, cap_combined=True,
            ),
        )
        _record_hook_usage(ev_name, args.store, args.scope, text)
        return ev_name, text
    except push.Late:
        return "", ""
    except (OSError, ValueError, AttributeError, TypeError):
        if direct_prompt:
            raise
        return "", ""


class _FastArgs:
    __slots__ = (
        "store", "scope", "trust_key", "local_unsigned", "max_tokens", "deadline",
        "prompt", "event", "session", "capture", "no_capture", "no_skip_trivial", "format",
        "no_meter", "require_signed",
    )

    def __init__(self, store, scope, trust_key, local_unsigned, max_tokens, deadline,
                 prompt, event, session, capture, no_capture, no_skip_trivial, fmt,
                 no_meter=False, require_signed=False):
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
        xdg = os.environ.get("XDG_DATA_HOME", "")
        base = xdg if xdg and os.path.isabs(xdg) else os.path.join(os.path.expanduser("~"), ".local", "share")
        store = os.path.abspath(os.path.join(base, "coldmemory"))
    if deadline is None:
        deadline = DEFAULT_PROMPT_DEADLINE if prompt is not None else DEFAULT_DEADLINE
    return _FastArgs(
        store, scope, trust_keys, local_unsigned, max_tokens, deadline,
        prompt, event, session, capture, no_capture, no_skip_trivial, fmt,
        no_meter=no_meter, require_signed=require_signed,
    )


def build_parser():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(
        prog="coldmemory hook",
        description="Zero-forget auto-recall hook for Claude Code, Codex, Cursor, OpenCode, and T3 Code.",
    )
    parser.add_argument("--store", default=str(default_store()),
                        help="ColdMemory store folder (default: ~/.local/share/coldmemory)")
    parser.add_argument("--scope", default="private", help="ledger and archive scope (default: private)")
    parser.add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY",
                        help="trust key for a signed scope")
    parser.add_argument("--local-unsigned", action="store_true",
                        help="serve the owner's local unsigned private store (the default for --scope private with no "
                             "trust key and no signed bundle in the store)")
    parser.add_argument("--require-signed", "--signed", action="store_true",
                        help="never fall back to the unsigned private default")
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                        help=f"maximum tokens injected per prompt turn (default: {DEFAULT_MAX_TOKENS})")
    parser.add_argument("--deadline", type=float, default=None,
                        help=f"fail-open timeout in seconds (default: {DEFAULT_DEADLINE} stdin, {DEFAULT_PROMPT_DEADLINE} --prompt)")
    parser.add_argument("--prompt", help="run direct auto-recall for a prompt string instead of reading hook JSON on stdin")
    parser.add_argument("--event", choices=_VALID_EVENTS, default="UserPromptSubmit",
                        help="hook event name when using --prompt (default: UserPromptSubmit)")
    parser.add_argument("--session", help="session ID for seen-set deduplication with --prompt")
    parser.add_argument("--capture", action="store_true", help="with --prompt: also record the prompt to the ledger")
    parser.add_argument("--no-capture", action="store_true", help="do not write prompts to the ledger")
    parser.add_argument("--no-skip-trivial", action="store_true", help="do not skip short/filler prompts")
    parser.add_argument("--no-meter", action="store_true",
                        help="do not end non-empty output with the one-line context meter")
    parser.add_argument("--format", choices=FORMATS, default=None,
                        help="output format (default: json for stdin hook events, text for --prompt; "
                             "cursor for Cursor's beforeSubmitPrompt hook)")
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
    fast = _fast_parse_exec_args(raw_argv)
    if fast is not None:
        return _run(fast)

    parser = build_parser()
    args = parser.parse_args(raw_argv)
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
