"""Print MCP config for each client. It never edits a client's settings."""

import argparse
import json
import os
import re
import shlex
import sys
from functools import partial
from pathlib import Path

CLIENTS = (
    "claude-code", "claude-desktop", "t3-code", "t3code", "codex", "cursor", "windsurf", "opencode",
    "cline", "goose", "antigravity", "openbot", "grok",
)
GROK_NOTE = ("# Grok CLI: paste into ~/.grok/config.toml (or ./.grok/config.toml), or use `grok mcp add`.\n"
             "# Grok loads ColdMemory's MCP initialize instructions natively. Its session, prompt and compact\n"
             "# hooks cannot inject model context, so there are no ColdMemory hooks for Grok.\n")
HERMES_NOTE = ("Hermes auto-discovers ColdMemory via the hermes_agent.memory_providers entry point after "
               "pip install coldmemory; run hermes memory setup and set COLDMEMORY_LOCAL_UNSIGNED=1 for unsigned "
               "private-store archive recall")
GOOSE_NOTE = ("# Goose CLI / Desktop: run `goose configure` -> Add Extension -> Command-line Extension,\n"
              "# or paste the command below. ColdMemory requires no API keys.\n")
_SCOPE_PREFIX = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def _normalize_trust_key(scope, trust_key):
    if isinstance(trust_key, os.PathLike):
        raw = os.fspath(trust_key)
        if not raw or not str(raw).strip():
            raise ValueError("--trust-key path must not be empty")
        return f"{scope}={Path(raw).expanduser().absolute()}"
    raw = str(trust_key)
    if not raw.strip():
        raise ValueError("--trust-key path must not be empty")
    prefix, sep, rest = raw.partition("=")
    if sep and _SCOPE_PREFIX.fullmatch(prefix):
        if prefix != scope:
            raise ValueError(f"--trust-key scope {prefix!r} does not match --scope {scope!r}")
        if not rest.strip():
            raise ValueError(f"--trust-key {raw!r} is missing a key path")
        raw = rest
    return f"{scope}={Path(raw).expanduser().absolute()}"


def _store_args(store, scope, trust_key, local_unsigned):
    args = ["--store", str(Path(store).expanduser().absolute())]
    if local_unsigned and scope == "private" and not trust_key:
        return args + ["--scope", scope, "--local-unsigned"]
    if trust_key and not local_unsigned:
        return args + ["--scope", scope, "--trust-key", _normalize_trust_key(scope, trust_key)]
    raise ValueError("choose a trust key or explicit private local unsigned mode")


def _hook_command(package_root, python, *args):
    root = package_root or Path(__file__).resolve().parent.parent
    return shlex.join(["env", f"PYTHONPATH={root}", python, "-m", *args])


def claude_hooks(store, package_root=None, python=sys.executable, *, scope="private", trust_key=None,
                 local_unsigned=False):
    """Claude Code settings that print the L0 brief at session start, after compaction, and to the user."""
    command = _hook_command(package_root, python, "coldmemory", "brief",
                            *_store_args(store, scope, trust_key, local_unsigned))
    hook = {"hooks": [{"type": "command", "command": command, "timeout": 30}]}
    return json.dumps({"hooks": {"SessionStart": [{"matcher": "startup|resume|clear|compact", **hook}],
                                 "PostCompact": [hook]}}, indent=2)


def push_hooks(store, package_root=None, python=sys.executable, *, scope="private", trust_key=None,
               local_unsigned=False, pre_compact=False):
    """Claude Code, OpenBot (Claude agents) and Codex hooks: NOW at start and after compaction, a delta each turn.

    Use these instead of claude_hooks, never with them: NOW replaces the L0 brief so nothing is sent twice.
    After a compaction, SessionStart with source compact gets NOW at once; PostCompact alone makes the next prompt
    get it; both for one compaction count once. pre_compact adds the PreCompact hook that writes marked owner lines
    to the ledger before compaction. For a signed store, the client's COLD_ALLOWED_SCOPES must list the scope."""
    command = _hook_command(package_root, python, "coldmemory.push",
                            *_store_args(store, scope, trust_key, local_unsigned))
    hook = {"hooks": [{"type": "command", "command": command, "timeout": 5}]}
    hooks = {"SessionStart": [{"matcher": "startup|resume|clear|compact", **hook}],
             "PostCompact": [hook], "UserPromptSubmit": [hook]}
    if pre_compact:
        hooks["PreCompact"] = [hook]
    return json.dumps({"hooks": hooks}, indent=2)


def antigravity_hooks(store, package_root=None, python=sys.executable, *, scope="private", trust_key=None,
                      local_unsigned=False):
    """Antigravity hooks.json entry (flat SessionStart and PreInvocation handlers): the owner card, project diary
    and recall once per owner turn, never on tool-loop model calls. Paste it into <gemini-dir>/config/hooks.json
    or .agents/hooks.json."""
    command = _hook_command(package_root, python, "coldmemory", "hook",
                            *_store_args(store, scope, trust_key, local_unsigned), "--format", "antigravity")
    handler = [{"type": "command", "command": command, "timeout": 5}]
    return json.dumps({"coldmemory": {"SessionStart": handler, "PreInvocation": handler}}, indent=2)


def server_config(store, package_root=None, python=sys.executable, *, scope="private", trust_key=None,
                  local_unsigned=False, tools=None):
    """Build the stdio MCP server config shared by hooks_snippet and coldmemory init."""
    root = package_root or Path(__file__).resolve().parent.parent
    args = ["-m", "coldmemory.mcp_server", *_store_args(store, scope, trust_key, local_unsigned)]
    if tools:
        args += ["--tools", tools if isinstance(tools, str) else ",".join(tools)]
    return {"command": python, "args": args, "env": {"PYTHONPATH": str(root)}}


def _toml_str(value):
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key):
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else _toml_str(key)


def codex_toml(server):
    """Render the [mcp_servers.coldmemory] TOML table for Codex."""
    args_toml = "[" + ", ".join(_toml_str(a) for a in server["args"]) + "]"
    env_items = ", ".join(f"{_toml_key(k)} = {_toml_str(v)}" for k, v in server["env"].items())
    return ("[mcp_servers.coldmemory]\n"
            f"command = {_toml_str(server['command'])}\nargs = {args_toml}\n"
            f"env = {{ {env_items} }}")


def opencode_server_config(server):
    """Convert a standard stdio MCP server dict into OpenCode's local MCP schema."""
    entry = {
        "type": "local",
        "command": [server["command"], *server["args"]],
        "enabled": True,
    }
    if server.get("env"):
        entry["environment"] = dict(server["env"])
    return entry


def snippet(client, store, package_root=None, python=sys.executable, *, scope="private", trust_key=None,
            local_unsigned=False, tools=None):
    server = server_config(store, package_root, python, scope=scope, trust_key=trust_key,
                           local_unsigned=local_unsigned, tools=tools)
    if client == "claude-code":
        return f"claude mcp add-json --scope user coldmemory {shlex.quote(json.dumps(server))}"
    if client == "codex":
        return codex_toml(server)
    if client == "grok":
        return GROK_NOTE + codex_toml(server)
    if client == "t3-code":
        return json.dumps({"name": "coldmemory", "server": server}, indent=2)
    if client == "opencode":
        return json.dumps({"mcp": {"coldmemory": opencode_server_config(server)}}, indent=2)
    if client in ("claude-desktop", "cursor", "windsurf", "t3code", "cline", "antigravity"):
        return json.dumps({"mcpServers": {"coldmemory": server}}, indent=2)
    if client == "goose":
        cmd = shlex.join(["env", *(f"{k}={v}" for k, v in server["env"].items()), server["command"], *server["args"]])
        return GOOSE_NOTE + f"Name: coldmemory\nCommand: {cmd}"
    if client == "openbot":
        if any(char in value for value in [server["command"], *server["args"], *server["env"].values()] for char in "\r\n"):
            raise ValueError("OpenBot's form takes one line per field; a path contains a line break")
        return "\n".join(["Name: coldmemory", "Transport: STDIO", f"Command to launch: {server['command']}",
                          *(f"Argument {i}: {arg}" for i, arg in enumerate(server["args"], 1)),
                          *(line for i, (key, value) in enumerate(server["env"].items(), 1)
                            for line in (f"Environment variable {i} key: {key}", f"Environment variable {i} value: {value}")),
                          "Working directory: leave empty"])
    raise ValueError("unknown client")


def main(argv=None):
    from .hook_cmd import default_store

    parser = argparse.ArgumentParser(prog="coldmemory snippet", description=__doc__)
    parser.add_argument("client", choices=(*CLIENTS, "hermes"))
    parser.add_argument("--store", default=str(default_store()), help="default: %(default)s")
    parser.add_argument("--scope", default="private")
    parser.add_argument("--trust-key", metavar="SCOPE=PUBKEY")
    parser.add_argument("--local-unsigned", action="store_true")
    parser.add_argument("--hooks", action="store_true",
                        help="claude-code only: print SessionStart and PostCompact hooks to merge into settings.json")
    parser.add_argument("--push", action="store_true",
                        help="claude-code or codex: print the NOW and per-turn push hooks (use instead of --hooks); "
                             "antigravity: print the hooks.json entry")
    parser.add_argument("--pre-compact", action="store_true",
                        help="with --push: also print the PreCompact hook that saves marked owner lines first")
    parser.add_argument("--tools", help="comma-separated MCP tools to serve (e.g. memory_ask)")
    args = parser.parse_args(argv)
    if args.client == "hermes":
        print(HERMES_NOTE)
        return
    if args.hooks and args.client != "claude-code":
        parser.error("--hooks is for claude-code")
    if args.push and args.client not in ("claude-code", "codex", "antigravity"):
        parser.error("--push is for claude-code, codex and antigravity")
    if args.pre_compact and args.client == "antigravity":
        parser.error("--pre-compact is for claude-code and codex")
    if args.pre_compact and not args.push:
        parser.error("--pre-compact needs --push")
    if args.tools and (args.hooks or args.push):
        parser.error("--tools applies to MCP server snippets, not --hooks or --push")
    make = (antigravity_hooks if args.push and args.client == "antigravity"
            else partial(push_hooks, pre_compact=args.pre_compact) if args.push else claude_hooks if args.hooks
            else partial(snippet, args.client, tools=args.tools))
    try:
        print(make(args.store, scope=args.scope, trust_key=args.trust_key, local_unsigned=args.local_unsigned))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
