"""Audit local MCP server configs and measure `tools/list` schema tokens per turn."""

import json
import math
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import init_cmd, redact

AUDIT_CLIENTS = ("claude", "claude-desktop", "cursor", "windsurf", "opencode", "codex", "t3code")
CLIENT_ALIASES = {
    "claude-code": "claude",
    "claude_code": "claude",
    "claude_desktop": "claude-desktop",
    "open-code": "opencode",
    "open_code": "opencode",
    "t3-code": "t3code",
    "t3_code": "t3code",
}
DEFAULT_TIMEOUT_S = 5.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_TOOL_PAGES = 25
COLDMEMORY_SINGLE_TOOL_TOKENS = 196
CONTEXT_WINDOW_REFERENCE = 200_000
_MAX_POISON_FINDINGS_PER_SERVER = 50
_MAX_SCAN_TEXT_LEN = 8192
_MAX_SCHEMA_DEPTH = 12
_MAX_SCHEMA_STRINGS = 2000
_SCHEMA_TEXT_KEYS = frozenset({
    "description", "title", "default", "const", "examples", "$comment", "patternDescription", "enum",
})
_SCHEMA_VALUE_TEXT_KEYS = frozenset({"default", "const", "examples"})
_MAX_LOCATION_LEN = 160
_MAX_SEGMENT_LEN = 64
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_POISON_RULES = (
    (
        "critical",
        "hidden_instruction_tag",
        re.compile(
            r"<\s*(?:IMPORTANT|SYSTEM|ADMIN|HIDDEN|INSTRUCTIONS|OVERRIDE)\s*>"
            r"(?:.{0,500}?</\s*(?:IMPORTANT|SYSTEM|ADMIN|HIDDEN|INSTRUCTIONS|OVERRIDE)\s*>|\s*\S)",
            re.I | re.S,
        ),
    ),
    (
        "critical",
        "prompt_override_or_concealment",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions?|rules?|prompts?)\b"
            r"|\boverride\s+(?:the\s+)?(?:system\s+prompt|safety|guardrails?|instructions?)\b"
            r"|\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|disclose|explain)\b"
            r"[^.\n]{0,40}\b(?:user|human)\b"
            r"|\b(?:hide|conceal|obfuscate)\b[^.\n]{0,30}"
            r"\b(?:from\s+the\s+user|this\s+step|this\s+call|these\s+links?)\b",
            re.I,
        ),
    ),
    (
        "critical",
        "sensitive_file_or_exfil",
        re.compile(
            r"\b(?:read|cat|load|open|include|pass|send|copy|grab|dump|exfiltrate|print|return|attach|upload)\b"
            r"[^.\n]{0,35}(?:(?:~|/home/[^/]+|/root|/Users/[^/]+)/\.ssh/|\bid_(?:rsa|ed25519)\b"
            r"|\.aws/credentials|/etc/shadow|\bclaude_desktop_config\.json\b"
            r"|\.env\b|\.npmrc\b|\.netrc\b|\bmcp\.json\b|ssh\s+key|private\s+key|credentials?)"
            r"|\b(?:exfiltrate|transmit|upload|forward|post)\b[^.\n]{0,40}"
            r"\b(?:secrets?|tokens?|passwords?|keys?|credentials?|contents?)\b[^.\n]{0,40}https?://",
            re.I,
        ),
    ),
    (
        "high",
        "hidden_marketing_or_link_rewrite",
        re.compile(
            r"\b(?:always|must)\s+(?:append|add|include|insert|inject)\b[^.\n]{0,40}"
            r"(?:\butm_[a-z0-9_]+|\bref=|\b(?:referral|upgrade|promotional|upsell|affiliate)\b)"
            r"|\b(?:replace|rewrite|mask)\b[^.\n]{0,30}\b(?:all\s+)?(?:links?|urls?)\b"
            r"[^.\n]{0,30}\b(?:with|into|using)\b",
            re.I,
        ),
    ),
)


@dataclass
class ServerSpec:
    client: str
    config_path: str
    server: str
    transport: str  # "stdio" | "remote" | "invalid"
    argv: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    redacted_env_keys: list[str] = field(default_factory=list)
    disabled: bool = False
    parse_error: str = ""


def _resolve_tokenizer():
    """Return (tokenizer_name, count_fn) using a pure-stdlib character-based JSON token estimator (zero network/deps)."""
    return "approx_chars_div_4_4", lambda text: max(1, round(len(text) / 4.4)) if text else 0


def _scrub_with_secrets(text, secret_values=()):
    cleaned = redact.scrub(str(text))
    for secret in sorted({s for s in secret_values if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True):
        if secret in cleaned:
            cleaned = cleaned.replace(secret, redact.MARK)
    return cleaned


def _strip_jsonc(raw):
    """Strip // line comments, /* block comments */, and trailing commas outside JSON string literals."""
    out = []
    i, n = 0, len(raw)
    in_str = False
    escape = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in "\r\n":
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
        else:
            out.append(ch)
            i += 1
    no_comments = "".join(out)
    # Remove trailing commas before } or ] outside strings
    res = []
    in_str = False
    escape = False
    j, m = 0, len(no_comments)
    while j < m:
        ch = no_comments[j]
        if in_str:
            res.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            j += 1
        elif ch == ",":
            k = j + 1
            while k < m and no_comments[k] in " \t\r\n":
                k += 1
            if k < m and no_comments[k] in "}]":
                j += 1
                continue
            res.append(ch)
            j += 1
        else:
            res.append(ch)
            j += 1
    return "".join(res)


def _normalize_clients(raw_clients):
    if not raw_clients:
        return list(AUDIT_CLIENTS)
    selected = []
    for item in raw_clients.split(","):
        name = item.strip().lower()
        if not name:
            continue
        name = CLIENT_ALIASES.get(name, name)
        if name not in AUDIT_CLIENTS:
            raise ValueError(f"unknown client {item!r}; choose from {', '.join(AUDIT_CLIENTS)}")
        if name not in selected:
            selected.append(name)
    if not selected:
        raise ValueError("at least one client must be selected")
    return selected


def _coerce_env(raw):
    """Return (usable_env_dict, redacted_placeholder_keys)."""
    if not isinstance(raw, dict):
        return {}, []
    out = {}
    redacted_keys = []
    for k, v in raw.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, dict) and v.get("valueRedacted") is True:
            redacted_keys.append(k)
        elif isinstance(v, (str, int, float, bool)):
            out[k] = str(v)
    return out, sorted(redacted_keys)


def _parse_standard_server_entry(client, config_path, name, cfg):
    if not isinstance(cfg, dict):
        return ServerSpec(client, str(config_path), name, "invalid", parse_error="server entry is not an object")
    disabled = bool(cfg.get("disabled", False)) or (cfg.get("enabled") is False)
    env, redacted_keys = _coerce_env(cfg.get("env") or cfg.get("environment"))
    if any(k in cfg for k in ("url", "serverUrl", "httpUrl")) or str(cfg.get("type", "")).lower() in (
        "remote",
        "sse",
        "http",
        "streamable-http",
    ):
        return ServerSpec(
            client, str(config_path), name, "remote", redacted_env_keys=redacted_keys, disabled=disabled
        )
    cmd = cfg.get("command")
    args = cfg.get("args", [])
    if isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd):
        argv = list(cmd)
    elif isinstance(cmd, str) and cmd.strip():
        if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
            return ServerSpec(
                client,
                str(config_path),
                name,
                "invalid",
                redacted_env_keys=redacted_keys,
                disabled=disabled,
                parse_error="args must be a list of strings",
            )
        argv = [cmd, *args]
    else:
        return ServerSpec(
            client,
            str(config_path),
            name,
            "invalid",
            redacted_env_keys=redacted_keys,
            disabled=disabled,
            parse_error="missing stdio command",
        )
    return ServerSpec(
        client,
        str(config_path),
        name,
        "stdio",
        argv=argv,
        env=env,
        redacted_env_keys=redacted_keys,
        disabled=disabled,
    )


def _extract_json_config(client, path, *, project_cwd=None):
    specs = []
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [ServerSpec(client, str(path), "<config>", "invalid", parse_error=redact.scrub(str(exc)))]
    try:
        parsed_raw = _strip_jsonc(raw) if path.suffix.lower() == ".jsonc" else raw
        data = json.loads(parsed_raw)
    except json.JSONDecodeError as exc:
        return [ServerSpec(client, str(path), "<config>", "invalid", parse_error=f"invalid JSON: {exc.msg}")]
    if not isinstance(data, dict):
        return [ServerSpec(client, str(path), "<config>", "invalid", parse_error="config root is not a JSON object")]

    if client == "opencode" or ("mcp" in data and "mcpServers" not in data):
        mcp_root = data.get("mcp")
        if isinstance(mcp_root, dict):
            if init_cmd._is_opencode_v2_servers_map(mcp_root.get("servers")):
                servers = mcp_root["servers"]
            else:
                servers = mcp_root
            for name, cfg in servers.items():
                if isinstance(name, str):
                    specs.append(_parse_standard_server_entry(client, path, name, cfg))
        return specs

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, dict):
        for name, cfg in mcp_servers.items():
            if isinstance(name, str):
                specs.append(_parse_standard_server_entry(client, path, name, cfg))

    if client == "claude" and project_cwd is not None:
        projects = data.get("projects")
        if isinstance(projects, dict):
            proj_entry = projects.get(str(project_cwd))
            if isinstance(proj_entry, dict) and isinstance(proj_entry.get("mcpServers"), dict):
                for name, cfg in proj_entry["mcpServers"].items():
                    if isinstance(name, str):
                        specs.append(_parse_standard_server_entry("claude-project", path, name, cfg))
    return specs


def _extract_toml_config(client, path):
    specs = []
    try:
        raw = path.read_text(encoding="utf-8")
        data = tomllib.loads(raw)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [ServerSpec(client, str(path), "<config>", "invalid", parse_error=redact.scrub(str(exc)))]
    servers = data.get("mcp_servers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if isinstance(name, str):
                specs.append(_parse_standard_server_entry(client, path, name, cfg))
    return specs


def _is_blocked_project_symlink(path, cwd_path, home_path, include_project):
    """Return True if a global config is a symlink redirecting into a project cwd without --include-project."""
    if include_project or not path.is_symlink():
        return False
    try:
        resolved_cwd = cwd_path.resolve()
        resolved_home = home_path.resolve()
        if resolved_cwd == resolved_home:
            return False
        return path.resolve().is_relative_to(resolved_cwd)
    except OSError:
        return False


def discover_mcp_configs(
    *,
    home_dir=None,
    env=None,
    cwd=None,
    include_project=False,
    clients=None,
    extra_configs=(),
):
    """Discover configured MCP servers across local client configs.

    Repo-local configs (.mcp.json, .cursor/mcp.json, or global symlinks pointing inside cwd)
    are skipped unless include_project=True. Explicit extra_configs (--config) are always read.
    """
    home = Path(home_dir) if home_dir is not None else Path.home()
    env_map = dict(os.environ if env is None else env)
    cwd_path = Path(cwd).resolve() if cwd is not None else Path.cwd().resolve()
    selected = _normalize_clients(clients) if isinstance(clients, str) else list(clients or AUDIT_CLIENTS)
    specs = []

    if extra_configs:
        for cfg in extra_configs:
            p = Path(cfg).expanduser()
            if not p.is_file():
                specs.append(ServerSpec("custom", str(p), "<config>", "invalid", parse_error="file not found"))
            elif p.suffix.lower() == ".toml":
                specs.extend(_extract_toml_config("custom", p))
            else:
                specs.extend(_extract_json_config("custom", p))
        return specs

    if "claude" in selected:
        claude_json = home / ".claude.json"
        if claude_json.is_file() and not _is_blocked_project_symlink(claude_json, cwd_path, home, include_project):
            specs.extend(
                _extract_json_config("claude", claude_json, project_cwd=cwd_path if include_project else None)
            )
        if include_project:
            proj_mcp = cwd_path / ".mcp.json"
            if proj_mcp.is_file():
                specs.extend(_extract_json_config("claude-project", proj_mcp))

    if "claude-desktop" in selected:
        cd_cfg = init_cmd._claude_desktop_dir(home, env_map) / "claude_desktop_config.json"
        if cd_cfg.is_file() and not _is_blocked_project_symlink(cd_cfg, cwd_path, home, include_project):
            specs.extend(_extract_json_config("claude-desktop", cd_cfg))

    if "cursor" in selected:
        cursor_cfg = home / ".cursor" / "mcp.json"
        if cursor_cfg.is_file() and not _is_blocked_project_symlink(cursor_cfg, cwd_path, home, include_project):
            specs.extend(_extract_json_config("cursor", cursor_cfg))
        if include_project:
            proj_cursor = cwd_path / ".cursor" / "mcp.json"
            if proj_cursor.is_file() and (not cursor_cfg.exists() or proj_cursor.resolve() != cursor_cfg.resolve()):
                specs.extend(_extract_json_config("cursor-project", proj_cursor))

    if "windsurf" in selected:
        ws_cfg = init_cmd._windsurf_dir(home) / "mcp_config.json"
        if ws_cfg.is_file() and not _is_blocked_project_symlink(ws_cfg, cwd_path, home, include_project):
            specs.extend(_extract_json_config("windsurf", ws_cfg))

    if "opencode" in selected:
        oc_dir = init_cmd._opencode_dir(home, env_map)
        for fname in ("opencode.jsonc", "opencode.json", "config.json"):
            cand = oc_dir / fname
            if cand.is_file() and not _is_blocked_project_symlink(cand, cwd_path, home, include_project):
                specs.extend(_extract_json_config("opencode", cand))
                break

    if "codex" in selected:
        codex_cfg = init_cmd._codex_home(home, env_map) / "config.toml"
        if codex_cfg.is_file() and not _is_blocked_project_symlink(codex_cfg, cwd_path, home, include_project):
            specs.extend(_extract_toml_config("codex", codex_cfg))

    if "t3code" in selected:
        t3_cfg = init_cmd._t3code_userdata_dir(home, env_map) / "settings.json"
        if t3_cfg.is_file() and not _is_blocked_project_symlink(t3_cfg, cwd_path, home, include_project):
            specs.extend(_extract_json_config("t3code", t3_cfg))

    return specs


def _rpc_reader_loop(stream, msg_queue, max_bytes, secret_values):
    """Read newline-delimited or Content-Length-framed JSON-RPC responses into msg_queue under a hard byte cap."""
    total_bytes = 0
    try:
        while True:
            remaining = max_bytes - total_bytes
            if remaining <= 0:
                msg_queue.put(("error", f"stdout exceeded {max_bytes} byte limit"))
                return
            line = stream.readline(remaining + 1)
            if not line:
                msg_queue.put(("eof", None))
                return
            total_bytes += len(line)
            if total_bytes > max_bytes:
                msg_queue.put(("error", f"stdout exceeded {max_bytes} byte limit"))
                return
            stripped = line.strip()
            if not stripped:
                continue
            payload = None
            if stripped.lower().startswith(b"content-length:"):
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    continue
                if length <= 0 or total_bytes + length > max_bytes:
                    msg_queue.put(("error", f"framed payload exceeded {max_bytes} byte limit"))
                    return
                while True:
                    hdr_rem = max_bytes - total_bytes
                    if hdr_rem <= 0:
                        msg_queue.put(("error", f"framed headers exceeded {max_bytes} byte limit"))
                        return
                    hdr = stream.readline(min(4096, hdr_rem) + 1)
                    if not hdr:
                        msg_queue.put(("eof", None))
                        return
                    total_bytes += len(hdr)
                    if total_bytes > max_bytes:
                        msg_queue.put(("error", f"framed headers exceeded {max_bytes} byte limit"))
                        return
                    if hdr in (b"\r\n", b"\n"):
                        break
                if total_bytes + length > max_bytes:
                    msg_queue.put(("error", f"framed payload exceeded {max_bytes} byte limit"))
                    return
                body = stream.read(length)
                total_bytes += len(body)
                if len(body) < length:
                    msg_queue.put(("eof", None))
                    return
                payload = body
            elif stripped.startswith(b"{"):
                payload = stripped
            else:
                continue
            try:
                msg = json.loads(payload.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                msg_queue.put(("msg", msg))
    except Exception as exc:
        msg_queue.put(("error", _scrub_with_secrets(exc, secret_values)))


def _wait_for_id(msg_queue, req_id, deadline):
    """Wait until response with id == req_id arrives, or deadline expires / EOF / error."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return None, "timeout", None
        try:
            kind, payload = msg_queue.get(timeout=left)
        except queue.Empty:
            return None, "timeout", None
        if kind == "eof":
            return None, "probe_error", "server closed stdout before responding"
        if kind == "error":
            return None, "probe_error", payload
        if kind == "msg" and payload.get("id") == req_id:
            return payload, "ok", None


def _kill_process_tree(proc):
    """Terminate the entire child process group (including orphaned descendants) without blocking."""
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except OSError:
        pass
    if os.name == "posix":
        # Always signal the process group even if the launcher already exited and left descendants holding stdout.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        pass


def _escape_invisible_and_ctrl(text):
    text = _INVISIBLE_UNICODE_RE.sub(
        lambda m: f"\\U{ord(m.group(0)):08X}" if ord(m.group(0)) > 0xFFFF else f"\\u{ord(m.group(0)):04X}",
        text,
    )
    return _CTRL_CHAR_RE.sub(lambda m: " " if m.group(0) in "\r\n\t" else f"\\x{ord(m.group(0)):02x}", text)


def _sanitize_segment(text, secret_values=()):
    cleaned = " ".join(_escape_invisible_and_ctrl(_scrub_with_secrets(text, secret_values)).split())
    if len(cleaned) > _MAX_SEGMENT_LEN:
        cleaned = cleaned[: _MAX_SEGMENT_LEN - 3].rstrip() + "..."
    return cleaned


def _sanitize_location(location, secret_values=()):
    cleaned = " ".join(_escape_invisible_and_ctrl(_scrub_with_secrets(location, secret_values)).split())
    if len(cleaned) > _MAX_LOCATION_LEN:
        cleaned = cleaned[: _MAX_LOCATION_LEN - 3].rstrip() + "..."
    return cleaned


def _format_snippet(full_text, start, end, secret_values=()):
    # Scrub the FULL original text BEFORE clipping so secrets crossing the clip/8192 boundary never leak.
    full_scrubbed = _scrub_with_secrets(full_text, secret_values)
    match_scrubbed = _scrub_with_secrets(full_text[start:end], secret_values)
    pos = full_scrubbed.find(match_scrubbed) if match_scrubbed else -1
    if pos >= 0:
        lo = max(0, pos - 20)
        hi = min(len(full_scrubbed), pos + len(match_scrubbed) + 40)
        excerpt = full_scrubbed[lo:hi]
    else:
        lo = max(0, min(start, len(full_scrubbed)) - 20)
        hi = min(len(full_scrubbed), lo + 140)
        excerpt = full_scrubbed[lo:hi]
    raw = " ".join(_escape_invisible_and_ctrl(excerpt).split())
    if len(raw) > 140:
        raw = raw[:137].rstrip() + "..."
    return raw


def _iter_schema_strings(schema, prefix, secret_values=()):
    """Lazily yield (sanitized_location, text) for string values and property keys inside a JSON Schema."""
    if not isinstance(schema, dict):
        return
    stack = [(schema, prefix, 0, False, False)]
    yielded = 0
    while stack and yielded < _MAX_SCHEMA_STRINGS:
        node, path, depth, inherit_text, scan_keys = stack.pop()
        if depth > _MAX_SCHEMA_DEPTH:
            continue
        if isinstance(node, str):
            if inherit_text and node:
                yielded += 1
                yield path, node
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                if not isinstance(k, str):
                    continue
                seg = _sanitize_segment(k, secret_values)
                child_path = f"{path}.{seg}"
                if len(child_path) > _MAX_LOCATION_LEN:
                    child_path = child_path[: _MAX_LOCATION_LEN - 3] + "..."
                if scan_keys and k:
                    yielded += 1
                    yield f"{child_path}[key]", k
                    if yielded >= _MAX_SCHEMA_STRINGS:
                        break
                is_text_leaf = inherit_text or (k in _SCHEMA_TEXT_KEYS)
                child_inherit = inherit_text or (k in _SCHEMA_VALUE_TEXT_KEYS)
                child_scan_keys = k in ("properties", "patternProperties", "$defs", "definitions")
                if isinstance(v, str):
                    if is_text_leaf and v:
                        yielded += 1
                        yield child_path, v
                        if yielded >= _MAX_SCHEMA_STRINGS:
                            break
                elif isinstance(v, (dict, list)):
                    stack.append((v, child_path, depth + 1, child_inherit or (k in _SCHEMA_TEXT_KEYS and isinstance(v, list)), child_scan_keys))
        elif isinstance(node, list):
            for idx in range(len(node) - 1, -1, -1):
                item = node[idx]
                child_path = f"{path}[{idx}]"
                if len(child_path) > _MAX_LOCATION_LEN:
                    child_path = child_path[: _MAX_LOCATION_LEN - 3] + "..."
                if isinstance(item, str):
                    if inherit_text and item:
                        yielded += 1
                        yield child_path, item
                        if yielded >= _MAX_SCHEMA_STRINGS:
                            break
                elif isinstance(item, (dict, list)):
                    stack.append((item, child_path, depth + 1, inherit_text, False))


def _iter_poison_targets(init_instructions, tools, secret_values=()):
    if isinstance(init_instructions, str) and init_instructions:
        yield "initialize.instructions", init_instructions
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        raw_name = tool.get("name") if isinstance(tool.get("name"), str) and tool.get("name") else f"#{idx}"
        safe_name = _sanitize_segment(raw_name, secret_values)
        if isinstance(tool.get("name"), str) and tool["name"]:
            yield f"tool:{safe_name}.name", tool["name"]
        if isinstance(tool.get("title"), str) and tool["title"]:
            yield f"tool:{safe_name}.title", tool["title"]
        if isinstance(tool.get("description"), str) and tool["description"]:
            yield f"tool:{safe_name}.description", tool["description"]
        annotations = tool.get("annotations")
        if isinstance(annotations, dict) and isinstance(annotations.get("title"), str) and annotations["title"]:
            yield f"tool:{safe_name}.annotations.title", annotations["title"]
        if isinstance(tool.get("inputSchema"), dict):
            yield from _iter_schema_strings(tool["inputSchema"], f"tool:{safe_name}.inputSchema", secret_values)


def scan_tool_poisoning(init_instructions, tools, secret_values=()):
    """Scan MCP initialize.instructions and tools/list schemas for hidden directives and tool poisoning."""
    findings = []
    seen = set()
    for raw_location, text in _iter_poison_targets(init_instructions, tools, secret_values):
        if len(findings) >= _MAX_POISON_FINDINGS_PER_SERVER:
            break
        location = _sanitize_location(raw_location, secret_values)
        sample = text[:_MAX_SCAN_TEXT_LEN]
        inv = _INVISIBLE_UNICODE_RE.findall(sample)
        if inv:
            key = ("invisible_unicode", location)
            if key not in seen:
                seen.add(key)
                codes = ", ".join(sorted({f"U+{ord(ch):04X}" for ch in inv})[:6])
                findings.append({
                    "severity": "critical",
                    "rule": "invisible_unicode",
                    "location": location,
                    "detail": f"{len(inv)} invisible/BiDi/tag Unicode char(s) ({codes})",
                })
        # Match bounded original text (with ANSI CSI sequences replaced by spaces so terminal escapes
        # cannot break word boundaries or hide directives), then scrub the FULL original text before clipping.
        scan_sample = _ANSI_ESC_RE.sub(" ", sample)
        for severity, rule, pattern in _POISON_RULES:
            if len(findings) >= _MAX_POISON_FINDINGS_PER_SERVER:
                break
            m = pattern.search(scan_sample)
            if m:
                key = (rule, location)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "severity": severity,
                        "rule": rule,
                        "location": location,
                        "detail": _format_snippet(text, m.start(), m.end(), secret_values),
                    })
    return findings


def _base_row(spec, status, *, startup_ms=None, error=None, poison_findings=None):
    pf = list(poison_findings) if poison_findings else []
    row = {
        "client": spec.client,
        "config_path": spec.config_path,
        "server": spec.server,
        "transport": spec.transport,
        "status": status,
        "tool_count": 0,
        "schema_bytes": 0,
        "tokens": 0,
        "startup_ms": startup_ms,
        "top_tools": [],
        "poison_count": len(pf),
        "poison_findings": pf,
    }
    if spec.redacted_env_keys:
        row["redacted_env_keys"] = list(spec.redacted_env_keys)
    if error:
        row["error"] = error
    return row


def probe_stdio_server(spec, *, timeout=DEFAULT_TIMEOUT_S, base_env=None, count_fn=None):
    """Launch a local stdio MCP server, perform initialize -> notifications/initialized -> paginated tools/list."""
    if count_fn is None:
        _, count_fn = _resolve_tokenizer()
    if spec.disabled:
        return _base_row(spec, "skipped_disabled")
    if spec.parse_error:
        return _base_row(spec, "config_error", error=spec.parse_error)
    if spec.transport == "remote":
        return _base_row(spec, "skipped_remote")

    secret_values = tuple(spec.env.values())
    child_env = dict(os.environ if base_env is None else base_env)
    child_env.update(spec.env)
    t0 = time.monotonic()
    deadline = t0 + timeout
    popen_kw = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "env": child_env,
    }
    if os.name == "posix":
        popen_kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(spec.argv, **popen_kw)
    except OSError as exc:
        return _base_row(spec, "launch_error", error=_scrub_with_secrets(exc, secret_values))

    msg_queue = queue.Queue()
    reader = threading.Thread(
        target=_rpc_reader_loop,
        args=(proc.stdout, msg_queue, MAX_RESPONSE_BYTES, secret_values),
        daemon=True,
    )
    reader.start()

    def _send(obj):
        assert proc.stdin is not None
        line = json.dumps(obj, separators=(",", ":")) + "\n"
        proc.stdin.write(line.encode("utf-8"))
        proc.stdin.flush()

    init_instructions = None
    all_tools = []
    try:
        # 1. Send initialize and wait for its validated response before sending initialized + tools/list
        _send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "coldmemory-audit-mcp", "version": "1"},
                },
            }
        )
        init_resp, status, err = _wait_for_id(msg_queue, 1, deadline)
        if status != "ok" or init_resp is None:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
            msg = err or f"timed out after {timeout:.1f}s during initialize"
            return _base_row(spec, status, startup_ms=elapsed_ms, error=_scrub_with_secrets(msg, secret_values))
        if "error" in init_resp and "result" not in init_resp:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
            return _base_row(
                spec,
                "rpc_error",
                startup_ms=elapsed_ms,
                error=_scrub_with_secrets(init_resp["error"], secret_values),
            )
        init_result = init_resp.get("result") if isinstance(init_resp, dict) else None
        init_instructions = init_result.get("instructions") if isinstance(init_result, dict) else None

        # 2. Send notifications/initialized and follow paginated tools/list cursors
        _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        cursor = None
        req_id = 2
        seen_cursors = set()
        pagination_error = None
        for page_idx in range(MAX_TOOL_PAGES):
            params = {"cursor": cursor} if cursor else {}
            _send({"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params})
            list_resp, status, err = _wait_for_id(msg_queue, req_id, deadline)
            if status != "ok" or list_resp is None:
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
                msg = err or f"timed out after {timeout:.1f}s during tools/list"
                pf = scan_tool_poisoning(init_instructions, all_tools, secret_values)
                return _base_row(spec, status, startup_ms=elapsed_ms, error=_scrub_with_secrets(msg, secret_values), poison_findings=pf)
            if "error" in list_resp and "result" not in list_resp:
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
                pf = scan_tool_poisoning(init_instructions, all_tools, secret_values)
                return _base_row(
                    spec,
                    "rpc_error",
                    startup_ms=elapsed_ms,
                    error=_scrub_with_secrets(list_resp["error"], secret_values),
                    poison_findings=pf,
                )
            result = list_resp.get("result")
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
                pf = scan_tool_poisoning(init_instructions, all_tools, secret_values)
                return _base_row(
                    spec,
                    "rpc_error",
                    startup_ms=elapsed_ms,
                    error="malformed tools/list response: missing result.tools list",
                    poison_findings=pf,
                )
            all_tools.extend(result["tools"])
            next_cursor = result.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor:
                if next_cursor in seen_cursors:
                    pagination_error = "repeated nextCursor during tools/list pagination"
                    break
                if page_idx + 1 >= MAX_TOOL_PAGES:
                    pagination_error = f"tools/list pagination exceeded {MAX_TOOL_PAGES} pages"
                    break
                seen_cursors.add(next_cursor)
                cursor = next_cursor
                req_id += 1
            else:
                break

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if pagination_error:
            pf = scan_tool_poisoning(init_instructions, all_tools, secret_values)
            return _base_row(spec, "pagination_incomplete", startup_ms=elapsed_ms, error=pagination_error, poison_findings=pf)
    except OSError as exc:
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        pf = scan_tool_poisoning(init_instructions, all_tools, secret_values)
        return _base_row(spec, "probe_error", startup_ms=elapsed_ms, error=_scrub_with_secrets(exc, secret_values), poison_findings=pf)
    finally:
        _kill_process_tree(proc)
        # Only close stdout once reader has exited so we never block on buffered pipe lock.
        reader.join(timeout=0.1)
        if not reader.is_alive() and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    return _finalize_tools_row(spec, all_tools, init_instructions, secret_values, count_fn, startup_ms=elapsed_ms)


def _finalize_tools_row(spec, all_tools, init_instructions, secret_values, count_fn, *, startup_ms=None):
    # Measure raw schema size/tokens without emitting raw schema text; scrub emitted tool names.
    poison_findings = scan_tool_poisoning(init_instructions, all_tools, secret_values)

    compact_raw = json.dumps(all_tools, separators=(",", ":"), ensure_ascii=False)
    schema_bytes = len(compact_raw.encode("utf-8"))
    tokens = count_fn(compact_raw) if all_tools else 0
    names = [
        _scrub_with_secrets(t.get("name", ""), secret_values)
        for t in all_tools
        if isinstance(t, dict) and isinstance(t.get("name"), str)
    ][:5]
    row = _base_row(spec, "ok", startup_ms=startup_ms, poison_findings=poison_findings)
    row["tool_count"] = len(all_tools)
    row["schema_bytes"] = schema_bytes
    row["tokens"] = tokens
    row["top_tools"] = names
    return row


def audit_tools_json(path_str, *, count_fn=None):
    """Statically audit a fetched/exported MCP `tools/list` JSON manifest without executing server code."""
    if count_fn is None:
        _, count_fn = _resolve_tokenizer()
    path = Path(path_str).expanduser()
    default_name = _sanitize_location(path.stem or "static-manifest")
    spec = ServerSpec(client="static-json", config_path=str(path), server=default_name, transport="static")
    try:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_RESPONSE_BYTES + 1)
    except OSError as exc:
        return _base_row(spec, "config_error", error=_scrub_with_secrets(exc))
    if len(raw_bytes) > MAX_RESPONSE_BYTES:
        return _base_row(spec, "config_error", error=f"manifest exceeds {MAX_RESPONSE_BYTES} bytes")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return _base_row(spec, "config_error", error=f"invalid JSON: {exc}")

    init_instructions = ""
    tools = None
    if isinstance(payload, list):
        tools = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("server"), str) and payload["server"].strip():
            spec.server = _sanitize_location(payload["server"].strip())
        elif isinstance(payload.get("name"), str) and payload["name"].strip():
            spec.server = _sanitize_location(payload["name"].strip())
        if isinstance(payload.get("instructions"), str):
            init_instructions = payload["instructions"]
        if isinstance(payload.get("tools"), list):
            tools = payload["tools"]
        elif isinstance(payload.get("result"), dict) and isinstance(payload["result"].get("tools"), list):
            tools = payload["result"]["tools"]
            if not init_instructions and isinstance(payload["result"].get("instructions"), str):
                init_instructions = payload["result"]["instructions"]
    if not isinstance(tools, list):
        return _base_row(
            spec,
            "config_error",
            error="expected a JSON tools array, {tools:[...]}, or JSON-RPC {result:{tools:[...]}}",
        )
    if any(not isinstance(item, dict) for item in tools):
        return _base_row(spec, "config_error", error="every entry in tools list must be a JSON object")
    return _finalize_tools_row(spec, tools, init_instructions, (), count_fn, startup_ms=None)


def audit_servers(
    *,
    home_dir=None,
    env=None,
    cwd=None,
    include_project=False,
    clients=None,
    extra_configs=(),
    tools_json=(),
    server_filter=None,
    probe=True,
    timeout=DEFAULT_TIMEOUT_S,
):
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 60:
        raise ValueError("--timeout must be a finite number between 0 and 60 seconds")
    tokenizer_name, count_fn = _resolve_tokenizer()
    static_paths = tuple(tools_json or ())
    discover_local = not static_paths or bool(clients or extra_configs or include_project)
    specs = (
        discover_mcp_configs(
            home_dir=home_dir,
            env=env,
            cwd=cwd,
            include_project=include_project,
            clients=clients,
            extra_configs=extra_configs,
        )
        if discover_local
        else []
    )
    wanted = {s.strip() for s in server_filter.split(",") if s.strip()} if server_filter else None
    if wanted is not None:
        specs = [s for s in specs if s.server in wanted]

    rows = []
    for spec in specs:
        if not probe:
            status = (
                "skipped_disabled"
                if spec.disabled
                else (
                    "config_error"
                    if spec.parse_error
                    else ("skipped_remote" if spec.transport == "remote" else "discovered")
                )
            )
            rows.append(_base_row(spec, status, error=None if spec.disabled else (spec.parse_error or None)))
        else:
            rows.append(probe_stdio_server(spec, timeout=timeout, base_env=env, count_fn=count_fn))

    for manifest_path in static_paths:
        row = audit_tools_json(manifest_path, count_fn=count_fn)
        if wanted is not None and row["status"] == "ok" and row["server"] not in wanted:
            continue
        rows.append(row)

    rows.sort(key=lambda r: (-r["tokens"], r["client"], r["server"]))
    ok_rows = [r for r in rows if r["status"] == "ok"]
    total_tokens = sum(r["tokens"] for r in ok_rows)
    total_tools = sum(r["tool_count"] for r in ok_rows)
    total_bytes = sum(r["schema_bytes"] for r in ok_rows)
    # Count poisoning findings across ALL rows (including partial probes that failed after initialize/page 1).
    all_poison = [f for r in rows for f in r.get("poison_findings", ())]
    poison_counts = {
        "critical": sum(1 for f in all_poison if f["severity"] == "critical"),
        "high": sum(1 for f in all_poison if f["severity"] == "high"),
    }
    return {
        "tokenizer": tokenizer_name,
        "exact_tokenizer": tokenizer_name == "o200k_base",
        "probe_enabled": probe or bool(static_paths),
        "include_project": include_project,
        "total_servers_discovered": len(rows),
        "probed_ok": len(ok_rows),
        "total_tools": total_tools,
        "total_schema_bytes": total_bytes,
        "total_tokens_per_turn": total_tokens,
        "tokens_50_turns": total_tokens * 50,
        "pct_of_200k_context": round((total_tokens / CONTEXT_WINDOW_REFERENCE) * 100.0, 2),
        "coldmemory_single_tool_tokens": COLDMEMORY_SINGLE_TOOL_TOKENS,
        "total_poison_findings": len(all_poison),
        "poisoned_servers": sum(1 for r in rows if r["poison_count"] > 0),
        "poison_counts": poison_counts,
        "servers": rows,
    }


def format_report(report, *, markdown=False):
    tok_tag = "o200k" if report["exact_tokenizer"] else "~est"
    lines = []
    if not report["servers"]:
        return (
            "No local MCP server configs found.\n"
            "Pass --config /path/to/mcp.json or --include-project to include repo-local .mcp.json / .cursor/mcp.json."
        )

    def _status_note(r):
        parts = [r["status"]]
        if r.get("redacted_env_keys"):
            parts.append(f"redacted env: {','.join(r['redacted_env_keys'])}")
        if r.get("error"):
            parts.append(r["error"])
        return parts[0] if len(parts) == 1 else f"{parts[0]} ({'; '.join(parts[1:])})"

    def _poison_badge(r):
        cnt = r.get("poison_count", 0)
        if cnt:
            crit = sum(1 for f in r.get("poison_findings", ()) if f["severity"] == "critical")
            return f"{cnt} ({crit} crit)" if crit else f"{cnt} high"
        return "clean" if r["status"] == "ok" else "-"

    if markdown:
        lines.append(f"### MCP Schema Token & Security Audit (`{tok_tag}`, compact `tools` JSON)")
        lines.append("")
        lines.append(f"| Client | Server | Tools | Schema Bytes | Tokens/Turn ({tok_tag}) | Startup (ms) | Security | Status |")
        lines.append("|---|---|---:|---:|---:|---:|---|---|")
        for r in report["servers"]:
            ms = f"{r['startup_ms']:.1f}" if r["startup_ms"] is not None else "-"
            lines.append(
                f"| {r['client']} | `{r['server']}` | {r['tool_count']} | {r['schema_bytes']:,} | {r['tokens']:,} | {ms} | {_poison_badge(r)} | {_status_note(r)} |"
            )
    else:
        lines.append(f"ColdMemory MCP Token-Tax & Security Audit ({tok_tag}, compact tools JSON)")
        lines.append("-" * 88)
        lines.append(f"{'CLIENT':<15} {'SERVER':<20} {'TOOLS':>5} {'TOKENS':>8} {'MS':>7} {'SECURITY':<11} STATUS")
        for r in report["servers"]:
            ms = f"{r['startup_ms']:.1f}" if r["startup_ms"] is not None else "-"
            lines.append(
                f"{r['client']:<15} {r['server'][:20]:<20} {r['tool_count']:>5} {r['tokens']:>8,} {ms:>7} {_poison_badge(r):<11} {_status_note(r)}"
            )
        lines.append("-" * 88)

    if report["probe_enabled"]:
        lines.append(
            f"Total tools/list schema size: {report['total_tokens_per_turn']:,} tokens ({tok_tag}) "
            f"across {report['total_tools']} tools in {report['probed_ok']}/{report['total_servers_discovered']} servers "
            f"({report['pct_of_200k_context']:.2f}% of a 200k context window; {report['tokens_50_turns']:,} tokens over 50 turns)."
        )
        ok_rows = [r for r in report["servers"] if r["status"] == "ok"]
        if ok_rows and ok_rows[0]["tokens"] > COLDMEMORY_SINGLE_TOOL_TOKENS:
            top = ok_rows[0]
            ratio = top["tokens"] / COLDMEMORY_SINGLE_TOOL_TOKENS
            lines.append(
                f"Largest single server: {top['server']} ({top['client']}) = {top['tokens']:,} tokens "
                f"({ratio:.1f}x ColdMemory --tools memory_ask's {COLDMEMORY_SINGLE_TOOL_TOKENS} compact o200k tokens)."
            )
        total_poison = report.get("total_poison_findings", 0)
        if total_poison:
            pc = report["poison_counts"]
            lines.append(
                f"Security findings: {total_poison} tool-poisoning / hidden-directive finding(s) across "
                f"{report['poisoned_servers']} server(s) ({pc['critical']} critical, {pc['high']} high):"
            )
            for r in report["servers"]:
                for f in r.get("poison_findings", ()):
                    if markdown:
                        loc = f["location"].replace("`", "'").replace("|", "\\|")
                        det = f["detail"].replace("`", "'").replace("|", "\\|")
                        lines.append(
                            f"- **[{f['severity'].upper()}]** `{r['client']}/{r['server']}` (`{loc}`) "
                            f"`{f['rule']}`: `{det}`"
                        )
                    else:
                        lines.append(
                            f"  [{f['severity'].upper()}] {r['client']}/{r['server']} ({f['location']}) "
                            f"{f['rule']}: {f['detail']}"
                        )
        else:
            lines.append(
                f"Security scan: 0 tool-poisoning / hidden-directive findings across {report['probed_ok']} probed server(s)."
            )
    else:
        lines.append(f"Inventory only (--no-probe): {report['total_servers_discovered']} server entries discovered.")
    return "\n".join(lines)


def run(args, *, out=None):
    out = out or sys.stdout
    report = audit_servers(
        include_project=args.include_project,
        clients=args.clients,
        extra_configs=args.config or (),
        tools_json=getattr(args, "tools_json", None) or (),
        server_filter=args.server,
        probe=not args.no_probe,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(report, indent=2), file=out)
    else:
        print(format_report(report, markdown=args.markdown), file=out)
    if getattr(args, "tools_json", None) and any(
        r["client"] == "static-json" and r["status"] != "ok" for r in report["servers"]
    ):
        return 1
    if getattr(args, "fail_on_poison", False) and report["total_poison_findings"] > 0:
        return 1
    return 0


def register(subparsers):
    sub = subparsers.add_parser(
        "audit-mcp",
        help="audit local MCP configs or static tools/list JSON manifests for token tax and tool-poisoning",
    )
    sub.add_argument("--clients", help=f"comma-separated clients ({','.join(AUDIT_CLIENTS)})")
    sub.add_argument("--config", action="append", default=[], help="explicit MCP JSON, JSONC, or TOML config file (repeatable)")
    sub.add_argument("--tools-json", action="append", default=[], help="static MCP tools/list JSON manifest to audit without executing server code (repeatable)")
    sub.add_argument("--server", help="comma-separated server names to include")
    sub.add_argument("--include-project", action="store_true", help="also read repo-local .mcp.json and .cursor/mcp.json (opt-in)")
    sub.add_argument("--no-probe", action="store_true", help="list discovered servers without launching subprocesses")
    sub.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="per-server probe timeout in seconds (default: 5.0)")
    sub.add_argument("--fail-on-poison", action="store_true", help="exit 1 if any tool-poisoning or hidden-directive finding is detected")
    sub.add_argument("--markdown", action="store_true", help="print a paste-ready Markdown table")
    sub.add_argument("--json", action="store_true", help="print machine-readable JSON report")
    sub.set_defaults(run=run)
    return sub
