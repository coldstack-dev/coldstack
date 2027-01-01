"""Run verified cartridges on llama-server and route `model: "cold/<id>"` to the right LoRA."""

import contextlib
import http.client
import io
import json
import math
import os
import re
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, ip_address
from pathlib import Path

from cold_cartridge import bundle, pipeline, webui
from cold_cartridge.bridge import STAGE_BRIDGES

LOOPBACK = str(IPv4Address(socket.INADDR_LOOPBACK))
PREFIX = "cold/"
SELECT_PREFIX = "cartridge:"
BASE_ALIASES = frozenset(("base", "none"))
CARTRIDGE_HEADER = "X-Cold-Cartridge"
ROUTED = ("/v1/chat/completions", "/v1/completions")
BODY_LIMIT = 32 << 20
READ_TIMEOUT = 30
BACKEND_TIMEOUT = 600
MAX_CLIENTS = 32
STARTUP_TIMEOUT = 600
STOP_GRACE = 10
SWITCH_TIMEOUT = 120.0
LOCAL_NAMES = frozenset(("localhost", LOOPBACK, "::1"))
STOP_SIGNALS = tuple(getattr(signal, name) for name in ("SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, name))

COMMON_FLAGS = frozenset("""
--swa-full --perf --no-perf -e --escape --no-escape -kvo --kv-offload -nkvo --no-kv-offload
--repack -nr --no-repack --no-host --mmap --no-mmap --mlock --check-tensors
--op-offload --no-op-offload -cmoe --cpu-moe --ignore-eos -bs --backend-sampling
--jinja --no-jinja --reasoning-preserve --no-reasoning-preserve
--skip-chat-parsing --no-skip-chat-parsing --prefill-assistant --no-prefill-assistant
--log-disable -v --verbose --log-verbose --log-prefix --no-log-prefix
--log-timestamps --no-log-timestamps --offline --warmup --no-warmup
--context-shift --no-context-shift -sp --special
""".split())

COMMON_VALUES = frozenset("""
-t --threads -tb --threads-batch -C --cpu-mask -Cr --cpu-range --cpu-strict --prio --poll
-Cb --cpu-mask-batch -Crb --cpu-range-batch --cpu-strict-batch --prio-batch --poll-batch --numa
-c --ctx-size -n --predict --n-predict -b --batch-size -ub --ubatch-size --keep
-fa --flash-attn --rope-scaling --rope-scale --rope-freq-base --rope-freq-scale
--yarn-orig-ctx --yarn-ext-factor --yarn-attn-factor --yarn-beta-slow --yarn-beta-fast
-ctk --cache-type-k -ctv --cache-type-v -lm --load-mode -lzm --lazy-mode
-dev --device -ngl --gpu-layers --n-gpu-layers -sm --split-mode -ts --tensor-split -mg --main-gpu
-ncmoe --n-cpu-moe --moe-cache-mib -ncffn --n-cpu-ffn -fit --fit -fitt --fit-target -fitc --fit-ctx
-s --seed --samplers --sampler-seq --sampling-seq --temp --temperature --top-k --top-p --min-p
--top-nsigma --top-n-sigma --xtc-probability --xtc-threshold --typical --typical-p
--repeat-last-n --repeat-penalty --presence-penalty --frequency-penalty
--dry-multiplier --dry-base --dry-allowed-length --dry-penalty-last-n --dry-sequence-breaker
--adaptive-target --adaptive-decay --dynatemp-range --dynatemp-exp
--mirostat --mirostat-lr --mirostat-ent -l --logit-bias --grammar -j --json-schema
--reasoning-format -rea --reasoning --reasoning-effort --reasoning-budget --reasoning-budget-message
--chat-template --chat-template-kwargs --log-colors -lv --verbosity --log-verbosity
""".split())

SERVER_FLAGS = COMMON_FLAGS | frozenset("""
-cb --cont-batching -nocb --no-cont-batching -kvu --kv-unified -no-kvu --no-kv-unified
--cache-prompt --no-cache-prompt --cache-idle-slots --no-cache-idle-slots
--no-webui --no-ui --no-slots
""".split())

SERVER_VALUES = COMMON_VALUES | frozenset("""
-np --parallel --kv-unified-per-slot -cram --cache-ram --cache-reuse -sps --slot-prompt-similarity
-to --timeout --sse-ping-interval --threads-http --sleep-idle-seconds
""".split())

CLI_FLAGS = COMMON_FLAGS | frozenset("""
--no-display-prompt --display-prompt --simple-io -st --single-turn
--no-cnv --no-conversation -cnv --conversation
""".split())

CLI_VALUES = COMMON_VALUES | frozenset("""
-p --prompt -sys --system-prompt -r --reverse-prompt -co --color
""".split())


class ServeError(RuntimeError):
    pass


class SwitchTimeout(ServeError):
    pass


class _RequestTimeout(Exception):
    pass


_defer_depth = 0
_deferred_signal = False


def _record_interrupt(signum, frame):
    global _deferred_signal
    _deferred_signal = True


@contextlib.contextmanager
def defer_interrupts(*, reraise=True):
    global _defer_depth, _deferred_signal
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    prev = {s: signal.signal(s, _record_interrupt) for s in (signal.SIGINT, *STOP_SIGNALS)}
    _defer_depth += 1
    try:
        yield
    finally:
        for s, h in prev.items():
            signal.signal(s, h)
        _defer_depth -= 1
        if _defer_depth == 0:
            pending = _deferred_signal
            _deferred_signal = False
            if pending and reraise:
                raise KeyboardInterrupt


MAX_STACK_ADAPTERS = 4
MAX_PIPELINE_STAGES = 3
MAX_LORA_SCALE = 2.0
MAX_STAGE_TEXT = 16_384
MAX_STAGE_PREV_REFS = 4
MAX_RENDERED_STAGE_TEXT = 131_072
STAGE_KEYS = ("cold_stage_bridge", "cold_stage_user_templates", "cold_stage_system_prompts")


def routes(verified):
    table = {}
    for slot, cartridge in enumerate(verified):
        name = PREFIX + cartridge.manifest["id"]
        if name in table:
            raise ServeError(f"two cartridges share the id {cartridge.manifest['id']!r}")
        table[name] = slot
    return table


def _lookup_slot(raw_id, table):
    """Return the adapter slot for a name, or None for the base model alone ('base' or 'none')."""
    key = raw_id.strip()
    if key.startswith(SELECT_PREFIX):
        key = key[len(SELECT_PREFIX):].strip()
    if not key:
        raise ServeError("empty cartridge id in model specification")
    if key in table:
        return table[key]
    prefixed = PREFIX + key if not key.startswith(PREFIX) else key
    if prefixed in table:
        return table[prefixed]
    if prefixed[len(PREFIX):].lower() in BASE_ALIASES:
        return None
    raise ServeError(f"unknown model {raw_id!r}; use one of {sorted(table)} or 'base'")


def parse_model_spec(model_spec, table):
    """Parse single ('cold/a', 'a', 'cartridge:a'), base-only ('base', 'none'), simultaneous
    ('a+b', 'base+a', 'a@1.0+b@0.75'), or sequential ('a>>b') specs.

    Returns a list of pipeline stages; each stage is a list of (slot, scale) tuples, empty for the base alone.
    """
    if not isinstance(model_spec, str) or not model_spec.strip():
        raise ServeError(f"model must be a string; use one of {sorted(table)}")
    raw_stages = model_spec.split(">>")
    if len(raw_stages) > MAX_PIPELINE_STAGES:
        raise ServeError(f"sequential pipeline exceeds maximum of {MAX_PIPELINE_STAGES} stages")
    stages = []
    for stage_text in raw_stages:
        stage_text = stage_text.strip()
        if not stage_text:
            raise ServeError(f"empty pipeline stage in model {model_spec!r}")
        if stage_text.startswith(PREFIX) and "+" in stage_text:
            # Allow 'cold/a+b' as shorthand for 'cold/a+cold/b'
            stage_text = stage_text[len(PREFIX):]
        parts = [p.strip() for p in stage_text.split("+")]
        if len(parts) > MAX_STACK_ADAPTERS:
            raise ServeError(f"simultaneous LoRA stack exceeds maximum of {MAX_STACK_ADAPTERS} adapters")
        seen_slots = set()
        stage_loras = []
        for part in parts:
            if not part:
                raise ServeError(f"empty adapter term in model {model_spec!r}")
            if "@" in part:
                name_part, scale_part = part.rsplit("@", 1)
                try:
                    scale = float(scale_part)
                except ValueError:
                    raise ServeError(f"invalid LoRA scale {scale_part!r} in model {model_spec!r}") from None
                if not math.isfinite(scale) or not (0.0 <= scale <= MAX_LORA_SCALE):
                    raise ServeError(f"LoRA scale must be finite and in [0.0, {MAX_LORA_SCALE}], got {scale!r}")
            else:
                name_part, scale = part, 1.0
            slot = _lookup_slot(name_part, table)
            if slot is None:
                continue
            if slot in seen_slots:
                raise ServeError(f"duplicate adapter {name_part!r} in simultaneous stack {model_spec!r}")
            seen_slots.add(slot)
            stage_loras.append((slot, scale))
        stages.append(stage_loras)
    return stages


def _adapter_key(stage_loras):
    return tuple(sorted((slot, scale) for slot, scale in stage_loras if scale))


def switch_tracker():
    """Return a per-adapter-key gate that tracks switches and serializes cross-adapter dispatch.

    Same-adapter requests run concurrently; a request targeting a different adapter waits for
    in-flight requests of the previous adapter to complete so backend arrival order cannot bypass
    the `cache_prompt: false` switch guard. A wait longer than SWITCH_TIMEOUT raises SwitchTimeout.
    """
    cond = threading.Condition()
    state = {"last": None, "has_last": False, "inflight": 0, "switching": False}

    class _Guard:
        def __init__(self, stage_loras):
            self._key = _adapter_key(stage_loras)
            self._entered = False
            self._owns_switch = False

        def __enter__(self):
            with cond:
                if not cond.wait_for(lambda: state["inflight"] == 0 or state["last"] == self._key, SWITCH_TIMEOUT):
                    raise SwitchTimeout("another cartridge is still answering; try again in a moment")
                changed = state["has_last"] and state["last"] != self._key
                if changed:
                    state["switching"] = True
                    self._owns_switch = True
                must_disable = changed or state["switching"]
                state["last"] = self._key
                state["has_last"] = True
                state["inflight"] += 1
                self._entered = True
                return must_disable

        def __exit__(self, exc_type, exc, tb):
            if self._entered:
                with cond:
                    if self._owns_switch:
                        state["switching"] = False
                    state["inflight"] -= 1
                    if state["inflight"] == 0:
                        cond.notify_all()
            return False

    def guard(stage_loras):
        return _Guard(stage_loras)

    return guard


def _lora_payload(stage_loras, count):
    scale_by_slot = dict(stage_loras)
    return [{"id": i, "scale": float(scale_by_slot.get(i, 0.0))} for i in range(count)]


def apply_prompt_profile(body, profile):
    """Apply signed manifest prompt_profile defaults to a chat request unless caller opted out via cold_raw."""
    out = dict(body)
    cold_raw = bool(out.pop("cold_raw", False))
    if cold_raw or not profile:
        return out
    if "system_prompt" in profile and isinstance(out.get("messages"), list):
        msgs = list(out["messages"])
        has_system = any(isinstance(m, dict) and m.get("role") == "system" for m in msgs)
        if not has_system:
            msgs.insert(0, {"role": "system", "content": profile["system_prompt"]})
            out["messages"] = msgs
    for key in ("temperature", "top_p", "max_tokens", "stop"):
        if key in profile and key not in out:
            out[key] = profile[key]
    if "enable_thinking" in profile:
        ctk = dict(out.get("chat_template_kwargs") or {}) if isinstance(out.get("chat_template_kwargs"), dict) else {}
        if "enable_thinking" not in ctk:
            ctk["enable_thinking"] = profile["enable_thinking"]
            out["chat_template_kwargs"] = ctk
    return out


def _post_backend_json(backend, path, payload, timeout=600):
    encoded = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        backend.rstrip("/") + path,
        data=encoded,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, resp.headers.get("Content-Type", "application/json"), raw


def _render_stage_template(template, prev):
    """Put `prev` where the literal `{prev}` is, or after a blank line when it is absent.

    Never uses str.format, so other braces (`{prev.__class__}`, JSON) stay as written.
    Enforces a projected output limit before allocating the rendered string.
    """
    if not isinstance(template, str) or len(template) > MAX_STAGE_TEXT:
        raise ServeError(f"stage user template must be a string of at most {MAX_STAGE_TEXT} characters")
    count = template.count("{prev}")
    if count > MAX_STAGE_PREV_REFS:
        raise ServeError(
            f"stage user template may contain at most {MAX_STAGE_PREV_REFS} '{{prev}}' placeholders"
        )
    projected = (
        len(template) + count * (len(prev) - len("{prev}"))
        if count
        else len(template) + 2 + len(prev)
    )
    if projected > MAX_RENDERED_STAGE_TEXT:
        raise ServeError(
            f"rendered stage user prompt ({projected} chars) exceeds limit of {MAX_RENDERED_STAGE_TEXT} characters"
        )
    if count:
        return template.replace("{prev}", prev)
    return f"{template}\n\n{prev}"


def _check_text(value, key):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > MAX_STAGE_TEXT:
        raise ServeError(f"{key} entries must be null or strings of at most {MAX_STAGE_TEXT} characters")
    return value or None


def _check_template(value, key):
    text = _check_text(value, key)
    if text is not None and text.count("{prev}") > MAX_STAGE_PREV_REFS:
        raise ServeError(
            f"{key} entries may contain at most {MAX_STAGE_PREV_REFS} '{{prev}}' placeholders"
        )
    return text


def _check_bridge(value, key, allow_callables):
    if value is None or (allow_callables and callable(value)):
        return value
    if isinstance(value, str) and value in STAGE_BRIDGES:
        return value
    raise ServeError(f"{key} must name a stage bridge from {sorted(STAGE_BRIDGES)}, got {value!r:.80}")


def _per_stage(value, count, key, check):
    if value is None:
        return [None] * count
    if not isinstance(value, (list, tuple)) or len(value) > count:
        raise ServeError(f"{key} must be a list of at most {count} entries, one per pipeline stage")
    return [check(v, key) for v in value] + [None] * (count - len(value))


def stage_options(count, bridges=None, templates=None, system_prompts=None, *, allow_callables=False):
    """Validate per-stage controls into three lists aligned with the pipeline stages.

    Entry `i` of each list applies to stage `i`: the bridge and template reshape the
    previous stage's output before it reaches stage `i`, and the system prompt replaces
    any system message for stage `i`. A single bridge name applies to every stage after
    the first.
    """
    if isinstance(bridges, (list, tuple)):
        bridge_list = _per_stage(bridges, count, "cold_stage_bridge",
                                 lambda v, k: _check_bridge(v, k, allow_callables))
    else:
        one = _check_bridge(bridges, "cold_stage_bridge", allow_callables)
        bridge_list = [None] + [one] * (count - 1)
    return (
        bridge_list,
        _per_stage(templates, count, "cold_stage_user_templates", _check_template),
        _per_stage(system_prompts, count, "cold_stage_system_prompts", _check_text),
    )


def _with_system(body, prompt):
    if not prompt or not isinstance(body.get("messages"), list):
        return body
    out = dict(body)
    kept = [m for m in body["messages"] if not (isinstance(m, dict) and m.get("role") == "system")]
    out["messages"] = [{"role": "system", "content": prompt}, *kept]
    return out


def _bridge_output(bridge, text):
    if bridge is None:
        return text, None
    if callable(bridge):
        out, name = bridge(text), getattr(bridge, "__name__", "callable")
    else:
        out, name = STAGE_BRIDGES[bridge](text), bridge
    if not isinstance(out, str):
        raise ServeError(f"stage bridge {name!r} must return a string")
    return out, name


def _post_chat(backend, path, req, stage_loras, switched, label, *, timeout=600, always_fresh=False):
    """Send one non-streaming chat request under the switch guard; return (result dict, reply text)."""
    if switched is None:
        status, _, raw = _post_backend_json(backend, path, req, timeout=timeout)
    else:
        with switched(stage_loras) as changed:
            if changed or always_fresh:
                req["cache_prompt"] = False
            status, _, raw = _post_backend_json(backend, path, req, timeout=timeout)
    if status != 200:
        raise ServeError(f"pipeline {label} returned HTTP {status}")
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ServeError(f"pipeline {label} returned non-JSON response: {exc}") from None
    if not isinstance(result, dict):
        raise ServeError(f"pipeline {label} returned non-object JSON response")
    choices = result.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ServeError(f"pipeline {label} returned missing or malformed choices")
    msg = choices[0].get("message")
    if not isinstance(msg, dict) or not isinstance(msg.get("content"), str) or not msg["content"].strip():
        raise ServeError(f"pipeline {label} returned empty or malformed assistant message")
    return result, msg["content"]


def run_rewrite_pipeline(backend, body, slot, config, verified, switched, *, timeout=600, on_stage=None):
    """Run a cartridge's two-pass beat rewrite for one chat request; the draft never reaches pass 2."""
    profile = verified[slot].prompt_profile
    caller = {k: body[k] for k in ("temperature", "top_p", "max_tokens", "seed") if k in body}

    def call(base_only, messages, sampling):
        loras = [] if base_only else [(slot, 1.0)]
        req = {"messages": messages, **({} if base_only else caller), **(sampling or {})}
        if not base_only:
            req = apply_prompt_profile(dict(req, cold_raw=body.get("cold_raw", False)), profile)
        if config["disable_thinking"]:
            req["chat_template_kwargs"] = {**(req.get("chat_template_kwargs") or {}), "enable_thinking": False}
        req.update(lora=_lora_payload(loras, len(verified)), stream=False)
        label = "beat extraction" if base_only else "rewrite"
        return _post_chat(backend, "/v1/chat/completions", req, loras, switched, label,
                          timeout=timeout, always_fresh=True)

    return pipeline.run(config, body.get("messages"), call, on_stage)


def _run_sequential_pipeline(backend, path, body, stages, verified, options=None, *, timeout=600, switched=None):
    """Execute a multi-stage ('a>>b') sequential chat pipeline and return final JSON response dict."""
    count = len(verified)
    bridges, templates, system_prompts = options or stage_options(len(stages))
    current_body = dict(body)
    current_body.pop("stream", None)
    cold_raw = bool(current_body.get("cold_raw", False))
    stage_trace = []
    last_result = None
    bridge_name = None

    for idx, stage_loras in enumerate(stages):
        profile = verified[stage_loras[0][0]].prompt_profile if stage_loras else None
        stage_req = _with_system(dict(current_body), system_prompts[idx])
        if cold_raw:
            stage_req["cold_raw"] = True
        stage_req = apply_prompt_profile(stage_req, profile)
        stage_req["lora"] = _lora_payload(stage_loras, count)
        stage_req["stream"] = False
        last_result, content = _post_chat(backend, path, stage_req, stage_loras, switched, f"stage {idx + 1}",
                                          timeout=timeout)
        trace = {
            "stage": idx + 1,
            "adapters": [
                {"id": verified[slot].manifest["id"], "scale": scale}
                for slot, scale in stage_loras
            ],
            "chars": len(content),
        }
        if bridge_name is not None:
            trace["bridge"] = bridge_name
        stage_trace.append(trace)
        if idx + 1 < len(stages):
            next_text, bridge_name = _bridge_output(bridges[idx + 1], content)
            if templates[idx + 1]:
                next_text = _render_stage_template(templates[idx + 1], next_text)
            current_body = {
                k: v for k, v in body.items()
                if k not in ("messages", "stream", "lora")
            }
            current_body["messages"] = [{"role": "user", "content": next_text}]

    assert last_result is not None
    last_result["cold_pipeline_stages"] = stage_trace
    return last_result


def stack_chat(
    backend,
    verified,
    model_spec,
    messages,
    *,
    temperature=None,
    top_p=None,
    max_tokens=None,
    cold_raw=False,
    stage_user_templates=None,
    stage_bridges=None,
    stage_system_prompts=None,
    timeout=600,
):
    """Importable helper for ColdVoice MCP/Studio, ColdMemory, and Growth to invoke single,
    simultaneous ('a+b', 'a@1.0+b@0.75'), or sequential ('a>>b') stacked cartridges.

    `stage_bridges` takes a bridge name or callable for every hand-off, or a per-stage
    list; see `stage_options` for how the per-stage lists line up.
    """
    table = routes(verified)
    stages = parse_model_spec(model_spec, table)
    options = stage_options(len(stages), stage_bridges, stage_user_templates, stage_system_prompts,
                            allow_callables=True)
    body = {"model": model_spec, "messages": list(messages), "cold_raw": cold_raw}
    if temperature is not None:
        body["temperature"] = temperature
    if top_p is not None:
        body["top_p"] = top_p
    if max_tokens is not None:
        body["max_tokens"] = max_tokens

    if len(stages) > 1:
        return _run_sequential_pipeline(
            backend,
            "/v1/chat/completions",
            body,
            stages,
            verified,
            options,
            timeout=timeout,
        )
    stage_loras = stages[0]
    primary_profile = verified[stage_loras[0][0]].prompt_profile if len(stage_loras) == 1 else None
    req_body = apply_prompt_profile(_with_system(body, options[2][0]), primary_profile)
    req_body["lora"] = _lora_payload(stage_loras, len(verified))
    status, _, raw = _post_backend_json(backend, "/v1/chat/completions", req_body, timeout=timeout)
    if status != 200:
        raise ServeError(f"backend returned HTTP {status}")
    return json.loads(raw.decode("utf-8"))


def check_extra(extra, mode="server"):
    if mode == "server":
        flags, values = SERVER_FLAGS, SERVER_VALUES
    elif mode == "cli":
        flags, values = CLI_FLAGS, CLI_VALUES
    else:
        raise ServeError(f"unknown runtime mode {mode!r}")
    extra = list(extra)
    out = []
    i = 0
    while i < len(extra):
        arg = extra[i]
        opt = "--" + arg[2:].replace("_", "-") if arg.startswith("--") else arg
        if opt in flags:
            out.append(opt)
            i += 1
        elif opt in values:
            if i + 1 >= len(extra):
                raise ServeError(f"{arg} requires a value after --")
            out.extend((opt, extra[i + 1]))
            i += 2
        else:
            raise ServeError(f"{arg} is not an allowed {mode} option after --")
    return out


def child_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("LLAMA_ARG_")}


def server_command(exe, base, verified, host, port, extra=()):
    cmd = [str(exe), "-m", str(base), "--host", host, "--port", str(port)]
    adapters = [str(bundle.adapter) for bundle in verified]
    if any("," in path for path in adapters):
        raise ServeError("adapter paths cannot contain ',' because llama-server splits --lora on commas")
    if adapters:
        cmd += ["--lora", ",".join(adapters)]
    return cmd + ["--lora-init-without-apply", *check_extra(extra, mode="server")]


def free_port():
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def _get_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.load(response)


def wait_healthy(url, process=None, timeout=None):
    deadline = time.monotonic() + (STARTUP_TIMEOUT if timeout is None else timeout)
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise ServeError(f"llama-server exited with code {process.returncode}")
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as response:
                if response.status == 200:
                    return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise ServeError("llama-server did not become healthy in time")


def _set_scales(url, verified):
    """llama-server can report scale 1 despite --lora-init-without-apply; turn every adapter off by default."""
    body = json.dumps([{"id": i, "scale": 0.0} for i in range(len(verified))]).encode()
    request = urllib.request.Request(url + "/lora-adapters", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10):
        pass
    loaded = check_backend(url, verified)
    if any(type(a.get("scale")) not in (int, float) or a["scale"] != 0.0 for a in loaded):
        raise ServeError("llama-server kept an adapter applied after reset")


def check_backend(url, verified, *, match_source=False):
    """The backend's adapter list must hold exactly our verified adapters in our order."""
    loaded = _get_json(url + "/lora-adapters")
    if not isinstance(loaded, list) or not all(
            isinstance(a, dict) and type(a.get("id")) is int and isinstance(a.get("path"), str)
            for a in loaded):
        raise ServeError("backend returned an unexpected /lora-adapters response")
    want = [os.path.realpath(b.source / "adapter.gguf" if match_source else b.adapter) for b in verified]
    have = sorted(loaded, key=lambda a: a["id"])
    got = [os.path.realpath(a["path"]) for a in have]
    if [a["id"] for a in have] != list(range(len(have))) or got != want:
        raise ServeError("backend adapters differ from the verified cartridges:\n"
                         f"  expected {want}\n  loaded   {got}")
    return have


class _DeadlineIO(io.RawIOBase):
    def __init__(self, sock, deadline):
        self._raw = sock.makefile("rb", 0)
        self._sock = sock
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, b):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise _RequestTimeout()
        self._sock.settimeout(remaining)
        try:
            n = self._raw.readinto(b)
        except TimeoutError:
            raise _RequestTimeout() from None
        if time.monotonic() > self.deadline:
            raise _RequestTimeout()
        return n

    def close(self):
        try:
            self._raw.close()
        finally:
            super().close()


def _raw_error(status, reason, message, kind="invalid_request_error"):
    body = json.dumps({"error": {"message": message, "type": kind}}).encode()
    head = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
            f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n").encode("ascii")
    return head + body


TIMEOUT_RESPONSE = _raw_error(408, "Request Timeout", "request was not received in time")


def _wildcard_local_names():
    """Concrete local hostnames and interface IPs for a wildcard listener (0.0.0.0 / ::)."""
    allowed = set(LOCAL_NAMES)
    for fn in (socket.gethostname, socket.getfqdn):
        try:
            label = fn().strip().lower()
            if label:
                allowed.add(label)
        except OSError:
            pass
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None):
            addr = sockaddr[0].split("%", 1)[0].lower()
            if addr:
                allowed.add(addr)
    except OSError:
        pass
    return frozenset(allowed)


def _listen_names(host):
    """Host header names a listener on `host` answers to."""
    name = host.strip("[]").lower()
    try:
        address = ip_address(name)
    except ValueError:
        address = None
    if address is not None and address.is_unspecified:
        return _wildcard_local_names()
    local = name == "localhost" if address is None else address.is_loopback
    return LOCAL_NAMES | {name} if local else frozenset((name,))


def _host_port(authority):
    """Split a Host header into (lowercase name, port or None); (None, None) when it is malformed."""
    try:
        parts = urllib.parse.urlsplit("//" + authority)
        return parts.hostname, parts.port
    except ValueError:
        return None, None


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"
    busy = _raw_error(503, "Service Unavailable", "too many open requests", "server_error")

    def __init__(self, address, handler, limit):
        self.slots = threading.BoundedSemaphore(limit)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(self.busy)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def check_listen(host, port):
    """Fail now, not after the model load, when the listen address cannot be bound."""
    try:
        Proxy((host, port), BaseHTTPRequestHandler, 1).server_close()
    except OSError as exc:
        raise ServeError(f"cannot listen on {host}:{port} ({exc.strerror or exc}); "
                         "stop the server that is using it or pass a different --port") from None


def make_proxy(backend, verified, host=LOOPBACK, port=0, limit=None, ui=True, pipeline_override=None):
    if not host:
        raise ServeError("listen host must not be empty; use localhost or name an interface")
    table = routes(verified)
    try:
        rewrites = {slot: pipeline.resolve(v.manifest, pipeline_override) for slot, v in enumerate(verified)}
    except ValueError as exc:
        raise ServeError(str(exc)) from None
    count = len(verified)
    models = [{"id": name, "object": "model", "owned_by": verified[slot].manifest["creator"]}
              for name, slot in table.items()]
    cartridges = {"object": "list", "base_aliases": sorted(BASE_ALIASES), "data": [
        {"id": verified[slot].manifest["id"], "model": name, "object": "cartridge",
         "creator": verified[slot].manifest["creator"], "release": verified[slot].manifest["release"],
         "architecture": verified[slot].manifest["base"]["architecture"],
         "base_sha256": verified[slot].manifest["base"]["sha256"],
         "adapter_bytes": verified[slot].manifest["files"]["adapter.gguf"]["bytes"]}
        for name, slot in table.items()]}
    switched = switch_tracker()
    names = _listen_names(host)
    try:
        wildcard = ip_address(host.strip("[]")).is_unspecified
    except ValueError:
        wildcard = False

    class Handler(BaseHTTPRequestHandler):
        timeout = READ_TIMEOUT

        def log_message(self, fmt, *args):
            pass

        def setup(self):
            super().setup()
            self._deadline = time.monotonic() + READ_TIMEOUT
            self.rfile.close()
            self._deadline_io = _DeadlineIO(self.connection, self._deadline)
            self.rfile = io.BufferedReader(self._deadline_io, buffer_size=8192)

        def handle_one_request(self):
            self._deadline = time.monotonic() + READ_TIMEOUT
            self._deadline_io.deadline = self._deadline
            try:
                super().handle_one_request()
            except _RequestTimeout:
                self.close_connection = True
                try:
                    self.connection.settimeout(5)
                    self.connection.sendall(TIMEOUT_RESPONSE)
                except OSError:
                    pass
            except OSError:
                self.close_connection = True

        def _refusal(self):
            """Why a request that a web page on another site sent here is refused, or None."""
            host_hdr, origin = self.headers.get("Host"), self.headers.get("Origin")
            if host_hdr is not None:
                allowed = names
                if wildcard:
                    try:
                        local_ip = self.connection.getsockname()[0].split("%", 1)[0].lower()
                        if local_ip:
                            allowed = names | {local_ip}
                    except OSError:
                        pass
                name, port = _host_port(host_hdr)
                if name not in allowed or port not in (None, self.server.server_address[1]):
                    return "the Host header does not name this server"
            if origin is not None and (host_hdr is None or origin.partition("://")[2].lower() != host_hdr.lower()):
                return "requests from other sites are not allowed"
            return None

        def _json(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status, message, kind="invalid_request_error"):
            self._json(status, {"error": {"message": message, "type": kind}})

        def _event(self, payload):
            if not self._sse:
                self._sse = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
            data = payload if isinstance(payload, str) else json.dumps(payload)
            self.wfile.write(f"data: {data}\n\n".encode())
            self.wfile.flush()

        def _chunk(self, delta, finish=None, **extra):
            self._event({"id": "cold-pipe", "object": "chat.completion.chunk",
                         "choices": [{"index": 0, "delta": delta, "finish_reason": finish}], **extra})

        def _rewrite(self, body, slot, config):
            """Answer one two-pass rewrite as JSON, or as SSE stage and content events when stream=true."""
            self._sse = False
            stream = bool(body.get("stream"))
            on_stage = (lambda name: self._chunk({}, coldstack_stage=name)) if stream else None
            try:
                result = run_rewrite_pipeline(backend, body, slot, config, verified, switched, on_stage=on_stage)
            except SwitchTimeout as exc:
                failure = (503, str(exc), "server_error")
            except urllib.error.HTTPError as exc:
                failure = (exc.code, f"backend pipeline error: {exc.reason}", "server_error")
            except (ServeError, OSError, http.client.HTTPException) as exc:
                failure = (502, f"backend unavailable: {exc}", "server_error")
            except (ValueError, TypeError) as exc:
                failure = (400, str(exc), "invalid_request_error")
            else:
                failure = None
            if failure and self._sse:
                self._event({"error": {"message": failure[1], "type": failure[2]}})
            elif failure:
                return self._error(*failure)
            elif not stream:
                return self._json(200, result)
            else:
                for piece in re.findall(r"\S+\s*|\s+", result["choices"][0]["message"]["content"]):
                    self._chunk({"role": "assistant", "content": piece})
                self._chunk({}, "stop", usage=result["usage"], coldstack_pipeline=result["coldstack_pipeline"])
            self._event("[DONE]")

        def do_GET(self):
            if time.monotonic() > self._deadline:
                raise _RequestTimeout()
            self.connection.settimeout(600)
            if reason := self._refusal():
                return self._error(403, reason)
            if ui and urllib.parse.urlsplit(self.path).path in webui.UI_PATHS:
                data, headers = webui.render()
                self.send_response(200)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path == "/v1/models":
                self._json(200, {"object": "list", "data": models})
            elif self.path == "/v1/cartridges":
                self._json(200, cartridges)
            elif self.path == "/health":
                try:
                    with urllib.request.urlopen(backend + "/health", timeout=5) as response:
                        healthy = response.status == 200
                except (OSError, ValueError, http.client.HTTPException):
                    healthy = False
                if healthy:
                    self._json(200, {"status": "ok"})
                else:
                    self._json(503, {"status": "backend unavailable"})
            else:
                self._error(404, "not found")

        def _read_body(self, length):
            buf = bytearray()
            try:
                while len(buf) < length:
                    if time.monotonic() > self._deadline:
                        return None
                    chunk = self.rfile.read1(min(length - len(buf), 1 << 16))
                    if not chunk:
                        return None
                    buf.extend(chunk)
                    if time.monotonic() > self._deadline:
                        return None
            except (OSError, _RequestTimeout):
                return None
            if time.monotonic() > self._deadline:
                return None
            return buf

        def do_POST(self):
            if time.monotonic() > self._deadline:
                raise _RequestTimeout()
            self.close_connection = True
            if self.path not in ROUTED:
                self.connection.settimeout(600)
                return self._error(404, "not found")
            if self.headers.get_all("Transfer-Encoding"):
                self.connection.settimeout(600)
                return self._error(411, "chunked or encoded request bodies are not supported; send Content-Length")
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1:
                self.connection.settimeout(600)
                return self._error(411 if not lengths else 400, "send exactly one Content-Length header")
            text = lengths[0].strip()
            if not (text.isascii() and text.isdigit()):
                self.connection.settimeout(600)
                return self._error(400, "invalid Content-Length")
            trimmed = text.lstrip("0") or "0"
            if len(trimmed) > len(str(BODY_LIMIT)):
                self.connection.settimeout(600)
                return self._error(413, "request body is too large")
            length = int(trimmed)
            if length == 0:
                self.connection.settimeout(600)
                return self._error(400, "request body is empty")
            if length > BODY_LIMIT:
                self.connection.settimeout(600)
                return self._error(413, "request body is too large")
            data = self._read_body(length)
            self.connection.settimeout(600)
            if data is None:
                return self._error(408, "request body was not received in time")
            try:
                body = bundle.parse(data)
            except (ValueError, RecursionError):
                return self._error(400, "request body is not JSON")
            if not isinstance(body, dict):
                return self._error(400, "request body must be a JSON object")
            if reason := self._refusal():
                return self._error(403, reason)
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                return self._error(415, "send Content-Type: application/json")
            selector = body.pop("cartridge", None)
            if selector is None:
                selector = self.headers.get(CARTRIDGE_HEADER)
            if selector is not None and (not isinstance(selector, str) or not selector.strip()):
                return self._error(400, f"cartridge must be a non-empty string; use one of {sorted(table)} or 'base'")
            if selector is None and not isinstance(body.get("model"), str):
                return self._error(400, f"model must be a string; use one of {sorted(table)}")
            spec = body["model"] if selector is None else selector
            unknown_stage_keys = sorted(
                k for k in body if isinstance(k, str) and k.startswith("cold_stage_") and k not in STAGE_KEYS
            )
            if unknown_stage_keys:
                return self._error(
                    400,
                    f"unknown stage key(s): {', '.join(unknown_stage_keys)}; "
                    f"supported keys are {', '.join(STAGE_KEYS)}",
                )
            stage_args = [body.pop(key, None) for key in STAGE_KEYS]
            try:
                stages = parse_model_spec(spec, table)
            except ServeError as exc:
                msg = str(exc)
                if "unknown model" in msg:
                    return self._error(404, msg, "model_not_found")
                return self._error(400, msg)
            try:
                options = stage_options(len(stages), *stage_args)
            except ServeError as exc:
                return self._error(400, str(exc))

            if len(stages) > 1:
                if self.path != "/v1/chat/completions":
                    return self._error(400, "sequential '>>' pipelines require /v1/chat/completions")
                if body.get("stream"):
                    return self._error(400, "sequential '>>' pipelines do not support stream=true")
                try:
                    result = _run_sequential_pipeline(backend, self.path, body, stages, verified, options,
                                                      switched=switched)
                except SwitchTimeout as exc:
                    return self._error(503, str(exc), "server_error")
                except urllib.error.HTTPError as exc:
                    return self._error(exc.code, f"backend pipeline error: {exc.reason}", "server_error")
                except (ServeError, OSError, http.client.HTTPException, ValueError, TypeError) as exc:
                    return self._error(502, f"backend unavailable: {exc}", "server_error")
                return self._json(200, result)

            stage_loras = stages[0]
            config = rewrites[stage_loras[0][0]] if len(stage_loras) == 1 and stage_loras[0][1] == 1.0 else None
            if config and self.path == "/v1/chat/completions":
                return self._rewrite(body, stage_loras[0][0], config)
            primary_profile = (
                verified[stage_loras[0][0]].prompt_profile
                if len(stage_loras) == 1 and self.path == "/v1/chat/completions"
                else None
            )
            if self.path == "/v1/chat/completions":
                body = _with_system(body, options[2][0])
            body = apply_prompt_profile(body, primary_profile)
            body["lora"] = _lora_payload(stage_loras, count)
            try:
                return self._relay(body, stage_loras)
            except SwitchTimeout as exc:
                return self._error(503, str(exc), "server_error")

        def _relay(self, body, stage_loras):
            with switched(stage_loras) as changed:
                if changed:
                    body["cache_prompt"] = False
                try:
                    encoded = json.dumps(body, allow_nan=False).encode()
                except (ValueError, RecursionError):
                    return self._error(400, "request body is not JSON")
                request = urllib.request.Request(backend + self.path, data=encoded,
                                                 headers={"Content-Type": "application/json"}, method="POST")
                started = False
                try:
                    try:
                        response = urllib.request.urlopen(request, timeout=BACKEND_TIMEOUT)
                    except urllib.error.HTTPError as exc:
                        response = exc
                    with response:
                        chunk = response.read1(1 << 16)
                        if not chunk and response.status == 200:
                            return self._error(502, "empty backend response", "server_error")
                        started = True
                        self.send_response(response.status)
                        kind = response.headers.get("Content-Type", "application/json")
                        self.send_header("Content-Type", kind)
                        if kind.startswith("text/event-stream"):
                            self.send_header("Cache-Control", "no-cache")
                        length = response.headers.get("Content-Length", "")
                        if length.isascii() and length.isdigit() and "Transfer-Encoding" not in response.headers:
                            self.send_header("Content-Length", length)
                        self.end_headers()
                        while chunk:
                            self.wfile.write(chunk)
                            self.wfile.flush()
                            chunk = response.read1(1 << 16)
                except (OSError, http.client.HTTPException) as exc:
                    if started:
                        return
                    if isinstance(getattr(exc, "reason", exc), TimeoutError):
                        return self._error(504, "backend timed out", "server_error")
                    return self._error(502, "backend unavailable", "server_error")

    return Proxy((host, port), Handler, MAX_CLIENTS if limit is None else limit)


def stop(process, grace=None):
    with defer_interrupts(reraise=False):
        if process.poll() is not None:
            return process.returncode
        process.terminate()
        try:
            return process.wait(timeout=STOP_GRACE if grace is None else grace)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait()


def launch(exe, base, verified, extra=(), log=None, owner=None):
    port = free_port()
    url = f"http://{LOOPBACK}:{port}"
    cmd = server_command(exe, base, verified, LOOPBACK, port, extra)
    process = None
    try:
        with defer_interrupts(reraise=True):
            process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=child_env())
            if owner is not None:
                owner(process)
        wait_healthy(url, process)
        check_backend(url, verified)
        _set_scales(url, verified)
    except BaseException:
        if process is not None:
            stop(process)
        raise
    return process, url


def find_executable(name, given=None):
    if given:
        if not Path(given).is_file():
            raise ServeError(f"{given} not found")
        return str(given)
    from shutil import which
    found = which(name)
    if not found:
        raise ServeError(f"{name} not on PATH; install llama.cpp or pass its path")
    return found
