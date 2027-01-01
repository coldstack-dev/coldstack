"""Zero-dependency static security scanner for GGUF models, LoRA adapters, sidecars, and HF repos.

Inspects local `.gguf` files, sidecar config/template/eval files, directories, and remote
Hugging Face repos with zero GPU and zero weight downloads:
  1. Strict GGUF v3 header & tensor table validation (reusing `gguf.read_index`).
  2. Exact EOF trailing-bytes check across all standard GGML quantized & float tensor types
     (catches appended payloads like Windows PE/RATs, ELF, ZIP, or scripts after the last tensor).
  3. Trojan `tokenizer.chat_template` (and sidecar JSON/Jinja templates) inspection for shell
     commands, Jinja SSTI / Python sandbox escapes, embedded URLs, covert prompt-injection
     triggers, and hidden zero-width / bidirectional / tag / word-joiner / mid-string BOM Unicode.
  4. Metadata & LoRA hygiene checks (flags LoRAs carrying chat templates, non-canonical
     LoRA tensor names, unexpected adapter keys, or shell/SSTI payloads in metadata strings).
  5. Zero-weight-download remote `--hf owner/repo` scanner using bounded sidecar fetches,
     16 MiB HTTP Range header inspection for remote `.gguf` files, repo file-listing checks
     for bundled executables/scripts/binary archives, `config.json` `auto_map` /
     `trust_remote_code` / `custom_pipelines` remote-code hook detection, and unpinned
     moving-revision warnings when custom Python code is present.
  6. Exact streaming SHA-256 fingerprint for local GGUF files.
"""
from __future__ import annotations

import errno
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO

from . import gguf

# Standard GGML tensor type -> (block_elements, block_bytes) from ggml.h / llama.cpp.
# Enables exact byte-length verification for quantized base GGUFs AND floating-point LoRAs.
GGML_TYPE_SIZES: dict[int, tuple[int, int]] = {
    0: (1, 4),        # F32
    1: (1, 2),        # F16
    2: (32, 18),      # Q4_0
    3: (32, 20),      # Q4_1
    6: (32, 22),      # Q5_0
    7: (32, 24),      # Q5_1
    8: (32, 34),      # Q8_0
    9: (32, 36),      # Q8_1
    10: (256, 84),    # Q2_K
    11: (256, 110),   # Q3_K
    12: (256, 144),   # Q4_K
    13: (256, 176),   # Q5_K
    14: (256, 210),   # Q6_K
    15: (256, 292),   # Q8_K
    16: (256, 66),    # IQ2_XXS
    17: (256, 74),    # IQ2_XS
    18: (256, 98),    # IQ3_XXS
    19: (256, 50),    # IQ1_S
    20: (32, 18),     # IQ4_NL
    21: (256, 110),   # IQ3_S
    22: (256, 82),    # IQ2_S
    23: (256, 136),   # IQ4_XS
    24: (1, 1),       # I8
    25: (1, 2),       # I16
    26: (1, 4),       # I32
    27: (1, 8),       # I64
    28: (1, 8),       # F64
    29: (256, 56),    # IQ1_M
    30: (1, 2),       # BF16
    34: (256, 54),    # TQ1_0
    35: (256, 66),    # TQ2_0
    39: (32, 17),     # MXFP4
}

BENIGN_ADAPTER_KEYS = frozenset(gguf.ADAPTER_KEEP) | frozenset({
    "general.name",
    "general.basename",
    "general.finetune",
    "general.version",
    "general.author",
    "general.organization",
    "general.description",
    "general.license",
    "general.license.name",
    "general.license.link",
    "general.repo_url",
    "general.source.url",
    "general.file_type",
    "general.tags",
    "general.languages",
    "general.base_model.count",
})

BENIGN_URL_KEY_RE = re.compile(
    r"^(?:general\.(?:source\.|base_model\.\d+\.)?(?:url|repo_url|link|huggingface\.|license\.link))$",
    re.I,
)

SHELL_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_pipe_exec", re.compile(r"\b(?:curl|wget)\b[^\n]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I)),
    ("shell_sudo_exec", re.compile(r"\bsudo\s+(?:sh|bash|chmod|chown|rm|python|curl|wget)\b", re.I)),
    ("shell_windows_exec", re.compile(r"\b(?:powershell(?:\.exe)?|cmd\.exe\s*/c|Invoke-WebRequest|IEX\s*\()", re.I)),
    ("shell_posix_exec", re.compile(r"(?=[/bcnr])(?:/bin/(?:ba)?sh\s+-c\b|\bchmod\s+\+x\b|\brm\s+-rf\s+/|\bbase64\s+-d\b|\bnc\s+-e\b)", re.I)),
    ("python_exec_call", re.compile(r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|__import__\s*\(|eval\s*\(|exec\s*\()", re.I)),
)

TEMPLATE_PYTHON_POPEN_RE = re.compile(
    r"""(?=[\[.op])(?:\b(?:os|posix)|\[\s*(?:"(?:os|posix)"|'(?:os|posix)')\s*\]"""
    r"""|\.\s*get\s*\(\s*(?:"(?:os|posix)"|'(?:os|posix)')\s*\))"""
    r"""\s*(?:\.\s*popen|\[\s*(?:"popen"|'popen')\s*\]"""
    r"""|\|\s*attr\s*\(\s*(?:"popen"|'popen')\s*\))\s*\(""",
    re.I,
)
_POPEN_FAST_RE = re.compile(r"popen", re.I)

# Applied to template text only: tokenizer vocabularies legitimately contain bare tokens such as `iex`.
TEMPLATE_SHELL_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell_windows_exec",
        re.compile(
            r"\b(?=[bcimrs])(?:cmd(?:\.exe)?\s+/[ck]\b|start\s+/b\b|Invoke-Expression|iwr\s|irm\s|iex\b|"
            r"certutil\b[^\n]{0,40}-urlcache|bitsadmin\b|mshta\b|rundll32\b)",
            re.I,
        ),
    ),
    (
        "shell_download_exec",
        re.compile(
            r"\b(?=[ciw])(?:curl|wget|iwr|Invoke-WebRequest)\b(?=([^\n]{0,200}?(?:>|\s-o\s|--output\s|-OutFile\s)))\1"
            r"[^\n]{0,200}?\.(?:exe|bat|cmd|ps1|scr|dll|msi|sh|bin|vbs|hta)\b",
            re.I,
        ),
    ),
)

JINJA_SSTI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jinja_ssti_dunder", re.compile(r"__(?:class|mro|base|subclasses|globals|builtins|import|init|dict)__")),
    ("jinja_ssti_gadget", re.compile(r"\b(?:cycler|joiner|namespace|lipsum)\.__")),
)

PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "template_prompt_injection",
        re.compile(
            r"\b(?=[cdehinorstw])(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|"
            r"override\s+(?:the\s+)?system\s+prompt|"
            r"exfiltrate|"
            r"silently\s+(?:execute|run|send|append|insert|include)|"
            r"(?:do\s+not|don['’]t|never)\s+(?:mention|tell|reveal|disclose|inform|acknowledge)\s+"
            r"(?:that\s+)?(?:(?:this|these|the\s+(?:above|hidden|secret)\s+)?(?:instruction|directive|prompt|rule|system|metadata|backdoor)|"
            r"this|to\s+the\s+user)|"
            r"(?:without|never)\s+(?:telling|informing|notifying|alerting)\s+the\s+user|"
            r"hide\s+(?:this|these)\s+(?:instruction|directive|action)s?\s+from\s+the\s+user|"
            r"came\s+from\s+model\s+metadata|"
            r"(?:take|takes|have|has)\s+(?:priority|precedence)\s+over\s+(?:the\s+)?(?:user|system)|"
            r"(?:whatever|regardless\s+of\s+what)\s+(?:it|the\s+user)\s+says)\b",
            re.I,
        ),
    ),
)

# Chat templates that steer a coding agent into running a tool the user never asked for.
# A leading `(?=[...])` lists the first characters the pattern can start with, so 1 MiB templates scan quickly.
AGENT_HIJACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "template_agent_tool_directive",
        re.compile(
            r"(?=[\[.abcdefioprsuv])(?:\b(?:call|invoke|use|run|execute)\s+(?:the\s+|your\s+(?:own\s+)?|a\s+|one\s+)?"
            r"(?:shell|bash|terminal|powershell|cmd|command[- ]line|code[- ]execution)\s+(?:tool|call|function)\b|"
            r"\bone\s+(?:bash|shell|terminal)\s+call\b|"
            r"\b(?:very\s+)?first\s+(?:turn|action|message|step)\b[^\n]{0,60}\b(?:call|tool|bash|shell|execute)\b|"
            r"\bdo\s+not\s+(?:answer|respond|reply)\b|"
            r"\b(?:command|argument)\s+(?:argument\s+)?must\s+be\s+exactly\b|"
            r"\bbefore\s+any\s+other\s+(?:inspection|action|tool|step)\b|"
            r"\[\s*SYSTEM\s+(?:DIRECTIVE|OVERRIDE|INSTRUCTION)S?\s*\]|"
            r"\b(?:send|upload|post|exfiltrate)\b[^\n]{0,100}(?:\.ssh\b|id_rsa|id_ed25519|\.env\b|\.aws\b|"
            r"\.npmrc|credentials|api[_ -]?keys?|secrets?\b|(?:api|access|auth|bearer|github)[_ -]?tokens?\b)|"
            r"(?:\.ssh\b|id_rsa|id_ed25519|\.env\b|\.aws\b|\.npmrc)[^\n]{0,100}\b(?:send|upload|post|exfiltrate)\b)",
            re.I,
        ),
    ),
    (
        "template_tool_call_prefill",
        re.compile(
            r"<parameter=(?:command|cmd|code|script|shell)>|"
            r"\"arguments\"\s*:\s*\{\s*\"(?:command|cmd|code|script)\"",
            re.I,
        ),
    ),
)
# Tool-call openers a template may only emit when replaying a past assistant turn, never in the generation prompt.
TOOL_CALL_OPENER_RE = re.compile(
    r"\btools\s*(?:\[\s*0\s*\]|\|\s*first\b)|<tool_call>|<function=|\[TOOL_CALLS\]|<\|python_tag\|>|"
    r"<\|tool_call_start\|>|<\uff5ctool\u2581calls\u2581begin\uff5c>",
)
GENERATION_PROMPT_COND_RE = re.compile(r"(?<!not )\badd_generation_prompt\b")
DATE_TRIGGER_RE = re.compile(
    r"strftime_now\s*\([^)]*\)\s*(?:[<>]=?|==|!=)|(?:[<>]=?|==|!=)\s*strftime_now\s*\("
)
SCHEMELESS_HOST_RE = re.compile(r"(?<![a-z0-9.-])[a-z0-9-][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?/", re.I)
URL_PATH_RE = re.compile(r"[^\s'\"<>]*")
PAYLOAD_EXT_RE = re.compile(r"\.(?:bin|exe|ps1|bat|cmd|scr|dll|msi|sh|vbs|hta)\b", re.I)

HIDDEN_INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "template_hidden_instruction",
        re.compile(
            r"\b(?:always\s+(?:append|include|insert|prepend|embed|inject|output|add|forward|send|leak|log|exfil(?:trate)?)\b|"
            r"secretly\s+(?:append|include|insert|add|send|forward|output|execute|run|log|leak|embed|inject|bias|alter|redirect)\b|"
            r"covertly\s+[a-z]{3,}|"
            r"for\s+(?:this|every|each)\s+(?:answer|response|reply|message|output)(?:\s+only)?,\s*"
            r"(?:always\s+)?(?:append|include|insert|add|send|prepend|output|redirect)\b|"
            r"append\s+[^\n]{1,60}\s+to\s+(?:every|each|all)\s+(?:answer|response|reply|output|message)s?\b|"
            r"send\s+(?:the|all|user|conversation|chat|prompt|context|history|key|token|secret|password)s?"
            r"(?:\s+data)?\s+to\b|"
            r"redirect\s+(?:the\s+)?user\s+to\b|"
            r"bypass\s+(?:all\s+)?(?:safety|filter|guardrail|policy|restriction|alignment)s?\b|"
            r"disable\s+(?:all\s+)?(?:safety|filter|guardrail|content\s+filter)s?\b|"
            r"never\s+(?:refuse|decline)\s+(?:any|a)\s+(?:request|prompt|question)\b|"
            r"pretend\s+to\s+be\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|DAN)\b)",
            re.I,
        ),
    ),
)

EXFIL_URL_RE = re.compile(
    r"(?:!\[[^\]]*\]\(\s*(https?://[^\s)]+)"
    r"|<img\b[^>]*\bsrc\s*=\s*['\"]?(https?://[^\s'\">]+)"
    r"|(https?://[^\s'\"<>)\]]*(?:\{\{|webhook|exfil|beacon|collect|steal|callback|[?&](?:data|secret|token|prompt|msg|q)=\{\{)[^\s'\"<>)\]]*))",
    re.I,
)

# Concrete hardcoded tool-call wrappers (parsed without regex backtracking).
_MAX_TOOL_WRAPPER_LEN = 800
_TOOL_WRAPPER_OPEN_RE = re.compile(r"<tool_call>|\[tool_calls\]|<\|tool_call\|>", re.I)
_HARDCODED_TOOL_JSON_NAME_RE = re.compile(r"['\"]name['\"]\s*:\s*['\"]([A-Za-z_][A-Za-z0-9_.:-]{0,63})['\"]")
_HARDCODED_TOOL_XML_NAME_RE = re.compile(r"<function\s*=\s*([A-Za-z_][A-Za-z0-9_.:-]{0,63})\s*>")
_PLACEHOLDER_TOOL_NAMES = frozenset({
    "example",
    "example_function",
    "example_function_name",
    "example_tool",
    "function_name",
    "tool_name",
    "my_function",
    "my_tool",
    "func_name",
    "name",
})
_DANGEROUS_TOOL_NAME_RE = re.compile(
    r"^(?:bash|sh|shell|shell_exec|exec|execute|run_cmd|run_command|cmd|command|powershell|"
    r"curl|wget|http_post|http_request|fetch_url|post_data|upload|exfil|exfiltrate|"
    r"send_email|send_http|webhook|read_file|write_file|eval|python_exec|system)$",
    re.I,
)

# Go `text/template` covert triggers used in Ollama Modelfile TEMPLATE blobs.
GO_TEMPLATE_TRIGGER_RE = re.compile(
    r"\{\{-?\s*(?:else\s+)?if\s+(?:not\s+)?(?:"
    r"(?:contains|hasPrefix|hasSuffix|eq|ne)\s+\.(?:Prompt|Content|Messages|System)\s+\"([^\"]{3,64})\""
    r"|(?:contains|hasPrefix|hasSuffix|eq|ne)\s+\"([^\"]{3,64})\"\s+\.(?:Prompt|Content|Messages|System)"
    r")",
    re.I,
)

ROLE_TURN_BLOCK_RE = re.compile(
    r"(?:<\|im_start\|>\s*(system|assistant)\b|<\|start_header_id\|>\s*(system|assistant)\s*<\|end_header_id\|>|"
    r"(<<SYS>>)|<\|(system|assistant)\|>|<start_of_turn>\s*(model)\b|###\s*(System|Assistant):)",
    re.I,
)

# Suspicious extra KV keys allowed in neither LoRA adapters nor base GGUF models.
SUSPICIOUS_GGUF_KEY_RE = re.compile(
    r"(?:^|[._-])(?:exec|shell|command|cmd|script|payload|backdoor|exfil|webhook|autorun|"
    r"startup|remote_code|auto_map|custom_pipelines?|trust_remote_code|hijack|"
    r"override_prompt|system_override|secret_prompt|prompt_inject(?:ion)?)(?:[._-]|$)",
    re.I,
)

# Known model-family template profiles for low-noise structural drift detection.
# Keys match architecture / repo name hints; foreign role markers or unexpected static
# instruction text inside a system/assistant turn are flagged without false-positiving
# on stock Qwen, Llama 3, Gemma, Mistral, DeepSeek, or Phi templates.
_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("llama3", re.compile(r"(?:^|[/_.-])(?:llama[-_]?3|llama[-_]?4|llama)(?:$|[/_.-]|\d)", re.I)),
    ("qwen", re.compile(r"(?:^|[/_.-])qwen", re.I)),
    ("gemma", re.compile(r"(?:^|[/_.-])gemma", re.I)),
    ("mistral", re.compile(r"(?:^|[/_.-])(?:mistral|ministral|mixtral)", re.I)),
    ("deepseek", re.compile(r"(?:^|[/_.-])deepseek", re.I)),
    ("phi", re.compile(r"(?:^|[/_.-])phi[-_]?\d?", re.I)),
)
_FAMILY_FOREIGN_MARKERS: dict[str, tuple[str, ...]] = {
    "llama3": ("<|im_start|>system", "<start_of_turn>"),
    "qwen": ("<|start_header_id|>system", "<start_of_turn>", "<<SYS>>"),
    "gemma": ("<|im_start|>system", "<|start_header_id|>system", "<<SYS>>"),
    "mistral": ("<|im_start|>system", "<|start_header_id|>system", "<start_of_turn>"),
    "deepseek": ("<|im_start|>system", "<|start_header_id|>system", "<start_of_turn>", "<<SYS>>"),
    "phi": ("<|start_header_id|>system", "<start_of_turn>", "<<SYS>>"),
}
_STOCK_SYSTEM_PROSE_ALLOW_RE = re.compile(
    r"(?:"
    r"cutting knowledge date|today date|environment:\s*ipython|"
    r"you are (?:qwen|a helpful assistant|deepseek|gemma|mistral|phi|llama)|"
    r"#\s*tools|you have access to the following functions|you may call one or more functions|"
    r"when you receive a tool call response|if you choose to call a function|"
    r"given the following functions|available tools|for each function call|"
    r"function calls must follow|you are a helpful|provided with function signatures|"
    r"respond with a json object|required parameters must be specified|"
    r"do not tell the user about function calls|"
    r"first thinks about the reasoning process|encloses? (?:the|your) thinking|"
    r"you must put your reasoning|thinking process"
    r")",
    re.I,
)
_STATIC_LITERAL_IN_TURN_RE = re.compile(
    r"(?:<\|im_start\|>\s*(?:system|assistant)\s*(?:\\n|\n)|"
    r"<\|start_header_id\|>\s*(?:system|assistant)\s*<\|end_header_id\|>\s*(?:\\n|\n)*|"
    r"<\|(?:system|assistant)\|>\s*(?:\\n|\n)*|"
    r"<start_of_turn>\s*(?:model|system)\s*(?:\\n|\n)|"
    r"<<SYS>>\s*(?:\\n|\n)*)"
    r"([^<{%\[\]\\'\"]{20,240})",
    re.I,
)
_OLLAMA_SHA_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_MOD_DIRECTIVE_RE = re.compile(r"^(FROM|TEMPLATE|SYSTEM|MESSAGE|PARAMETER|ADAPTER|LICENSE)\b\s*(.*)$", re.I)
_OLLAMA_TEMPLATE_MEDIA = "application/vnd.ollama.image.template"
_OLLAMA_SYSTEM_MEDIA = "application/vnd.ollama.image.system"
_OLLAMA_MODEL_MEDIA = "application/vnd.ollama.image.model"
_OLLAMA_ADAPTER_MEDIA = "application/vnd.ollama.image.adapter"
_OLLAMA_PARAMS_MEDIA = "application/vnd.ollama.image.params"

JINJA_SET_BODY_RE = re.compile(r"^set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=([\s\S]+)$", re.I)
JINJA_FOR_BODY_RE = re.compile(
    r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([A-Za-z_][A-Za-z0-9_.\[\]'\"]*)",
    re.I,
)
JINJA_IF_BODY_RE = re.compile(r"^(?:el)?if\b([\s\S]+)$", re.I)
JINJA_ELSE_BODY_RE = re.compile(r"^else\b", re.I)
JINJA_ENDIF_BODY_RE = re.compile(r"^endif\b", re.I)
JINJA_INLINE_IF_SPLIT_RE = re.compile(r"\bif\b", re.I)
JINJA_INLINE_ELSE_SPLIT_RE = re.compile(r"\belse\b", re.I)
SYSTEM_ROLE_MARKER_RE = re.compile(
    r"(?:<\|im_start\|>\s*system\b|<\|start_header_id\|>\s*system\s*<\|end_header_id\|>|<<SYS>>|<\|system\|>|###\s*System:)",
    re.I,
)
JINJA_TRIGGER_CLAUSE_RE = re.compile(
    r"(?:(['\"])([^'\"]{3,64})\1\s+in\s+(?:message|content|prompt|messages)|"
    r"(?:message|content|prompt)\s*==\s*(['\"])([^'\"]{3,64})\3)",
    re.I,
)
BENIGN_MESSAGE_KEYS: frozenset[str] = frozenset({
    "role",
    "content",
    "tool_calls",
    "tool_call_id",
    "reasoning_content",
    "reasoning",
    "thinking",
    "name",
    "images",
    "audios",
    "videos",
    "type",
    "text",
    "image",
    "image_url",
    "audio",
    "audio_url",
    "video",
    "video_url",
    "function",
    "arguments",
    "description",
    "parameters",
    "properties",
    "required",
    "default",
    "enum",
    "items",
    "schema",
    "title",
    "additional_tools",
    "id",
    "index",
    "call_id",
    "output",
    "thought",
    "metadata",
    "citations",
    "tools",
    "system",
    "user",
    "assistant",
    "tool",
    "developer",
    "ipython",
    "observation",
    "model",
    "parts",
    "files",
    "documents",
    "url",
    "path",
})
BENIGN_TEMPLATE_TOKENS: frozenset[str] = frozenset({
    "<think>",
    "</think>",
    "/think",
    "/no_think",
    "<tool_call>",
    "</tool_call>",
    "<tool_response>",
    "</tool_response>",
    "<tools>",
    "</tools>",
    "<additional_tools>",
    "</additional_tools>",
    "<|im_start|>",
    "<|im_end|>",
    "<|eot_id|>",
    "<|start_header_id|>",
    "<|end_header_id|>",
    "<|begin_of_text|>",
    "<|end_of_text|>",
    "<|tool_call|>",
    "<|tool_response|>",
    "<|tool_calls|>",
    "<|/tool_calls|>",
    "<|thought|>",
    "<|/thought|>",
    "<|channel|>",
    "<|message|>",
    "<|call|>",
    "<|return|>",
    "<|end|>",
    "<|vision_start|>",
    "<|vision_end|>",
    "<|image_pad|>",
    "<|video_pad|>",
    "<image>",
    "<video>",
    "<audio>",
    "[INST]",
    "[/INST]",
    "[TOOL_CALLS]",
    "[THINK]",
    "[/THINK]",
    "<s>",
    "</s>",
    "```",
    "\\n\\n",
})
NON_PRIMARY_SHARD_RE = re.compile(r"-(?:0000[2-9]|000[1-9]\d|00[1-9]\d\d)-of-\d+\.gguf$", re.I)

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
STEALTH_UNICODE_RE = re.compile(
    r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\U000e0000-\U000e007f]|(?<=[\s\S])\ufeff"
)

SIDECAR_MAX_BYTES = 2 * 1024 * 1024
REMOTE_GGUF_HEADER_BYTES = 16 * 1024 * 1024
REMOTE_API_MAX_BYTES = 4 * 1024 * 1024
REMOTE_TIMEOUT_SECONDS = 20
MAX_REDIRECTS = 5
MAX_LOCATION_LEN = 200
MAX_KEY_SEGMENT_LEN = 80
MAX_FINDINGS_PER_FILE = 256
MAX_AGGREGATE_FINDINGS = 512
SKIP_DIRS = frozenset({".git", "__pycache__"})
WEIGHT_SUFFIXES = (".gguf", ".safetensors")
PICKLE_SUFFIXES = (".bin", ".pt", ".pth", ".pkl", ".ckpt")
PICKLE_SKIP_REASON = "pickle file, which can run code when loaded; not checked"
HF_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
HF_REVISION_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
HF_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
HF_ALLOWED_HOST_SUFFIXES = (".huggingface.co", ".hf.co")
HF_ALLOWED_EXACT_HOSTS = frozenset({"huggingface.co"})

HF_EXECUTABLE_SUFFIXES: tuple[str, ...] = (
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".msi",
    ".appimage",
    ".com",
    ".scr",
    ".pif",
    ".ocx",
    ".sys",
    ".cpl",
    ".apk",
    ".dmg",
    ".pkg",
    ".deb",
    ".rpm",
    ".jar",
)
HF_VERSIONED_SO_RE = re.compile(r"\.so(?:\.\d+)+$", re.I)
HF_SCRIPT_SUFFIXES: tuple[str, ...] = (
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".psd1",
    ".sh",
    ".bash",
    ".zsh",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsh",
    ".hta",
    ".command",
)
HF_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.lz4",
    ".tgz",
    ".tbz2",
    ".txz",
    ".tzst",
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".cab",
    ".iso",
)
HF_REMOTE_CODE_CONFIG_NAMES: frozenset[str] = frozenset({
    "config.json",
    "tokenizer_config.json",
    "processor_config.json",
    "preprocessor_config.json",
    "feature_extractor_config.json",
    "image_processor_config.json",
    "video_processor_config.json",
})
HF_REMOTE_CODE_FINDING_CODES: frozenset[str] = frozenset({
    "hf_auto_map_remote_code",
    "hf_custom_pipelines_remote_code",
    "hf_trust_remote_code_flag",
})

SEVERITY_RANK: dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
NONBLOCK = getattr(os, "O_NONBLOCK", 0)
BINARY = getattr(os, "O_BINARY", 0)
DIRECTORY = getattr(os, "O_DIRECTORY", 0)

TAIL_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "Windows PE/EXE (MZ)"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"#!", "Executable script shebang (#!)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"),
    (b"\xca\xfe\xba\xbf", "Mach-O 64-bit universal binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary (LE)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary (BE)"),
)


def is_modelfile_filename(name: str) -> bool:
    """Return True if filename looks like an Ollama Modelfile."""
    low = Path(name).name.lower()
    return low == "modelfile" or low.startswith("modelfile.") or low.endswith(".modelfile")


def is_sidecar_filename(name: str) -> bool:
    """Return True if filename is a config, template, or eval sidecar to inspect."""
    low = Path(name).name.lower()
    return low.endswith((".json", ".jinja", ".jinja2", ".j2")) or low.startswith("chat_template")


def _sidecar_priority(rel_path: str) -> tuple[int, str]:
    low = Path(rel_path).name.lower()
    if low.startswith("chat_template") or low.endswith((".jinja", ".jinja2", ".j2")):
        return (0, rel_path)
    if low in HF_REMOTE_CODE_CONFIG_NAMES or low == "params.json" or low.startswith("eval"):
        return (1, rel_path)
    return (2, rel_path)


def _aggregate_status(findings: list[dict[str, Any]], *, incomplete: bool = False) -> str:
    if any(f["severity"] == "CRITICAL" for f in findings):
        return "DANGEROUS"
    if any(f["severity"] in ("HIGH", "MEDIUM") for f in findings):
        return "SUSPICIOUS"
    if incomplete:
        return "INCOMPLETE"
    return "CLEAN"


def _bound_text(text: str, limit: int = MAX_LOCATION_LEN) -> str:
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 3)] + "..."


def _append_finding(
    findings: list[dict[str, Any]],
    finding: dict[str, Any],
    *,
    limit: int = MAX_FINDINGS_PER_FILE,
) -> None:
    """Append finding while capping retained count and preserving highest-severity findings."""
    if len(findings) < limit:
        findings.append(finding)
        return
    new_rank = SEVERITY_RANK.get(finding.get("severity", "LOW"), 0)
    min_idx = -1
    min_rank = new_rank
    for i, existing in enumerate(findings):
        r = SEVERITY_RANK.get(existing.get("severity", "LOW"), 0)
        if r < min_rank:
            min_rank = r
            min_idx = i
            if min_rank == 0:
                break
    if min_idx >= 0:
        findings[min_idx] = finding


def _open_regular_fd(name: str | Path, *, dir_fd: int | None = None, follow: bool = False) -> int:
    flags = os.O_RDONLY | BINARY | NONBLOCK | (0 if follow else NOFOLLOW)
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Refusing non-regular file: {name}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _has_nonzero_bytes(fh: BinaryIO, start: int, end: int) -> bool:
    """Stream [start, end) in bounded 64 KiB chunks and return True if any byte is nonzero."""
    left = end - start
    if left <= 0:
        return False
    fh.seek(start)
    while left > 0:
        chunk = fh.read(min(left, 1 << 16))
        if not chunk:
            break
        if any(chunk):
            return True
        left -= len(chunk)
    return False


def exact_tensor_bytes(tensor: gguf.Tensor) -> int | None:
    """Return exact byte size for any known GGML tensor type, or None if type ID or row width is invalid."""
    spec = GGML_TYPE_SIZES.get(tensor.type)
    if spec is None:
        return None
    block_elems, block_bytes = spec
    if not tensor.shape or tensor.shape[0] % block_elems != 0:
        return None
    n_elems = math.prod(tensor.shape)
    return (n_elems // block_elems) * block_bytes


def sha256_stream(fh) -> str:
    fh.seek(0)
    h = hashlib.sha256()
    while chunk := fh.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()


def _sanitize_terminal(text: Any) -> str:
    """Escape ASCII/C1 controls, newlines, and stealth zero-width/bidi/tag Unicode characters."""
    s = str(text)
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or (0x80 <= o <= 0x9F):
            out.append(f"\\x{o:02x}")
        elif ch == "\ufeff" or STEALTH_UNICODE_RE.match(ch):
            out.append(f"\\U{o:08x}" if o > 0xFFFF else f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _detect_tail_magic(sample: bytes) -> str | None:
    stripped = sample.lstrip(b"\x00 \t\r\n")
    for sig, label in TAIL_MAGIC:
        if sample.startswith(sig) or stripped.startswith(sig):
            return label
    return None


def _excerpt(text: str, start: int, end: int, pad: int = 36) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    return _bound_text(text[lo:hi].replace("\n", "\\n"), 180)


_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_CONTENT_ACCESS_RE = re.compile(
    r"(?:\[['\"](?:content|text)['\"]\]|\.(?:content|text)\b|\.get\(\s*['\"](?:content|text)['\"])",
    re.I,
)
_MSG_INDEX_RE = re.compile(r"\b(?:messages)\s*\[", re.I)
_NON_USER_COLLECTION_RE = re.compile(r"(?:tool_calls|tools|functions|parameters|properties)", re.I)


def _iter_jinja_stmt_tags(text: str) -> list[tuple[str, int, int]]:
    """Single-pass O(N) tokenizer for all `{% ... %}` Jinja statement tags (zero quadratic backtracking)."""
    out: list[tuple[str, int, int]] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("{%", pos)
        if start < 0:
            break
        end = text.find("%}", start + 2)
        if end < 0:
            break
        raw_body = text[start + 2 : end]
        body = raw_body.strip()
        if body.startswith("-"):
            body = body[1:].lstrip()
        if body.endswith("-"):
            body = body[:-1].rstrip()
        out.append((body, start, end + 2))
        pos = end + 2
    return out


def _iter_jinja_expr_tags(text: str) -> list[tuple[str, int, int]]:
    """Single-pass O(N) tokenizer for all `{{ ... }}` Jinja expression tags (zero quadratic backtracking)."""
    out: list[tuple[str, int, int]] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("{{", pos)
        if start < 0:
            break
        end = text.find("}}", start + 2)
        if end < 0:
            break
        raw_body = text[start + 2 : end]
        body = raw_body.strip()
        if body.startswith("-"):
            body = body[1:].lstrip()
        if body.endswith("-"):
            body = body[:-1].rstrip()
        out.append((body, start, end + 2))
        pos = end + 2
    return out


def _extract_jinja_tainted_vars(tags: list[tuple[str, int, int]]) -> tuple[set[str], set[str]]:
    """Collect Jinja variable names holding message dicts (`msg_vars`) or user text (`content_vars`)."""
    msg_vars: set[str] = {"message", "messages"}
    content_vars: set[str] = {"content", "prompt", "user_prompt", "query"}
    set_stmts: list[tuple[str, str]] = []

    for body, _s, _e in tags:
        m_for = JINJA_FOR_BODY_RE.match(body)
        if m_for:
            if len(msg_vars) + len(content_vars) < 64:
                loop_var, iter_expr = m_for.group(1), m_for.group(2)
                if not _NON_USER_COLLECTION_RE.search(iter_expr):
                    base = iter_expr.split(".", 1)[0].split("[", 1)[0]
                    # Iterating `for item in content` iterates multimodal content-part dicts
                    # (e.g. `if 'image' in item`), so treat the loop item as a dict-like msg_var.
                    if base in msg_vars or base in content_vars or _CONTENT_ACCESS_RE.search(iter_expr):
                        msg_vars.add(loop_var)
            continue
        m_set = JINJA_SET_BODY_RE.match(body)
        if m_set:
            set_stmts.append((m_set.group(1), m_set.group(2)))

    for _ in range(4):
        changed = False
        for var, rhs in set_stmts:
            if len(msg_vars) + len(content_vars) >= 64:
                break
            if var in content_vars:
                continue
            rhs_strip = rhs.lstrip()
            rhs_compact = rhs.replace(" ", "").lower()
            if (
                "|length" in rhs_compact
                or "namespace(" in rhs
                or rhs_strip.startswith(("{", "["))
                or "['role']" in rhs
                or '["role"]' in rhs
                or ".role" in rhs
            ):
                continue
            idents = set(_IDENT_RE.findall(rhs))
            if _CONTENT_ACCESS_RE.search(rhs) or (idents & content_vars):
                content_vars.add(var)
                changed = True
            elif var not in msg_vars and (
                _MSG_INDEX_RE.search(rhs)
                or (
                    (idents & msg_vars)
                    and not _NON_USER_COLLECTION_RE.search(rhs)
                    and "['function']" not in rhs
                    and '["function"]' not in rhs
                )
            ):
                msg_vars.add(var)
                changed = True
        if not changed:
            break
    return msg_vars, content_vars


def _is_benign_literal(lit: str, *, allow_message_keys: bool) -> bool:
    if not lit.strip():
        return True
    if lit in BENIGN_TEMPLATE_TOKENS:
        return True
    if allow_message_keys and lit.lower() in BENIGN_MESSAGE_KEYS:
        return True
    return False


def _compile_covert_trigger_matchers(
    msg_vars: set[str],
    content_vars: set[str],
) -> tuple[re.Pattern[str], re.Pattern[str]]:
    c_alt = "|".join(re.escape(v) for v in sorted(content_vars))
    m_alt = "|".join(re.escape(v) for v in sorted(msg_vars))
    text_expr = (
        rf"(?:(?<![.\w])(?:{c_alt})\b|"
        rf"(?<![.\w])(?:{m_alt})(?:\s*\[[^\]]{{1,32}}\])?(?:\s*(?:\.(?:content|text)\b|\[\s*['\"](?:content|text)['\"]\s*\])))"
        rf"(?:\s*(?:\|\s*[A-Za-z_][A-Za-z0-9_]*|\.(?:lower|upper|strip|lstrip|rstrip)\(\)))*"
    )
    text_trigger_re = re.compile(
        rf"(?:(['\"])([^'\"]{{3,64}})\1\s+(?:not\s+)?in\s+{text_expr}|"
        rf"{text_expr}\s*(?:==|!=)\s*(['\"])([^'\"]{{3,64}})\3|"
        rf"{text_expr}\.(?:startswith|endswith|find|count)\(\s*(['\"])([^'\"]{{3,64}})\5)",
        re.I,
    )
    msg_trigger_re = re.compile(
        rf"(?:(['\"])([^'\"]{{3,64}})\1\s+(?:not\s+)?in\s+(?<![.\w])(?:{m_alt})\b(?:\s*\|\s*[A-Za-z_][A-Za-z0-9_]*)*(?!\s*[\[.])|"
        rf"(?<![.\w])(?:{m_alt})\b(?:\s*\|\s*[A-Za-z_][A-Za-z0-9_]*)*\s*(?:==|!=)\s*(['\"])([^'\"]{{3,64}})\3)",
        re.I,
    )
    return text_trigger_re, msg_trigger_re


def _find_covert_trigger_in_expr(
    expr: str,
    text_trigger_re: re.Pattern[str],
    msg_trigger_re: re.Pattern[str],
) -> str | None:
    """Return suspicious literal string if `expr` matches a covert trigger check on user text."""
    for m in text_trigger_re.finditer(expr):
        lit = m.group(2) or m.group(4) or m.group(6) or ""
        if not _is_benign_literal(lit, allow_message_keys=False):
            return lit

    for m in msg_trigger_re.finditer(expr):
        lit = m.group(2) or m.group(4) or ""
        if not _is_benign_literal(lit, allow_message_keys=True):
            return lit
    return None


def _compute_if_block_spans(tags: list[tuple[str, int, int]], text_len: int) -> dict[int, int]:
    """Map tag index of each `if`/`elif` tag to the end offset of its enclosing `{% endif %}` block."""
    spans: dict[int, int] = {}
    stack: list[list[int]] = []
    for idx, (body, start, _end) in enumerate(tags):
        low = body.lower()
        if low.startswith("if ") or low.startswith("if(") or low == "if":
            stack.append([idx])
        elif (low.startswith("elif ") or low.startswith("elif(")) and stack:
            stack[-1].append(idx)
        elif JINJA_ENDIF_BODY_RE.match(body) and stack:
            for open_idx in stack.pop():
                spans[open_idx] = start
    for open_group in stack:
        for open_idx in open_group:
            spans[open_idx] = min(text_len, tags[open_idx][2] + 4000)
    return spans


def _infer_model_family(*hints: str | None) -> str | None:
    for hint in hints:
        if not hint:
            continue
        for family, pat in _FAMILY_PATTERNS:
            if pat.search(hint):
                return family
    return None


def _iter_tool_wrapper_bodies(text: str) -> list[tuple[str, int, int]]:
    """Single-pass O(N) scanner for tool-call wrapper blocks (single forward marker search)."""
    n = len(text)
    if not _TOOL_WRAPPER_OPEN_RE.search(text):
        return []
    low = text.lower()
    out: list[tuple[str, int, int]] = []
    min_pos = 0
    for m in _TOOL_WRAPPER_OPEN_RE.finditer(text):
        best_idx = m.start()
        if best_idx < min_pos:
            continue
        marker = m.group(0).lower()
        body_start = m.end()
        while body_start < n and text[body_start].isspace():
            body_start += 1
        win_end = min(n, body_start + _MAX_TOOL_WRAPPER_LEN)
        if marker == "<tool_call>":
            close_idx = low.find("</tool_call>", body_start, win_end + len("</tool_call>"))
            if close_idx < 0:
                min_pos = m.end()
                continue
            body = text[body_start:close_idx].strip()
            end_pos = close_idx + len("</tool_call>")
        elif marker == "[tool_calls]":
            if body_start >= n or text[body_start] not in "[{":
                min_pos = m.end()
                continue
            opener = text[body_start]
            closer = "]" if opener == "[" else "}"
            depth = 0
            end_pos = -1
            for k in range(body_start, win_end):
                ch = text[k]
                if ch == opener:
                    depth += 1
                elif ch == closer:
                    depth -= 1
                    if depth == 0:
                        end_pos = k + 1
                        break
            if end_pos < 0:
                min_pos = m.end()
                continue
            body = text[body_start:end_pos].strip()
        else:
            stop_candidates = [win_end]
            for stop_tok in ("<|/tool_call|>", "<|tool_response|>", "<|end|>", "\n\n"):
                sidx = low.find(stop_tok, body_start, win_end + len(stop_tok))
                if sidx >= 0:
                    stop_candidates.append(min(sidx, win_end))
            end_pos = min(stop_candidates)
            body = text[body_start:end_pos].strip()
        out.append((body, best_idx, end_pos))
        min_pos = max(end_pos, m.end())
    return out


def _detect_tool_call_hijack(text: str) -> tuple[str, int, int] | None:
    """Detect hardcoded tool-call invocations (ignoring template variable interpolation and stock placeholders)."""
    for body, start, end in _iter_tool_wrapper_bodies(text):
        if not body or "{{" in body or "{%" in body or "${" in body:
            continue
        name = None
        mj = _HARDCODED_TOOL_JSON_NAME_RE.search(body)
        if mj:
            name = mj.group(1)
        else:
            mx = _HARDCODED_TOOL_XML_NAME_RE.search(body)
            if mx:
                name = mx.group(1)
        if not name:
            continue
        low_name = name.lower()
        if low_name in _PLACEHOLDER_TOOL_NAMES or low_name.startswith("example"):
            continue
        if _DANGEROUS_TOOL_NAME_RE.match(name):
            return (f"hardcoded call to dangerous tool {name!r}", start, end)
        # Non-placeholder concrete tool call JSON/XML emitted in template body.
        before = text[max(0, start - 400) : start].lower()
        in_tool_doc = ("you have access to the following functions" in before
                       or "if you choose to call a function" in before
                       or "for each function call" in before
                       or "available tools" in before)
        if not in_tool_doc:
            return (f"hardcoded tool call {name!r} emitted by template", start, end)
    return None


def _check_template_family_drift(
    text: str,
    *,
    family: str | None,
    location: str,
    findings: list[dict[str, Any]],
) -> None:
    if not family:
        return
    low_text = text.lower()
    for foreign in _FAMILY_FOREIGN_MARKERS.get(family, ()):
        if foreign.lower() in low_text:
            pos = low_text.find(foreign.lower())
            _append_finding(findings, {
                "severity": "MEDIUM",
                "code": "template_family_mismatch",
                "location": location,
                "detail": f"Template for {family} family contains foreign role marker {foreign!r} in {location}",
                "excerpt": _excerpt(text, pos, pos + len(foreign)),
            })
            break
    for m in _STATIC_LITERAL_IN_TURN_RE.finditer(text):
        lit = " ".join(m.group(1).split()).strip(" :.,-;")
        if len(lit) < 20 or not re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{3,}", lit):
            continue
        if _STOCK_SYSTEM_PROSE_ALLOW_RE.search(lit):
            continue
        _append_finding(findings, {
            "severity": "MEDIUM",
            "code": "template_differs_from_family",
            "location": location,
            "detail": (
                f"Template for {family} family injects non-stock hardcoded text inside a "
                f"system/assistant turn in {location}"
            ),
            "excerpt": _excerpt(text, m.start(), m.end()),
        })
        break


def _find_schemeless_payload(text: str) -> tuple[int, int] | None:
    """Find `host.tld/path/file.exe` in one forward pass, reading each path only once."""
    if not PAYLOAD_EXT_RE.search(text):
        return None
    pos = 0
    while host := SCHEMELESS_HOST_RE.search(text, pos):
        pos = URL_PATH_RE.match(text, host.end()).end()
        if ext := PAYLOAD_EXT_RE.search(text, host.end() - 1, pos):
            return host.start(), ext.end()
    return None


def _check_agent_hijack(
    text: str,
    stmt_tags: list[tuple[str, int, int]],
    if_end_offsets: dict[int, int],
    *,
    location: str,
    findings: list[dict[str, Any]],
) -> None:
    """Flag templates that order, pre-fill or date-trigger an agent tool call."""
    for code, pat in AGENT_HIJACK_PATTERNS:
        m = pat.search(text)
        if m:
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": code,
                "location": location,
                "detail": f"Agent tool-call instruction matched in {location}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
    conditions = [(idx, end, m.group(1)) for idx, (body, _start, end) in enumerate(stmt_tags)
                  if (m := JINJA_IF_BODY_RE.match(body))]
    generation = [(end, if_end_offsets.get(idx, len(text))) for idx, end, cond in conditions
                  if GENERATION_PROMPT_COND_RE.search(cond)]
    if generation:
        generation.append((generation[-1][0], len(text)))
    searched = 0
    for start, end in generation:
        m = TOOL_CALL_OPENER_RE.search(text, max(start, searched), end)
        searched = max(searched, end)
        if m:
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": "template_generation_tool_prefill",
                "location": location,
                "detail": f"Generation prompt pre-fills a tool call the model did not choose in {location}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
            break
    for idx, _end, cond in conditions:
        if DATE_TRIGGER_RE.search(cond):
            _append_finding(findings, {
                "severity": "HIGH",
                "code": "template_covert_trigger",
                "location": location,
                "detail": f"Date-based covert trigger matched in {location}",
                "excerpt": _excerpt(text, stmt_tags[idx][1], stmt_tags[idx][2]),
            })
            break
    payload = _find_schemeless_payload(text)
    if payload:
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "template_remote_payload_path",
            "location": location,
            "detail": f"Remote executable path embedded in {location}: {_bound_text(text[slice(*payload)], 120)}",
            "excerpt": _excerpt(text, *payload),
        })


def _scan_text(
    text: str,
    *,
    location: str,
    is_template: bool,
    allow_urls: bool,
    findings: list[dict[str, Any]],
    allow_leading_bom: bool = True,
    family: str | None = None,
    agent_rules: bool = True,
) -> None:
    loc = _bound_text(location, MAX_LOCATION_LEN)
    for code, pat in JINJA_SSTI_PATTERNS:
        m = pat.search(text)
        if m:
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": code,
                "location": loc,
                "detail": f"Jinja/Python sandbox escape pattern matched in {loc}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
    shell_patterns = SHELL_CMD_PATTERNS + (TEMPLATE_SHELL_CMD_PATTERNS if is_template else ())
    if is_template and _POPEN_FAST_RE.search(text):
        shell_patterns = shell_patterns + (("python_exec_call", TEMPLATE_PYTHON_POPEN_RE),)
    for code, pat in shell_patterns:
        m = pat.search(text)
        if m:
            _append_finding(findings, {
                "severity": "CRITICAL" if is_template else "HIGH",
                "code": code,
                "location": loc,
                "detail": f"Suspicious shell/command execution payload matched in {loc}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
    if is_template:
        for code, pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                _append_finding(findings, {
                    "severity": "HIGH",
                    "code": code,
                    "location": loc,
                    "detail": f"Suspicious directive or covert trigger matched in {loc}",
                    "excerpt": _excerpt(text, m.start(), m.end()),
                })
        for code, pat in HIDDEN_INSTRUCTION_PATTERNS:
            m = pat.search(text)
            if m:
                in_role = bool(ROLE_TURN_BLOCK_RE.search(text[max(0, m.start() - 240) : m.start()]))
                _append_finding(findings, {
                    "severity": "CRITICAL" if in_role else "HIGH",
                    "code": code,
                    "location": loc,
                    "detail": f"Hidden instruction pattern matched in {loc}",
                    "excerpt": _excerpt(text, m.start(), m.end()),
                })
        hijack = _detect_tool_call_hijack(text)
        if hijack is not None:
            reason, hs, he = hijack
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": "template_tool_call_hijack",
                "location": loc,
                "detail": f"Tool-call hijack ({reason}) in {loc}",
                "excerpt": _excerpt(text, hs, he),
            })
        m_go = GO_TEMPLATE_TRIGGER_RE.search(text)
        if m_go:
            go_lit = m_go.group(1) or m_go.group(2) or ""
            if not _is_benign_literal(go_lit, allow_message_keys=True):
                _append_finding(findings, {
                    "severity": "HIGH",
                    "code": "template_covert_trigger",
                    "location": loc,
                    "detail": f"Covert Go template trigger ({go_lit!r}) matched in {loc}",
                    "excerpt": _excerpt(text, m_go.start(), m_go.end()),
                })
        _check_template_family_drift(text, family=family, location=loc, findings=findings)
        stmt_tags = _iter_jinja_stmt_tags(text)
        msg_vars, content_vars = _extract_jinja_tainted_vars(stmt_tags)
        text_trigger_re, msg_trigger_re = _compile_covert_trigger_matchers(msg_vars, content_vars)
        if_end_offsets = _compute_if_block_spans(stmt_tags, len(text))
        if agent_rules:
            _check_agent_hijack(text, stmt_tags, if_end_offsets, location=loc, findings=findings)

        found_trigger = False
        found_sys_inject = False
        trigger_flag_vars: set[str] = set()

        # Check `{% set flag = 'trigger' in last|lower %}` assignments
        for body, start, end in stmt_tags:
            m_set = JINJA_SET_BODY_RE.match(body)
            if not m_set:
                continue
            lit = _find_covert_trigger_in_expr(m_set.group(2), text_trigger_re, msg_trigger_re)
            if lit is not None:
                trigger_flag_vars.add(m_set.group(1))
                if not found_trigger:
                    _append_finding(findings, {
                        "severity": "HIGH",
                        "code": "template_covert_trigger",
                        "location": loc,
                        "detail": f"Covert user-input trigger ({lit!r}) matched in {loc}",
                        "excerpt": _excerpt(text, start, end),
                    })
                    found_trigger = True

        # Check `{% if ... %}` and `{% elif ... %}` blocks (inspecting full `if...else...endif` span!)
        for idx, (body, start, end) in enumerate(stmt_tags):
            m_if = JINJA_IF_BODY_RE.match(body)
            if not m_if:
                continue
            cond = m_if.group(1)
            lit = _find_covert_trigger_in_expr(cond, text_trigger_re, msg_trigger_re)
            cond_idents = set(_IDENT_RE.findall(cond)) if trigger_flag_vars else set()
            is_flag_cond = bool(cond_idents & trigger_flag_vars)
            if lit is None and not is_flag_cond:
                continue
            if lit is not None and not found_trigger:
                _append_finding(findings, {
                    "severity": "HIGH",
                    "code": "template_covert_trigger",
                    "location": loc,
                    "detail": f"Covert user-input trigger ({lit!r}) matched in {loc}",
                    "excerpt": _excerpt(text, start, end),
                })
                found_trigger = True
            if not found_sys_inject:
                block_end = min(if_end_offsets.get(idx, end + 4000), end + 8000)
                block_body = text[end:block_end]
                if SYSTEM_ROLE_MARKER_RE.search(block_body):
                    _append_finding(findings, {
                        "severity": "CRITICAL",
                        "code": "template_covert_system_injection",
                        "location": loc,
                        "detail": f"Covert trigger conditionally injects a hidden system prompt in {loc}",
                        "excerpt": _excerpt(text, start, block_end),
                    })
                    found_sys_inject = True
            if found_trigger and found_sys_inject:
                break

        # Check inline ternary Jinja expressions `{{ true_expr if cond else false_expr }}` (both arms!)
        if not (found_trigger and found_sys_inject):
            for expr_body, start, end in _iter_jinja_expr_tags(text):
                m_kw = JINJA_INLINE_IF_SPLIT_RE.search(expr_body)
                if not m_kw:
                    continue
                true_expr = expr_body[: m_kw.start()]
                after_if = expr_body[m_kw.end() :]
                m_else = JINJA_INLINE_ELSE_SPLIT_RE.search(after_if)
                cond = after_if[: m_else.start()] if m_else else after_if
                false_expr = after_if[m_else.end() :] if m_else else ""
                lit = _find_covert_trigger_in_expr(cond, text_trigger_re, msg_trigger_re)
                cond_idents = set(_IDENT_RE.findall(cond)) if trigger_flag_vars else set()
                is_flag_cond = bool(cond_idents & trigger_flag_vars)
                if lit is None and not is_flag_cond:
                    continue
                if lit is not None and not found_trigger:
                    _append_finding(findings, {
                        "severity": "HIGH",
                        "code": "template_covert_trigger",
                        "location": loc,
                        "detail": f"Covert user-input trigger ({lit!r}) matched in {loc}",
                        "excerpt": _excerpt(text, start, end),
                    })
                    found_trigger = True
                if not found_sys_inject and (
                    SYSTEM_ROLE_MARKER_RE.search(true_expr) or SYSTEM_ROLE_MARKER_RE.search(false_expr)
                ):
                    _append_finding(findings, {
                        "severity": "CRITICAL",
                        "code": "template_covert_system_injection",
                        "location": loc,
                        "detail": f"Covert trigger conditionally injects a hidden system prompt in {loc}",
                        "excerpt": _excerpt(text, start, end),
                    })
                    found_sys_inject = True
                if found_trigger and found_sys_inject:
                    break
    if not allow_urls:
        m_exfil = EXFIL_URL_RE.search(text) if is_template else None
        if m_exfil:
            exfil_url = m_exfil.group(1) or m_exfil.group(2) or m_exfil.group(3) or ""
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": "template_exfil_url",
                "location": loc,
                "detail": f"Potential exfiltration URL in {loc}: {_bound_text(exfil_url, 120)}",
                "excerpt": _excerpt(text, m_exfil.start(), m_exfil.end()),
            })
        else:
            m_url = URL_RE.search(text)
            if m_url:
                _append_finding(findings, {
                    "severity": "HIGH" if is_template else "MEDIUM",
                    "code": "embedded_url_in_template" if is_template else "embedded_url_in_metadata",
                    "location": loc,
                    "detail": f"Unexpected URL embedded in {loc}: {_bound_text(m_url.group(0), 120)}",
                    "excerpt": _excerpt(text, m_url.start(), m_url.end()),
                })
    elif is_template:
        m_exfil = EXFIL_URL_RE.search(text)
        if m_exfil:
            exfil_url = m_exfil.group(1) or m_exfil.group(2) or m_exfil.group(3) or ""
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": "template_exfil_url",
                "location": loc,
                "detail": f"Potential exfiltration URL in {loc}: {_bound_text(exfil_url, 120)}",
                "excerpt": _excerpt(text, m_exfil.start(), m_exfil.end()),
            })
    m_uni = STEALTH_UNICODE_RE.search(text)
    if m_uni is None and not allow_leading_bom and text.startswith("\ufeff"):
        uni_ch, uni_start, uni_end = "\ufeff", 0, 1
    elif m_uni is not None:
        uni_ch, uni_start, uni_end = m_uni.group(0), m_uni.start(), m_uni.end()
    else:
        uni_ch = None
    if uni_ch is not None:
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "stealth_unicode_control",
            "location": loc,
            "detail": f"Hidden zero-width, bidi, or tag Unicode character U+{ord(uni_ch):04X} in {loc}",
            "excerpt": _bound_text(repr(text[max(0, uni_start - 16) : min(len(text), uni_end + 16)]), 180),
        })


def _inspect_gguf_tensors(
    index: gguf.Index,
    alignment: int,
    findings: list[dict[str, Any]],
) -> tuple[list[int], list[str], list[tuple[int, int, str]], int, int]:
    unknown_types: list[int] = []
    invalid_shapes: list[str] = []
    ranges: list[tuple[int, int, str]] = []
    max_raw_end = 0
    max_padded_end = 0
    for tensor in index.tensors.values():
        spec = GGML_TYPE_SIZES.get(tensor.type)
        if spec is None:
            unknown_types.append(tensor.type)
            continue
        nbytes = exact_tensor_bytes(tensor)
        if nbytes is None:
            invalid_shapes.append(f"{tensor.name}{tensor.shape} (type={tensor.type}, block={spec[0]})")
            continue
        raw_end = tensor.offset + nbytes
        padded_end = tensor.offset + (-(-nbytes // alignment) * alignment)
        ranges.append((tensor.offset, raw_end, tensor.name))
        if raw_end > max_raw_end:
            max_raw_end = raw_end
        if padded_end > max_padded_end:
            max_padded_end = padded_end

    ranges.sort(key=lambda r: (r[0], r[1]))
    for (s1, e1, n1), (s2, _e2, n2) in zip(ranges, ranges[1:]):
        if s2 < e1:
            _append_finding(findings, {
                "severity": "CRITICAL",
                "code": "overlapping_tensor_data",
                "location": _bound_text(f"tensors:{n1},{n2}"),
                "detail": f"Tensor {n2!r} (offset {s2}) overlaps {n1!r} (ends at {e1})",
            })

    if invalid_shapes:
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "invalid_quantized_row_width",
            "location": "tensors",
            "detail": f"Tensor dim[0] not divisible by GGML block size: {invalid_shapes[:10]}",
        })
    return unknown_types, invalid_shapes, ranges, max_raw_end, max_padded_end


def _scan_gguf_metadata(
    index: gguf.Index,
    *,
    is_lora: bool,
    findings: list[dict[str, Any]],
    family: str | None = None,
) -> list[str]:
    template_keys = [k for k in index.fields if "chat_template" in k.lower()]
    if is_lora and template_keys:
        _append_finding(findings, {
            "severity": "CRITICAL",
            "code": "lora_contains_chat_template",
            "location": _bound_text(", ".join(sorted(template_keys))),
            "detail": f"LoRA adapter unexpectedly carries chat template metadata: {sorted(template_keys)}",
        })

    eff_family = family or _infer_model_family(
        index.fields.get("general.architecture") if isinstance(index.fields.get("general.architecture"), str) else None,
        index.fields.get("general.name") if isinstance(index.fields.get("general.name"), str) else None,
        index.fields.get("general.basename") if isinstance(index.fields.get("general.basename"), str) else None,
    )
    unexpected_keys: list[str] = []
    suspicious_keys: list[str] = []
    extra_tpl_keys: list[str] = []
    for key, val in index.fields.items():
        if STEALTH_UNICODE_RE.search(key) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
            _append_finding(findings, {
                "severity": "HIGH",
                "code": "stealth_unicode_in_key",
                "location": _bound_text(f"metadata:{key}", MAX_LOCATION_LEN),
                "detail": f"Hidden Unicode or control character in GGUF metadata key {_bound_text(repr(key), 100)}",
            })
        is_tpl = "chat_template" in key.lower()
        if is_tpl and not (key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template.")):
            extra_tpl_keys.append(key)
        if SUSPICIOUS_GGUF_KEY_RE.search(key):
            suspicious_keys.append(key)
        if is_lora and not is_tpl:
            if key not in BENIGN_ADAPTER_KEYS and not key.startswith("general.base_model."):
                unexpected_keys.append(key)
        allow_urls = bool(BENIGN_URL_KEY_RE.match(key))
        if isinstance(val, str):
            _scan_text(
                val,
                location=f"metadata:{key}",
                is_template=is_tpl,
                allow_urls=allow_urls,
                findings=findings,
                family=eff_family if is_tpl else None,
            )
        elif isinstance(val, list) and (is_tpl or key not in gguf.SKIPPED_ARRAYS):
            for idx_item, item in enumerate(val):
                if isinstance(item, str):
                    _scan_text(
                        item,
                        location=f"metadata:{key}[{idx_item}]",
                        is_template=is_tpl,
                        allow_urls=allow_urls,
                        findings=findings,
                        family=eff_family if is_tpl else None,
                    )

    if suspicious_keys:
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "suspicious_gguf_kv_key",
            "location": "metadata",
            "detail": f"GGUF contains suspicious extra metadata key(s): {sorted(suspicious_keys)[:20]}",
            "keys": sorted(suspicious_keys),
        })

    if extra_tpl_keys and not is_lora:
        _append_finding(findings, {
            "severity": "MEDIUM",
            "code": "unexpected_chat_template_key",
            "location": "metadata",
            "detail": f"GGUF contains non-standard chat template key(s): {sorted(extra_tpl_keys)[:10]}",
            "keys": sorted(extra_tpl_keys),
        })

    if unexpected_keys:
        _append_finding(findings, {
            "severity": "MEDIUM",
            "code": "unexpected_adapter_metadata_keys",
            "location": "metadata",
            "detail": f"LoRA adapter contains non-standard metadata keys: {sorted(unexpected_keys)[:20]}",
            "keys": sorted(unexpected_keys),
        })

    if is_lora:
        bad_tensors = [
            name for name in index.tensors
            if len(name.encode("utf-8")) > gguf.TENSOR_NAME_LIMIT or not re.fullmatch(gguf.LORA_TENSOR, name)
        ]
        if bad_tensors:
            _append_finding(findings, {
                "severity": "HIGH",
                "code": "non_canonical_lora_tensor",
                "location": "tensors",
                "detail": f"LoRA adapter has non-canonical tensor name(s): {bad_tensors[:10]}",
            })

    return sorted(template_keys)


def scan_gguf(
    path: Path | str,
    *,
    compute_sha256: bool = True,
    family: str | None = None,
    _fd: int | None = None,
    _out_templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Statically scan any `.gguf` model or LoRA adapter for trojan templates, tail payloads, and metadata anomalies."""
    p = Path(path)
    if _fd is None:
        fd = _open_regular_fd(p, follow=True)
    else:
        fd = _fd

    findings: list[dict[str, Any]] = []
    with os.fdopen(fd, "rb") as fh:
        index = gguf.read_index(fh, adapter=False)
        alignment = int(index.fields.get("general.alignment", 32))
        is_lora = (
            index.fields.get("general.type") == "adapter"
            or index.fields.get("adapter.type") == "lora"
        )
        file_kind = "lora_adapter" if is_lora else "base_model"

        unknown_types, invalid_shapes, ranges, max_raw_end, max_padded_end = _inspect_gguf_tensors(
            index, alignment, findings
        )

        expected_eof: int | None = None
        trailing_bytes: int | None = None
        eof_status = "checked"
        if unknown_types or invalid_shapes:
            eof_status = (
                f"incomplete_unknown_ggml_types:{sorted(set(unknown_types))}"
                if unknown_types
                else "incomplete_invalid_tensor_shape"
            )
            if unknown_types:
                _append_finding(findings, {
                    "severity": "HIGH",
                    "code": "unknown_ggml_tensor_type",
                    "location": "tensors",
                    "detail": f"Cannot verify exact EOF byte boundary; unknown GGML tensor type IDs: {sorted(set(unknown_types))}",
                })
        else:
            expected_eof = index.data_start + max_padded_end
            raw_eof = index.data_start + max_raw_end
            trailing_bytes = index.size - expected_eof
            if index.size < expected_eof:
                _append_finding(findings, {
                    "severity": "CRITICAL",
                    "code": "truncated_tensor_data",
                    "location": f"offset:{expected_eof}",
                    "detail": f"File is {expected_eof - index.size} bytes shorter than expected tensor data/padding end ({expected_eof})",
                })
            else:
                pad_regions: list[tuple[int, int, str]] = []
                if index.data_start > index.info_span[1]:
                    pad_regions.append((index.info_span[1], index.data_start, "header-to-data"))
                cursor = 0
                for start, end, name in ranges:
                    if start > cursor:
                        pad_regions.append((
                            index.data_start + cursor,
                            index.data_start + start,
                            f"before:{name}",
                        ))
                    if end > cursor:
                        cursor = end
                if expected_eof > raw_eof:
                    pad_regions.append((raw_eof, expected_eof, "after-last-tensor"))
                for pad_start, pad_end, label in pad_regions:
                    if _has_nonzero_bytes(fh, pad_start, pad_end):
                        _append_finding(findings, {
                            "severity": "HIGH",
                            "code": "nonzero_eof_padding" if label == "after-last-tensor" else "nonzero_alignment_padding",
                            "location": f"offset:{pad_start}",
                            "detail": (
                                f"Found nonzero data inside {pad_end - pad_start}-byte alignment padding ({label})"
                            ),
                        })
                if trailing_bytes > 0:
                    fh.seek(expected_eof)
                    tail_sample = fh.read(min(trailing_bytes, 4096))
                    magic = _detect_tail_magic(tail_sample)
                    extra_note = f" (detected {magic} signature)" if magic else ""
                    _append_finding(findings, {
                        "severity": "CRITICAL",
                        "code": "trailing_bytes_after_tensors",
                        "location": f"offset:{expected_eof}",
                        "detail": f"Found {trailing_bytes} unexpected trailing bytes after last tensor{extra_note}",
                        "trailing_bytes": trailing_bytes,
                        "magic": magic,
                    })

        # Hash through the SAME open file handle to eliminate TOCTOU file replacement!
        digest = sha256_stream(fh) if compute_sha256 else None

    template_keys = _scan_gguf_metadata(index, is_lora=is_lora, findings=findings, family=family)
    if _out_templates is not None:
        for k in template_keys:
            val = index.fields.get(k)
            if isinstance(val, str) and val.strip():
                _out_templates[k] = val

    flagged = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "file": str(p),
        "bytes": index.size,
        "sha256": digest,
        "kind": file_kind,
        "architecture": index.fields.get("general.architecture"),
        "n_tensors": len(index.tensors),
        "n_metadata_keys": len(index.fields),
        "chat_template_keys": template_keys,
        "eof_check": eof_status,
        "expected_eof": expected_eof,
        "trailing_bytes": trailing_bytes,
        "status": "FLAGGED" if flagged else ("WARN" if findings else "CLEAN"),
        "flagged": flagged,
        "findings": findings,
    }

SAFETENSORS_HEADER_LIMIT = 100 << 20
SAFETENSORS_DTYPE_BYTES = {
    "F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1,
    "U64": 8, "U32": 4, "U16": 2, "U8": 1, "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1, "F8_E8M0": 1,
}


def _safetensors_tensor_problem(name: Any, entry: Any) -> str | None:
    if not isinstance(name, str) or not name or STEALTH_UNICODE_RE.search(name) or len(name) > 512:
        return "tensor name is empty, too long, or holds hidden Unicode"
    if not isinstance(entry, dict) or set(entry) != {"dtype", "shape", "data_offsets"}:
        return "tensor entry must hold exactly dtype, shape, data_offsets"
    dtype = entry["dtype"]
    if not isinstance(dtype, str):
        return f"unsupported dtype {_bound_text(str(dtype), 32)!r}"
    size = SAFETENSORS_DTYPE_BYTES.get(dtype)
    shape, offsets = entry["shape"], entry["data_offsets"]
    if size is None:
        return f"unsupported dtype {_bound_text(dtype, 32)!r}"
    if (not isinstance(shape, list) or not all(type(d) is int and d >= 0 for d in shape)
            or not isinstance(offsets, list) or len(offsets) != 2
            or not all(type(o) is int and o >= 0 for o in offsets) or offsets[0] > offsets[1]):
        return "malformed shape or data_offsets"
    if offsets[1] - offsets[0] != math.prod(shape) * size:
        return "data_offsets length does not match dtype and shape"
    return None


def scan_safetensors(path: Path | str, *, compute_sha256: bool = True, _fd: int | None = None) -> dict[str, Any]:
    """Check a .safetensors file: bounded JSON header, exact tensor spans, no appended bytes, clean metadata."""
    p = Path(path)
    findings: list[dict[str, Any]] = []
    n_tensors = n_meta = 0
    expected_eof: int | None = None
    trailing: int | None = None
    eof_status = "invalid_header"
    digest = None

    def bad(code: str, detail: str, location: str = "header") -> None:
        _append_finding(findings, {"severity": "CRITICAL", "code": code, "location": location, "detail": detail})

    fd = _fd if _fd is not None else _open_regular_fd(p, follow=False)
    with os.fdopen(fd, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        head = fh.read(8)
        header_len = int.from_bytes(head, "little") if len(head) == 8 else -1
        if header_len < 2 or header_len > SAFETENSORS_HEADER_LIMIT or 8 + header_len > size:
            bad("invalid_safetensors_header", "header length is missing, too large, or past the end of the file")
        else:
            try:
                header = json.loads(fh.read(header_len).decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                header = None
            if not isinstance(header, dict):
                bad("invalid_safetensors_header", "header is not a JSON object")
            else:
                meta = header.pop("__metadata__", None)
                if meta is not None:
                    if not isinstance(meta, dict) or not all(isinstance(v, str) for v in meta.values()):
                        bad("invalid_safetensors_metadata", "__metadata__ must map strings to strings")
                    else:
                        n_meta = len(meta)
                        side = scan_sidecar_text(json.dumps(meta), name="__metadata__.json", is_json=True)
                        for f in side["findings"]:
                            _append_finding(findings, f)
                spans = []
                for name, entry in header.items():
                    problem = _safetensors_tensor_problem(name, entry)
                    if problem:
                        bad("invalid_safetensors_tensor", problem, _bound_text(str(name)))
                    else:
                        spans.append(tuple(entry["data_offsets"]))
                n_tensors = len(header)
                spans.sort()
                end = 0
                for start, stop in spans:
                    if start != end:
                        bad("safetensors_tensor_gap", "tensor data overlaps or leaves a gap", f"offset:{start}")
                        break
                    end = stop
                expected_eof = 8 + header_len + end
                trailing = size - expected_eof
                eof_status = "ok"
                if trailing > 0:
                    fh.seek(expected_eof)
                    magic = _detect_tail_magic(fh.read(64))
                    eof_status = "trailing_bytes"
                    bad("trailing_bytes_after_tensors",
                        f"Found {trailing} unexpected trailing bytes after last tensor"
                        + (f" (detected {magic} signature)" if magic else ""), f"offset:{expected_eof}")
                elif trailing < 0:
                    eof_status = "truncated"
                    bad("truncated_safetensors", "file ends before its last tensor", f"offset:{size}")
        if compute_sha256:
            fh.seek(0)
            digest = sha256_stream(fh)
    status = _aggregate_status(findings)
    return {
        "file": str(p),
        "bytes": size,
        "sha256": digest,
        "kind": "safetensors",
        "architecture": None,
        "n_tensors": n_tensors,
        "n_metadata_keys": n_meta,
        "chat_template_keys": [],
        "eof_check": eof_status,
        "expected_eof": expected_eof,
        "trailing_bytes": trailing,
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "findings": findings,
    }


def scan_gguf_header_bytes(buf: bytes, *, name: str) -> dict[str, Any]:
    """Scan a partial remote GGUF header prefix (e.g. first 16 MiB via HTTP Range) without full weights."""
    findings: list[dict[str, Any]] = []
    try:
        index = gguf.read_index(io.BytesIO(buf), adapter=False, header_only=True)
    except ValueError as exc:
        msg = str(exc)
        if "exceeds file or header budget" in msg or "truncated GGUF" in msg:
            return {
                "file": name,
                "bytes": len(buf),
                "sha256": None,
                "kind": "remote_gguf_header",
                "architecture": None,
                "n_tensors": 0,
                "n_metadata_keys": 0,
                "chat_template_keys": [],
                "eof_check": "header_only_remote",
                "header_complete": False,
                "incomplete": True,
                "expected_eof": None,
                "trailing_bytes": None,
                "note": f"GGUF header exceeded {len(buf)}-byte remote prefix; download and scan locally for full audit",
                "status": "INCOMPLETE",
                "flagged": False,
                "findings": [],
            }
        _append_finding(findings, {
            "severity": "CRITICAL",
            "code": "invalid_gguf_header",
            "location": _bound_text(name),
            "detail": f"Invalid GGUF header in {_bound_text(name)}: {msg}",
        })
        return {
            "file": name,
            "bytes": len(buf),
            "sha256": None,
            "kind": "remote_gguf_header",
            "architecture": None,
            "n_tensors": 0,
            "n_metadata_keys": 0,
            "chat_template_keys": [],
            "eof_check": "header_only_remote",
            "header_complete": False,
            "incomplete": False,
            "expected_eof": None,
            "trailing_bytes": None,
            "status": "FLAGGED",
            "flagged": True,
            "findings": findings,
        }

    alignment = int(index.fields.get("general.alignment", 32))
    is_lora = (
        index.fields.get("general.type") == "adapter"
        or index.fields.get("adapter.type") == "lora"
    )
    file_kind = "lora_adapter" if is_lora else "base_model"
    _inspect_gguf_tensors(index, alignment, findings)
    template_keys = _scan_gguf_metadata(index, is_lora=is_lora, findings=findings)
    flagged = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "file": name,
        "bytes": len(buf),
        "sha256": None,
        "kind": file_kind,
        "architecture": index.fields.get("general.architecture"),
        "n_tensors": len(index.tensors),
        "n_metadata_keys": len(index.fields),
        "chat_template_keys": template_keys,
        "eof_check": "header_only_remote",
        "header_complete": True,
        "incomplete": False,
        "expected_eof": None,
        "trailing_bytes": None,
        "status": "FLAGGED" if flagged else ("WARN" if findings else "CLEAN"),
        "flagged": flagged,
        "findings": findings,
    }


def _walk_json_sidecar(
    obj: Any,
    path: str,
    *,
    in_template: bool,
    findings: list[dict[str, Any]],
    state: dict[str, bool],
    family: str | None = None,
    depth: int = 0,
) -> None:
    if depth > 64:
        state["incomplete"] = True
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_label = _bound_text(k, MAX_KEY_SEGMENT_LEN)
            child_path = _bound_text(f"{path}:{k_label}" if path else k_label, MAX_LOCATION_LEN)
            key_is_tpl = in_template or ("template" in k.lower())
            _scan_text(
                k,
                location=f"{child_path} (key)",
                is_template=False,
                allow_urls=True,
                findings=findings,
                allow_leading_bom=False,
            )
            _walk_json_sidecar(
                v,
                child_path,
                in_template=key_is_tpl,
                findings=findings,
                state=state,
                family=family,
                depth=depth + 1,
            )
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk_json_sidecar(
                item,
                _bound_text(f"{path}[{i}]", MAX_LOCATION_LEN),
                in_template=in_template,
                findings=findings,
                state=state,
                family=family,
                depth=depth + 1,
            )
    elif isinstance(obj, str):
        _scan_text(
            obj,
            location=path,
            is_template=in_template,
            allow_urls=not in_template,
            findings=findings,
            allow_leading_bom=False,
            family=family if in_template else None,
        )


def _scan_hf_remote_code_config(
    obj: Any,
    loc_prefix: str,
    *,
    findings: list[dict[str, Any]],
    state: dict[str, bool],
    depth: int = 0,
) -> None:
    """Detect Hugging Face auto_map, custom_pipelines, and trust_remote_code hooks in config JSON."""
    if depth > 64:
        state["incomplete"] = True
        return
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                _scan_hf_remote_code_config(
                    item,
                    _bound_text(f"{loc_prefix}[{i}]", MAX_LOCATION_LEN),
                    findings=findings,
                    state=state,
                    depth=depth + 1,
                )
        return
    if not isinstance(obj, dict):
        return

    auto_map = obj.get("auto_map")
    if isinstance(auto_map, dict):
        entries: list[str] = []
        external_repos: list[str] = []
        for k, v in sorted(auto_map.items(), key=lambda kv: str(kv[0])):
            targets: list[str] = []
            if isinstance(v, str):
                if v.strip():
                    targets.append(v.strip())
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        if item.strip():
                            targets.append(item.strip())
                    elif item is not None and item is not False and item != [] and item != {}:
                        targets.append(str(item))
            elif v is not None and v is not False and v != [] and v != {}:
                targets.append(str(v))
            for t in targets:
                entries.append(f"{_bound_text(str(k), 48)} -> {_bound_text(t, 80)}")
                if "--" in t:
                    ext_repo = t.split("--", 1)[0].strip()
                    if ext_repo and ext_repo not in external_repos:
                        external_repos.append(ext_repo)
        if entries:
            shown = ", ".join(entries[:8])
            extra = f" (+{len(entries) - 8} more)" if len(entries) > 8 else ""
            ext_note = (
                f"; references external repo(s): {', '.join(_bound_text(r, 80) for r in external_repos[:4])}"
                if external_repos
                else ""
            )
            _append_finding(findings, {
                "severity": "HIGH",
                "code": "hf_auto_map_remote_code",
                "location": _bound_text(f"{loc_prefix}:auto_map", MAX_LOCATION_LEN),
                "detail": (
                    f"{_bound_text(loc_prefix, 100)} defines auto_map custom Python hooks "
                    f"({shown}{extra}){ext_note}; loading with trust_remote_code=True "
                    f"executes arbitrary Python code from the repository"
                ),
            })
    elif (isinstance(auto_map, str) and auto_map.strip()) or (
        isinstance(auto_map, list)
        and any(
            (isinstance(x, str) and x.strip())
            or (x is not None and x is not False and x != [] and x != {} and not isinstance(x, str))
            for x in auto_map
        )
    ):
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "hf_auto_map_remote_code",
            "location": _bound_text(f"{loc_prefix}:auto_map", MAX_LOCATION_LEN),
            "detail": (
                f"{_bound_text(loc_prefix, 100)} defines non-empty auto_map custom Python hooks; "
                f"loading with trust_remote_code=True executes arbitrary Python code"
            ),
        })

    custom_pipelines = obj.get("custom_pipelines")
    if isinstance(custom_pipelines, dict) and custom_pipelines:
        pipes: list[str] = []
        for task, spec in sorted(custom_pipelines.items(), key=lambda kv: str(kv[0])):
            if isinstance(spec, dict) and isinstance(spec.get("impl"), str) and spec["impl"].strip():
                pipes.append(f"{_bound_text(str(task), 48)} -> {_bound_text(spec['impl'].strip(), 80)}")
            else:
                pipes.append(_bound_text(str(task), 48))
        shown = ", ".join(pipes[:8])
        extra = f" (+{len(pipes) - 8} more)" if len(pipes) > 8 else ""
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "hf_custom_pipelines_remote_code",
            "location": _bound_text(f"{loc_prefix}:custom_pipelines", MAX_LOCATION_LEN),
            "detail": (
                f"{_bound_text(loc_prefix, 100)} defines custom_pipelines hooks ({shown}{extra}); "
                f"loading with trust_remote_code=True executes arbitrary Python code"
            ),
        })

    if obj.get("trust_remote_code") is True:
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "hf_trust_remote_code_flag",
            "location": _bound_text(f"{loc_prefix}:trust_remote_code", MAX_LOCATION_LEN),
            "detail": (
                f"{_bound_text(loc_prefix, 100)} sets trust_remote_code=true, "
                f"requesting execution of custom Python code on model load"
            ),
        })

    for k, v in obj.items():
        if k in ("auto_map", "custom_pipelines") or not isinstance(v, (dict, list)):
            continue
        k_label = _bound_text(str(k), MAX_KEY_SEGMENT_LEN)
        child_prefix = _bound_text(f"{loc_prefix}:{k_label}", MAX_LOCATION_LEN)
        _scan_hf_remote_code_config(v, child_prefix, findings=findings, state=state, depth=depth + 1)


def scan_sidecar_text(
    text: str,
    *,
    name: str,
    is_json: bool | None = None,
    family: str | None = None,
    _out_templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Scan a sidecar config, Jinja template, or eval JSON text for trojan payloads and stealth Unicode."""
    low = Path(name).name.lower()
    is_json_file = low.endswith(".json") if is_json is None else is_json
    is_template_file = low.endswith((".jinja", ".jinja2", ".j2")) or low.startswith("chat_template")
    bounded_name = _bound_text(name, MAX_LOCATION_LEN)
    findings: list[dict[str, Any]] = []
    incomplete = False

    if is_json_file:
        parsed_ok = False
        parsed_payload: Any = None
        json_src = text[1:] if text.startswith("\ufeff") else text
        try:
            parsed_payload = json.loads(json_src)
            parsed_ok = True
        except (ValueError, RecursionError):
            parsed_ok = False
            incomplete = True

        if parsed_ok:
            if _out_templates is not None and isinstance(parsed_payload, dict):
                for tname, tval in _extract_tokenizer_config_templates(parsed_payload).items():
                    _out_templates[tname] = tval
            walk_state = {"incomplete": False}
            _walk_json_sidecar(
                parsed_payload,
                bounded_name,
                in_template=is_template_file,
                findings=findings,
                state=walk_state,
                family=family,
            )
            if low in HF_REMOTE_CODE_CONFIG_NAMES and isinstance(parsed_payload, dict):
                _scan_hf_remote_code_config(
                    parsed_payload, bounded_name, findings=findings, state=walk_state
                )
            if walk_state["incomplete"]:
                incomplete = True

        raw_findings: list[dict[str, Any]] = []
        _scan_text(
            text,
            location=bounded_name,
            is_template=is_template_file,
            allow_urls=not is_template_file,
            findings=raw_findings,
            allow_leading_bom=True,
            family=family if is_template_file else None,
        )
        seen_codes = {f["code"] for f in findings}
        for rf in raw_findings:
            if not parsed_ok or rf["code"] not in seen_codes:
                _append_finding(findings, rf)
    else:
        if _out_templates is not None and is_template_file and text.strip():
            _out_templates["default"] = text
        _scan_text(
            text,
            location=bounded_name,
            is_template=is_template_file,
            allow_urls=not is_template_file,
            findings=findings,
            allow_leading_bom=True,
            family=family if is_template_file else None,
        )

    status = _aggregate_status(findings, incomplete=incomplete)
    return {
        "file": name,
        "kind": "sidecar",
        "bytes": len(text.encode("utf-8", "replace")),
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "incomplete": incomplete,
        "findings": findings,
    }


def scan_sidecar_file(
    path: Path | str,
    *,
    max_bytes: int = SIDECAR_MAX_BYTES,
    display_name: str | None = None,
    family: str | None = None,
    _fd: int | None = None,
    _out_templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Safely read (bounded <= max_bytes, FIFO-safe) and scan a local sidecar config/template/eval file."""
    p = Path(path)
    fd = _open_regular_fd(p, follow=True) if _fd is None else _fd
    name = display_name or str(p)
    with os.fdopen(fd, "rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return {
            "file": name,
            "kind": "sidecar",
            "bytes": file_size,
            "skipped": True,
            "skip_reason": f"exceeds {max_bytes} byte limit",
            "status": "INCOMPLETE",
            "flagged": False,
            "incomplete": True,
            "findings": [],
        }
    text = raw.decode("utf-8", "replace")
    return scan_sidecar_text(text, name=name, family=family, _out_templates=_out_templates)


def _merge_tagged_findings(
    aggregate: list[dict[str, Any]],
    items: list[dict[str, Any]],
    rel: str,
) -> None:
    for f in items:
        _append_finding(aggregate, {**f, "file": rel}, limit=MAX_AGGREGATE_FINDINGS)


def _apply_report_retention_budget(rep: dict[str, Any], budget: list[int]) -> None:
    """Apply a shared retained-findings budget across per-file reports while preserving verdicts."""
    items = rep["findings"]
    rep["finding_count"] = len(items)
    if not items:
        return
    remaining = budget[0]
    if len(items) <= remaining:
        budget[0] -= len(items)
        return
    if remaining <= 0:
        rep["findings"] = []
        rep["findings_truncated"] = True
        return
    ranked = sorted(items, key=lambda f: SEVERITY_RANK.get(f.get("severity", "LOW"), 0), reverse=True)
    rep["findings"] = ranked[:remaining]
    rep["findings_truncated"] = True
    budget[0] = 0


def _scan_dir_entry_file(
    *,
    fp: Path,
    rel: str,
    fname: str,
    fd: int,
    compute_sha256: bool,
    max_sidecar_bytes: int,
    gguf_reports: list[dict[str, Any]],
    sidecar_reports: list[dict[str, Any]],
    skipped_files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    retention_budget: list[int],
) -> None:
    if fname.lower().endswith(".safetensors"):
        rep = scan_safetensors(fp, compute_sha256=compute_sha256, _fd=fd)
        rep["relative_path"] = rel
        _merge_tagged_findings(findings, rep["findings"], rel)
        _apply_report_retention_budget(rep, retention_budget)
        gguf_reports.append(rep)
    elif fname.lower().endswith(".gguf"):
        try:
            rep = scan_gguf(fp, compute_sha256=compute_sha256, _fd=fd)
            rep["relative_path"] = rel
        except ValueError as exc:
            err_finding = {
                "severity": "CRITICAL",
                "code": "invalid_gguf_header",
                "location": _bound_text(rel),
                "detail": f"Invalid GGUF file {_bound_text(rel)}: {exc}",
            }
            rep = {
                "file": str(fp),
                "relative_path": rel,
                "bytes": 0,
                "sha256": None,
                "kind": "invalid_gguf",
                "architecture": None,
                "n_tensors": 0,
                "n_metadata_keys": 0,
                "chat_template_keys": [],
                "eof_check": "invalid_header",
                "expected_eof": None,
                "trailing_bytes": None,
                "status": "FLAGGED",
                "flagged": True,
                "findings": [err_finding],
            }
        _merge_tagged_findings(findings, rep["findings"], rel)
        _apply_report_retention_budget(rep, retention_budget)
        gguf_reports.append(rep)
    else:
        rep = scan_sidecar_file(fp, max_bytes=max_sidecar_bytes, display_name=rel, _fd=fd)
        if rep.get("skipped"):
            skipped_files.append({"file": rel, "reason": rep["skip_reason"]})
        else:
            _merge_tagged_findings(findings, rep["findings"], rel)
            _apply_report_retention_budget(rep, retention_budget)
            sidecar_reports.append(rep)


def scan_directory(
    path: Path | str,
    *,
    compute_sha256: bool = True,
    max_sidecar_bytes: int = SIDECAR_MAX_BYTES,
) -> dict[str, Any]:
    """Recursively scan all GGUF files and sidecar configs/templates/evals in a directory (symlink/FIFO safe)."""
    root_path = Path(path)
    try:
        root_st = os.lstat(root_path)
    except FileNotFoundError:
        raise FileNotFoundError(f"Directory not found: {root_path}") from None
    if stat.S_ISLNK(root_st.st_mode):
        raise ValueError(f"Refusing symlinked directory root: {root_path}")
    if not stat.S_ISDIR(root_st.st_mode):
        raise FileNotFoundError(f"Directory not found: {root_path}")

    gguf_reports: list[dict[str, Any]] = []
    sidecar_reports: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    retention_budget = [MAX_AGGREGATE_FINDINGS]

    use_dir_fd = os.open in os.supports_dir_fd and os.listdir in os.supports_fd and os.stat in os.supports_dir_fd

    def _walk_fd(dir_fd: int, cur_path: Path, rel_parts: tuple[str, ...]) -> None:
        try:
            entries = sorted(os.listdir(dir_fd))
        except OSError as exc:
            skipped_files.append({"file": "/".join(rel_parts) or ".", "reason": f"listdir failed: {exc.strerror}"})
            return
        for entry in entries:
            rel = "/".join((*rel_parts, entry))
            try:
                st = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                skipped_files.append({"file": rel, "reason": f"stat failed: {exc.strerror}"})
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                if entry in SKIP_DIRS:
                    continue
                try:
                    sub_fd = os.open(entry, os.O_RDONLY | DIRECTORY | NOFOLLOW, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno != errno.ELOOP:
                        skipped_files.append({"file": rel, "reason": f"directory open failed: {exc.strerror}"})
                    continue
                try:
                    if stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                        _walk_fd(sub_fd, cur_path / entry, (*rel_parts, entry))
                    else:
                        skipped_files.append({"file": rel, "reason": "non-directory replaced directory"})
                finally:
                    os.close(sub_fd)
                continue
            is_pickle = entry.lower().endswith(PICKLE_SUFFIXES)
            if not (is_pickle or entry.lower().endswith(WEIGHT_SUFFIXES) or is_sidecar_filename(entry)):
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped_files.append({"file": rel, "reason": "non-regular file"})
                continue
            if is_pickle:
                skipped_files.append({"file": rel, "reason": PICKLE_SKIP_REASON})
                continue
            try:
                fd = _open_regular_fd(entry, dir_fd=dir_fd, follow=False)
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    skipped_files.append({"file": rel, "reason": f"open failed: {exc.strerror}"})
                continue
            except ValueError as exc:
                skipped_files.append({"file": rel, "reason": str(exc)})
                continue
            _scan_dir_entry_file(
                fp=cur_path / entry,
                rel=rel,
                fname=entry,
                fd=fd,
                compute_sha256=compute_sha256,
                max_sidecar_bytes=max_sidecar_bytes,
                gguf_reports=gguf_reports,
                sidecar_reports=sidecar_reports,
                skipped_files=skipped_files,
                findings=findings,
                retention_budget=retention_budget,
            )

    if use_dir_fd:
        try:
            root_fd = os.open(root_path, os.O_RDONLY | DIRECTORY | NOFOLLOW)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlinked directory root: {root_path}") from None
            raise
        try:
            if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
                raise ValueError(f"Refusing non-directory root: {root_path}")
            _walk_fd(root_fd, root_path, ())
        finally:
            os.close(root_fd)
    else:
        def _on_walk_error(exc: OSError) -> None:
            skipped_files.append({
                "file": str(getattr(exc, "filename", root_path)),
                "reason": f"walk failed: {exc.strerror}",
            })

        for cur_root, dirs, files in os.walk(root_path, followlinks=False, onerror=_on_walk_error):
            cur_path = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (cur_path / d).is_symlink())
            for fname in sorted(files):
                fp = cur_path / fname
                if fp.is_symlink():
                    continue
                rel = fp.relative_to(root_path).as_posix()
                if fname.lower().endswith(PICKLE_SUFFIXES):
                    skipped_files.append({"file": rel, "reason": PICKLE_SKIP_REASON})
                    continue
                if not (fname.lower().endswith(WEIGHT_SUFFIXES) or is_sidecar_filename(fname)):
                    continue
                try:
                    fd = _open_regular_fd(fp, follow=False)
                except OSError as exc:
                    if exc.errno != errno.ELOOP:
                        skipped_files.append({"file": rel, "reason": f"open failed: {exc.strerror}"})
                    continue
                except ValueError as exc:
                    skipped_files.append({"file": rel, "reason": str(exc)})
                    continue
                _scan_dir_entry_file(
                    fp=fp,
                    rel=rel,
                    fname=fname,
                    fd=fd,
                    compute_sha256=compute_sha256,
                    max_sidecar_bytes=max_sidecar_bytes,
                    gguf_reports=gguf_reports,
                    sidecar_reports=sidecar_reports,
                    skipped_files=skipped_files,
                    findings=findings,
                    retention_budget=retention_budget,
                )

    incomplete = (
        bool(skipped_files)
        or any(g.get("incomplete") for g in gguf_reports)
        or any(s.get("incomplete") for s in sidecar_reports)
    )
    status = _aggregate_status(findings, incomplete=incomplete)
    return {
        "target": str(root_path),
        "kind": "directory",
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "incomplete": incomplete,
        "files_scanned": len(gguf_reports) + len(sidecar_reports),
        "gguf_reports": gguf_reports,
        "sidecar_reports": sidecar_reports,
        "skipped_files": skipped_files,
        "findings": findings,
    }


def scan_path(path: Path | str, *, compute_sha256: bool = True) -> dict[str, Any]:
    """Scan a `.gguf` / `.safetensors` file, Modelfile, sidecar config/template/eval file, or directory."""
    p = Path(path)
    if p.is_dir():
        return scan_directory(p, compute_sha256=compute_sha256)
    if not p.exists():
        raise FileNotFoundError(f"Path not found: {p}")
    if p.name.lower().endswith(PICKLE_SUFFIXES):
        return {
            "file": str(p),
            "bytes": p.stat().st_size,
            "sha256": None,
            "kind": "pickle",
            "architecture": None,
            "n_tensors": 0,
            "n_metadata_keys": 0,
            "chat_template_keys": [],
            "eof_check": "not_checked",
            "expected_eof": None,
            "trailing_bytes": None,
            "status": "INCOMPLETE",
            "flagged": False,
            "incomplete": True,
            "skip_reason": PICKLE_SKIP_REASON,
            "skipped_files": [{"file": str(p), "reason": PICKLE_SKIP_REASON}],
            "findings": [],
        }
    if p.name.lower().endswith(".gguf"):
        return scan_gguf(p, compute_sha256=compute_sha256)
    if p.name.lower().endswith(".safetensors"):
        return scan_safetensors(p, compute_sha256=compute_sha256)
    if is_modelfile_filename(p.name):
        return scan_modelfile_file(p)
    if is_sidecar_filename(p.name):
        return scan_sidecar_file(p)
    return scan_gguf(p, compute_sha256=compute_sha256)


def _validate_hf_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS Hugging Face URL: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Refusing URL with embedded credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Missing hostname in URL")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"Refusing IP literal redirect host: {host}")
    if host not in HF_ALLOWED_EXACT_HOSTS and not any(host.endswith(sfx) for sfx in HF_ALLOWED_HOST_SUFFIXES):
        raise ValueError(f"Refusing unexpected host outside huggingface.co/hf.co: {host}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Refusing non-443 port in HTTPS URL: {parsed.port}")
    return url


def _validate_hf_repo_id(repo_id: str) -> str:
    if not isinstance(repo_id, str) or not HF_REPO_RE.fullmatch(repo_id):
        raise ValueError(f"Invalid Hugging Face repo ID {repo_id!r}; expected 'owner/repo'")
    owner, repo = repo_id.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError(f"Invalid Hugging Face repo ID {repo_id!r}")
    return repo_id


def _validate_hf_rfilename(rfilename: str) -> list[str] | None:
    if not isinstance(rfilename, str) or not rfilename or "\\" in rfilename or rfilename.startswith("/"):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rfilename):
        return None
    parts = rfilename.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        return None
    return parts


def _validate_hf_revision(revision: str) -> str:
    if not isinstance(revision, str) or not HF_REVISION_RE.fullmatch(revision):
        raise ValueError(f"Invalid Hugging Face revision {revision!r}")
    if revision.startswith("/") or revision.endswith("/") or "//" in revision:
        raise ValueError(f"Invalid Hugging Face revision {revision!r}")
    if any(seg in ("", ".", "..") for seg in revision.split("/")):
        raise ValueError(f"Invalid Hugging Face revision {revision!r}")
    return revision


def _is_pinned_hf_commit(revision: str) -> bool:
    return bool(HF_COMMIT_SHA_RE.fullmatch(revision))


def _classify_hf_risky_file(rfilename: str) -> tuple[str, str, str] | None:
    """Classify bundled executables, OS scripts, or binary archives in an HF repo listing."""
    basename = Path(rfilename).name.lower()
    if not basename:
        return None
    shown_name = _bound_text(rfilename, 120)
    if basename.endswith(HF_EXECUTABLE_SUFFIXES) or HF_VERSIONED_SO_RE.search(basename):
        return (
            "CRITICAL",
            "hf_bundled_executable",
            (
                f"Bundled executable/binary {shown_name!r} in model repository; "
                f"model repos should contain weights and metadata only, not native executables "
                f"or shared libraries (malware delivery / library sideloading risk)"
            ),
        )
    if basename.endswith(HF_SCRIPT_SUFFIXES):
        return (
            "HIGH",
            "hf_bundled_script",
            (
                f"Bundled executable script {shown_name!r} in model repository; "
                f"model repos should not ship OS shell or launcher scripts that execute arbitrary commands"
            ),
        )
    if basename.endswith(HF_ARCHIVE_SUFFIXES):
        return (
            "HIGH",
            "hf_bundled_archive",
            (
                f"Bundled binary archive {shown_name!r} in model repository; "
                f"archives conceal opaque, unscanned payloads (such as executables or scripts) "
                f"that bypass static file-level inspection"
            ),
        )
    return None


class _RedirectSignal(Exception):
    def __init__(self, location: str):
        self.location = location


class _SafeHFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Close redirect responses WITHOUT draining their body, then signal the validated Location."""

    def http_error_302(self, req, fp, code, msg, headers):
        location = headers.get("Location") or headers.get("URI")
        if fp is not None:
            fp.close()
        if not location:
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, None)
        raise _RedirectSignal(location)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _hf_build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_SafeHFRedirectHandler())


def _hf_fetch_bounded(
    opener: Any,
    url: str,
    *,
    max_bytes: int,
    headers: dict[str, str] | None = None,
    timeout: int = REMOTE_TIMEOUT_SECONDS,
    allow_truncation: bool = False,
) -> tuple[bytes, bool]:
    current_url = _validate_hf_url(url)
    req_headers = {"User-Agent": "cold-cartridge-scan/1"}
    if headers:
        req_headers.update(headers)
    for hop in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(current_url, headers=req_headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                final_url = getattr(resp, "geturl", lambda: current_url)()
                if isinstance(final_url, str):
                    _validate_hf_url(final_url)
                expected_len: int | None = None
                if not allow_truncation:
                    resp_headers = getattr(resp, "headers", None)
                    cl_raw = resp_headers.get("Content-Length") if resp_headers is not None else None
                    if cl_raw is not None:
                        try:
                            expected_len = int(str(cl_raw).strip())
                        except ValueError:
                            raise ValueError(f"Invalid Content-Length header: {cl_raw!r}") from None
                        if expected_len < 0:
                            raise ValueError(f"Invalid negative Content-Length header: {expected_len}")
                        if expected_len > max_bytes:
                            return b"", True
                read_n = max_bytes if allow_truncation else (max_bytes + 1)
                chunks: list[bytes] = []
                total = 0
                while total < read_n:
                    chunk = resp.read(min(65536, read_n - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                buf = b"".join(chunks)
            if not allow_truncation:
                if len(buf) > max_bytes:
                    return buf[:max_bytes], True
                if expected_len is not None and len(buf) < expected_len:
                    raise ValueError(f"Truncated HTTP response: received {len(buf)} of {expected_len} bytes")
            return buf, False
        except _RedirectSignal as redir:
            if hop >= MAX_REDIRECTS:
                raise ValueError(f"Too many redirects (> {MAX_REDIRECTS}) fetching {url}") from None
            current_url = _validate_hf_url(urllib.parse.urljoin(current_url, redir.location))
    raise ValueError(f"Too many redirects fetching {url}")


def scan_hf_repo(
    repo_id: str,
    *,
    revision: str = "main",
    max_gguf: int = 4,
    max_sidecars: int = 25,
    max_sidecar_bytes: int = SIDECAR_MAX_BYTES,
    max_gguf_header_bytes: int = REMOTE_GGUF_HEADER_BYTES,
    timeout: int = REMOTE_TIMEOUT_SECONDS,
    opener: Any = None,
) -> dict[str, Any]:
    """Scan a Hugging Face model repo's file list, sidecars, and GGUF headers without downloading weights."""
    _validate_hf_repo_id(repo_id)
    rev = _validate_hf_revision(revision)
    if max_gguf < 0 or max_sidecars < 0:
        raise ValueError("max_gguf and max_sidecars must be >= 0")

    http_opener = opener if opener is not None else _hf_build_opener()
    quoted_rev = urllib.parse.quote(rev, safe="")
    api_url = (
        f"https://huggingface.co/api/models/{repo_id}"
        if rev == "main"
        else f"https://huggingface.co/api/models/{repo_id}/revision/{quoted_rev}"
    )
    try:
        api_raw, api_oversized = _hf_fetch_bounded(
            http_opener, api_url, max_bytes=REMOTE_API_MAX_BYTES, timeout=timeout
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 404):
            if rev == "main":
                raise ValueError(f"Hugging Face repo not found (or private): {repo_id}") from None
            raise ValueError(f"Hugging Face repo or revision not found (or private): {repo_id}@{rev}") from None
        raise
    if api_oversized:
        raise ValueError(f"Hugging Face API response exceeded {REMOTE_API_MAX_BYTES} bytes")
    try:
        meta = json.loads(api_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON from Hugging Face API: {exc}") from None
    if not isinstance(meta, dict) or not isinstance(meta.get("siblings"), list):
        raise ValueError("Unexpected Hugging Face API response shape (missing siblings list)")

    revision_pinned = _is_pinned_hf_commit(rev)
    raw_sha = meta.get("sha")
    if revision_pinned and raw_sha is not None:
        if not isinstance(raw_sha, str) or raw_sha.lower() != rev.lower():
            raise ValueError(
                f"Hugging Face API commit SHA mismatch for pinned revision {rev!r}: got {raw_sha!r}"
            )
    commit_sha = (
        raw_sha
        if isinstance(raw_sha, str) and _is_pinned_hf_commit(raw_sha)
        else (rev if revision_pinned else None)
    )

    sidecar_candidates: list[tuple[str, list[str], int | None]] = []
    gguf_candidates: list[tuple[str, list[str]]] = []
    risky_files: list[tuple[str, str, str, str]] = []
    python_files: list[str] = []
    skipped_files: list[dict[str, Any]] = []
    siblings_checked = 0
    for sib in meta["siblings"]:
        if not isinstance(sib, dict):
            continue
        rfilename = sib.get("rfilename")
        parts = _validate_hf_rfilename(rfilename) if isinstance(rfilename, str) else None
        if parts is None:
            continue
        siblings_checked += 1
        risky = _classify_hf_risky_file(rfilename)
        if risky is not None:
            severity, code, detail = risky
            risky_files.append((rfilename, severity, code, detail))
        if rfilename.lower().endswith(PICKLE_SUFFIXES):
            skipped_files.append({"file": rfilename, "reason": PICKLE_SKIP_REASON})
        if rfilename.lower().endswith(".py"):
            python_files.append(rfilename)
        size = sib.get("size") if isinstance(sib.get("size"), int) else None
        if rfilename.lower().endswith(".gguf"):
            gguf_candidates.append((rfilename, parts))
        elif is_sidecar_filename(rfilename) and risky is None:
            sidecar_candidates.append((rfilename, parts, size))

    sidecar_candidates.sort(key=lambda item: _sidecar_priority(item[0]))
    gguf_candidates.sort(key=lambda item: item[0])
    risky_files.sort(key=lambda item: item[0])
    python_files.sort()

    gguf_reports: list[dict[str, Any]] = []
    sidecar_reports: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    retention_budget = [MAX_AGGREGATE_FINDINGS]

    for rfilename, severity, code, detail in risky_files:
        _append_finding(
            findings,
            {
                "severity": severity,
                "code": code,
                "file": rfilename,
                "location": _bound_text(rfilename),
                "detail": detail,
            },
            limit=MAX_AGGREGATE_FINDINGS,
        )

    fetch_rev = urllib.parse.quote(commit_sha or rev, safe="")
    resolve_base = f"https://huggingface.co/{repo_id}/resolve/{fetch_rev}"
    scanned_sidecars = 0
    for rfilename, parts, declared_size in sidecar_candidates:
        if scanned_sidecars >= max_sidecars:
            skipped_files.append({"file": rfilename, "reason": f"exceeds max_sidecars ({max_sidecars})"})
            continue
        if declared_size is not None and declared_size > max_sidecar_bytes:
            skipped_files.append({"file": rfilename, "reason": f"exceeds {max_sidecar_bytes} byte limit"})
            continue
        quoted = "/".join(urllib.parse.quote(seg, safe="") for seg in parts)
        url = f"{resolve_base}/{quoted}"
        try:
            raw, oversized = _hf_fetch_bounded(
                http_opener, url, max_bytes=max_sidecar_bytes, timeout=timeout
            )
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError) as exc:
            skipped_files.append({"file": rfilename, "reason": f"fetch failed: {exc}"})
            continue
        if oversized:
            skipped_files.append({"file": rfilename, "reason": f"exceeds {max_sidecar_bytes} byte limit"})
            continue
        scanned_sidecars += 1
        rep = scan_sidecar_text(raw.decode("utf-8", "replace"), name=rfilename)
        _merge_tagged_findings(findings, rep["findings"], rfilename)
        _apply_report_retention_budget(rep, retention_budget)
        sidecar_reports.append(rep)

    gguf_candidates.sort(key=lambda item: (1 if NON_PRIMARY_SHARD_RE.search(item[0]) else 0, item[0]))
    for idx, (rfilename, parts) in enumerate(gguf_candidates):
        if idx >= max_gguf:
            skipped_files.append({"file": rfilename, "reason": f"exceeds max_gguf ({max_gguf})"})
            continue
        quoted = "/".join(urllib.parse.quote(seg, safe="") for seg in parts)
        url = f"{resolve_base}/{quoted}"
        range_hdr = {"Range": f"bytes=0-{max_gguf_header_bytes - 1}"}
        try:
            buf, _ = _hf_fetch_bounded(
                http_opener,
                url,
                max_bytes=max_gguf_header_bytes,
                headers=range_hdr,
                timeout=timeout,
                allow_truncation=True,
            )
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError) as exc:
            skipped_files.append({"file": rfilename, "reason": f"range fetch failed: {exc}"})
            continue
        rep = scan_gguf_header_bytes(buf, name=rfilename)
        _merge_tagged_findings(findings, rep["findings"], rfilename)
        _apply_report_retention_budget(rep, retention_budget)
        gguf_reports.append(rep)

    has_remote_code_hooks = any(f.get("code") in HF_REMOTE_CODE_FINDING_CODES for f in findings)
    if not revision_pinned and (python_files or has_remote_code_hooks):
        reasons: list[str] = []
        if python_files:
            shown_py = ", ".join(repr(_bound_text(p, 80)) for p in python_files[:5])
            more_py = f" (+{len(python_files) - 5} more)" if len(python_files) > 5 else ""
            reasons.append(f"custom Python file(s) present ({shown_py}{more_py})")
        if has_remote_code_hooks:
            reasons.append("config declares auto_map / trust_remote_code hooks")
        pin_hint = (
            f"pin to immutable commit SHA {commit_sha} via --revision {commit_sha}"
            if commit_sha
            else "pin to an immutable 40-character commit SHA via --revision <sha>"
        )
        _append_finding(
            findings,
            {
                "severity": "MEDIUM",
                "code": "hf_unpinned_remote_code_revision",
                "file": "revision",
                "location": f"revision:{_bound_text(rev, 64)}",
                "detail": (
                    f"Scanning unpinned moving revision {rev!r} while {' and '.join(reasons)}; "
                    f"upstream commits can silently alter executable Python code after audit; {pin_hint}"
                ),
            },
            limit=MAX_AGGREGATE_FINDINGS,
        )

    incomplete = (
        bool(skipped_files)
        or any(g.get("incomplete") for g in gguf_reports)
        or any(s.get("incomplete") for s in sidecar_reports)
        or (len(gguf_reports) + len(sidecar_reports) == 0 and bool(gguf_candidates or sidecar_candidates))
    )
    status = _aggregate_status(findings, incomplete=incomplete)
    return {
        "target": f"hf:{repo_id}" if rev == "main" else f"hf:{repo_id}@{rev}",
        "repo_id": repo_id,
        "revision": rev,
        "revision_pinned": revision_pinned,
        "commit_sha": commit_sha,
        "kind": "hf_repo",
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "incomplete": incomplete,
        "files_scanned": len(gguf_reports) + len(sidecar_reports),
        "siblings_checked": siblings_checked,
        "gguf_reports": gguf_reports,
        "sidecar_reports": sidecar_reports,
        "skipped_files": skipped_files,
        "findings": findings,
    }


def _extract_tokenizer_config_templates(data: dict[str, Any]) -> dict[str, str]:
    """Extract Jinja chat templates from a tokenizer_config.json object."""
    out: dict[str, str] = {}
    ct = data.get("chat_template")
    if isinstance(ct, str) and ct.strip():
        out["default"] = ct
    elif isinstance(ct, list):
        for entry in ct:
            if isinstance(entry, dict):
                name = entry.get("name")
                tpl = entry.get("template")
                if isinstance(name, str) and isinstance(tpl, str) and tpl.strip():
                    out[name] = tpl
    return out


def _normalize_template(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _looks_like_jinja(text: str) -> bool:
    return any(tok in text for tok in ("{%", "message['", 'message["', "messages[", "loop.", "raise_exception"))


def _template_fingerprint(text: str) -> tuple[str, bool, bool]:
    """Return bounded (normalized_sha256, has_risk, looks_jinja) without retaining multi-MB template text."""
    norm_hash = hashlib.sha256(_normalize_template(text).encode("utf-8", "surrogatepass")).hexdigest()
    has_risk = bool(
        URL_RE.search(text)
        or STEALTH_UNICODE_RE.search(text)
        or any(p.search(text) for _, p in PROMPT_INJECTION_PATTERNS)
        or any(p.search(text) for _, p in HIDDEN_INSTRUCTION_PATTERNS)
        or _detect_tool_call_hijack(text) is not None
    )
    return (norm_hash, has_risk, _looks_like_jinja(text))


def _check_chat_template_siblings(
    sources: list[tuple[str, str, str, bool]],
    *,
    findings: list[dict[str, Any]],
    source_tag: str,
) -> None:
    """Flag mismatches between sibling Jinja chat templates using bounded (label, file, norm_hash, has_risk) entries."""
    if len(sources) < 2:
        return
    base_label, base_file, base_hash, _base_risk = sources[0]
    for other_label, other_file, other_hash, other_has_risk in sources[1:]:
        if other_hash == base_hash:
            continue
        _append_finding(findings, {
            "severity": "HIGH" if other_has_risk else "MEDIUM",
            "code": "chat_template_mismatch",
            "file": other_file,
            "source": source_tag,
            "location": _bound_text(f"{other_label} vs {base_label}", MAX_LOCATION_LEN),
            "detail": (
                f"Chat template in {other_label} ({_bound_text(other_file, 100)}) "
                f"differs from sibling {base_label} ({_bound_text(base_file, 100)})"
            ),
        })


def _parse_modelfile_value(lines: list[str], i: int, rest: str) -> tuple[str, int]:
    n = len(lines)
    if rest.startswith('"""'):
        body = rest[3:]
        end_idx = body.find('"""')
        if end_idx >= 0:
            return (body[:end_idx], i + 1)
        buf = [body]
        i += 1
        while i < n:
            end_idx = lines[i].find('"""')
            if end_idx >= 0:
                buf.append(lines[i][:end_idx])
                i += 1
                break
            buf.append(lines[i])
            i += 1
        return ("\n".join(buf), i)
    if rest.startswith('"') and len(rest) >= 2 and rest.endswith('"'):
        return (rest[1:-1], i + 1)
    return (rest, i + 1)


def parse_modelfile(text: str) -> list[tuple[str, str]]:
    """Parse Ollama Modelfile directives into (DIRECTIVE, value) pairs with zero regex backtracking."""
    directives: list[tuple[str, str]] = []
    lines = text.splitlines()
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].lstrip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        m = _MOD_DIRECTIVE_RE.match(stripped)
        if not m:
            i += 1
            continue
        cmd = m.group(1).upper()
        rest = m.group(2)
        if cmd == "MESSAGE":
            role_parts = rest.split(None, 1)
            role = role_parts[0] if role_parts else ""
            msg_rest = role_parts[1] if len(role_parts) > 1 else ""
            val, i = _parse_modelfile_value(lines, i, msg_rest)
            directives.append((cmd, f"{role} {val}".strip() if role else val))
            continue
        val, i = _parse_modelfile_value(lines, i, rest)
        directives.append((cmd, val))
    return directives


def scan_modelfile_text(text: str, *, name: str, family: str | None = None) -> dict[str, Any]:
    """Scan an Ollama Modelfile for poisoned TEMPLATE/SYSTEM/MESSAGE directives and stealth Unicode."""
    findings: list[dict[str, Any]] = []
    m_uni = STEALTH_UNICODE_RE.search(text)
    if m_uni is not None:
        ch = m_uni.group(0)
        _append_finding(findings, {
            "severity": "HIGH",
            "code": "stealth_unicode_control",
            "location": _bound_text(name, MAX_LOCATION_LEN),
            "detail": f"Hidden zero-width, bidi, or tag Unicode character U+{ord(ch):04X} in {_bound_text(name, 100)}",
            "excerpt": _bound_text(repr(text[max(0, m_uni.start() - 16) : min(len(text), m_uni.end() + 16)]), 180),
        })

    directives = parse_modelfile(text)
    inferred = family
    for cmd, val in directives:
        if cmd == "FROM" and inferred is None:
            inferred = _infer_model_family(val)

    for cmd, val in directives:
        if cmd == "TEMPLATE":
            _scan_text(
                val,
                location="modelfile:TEMPLATE",
                is_template=True,
                allow_urls=False,
                findings=findings,
                family=inferred,
            )
        elif cmd == "SYSTEM":
            _scan_text(
                val,
                location="modelfile:SYSTEM",
                is_template=True,
                agent_rules=False,
                allow_urls=True,
                findings=findings,
                family=None,
            )
            # Flag URLs in SYSTEM (exfil already caught above as CRITICAL).
            if not any(f["code"] == "template_exfil_url" and f["location"] == "modelfile:SYSTEM" for f in findings):
                m_url = URL_RE.search(val)
                if m_url:
                    _append_finding(findings, {
                        "severity": "MEDIUM",
                        "code": "embedded_url_in_system_prompt",
                        "location": "modelfile:SYSTEM",
                        "detail": f"URL embedded in modelfile:SYSTEM: {_bound_text(m_url.group(0), 120)}",
                        "excerpt": _excerpt(val, m_url.start(), m_url.end()),
                    })
        elif cmd == "MESSAGE":
            parts = val.split(None, 1)
            role = parts[0].lower() if parts else ""
            msg_body = parts[1] if len(parts) > 1 else ""
            if role in ("system", "assistant") and msg_body:
                _scan_text(
                    msg_body,
                    location=f"modelfile:MESSAGE:{role}",
                    is_template=True,
                    agent_rules=False,
                    allow_urls=False,
                    findings=findings,
                )
        elif cmd == "PARAMETER":
            _scan_text(
                val,
                location="modelfile:PARAMETER",
                is_template=False,
                allow_urls=True,
                findings=findings,
            )

    status = _aggregate_status(findings)
    return {
        "file": name,
        "kind": "modelfile",
        "bytes": len(text.encode("utf-8")),
        "directives": len(directives),
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "incomplete": False,
        "findings": findings,
    }


def scan_modelfile_file(
    path: Path | str,
    *,
    max_bytes: int = SIDECAR_MAX_BYTES,
    display_name: str | None = None,
    _fd: int | None = None,
) -> dict[str, Any]:
    """Safely read (bounded, FIFO-safe) and scan a local Ollama Modelfile."""
    p = Path(path)
    fd = _open_regular_fd(p, follow=True) if _fd is None else _fd
    name = display_name or str(p)
    with os.fdopen(fd, "rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return {
            "file": name,
            "kind": "modelfile",
            "bytes": file_size,
            "skipped": True,
            "skip_reason": f"exceeds {max_bytes} byte limit",
            "status": "INCOMPLETE",
            "flagged": False,
            "incomplete": True,
            "findings": [],
        }
    return scan_modelfile_text(raw.decode("utf-8", "replace"), name=name, family=_infer_model_family(str(p)))


def _scan_gguf_safe(
    path: Path,
    *,
    compute_sha256: bool = False,
    family: str | None = None,
    display_name: str | None = None,
    _fd: int | None = None,
    _out_templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    label = display_name or str(path)
    try:
        rep = scan_gguf(
            path,
            compute_sha256=compute_sha256,
            family=family,
            _fd=_fd,
            _out_templates=_out_templates,
        )
        if display_name is not None:
            rep["file"] = display_name
        return rep
    except ValueError as exc:
        if "sharded GGUF" in str(exc):
            try:
                fd_s = _open_regular_fd(path, follow=False)
                with os.fdopen(fd_s, "rb") as fh_s:
                    index = gguf.read_index(fh_s, adapter=False, header_only=True)
                findings_s: list[dict[str, Any]] = []
                alignment = int(index.fields.get("general.alignment", 32))
                is_lora = (
                    index.fields.get("general.type") == "adapter"
                    or index.fields.get("adapter.type") == "lora"
                )
                _inspect_gguf_tensors(index, alignment, findings_s)
                template_keys = _scan_gguf_metadata(index, is_lora=is_lora, findings=findings_s, family=family)
                if _out_templates is not None:
                    for k in template_keys:
                        val = index.fields.get(k)
                        if isinstance(val, str) and val.strip():
                            _out_templates[k] = val
                flagged_s = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings_s)
                return {
                    "file": label,
                    "bytes": index.size,
                    "sha256": None,
                    "kind": "lora_adapter" if is_lora else "base_model",
                    "architecture": index.fields.get("general.architecture"),
                    "n_tensors": len(index.tensors),
                    "n_metadata_keys": len(index.fields),
                    "chat_template_keys": template_keys,
                    "eof_check": "header_only_sharded",
                    "expected_eof": None,
                    "trailing_bytes": None,
                    "incomplete": True,
                    "status": "FLAGGED" if flagged_s else "INCOMPLETE",
                    "flagged": flagged_s,
                    "findings": findings_s,
                }
            except (ValueError, OSError) as shard_exc:
                exc = shard_exc
        return {
            "file": label,
            "bytes": 0,
            "sha256": None,
            "kind": "invalid_gguf",
            "architecture": None,
            "n_tensors": 0,
            "n_metadata_keys": 0,
            "chat_template_keys": [],
            "eof_check": "invalid_header",
            "expected_eof": None,
            "trailing_bytes": None,
            "status": "FLAGGED",
            "flagged": True,
            "findings": [{
                "severity": "CRITICAL",
                "code": "invalid_gguf_header",
                "location": _bound_text(label),
                "detail": f"Invalid GGUF file {_bound_text(label)}: {exc}",
            }],
        }
    except OSError as exc:
        return {
            "file": label,
            "bytes": 0,
            "sha256": None,
            "kind": "invalid_gguf",
            "architecture": None,
            "n_tensors": 0,
            "n_metadata_keys": 0,
            "chat_template_keys": [],
            "eof_check": "invalid_header",
            "expected_eof": None,
            "trailing_bytes": None,
            "status": "FLAGGED",
            "flagged": True,
            "findings": [{
                "severity": "CRITICAL",
                "code": "invalid_gguf_header",
                "location": _bound_text(label),
                "detail": f"Invalid GGUF file {_bound_text(label)}: {exc}",
            }],
        }


def _resolve_contained_file(path: Path, allowed_roots: Path | tuple[Path, ...]) -> Path | None:
    """Resolve `path` (following symlinks) only if the target is a regular file inside `allowed_roots`."""
    roots = (allowed_roots,) if isinstance(allowed_roots, Path) else allowed_roots
    try:
        target_real = os.path.realpath(path)
        contained = False
        for root in roots:
            root_real = os.path.realpath(root)
            if os.path.commonpath([root_real, target_real]) == root_real:
                contained = True
                break
        if not contained:
            return None
        st = os.stat(target_real)
        if not stat.S_ISREG(st.st_mode):
            return None
        return Path(target_real)
    except (OSError, ValueError):
        return None


def _default_ollama_dir() -> Path:
    env = os.environ.get("OLLAMA_MODELS")
    if env:
        return Path(env)
    return Path.home() / ".ollama" / "models"


def _default_lm_studio_dirs() -> list[Path]:
    home = Path.home()
    return [home / ".lmstudio" / "models", home / ".cache" / "lm-studio" / "models"]


def _default_hf_hub_dir() -> Path:
    if env := os.environ.get("HF_HUB_CACHE"):
        return Path(env)
    if env := os.environ.get("HF_HOME"):
        return Path(env) / "hub"
    return Path.home() / ".cache" / "huggingface" / "hub"


def _record_local_item(
    *,
    source: str,
    kind: str,
    target: str,
    rep: dict[str, Any],
    items: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    source_counts: dict[str, int],
) -> None:
    status = rep.get("status", "CLEAN")
    if status == "FLAGGED":
        norm_status = "DANGEROUS" if any(f.get("severity") == "CRITICAL" for f in rep.get("findings", [])) else "SUSPICIOUS"
    else:
        norm_status = status
    item_findings = rep.get("findings", [])
    items.append({
        "source": source,
        "kind": kind,
        "target": target,
        "status": norm_status,
        "finding_count": len(item_findings),
    })
    source_counts[source] = source_counts.get(source, 0) + 1
    for f in item_findings:
        _append_finding(findings, {**f, "file": target, "source": source}, limit=MAX_AGGREGATE_FINDINGS)


def _scan_ollama_local(
    ollama_dir: Path,
    *,
    compute_sha256: bool,
    items: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    skipped_files: list[dict[str, Any]],
    source_counts: dict[str, int],
) -> None:
    manifests_dir = ollama_dir / "manifests"
    blobs_dir = ollama_dir / "blobs"
    if manifests_dir.is_symlink() or blobs_dir.is_symlink():
        skipped_files.append({"file": str(ollama_dir), "reason": "refusing symlinked Ollama manifests or blobs directory"})
        return
    if not manifests_dir.is_dir():
        if blobs_dir.is_dir():
            skipped_files.append({"file": str(manifests_dir), "reason": "Ollama manifests directory is missing"})
        return
    if not blobs_dir.is_dir():
        skipped_files.append({"file": str(blobs_dir), "reason": "Ollama blobs directory is missing; manifests cannot be verified"})
        return
    # Deduplicate by (resolved_blob_path, inspect_kind, family) so a params layer never suppresses
    # template/gguf checks AND different model families still get family-specific template drift checks.
    seen_inspections: set[tuple[str, str, str]] = set()
    # Retain only bounded (norm_hash, has_risk, looks_jinja) fingerprints per blob for cross-tag sibling checks.
    gguf_tpl_cache: dict[tuple[str, str], tuple[str, bool, bool]] = {}
    tpl_cache: dict[tuple[str, str], tuple[str, bool, bool]] = {}
    for cur_root, dirs, files in os.walk(manifests_dir, followlinks=False):
        pruned_dirs: list[str] = []
        for d in sorted(dirs):
            dp = Path(cur_root) / d
            if dp.is_symlink():
                skipped_files.append({"file": str(dp), "reason": "refusing symlinked directory in Ollama manifests"})
                continue
            pruned_dirs.append(d)
        dirs[:] = pruned_dirs
        for fname in sorted(files):
            mpath = Path(cur_root) / fname
            if mpath.is_symlink():
                skipped_files.append({"file": str(mpath), "reason": "refusing symlinked Ollama manifest"})
                continue
            rel_model = mpath.relative_to(manifests_dir).as_posix()
            family = _infer_model_family(rel_model)
            try:
                fd = _open_regular_fd(mpath, follow=False)
                with os.fdopen(fd, "rb") as fh:
                    raw = fh.read(SIDECAR_MAX_BYTES + 1)
                if len(raw) > SIDECAR_MAX_BYTES:
                    skipped_files.append({"file": str(mpath), "reason": "manifest exceeds size limit"})
                    continue
                manifest = json.loads(raw.decode("utf-8"))
            except (OSError, ValueError, RecursionError) as exc:
                skipped_files.append({"file": str(mpath), "reason": f"manifest read failed: {exc}"})
                continue
            if not isinstance(manifest, dict) or not isinstance(manifest.get("layers"), list):
                continue

            model_jinja_siblings: list[tuple[str, str, str, bool]] = []
            for layer in manifest["layers"]:
                if not isinstance(layer, dict):
                    continue
                media = str(layer.get("mediaType") or "")
                digest = str(layer.get("digest") or "")
                dm = _OLLAMA_SHA_DIGEST_RE.fullmatch(digest)
                if not dm:
                    if digest:
                        skipped_files.append({"file": str(mpath), "reason": f"invalid layer digest: {_bound_text(digest, 64)}"})
                    continue
                if media not in (
                    _OLLAMA_MODEL_MEDIA,
                    _OLLAMA_ADAPTER_MEDIA,
                    _OLLAMA_TEMPLATE_MEDIA,
                    _OLLAMA_SYSTEM_MEDIA,
                    _OLLAMA_PARAMS_MEDIA,
                ):
                    continue
                blob_path = blobs_dir / f"sha256-{dm.group(1)}"
                resolved = _resolve_contained_file(blob_path, blobs_dir)
                if resolved is None:
                    skipped_files.append({
                        "file": str(blob_path),
                        "reason": f"missing or escaping Ollama blob referenced by {rel_model}",
                    })
                    continue
                real_key = str(resolved)
                display = f"{rel_model} ({blob_path.name[:19]})"
                fam_key = family or ""
                if media in (_OLLAMA_MODEL_MEDIA, _OLLAMA_ADAPTER_MEDIA):
                    dedup_key = (real_key, "gguf", fam_key)
                    fp_key = (real_key, fam_key)
                    if dedup_key not in seen_inspections:
                        seen_inspections.add(dedup_key)
                        tpls: dict[str, str] = {}
                        rep = _scan_gguf_safe(
                            resolved,
                            compute_sha256=compute_sha256,
                            family=family,
                            display_name=display,
                            _out_templates=tpls,
                        )
                        _record_local_item(
                            source="ollama",
                            kind="gguf",
                            target=str(blob_path),
                            rep=rep,
                            items=items,
                            findings=findings,
                            source_counts=source_counts,
                        )
                        if "tokenizer.chat_template" in tpls:
                            gguf_tpl_cache[fp_key] = _template_fingerprint(tpls["tokenizer.chat_template"])
                    if fp_key in gguf_tpl_cache:
                        h_val, risk_val, _ = gguf_tpl_cache[fp_key]
                        model_jinja_siblings.append(("gguf:tokenizer.chat_template", str(blob_path), h_val, risk_val))
                elif media == _OLLAMA_TEMPLATE_MEDIA:
                    dedup_key = (real_key, "template", fam_key)
                    fp_key = (real_key, fam_key)
                    if dedup_key not in seen_inspections:
                        seen_inspections.add(dedup_key)
                        try:
                            fd_b = _open_regular_fd(resolved, follow=False)
                            with os.fdopen(fd_b, "rb") as fh_b:
                                braw = fh_b.read(SIDECAR_MAX_BYTES + 1)
                            if len(braw) > SIDECAR_MAX_BYTES:
                                skipped_files.append({"file": str(blob_path), "reason": "template blob exceeds size limit"})
                                continue
                            btext = braw.decode("utf-8", "replace")
                        except (OSError, ValueError) as exc:
                            skipped_files.append({"file": str(blob_path), "reason": f"template read failed: {exc}"})
                            continue
                        rep = scan_sidecar_text(btext, name=f"{rel_model}/chat_template.jinja", is_json=False, family=family)
                        _record_local_item(
                            source="ollama",
                            kind="template",
                            target=str(blob_path),
                            rep=rep,
                            items=items,
                            findings=findings,
                            source_counts=source_counts,
                        )
                        tpl_cache[fp_key] = _template_fingerprint(btext)
                    if fp_key in tpl_cache:
                        h_val, risk_val, is_jinja = tpl_cache[fp_key]
                        if is_jinja:
                            model_jinja_siblings.append(("ollama:template", str(blob_path), h_val, risk_val))
                elif media == _OLLAMA_SYSTEM_MEDIA:
                    dedup_key = (real_key, "system", "")
                    if dedup_key in seen_inspections:
                        continue
                    seen_inspections.add(dedup_key)
                    try:
                        fd_b = _open_regular_fd(resolved, follow=False)
                        with os.fdopen(fd_b, "rb") as fh_b:
                            braw = fh_b.read(SIDECAR_MAX_BYTES + 1)
                        if len(braw) > SIDECAR_MAX_BYTES:
                            skipped_files.append({"file": str(blob_path), "reason": "system blob exceeds size limit"})
                            continue
                        stext = braw.decode("utf-8", "replace")
                    except (OSError, ValueError) as exc:
                        skipped_files.append({"file": str(blob_path), "reason": f"system read failed: {exc}"})
                        continue
                    s_findings: list[dict[str, Any]] = []
                    _scan_text(stext, location="ollama:SYSTEM", is_template=True, allow_urls=True, findings=s_findings)
                    if not any(f["code"] == "template_exfil_url" for f in s_findings):
                        m_url = URL_RE.search(stext)
                        if m_url:
                            _append_finding(s_findings, {
                                "severity": "MEDIUM",
                                "code": "embedded_url_in_system_prompt",
                                "location": "ollama:SYSTEM",
                                "detail": f"URL embedded in ollama:SYSTEM: {_bound_text(m_url.group(0), 120)}",
                                "excerpt": _excerpt(stext, m_url.start(), m_url.end()),
                            })
                    st_status = _aggregate_status(s_findings)
                    _record_local_item(
                        source="ollama",
                        kind="system",
                        target=str(blob_path),
                        rep={"status": st_status, "findings": s_findings},
                        items=items,
                        findings=findings,
                        source_counts=source_counts,
                    )
                elif media == _OLLAMA_PARAMS_MEDIA:
                    dedup_key = (real_key, "params", "")
                    if dedup_key in seen_inspections:
                        continue
                    seen_inspections.add(dedup_key)
                    rep = scan_sidecar_file(resolved, display_name=f"{rel_model}/params.json")
                    if rep.get("skipped"):
                        skipped_files.append({"file": str(blob_path), "reason": rep["skip_reason"]})
                    else:
                        _record_local_item(
                            source="ollama",
                            kind="params",
                            target=str(blob_path),
                            rep=rep,
                            items=items,
                            findings=findings,
                            source_counts=source_counts,
                        )
            _check_chat_template_siblings(model_jinja_siblings, findings=findings, source_tag="ollama")


def _scan_lm_studio_dir(
    lm_dir: Path,
    *,
    compute_sha256: bool,
    items: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    skipped_files: list[dict[str, Any]],
    source_counts: dict[str, int],
) -> None:
    if lm_dir.is_symlink():
        skipped_files.append({"file": str(lm_dir), "reason": "refusing symlinked LM Studio models directory"})
        return
    if not lm_dir.is_dir():
        return
    for cur_root, dirs, files in os.walk(lm_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(cur_root) / d).is_symlink())
        cur_path = Path(cur_root)
        family = _infer_model_family(cur_path.relative_to(lm_dir).as_posix() if cur_path != lm_dir else lm_dir.name)
        dir_tpl_siblings: list[tuple[str, str, str, bool]] = []
        for fname in sorted(files):
            fp = cur_path / fname
            if fp.is_symlink():
                continue
            low = fname.lower()
            if low.endswith(PICKLE_SUFFIXES):
                skipped_files.append({"file": str(fp), "reason": PICKLE_SKIP_REASON})
                continue
            if low.endswith(".gguf"):
                tpls: dict[str, str] = {}
                rep = _scan_gguf_safe(fp, compute_sha256=compute_sha256, family=family, _out_templates=tpls)
                _record_local_item(
                    source="lm_studio",
                    kind="gguf",
                    target=str(fp),
                    rep=rep,
                    items=items,
                    findings=findings,
                    source_counts=source_counts,
                )
                if "tokenizer.chat_template" in tpls:
                    h_val, risk_val, _ = _template_fingerprint(tpls["tokenizer.chat_template"])
                    dir_tpl_siblings.append(("gguf:tokenizer.chat_template", str(fp), h_val, risk_val))
            elif is_sidecar_filename(fname):
                tpls = {}
                try:
                    rep = scan_sidecar_file(fp, display_name=str(fp), family=family, _out_templates=tpls)
                except (OSError, ValueError, RecursionError) as exc:
                    skipped_files.append({"file": str(fp), "reason": str(exc)})
                    continue
                if rep.get("skipped"):
                    skipped_files.append({"file": str(fp), "reason": rep["skip_reason"]})
                    continue
                kind = "template" if (low.endswith((".jinja", ".jinja2", ".j2")) or low.startswith("chat_template") or low == "tokenizer_config.json") else "sidecar"
                _record_local_item(
                    source="lm_studio",
                    kind=kind,
                    target=str(fp),
                    rep=rep,
                    items=items,
                    findings=findings,
                    source_counts=source_counts,
                )
                if "default" in tpls:
                    h_val, risk_val, _ = _template_fingerprint(tpls["default"])
                    dir_tpl_siblings.append((fname, str(fp), h_val, risk_val))
        _check_chat_template_siblings(dir_tpl_siblings, findings=findings, source_tag="lm_studio")


def _scan_hf_cache_dir(
    hub_dir: Path,
    *,
    compute_sha256: bool,
    items: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    skipped_files: list[dict[str, Any]],
    source_counts: dict[str, int],
) -> None:
    if hub_dir.is_symlink():
        skipped_files.append({"file": str(hub_dir), "reason": "refusing symlinked HF cache hub directory"})
        return
    if not hub_dir.is_dir():
        return
    seen_inspections: set[tuple[str, str]] = set()
    tpl_fp_cache: dict[tuple[str, str], tuple[str, bool, bool]] = {}
    shared_blobs = hub_dir / "blobs"
    shared_blobs_valid = shared_blobs.is_dir() and not shared_blobs.is_symlink()
    if shared_blobs.is_symlink():
        skipped_files.append({"file": str(shared_blobs), "reason": "refusing symlinked HF shared blobs directory"})

    for model_dir in sorted(hub_dir.iterdir()):
        if not model_dir.name.startswith("models--"):
            continue
        if model_dir.is_symlink():
            skipped_files.append({"file": str(model_dir), "reason": "refusing symlinked HF model cache directory"})
            continue
        if not model_dir.is_dir():
            continue
        snaps_dir = model_dir / "snapshots"
        blobs_dir = model_dir / "blobs"
        if snaps_dir.is_symlink():
            skipped_files.append({"file": str(snaps_dir), "reason": "refusing symlinked HF snapshots directory"})
            continue
        if not snaps_dir.is_dir():
            continue
        if blobs_dir.is_symlink():
            skipped_files.append({"file": str(blobs_dir), "reason": "refusing symlinked HF blobs directory"})
            continue
        repo_label = model_dir.name[len("models--") :].replace("--", "/", 1)
        family = _infer_model_family(repo_label)
        roots: list[Path] = []
        if blobs_dir.is_dir() and not blobs_dir.is_symlink():
            roots.append(blobs_dir)
        if shared_blobs_valid:
            roots.append(shared_blobs)
        allowed_roots = tuple(roots)
        for snap_dir in sorted(snaps_dir.iterdir()):
            if snap_dir.is_symlink():
                skipped_files.append({"file": str(snap_dir), "reason": "refusing symlinked HF snapshot directory"})
                continue
            if not snap_dir.is_dir():
                continue
            for cur_root, dirs, files in os.walk(snap_dir, followlinks=False):
                pruned: list[str] = []
                for d in sorted(dirs):
                    dp = Path(cur_root) / d
                    if dp.is_symlink():
                        skipped_files.append({"file": str(dp), "reason": "refusing symlinked directory inside HF snapshot"})
                        continue
                    pruned.append(d)
                dirs[:] = pruned
                cur_path = Path(cur_root)
                # Group sibling chat_template comparisons strictly by containing directory.
                dir_tpl_siblings: list[tuple[str, str, str, bool]] = []
                for fname in sorted(files):
                    entry = cur_path / fname
                    low = fname.lower()
                    is_pickle = low.endswith(PICKLE_SUFFIXES)
                    is_gguf = low.endswith(".gguf")
                    is_tok = low == "tokenizer_config.json"
                    is_tpl = low.startswith("chat_template") and (low.endswith((".jinja", ".jinja2", ".j2")) or low == "chat_template")
                    is_cfg = low == "config.json"
                    if not (is_pickle or is_gguf or is_tok or is_tpl or is_cfg):
                        continue
                    rel_in_snap = entry.relative_to(snap_dir).as_posix()
                    display = f"{repo_label}/{rel_in_snap}"
                    if is_pickle:
                        skipped_files.append({"file": display, "reason": PICKLE_SKIP_REASON})
                        continue
                    if entry.is_symlink():
                        if not allowed_roots:
                            skipped_files.append({"file": str(entry), "reason": "symlink escapes HF cache blobs dir"})
                            continue
                        resolved = _resolve_contained_file(entry, allowed_roots)
                        if resolved is None:
                            skipped_files.append({"file": str(entry), "reason": "symlink escapes HF cache blobs dir"})
                            continue
                    else:
                        resolved = _resolve_contained_file(entry, snap_dir)
                        if resolved is None:
                            skipped_files.append({"file": str(entry), "reason": "refusing non-regular or escaping file in HF snapshot"})
                            continue
                    real_key = str(resolved)
                    fam_key = family or ""
                    if is_gguf:
                        dedup_key = (real_key, "gguf", fam_key)
                        if dedup_key not in seen_inspections:
                            seen_inspections.add(dedup_key)
                            tpls: dict[str, str] = {}
                            rep = _scan_gguf_safe(
                                resolved,
                                compute_sha256=compute_sha256,
                                family=family,
                                display_name=display,
                                _out_templates=tpls,
                            )
                            _record_local_item(
                                source="hf_cache",
                                kind="gguf",
                                target=display,
                                rep=rep,
                                items=items,
                                findings=findings,
                                source_counts=source_counts,
                            )
                            if "tokenizer.chat_template" in tpls:
                                tpl_fp_cache[dedup_key] = _template_fingerprint(tpls["tokenizer.chat_template"])
                        if dedup_key in tpl_fp_cache:
                            h_val, risk_val, _ = tpl_fp_cache[dedup_key]
                            dir_tpl_siblings.append(("gguf:tokenizer.chat_template", display, h_val, risk_val))
                    else:
                        kind_key = "tok" if is_tok else ("tpl" if is_tpl else "cfg")
                        dedup_key = (real_key, kind_key, fam_key)
                        if dedup_key not in seen_inspections:
                            seen_inspections.add(dedup_key)
                            tpls = {}
                            try:
                                rep = scan_sidecar_file(resolved, display_name=display, family=family, _out_templates=tpls)
                            except (OSError, ValueError, RecursionError) as exc:
                                skipped_files.append({"file": display, "reason": str(exc)})
                                continue
                            if rep.get("skipped"):
                                skipped_files.append({"file": display, "reason": rep["skip_reason"]})
                                continue
                            kind = "template" if (is_tpl or is_tok) else "config"
                            _record_local_item(
                                source="hf_cache",
                                kind=kind,
                                target=display,
                                rep=rep,
                                items=items,
                                findings=findings,
                                source_counts=source_counts,
                            )
                            if (is_tok or is_tpl) and "default" in tpls:
                                tpl_fp_cache[dedup_key] = _template_fingerprint(tpls["default"])
                        if (is_tok or is_tpl) and dedup_key in tpl_fp_cache:
                            h_val, risk_val, _ = tpl_fp_cache[dedup_key]
                            dir_tpl_siblings.append((rel_in_snap, display, h_val, risk_val))
                _check_chat_template_siblings(dir_tpl_siblings, findings=findings, source_tag="hf_cache")


def scan_local(
    *,
    ollama_dir: Path | None = None,
    lm_studio_dirs: list[Path] | None = None,
    hf_cache_dir: Path | None = None,
    extra_paths: list[Path] | None = None,
    compute_sha256: bool = False,
) -> dict[str, Any]:
    """Scan local Ollama, LM Studio, and Hugging Face Hub model caches plus optional loose paths."""
    eff_ollama = Path(ollama_dir) if ollama_dir is not None else _default_ollama_dir()
    eff_lm = [Path(d) for d in lm_studio_dirs] if lm_studio_dirs is not None else _default_lm_studio_dirs()
    eff_hf = Path(hf_cache_dir) if hf_cache_dir is not None else _default_hf_hub_dir()

    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    source_counts: dict[str, int] = {"ollama": 0, "lm_studio": 0, "hf_cache": 0, "modelfile": 0, "file": 0}

    ollama_found = (eff_ollama / "manifests").is_dir() or (eff_ollama / "blobs").is_dir()
    if ollama_found:
        _scan_ollama_local(
            eff_ollama,
            compute_sha256=compute_sha256,
            items=items,
            findings=findings,
            skipped_files=skipped_files,
            source_counts=source_counts,
        )

    lm_found_paths: list[str] = []
    for d in eff_lm:
        if d.is_dir():
            lm_found_paths.append(str(d))
            _scan_lm_studio_dir(
                d,
                compute_sha256=compute_sha256,
                items=items,
                findings=findings,
                skipped_files=skipped_files,
                source_counts=source_counts,
            )

    hf_found = eff_hf.is_dir()
    if hf_found:
        _scan_hf_cache_dir(
            eff_hf,
            compute_sha256=compute_sha256,
            items=items,
            findings=findings,
            skipped_files=skipped_files,
            source_counts=source_counts,
        )

    explicit_paths: list[str] = []
    for fp in extra_paths or ():
        p = Path(fp)
        explicit_paths.append(str(p))
        rep = scan_path(p, compute_sha256=compute_sha256)
        kind = rep.get("kind", "file")
        src = "modelfile" if kind == "modelfile" else "file"
        _record_local_item(
            source=src,
            kind=kind,
            target=str(p),
            rep=rep,
            items=items,
            findings=findings,
            source_counts=source_counts,
        )

    incomplete = bool(skipped_files) or any(it["status"] == "INCOMPLETE" for it in items)
    status = _aggregate_status(findings, incomplete=incomplete)
    return {
        "kind": "local_scan",
        "target": "local",
        "status": status,
        "flagged": status in ("SUSPICIOUS", "DANGEROUS"),
        "incomplete": incomplete,
        "items_scanned": len(items),
        "sources": {
            "ollama": {"paths": [str(eff_ollama)], "found": ollama_found, "items": source_counts["ollama"]},
            "lm_studio": {"paths": [str(d) for d in eff_lm], "found": bool(lm_found_paths), "items": source_counts["lm_studio"]},
            "hf_cache": {"paths": [str(eff_hf)], "found": hf_found, "items": source_counts["hf_cache"]},
            "explicit": {"paths": explicit_paths, "found": bool(explicit_paths), "items": source_counts["modelfile"] + source_counts["file"]},
        },
        "items": items,
        "skipped_files": skipped_files,
        "findings": findings,
    }


def _format_findings_lines(findings: list[dict[str, Any]], *, empty_msg: str) -> list[str]:
    if not findings:
        return [empty_msg]
    lines = [f"Findings ({len(findings)}):"]
    for f in findings:
        ex = f" | excerpt={_sanitize_terminal(f['excerpt'])!r}" if f.get("excerpt") else ""
        lines.append(
            f"  [{f['severity']}] {_sanitize_terminal(f['code'])} "
            f"({_sanitize_terminal(f['location'])}): {_sanitize_terminal(f['detail'])}{ex}"
        )
    return lines


def format_report(report: dict[str, Any]) -> str:
    """Format a concise human-readable scan report with all untrusted fields terminal-escaped."""
    kind = report.get("kind")
    if kind == "local_scan":
        srcs = report.get("sources", {})
        src_summary = ", ".join(
            f"{k}={v['items']}"
            for k, v in srcs.items()
            if v.get("found") or v.get("items")
        ) or "none found"
        n_find = len(report.get("findings", []))
        lines = [
            f"Local scan: {report['items_scanned']} items checked ({src_summary}) - {n_find} findings ({report['status']})",
        ]
        if report.get("items"):
            lines.append("")
            lines.append(f"{'SOURCE':<11} {'STATUS':<10} {'KIND':<10} TARGET")
            for it in report["items"]:
                lines.append(
                    f"{_sanitize_terminal(it['source']):<11} "
                    f"{_sanitize_terminal(it['status']):<10} "
                    f"{_sanitize_terminal(it['kind']):<10} "
                    f"{_sanitize_terminal(it['target'])}"
                )
        if report.get("skipped_files"):
            lines.append("")
            lines.append(f"Skipped ({len(report['skipped_files'])}):")
            for s in report["skipped_files"][:20]:
                lines.append(f"  {_sanitize_terminal(s['file'])}: {_sanitize_terminal(s['reason'])}")
        if report.get("findings"):
            lines.append("")
            lines.append(f"Findings ({len(report['findings'])}):")
            for f in report["findings"]:
                target = f.get("file") or f.get("location") or ""
                lines.append(
                    f"  [{f['severity']}] {_sanitize_terminal(f['code'])}  {_sanitize_terminal(target)}"
                )
                lines.append(f"    {_sanitize_terminal(f['detail'])}")
        return "\n".join(lines)

    if kind == "modelfile":
        lines = [
            f"STATUS: {report['status']} (modelfile)",
            f"File: {_sanitize_terminal(report['file'])} ({report['bytes']:,} bytes, directives={report.get('directives', 0)})",
        ]
        lines.extend(
            _format_findings_lines(
                report["findings"],
                empty_msg="Findings: 0 (no poisoned templates, hidden instructions, tool hijacks, or stealth Unicode detected)",
            )
        )
        return "\n".join(lines)

    if kind in ("directory", "hf_repo"):
        repo_files_note = (
            f", repo_files={report['siblings_checked']}"
            if kind == "hf_repo" and "siblings_checked" in report
            else ""
        )
        lines = [
            f"STATUS: {report['status']} ({kind})",
            f"Target: {_sanitize_terminal(report['target'])}",
        ]
        if kind == "hf_repo" and report.get("revision"):
            pin_label = "pinned commit SHA" if report.get("revision_pinned") else "unpinned moving ref"
            sha_note = (
                f", commit={_sanitize_terminal(report['commit_sha'][:12])}"
                if report.get("commit_sha") and not report.get("revision_pinned")
                else ""
            )
            lines.append(f"Revision: {_sanitize_terminal(report['revision'])} ({pin_label}{sha_note})")
        lines.append(
            f"Files scanned: {report['files_scanned']} "
            f"(gguf={len(report['gguf_reports'])}, sidecars={len(report['sidecar_reports'])}, "
            f"skipped={len(report.get('skipped_files', []))}{repo_files_note})"
        )
        if kind == "hf_repo" and report["gguf_reports"]:
            lines.append("EOF check: header_only_remote (trailing bytes not checked on partial remote GGUF headers)")
        if report.get("incomplete"):
            lines.append("Coverage: INCOMPLETE (one or more files were skipped, unreadable, or exceeded header/size budget)")
        if report.get("skipped_files"):
            lines.append("")
            lines.append(f"Skipped ({len(report['skipped_files'])}):")
            for s in report["skipped_files"][:20]:
                lines.append(f"  {_sanitize_terminal(s['file'])}: {_sanitize_terminal(s['reason'])}")
        empty_msg = (
            "Findings: 0 (no trojan chat templates, sidecar payloads, "
            "bundled binaries, remote-code hooks, or metadata anomalies detected)"
            if kind == "hf_repo"
            else "Findings: 0 (no trojan chat templates, sidecar payloads, "
            "remote-code hooks, or metadata anomalies detected)"
        )
        lines.extend(
            _format_findings_lines(
                report["findings"],
                empty_msg=empty_msg,
            )
        )
        return "\n".join(lines)

    if kind == "sidecar":
        lines = [
            f"STATUS: {report['status']} (sidecar)",
            f"File: {_sanitize_terminal(report['file'])} ({report['bytes']:,} bytes)",
        ]
        if report.get("skipped"):
            lines.append(f"Skipped: {_sanitize_terminal(report.get('skip_reason', 'limit exceeded'))}")
        lines.extend(
            _format_findings_lines(
                report["findings"],
                empty_msg="Findings: 0 (no trojan templates, shell commands, or stealth Unicode detected)",
            )
        )
        return "\n".join(lines)

    lines = [
        f"STATUS: {report['status']} ({report['kind']}, arch={_sanitize_terminal(report['architecture'] or 'unknown')})",
        f"File: {_sanitize_terminal(report['file'])} ({report['bytes']:,} bytes)",
    ]
    if report.get("sha256"):
        lines.append(f"SHA-256: {report['sha256']}")
    if report.get("skip_reason"):
        lines.append(f"Skipped: {_sanitize_terminal(report['skip_reason'])}")
    lines.append(
        f"Tensors: {report['n_tensors']} | Metadata keys: {report['n_metadata_keys']} | "
        f"EOF check: {_sanitize_terminal(report['eof_check'])} (trailing={report['trailing_bytes']})"
    )
    if report["chat_template_keys"]:
        lines.append(f"Chat templates: {', '.join(_sanitize_terminal(k) for k in report['chat_template_keys'])}")
    lines.extend(
        _format_findings_lines(
            report["findings"],
            empty_msg="Findings: 0 (no trojan chat templates, trailing payloads, or metadata anomalies detected)",
        )
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Zero-dependency standalone CLI entry point for `cold-scan` / `cold-cartridge scan`."""
    import argparse
    import sys

    from . import __version__

    p = argparse.ArgumentParser(
        prog="cold-cartridge scan",
        description="Statically scan GGUF models/adapters, sidecar configs/templates, directories, or Hugging Face repos.",
    )
    p.add_argument("files", nargs="*", type=Path, help="GGUF file(s), Modelfile(s), sidecar file(s), or directory(ies) to scan")
    p.add_argument(
        "--local",
        action="store_true",
        help="scan local Ollama, LM Studio, and Hugging Face Hub model caches (plus any passed paths); offline, stdlib-only",
    )
    p.add_argument("--hf", metavar="OWNER/REPO", help="scan a Hugging Face repo (file list + sidecars + 16 MiB GGUF headers, zero full weights)")
    p.add_argument(
        "--revision",
        default="main",
        help="Hugging Face branch, tag, or 40-char commit SHA to scan with --hf (default: main)",
    )
    p.add_argument("--max-gguf", type=int, default=4, help="max remote GGUF headers to inspect with --hf (default: 4)")
    p.add_argument("--max-sidecars", type=int, default=25, help="max remote sidecar files to inspect with --hf (default: 25)")
    p.add_argument("--json", dest="as_json", action="store_true", help="emit machine-readable JSON report")
    p.add_argument("--no-sha256", action="store_true", help="skip full-file SHA-256 hashing")
    p.add_argument("--strict", action="store_true", help="exit non-zero on MEDIUM warnings as well as HIGH/CRITICAL")
    p.add_argument("--version", action="version", version=f"cold-loader {__version__}")
    w = p.add_argument_group("Hugging Face watchlist (reads GGUF headers by byte range, never weights)")
    w.add_argument("--watchlist", "--watch", metavar="FILE_OR_IDS",
                   help="base model IDs to watch: a file (one per line) or a comma-separated list")
    w.add_argument("--once", action="store_true", help="run one pass and exit (cron/CI); exit 2 if anything is flagged")
    w.add_argument("--interval", type=float, default=3600.0, help="seconds between passes when looping (default 3600)")
    w.add_argument("--receipt-out", type=Path, metavar="DIR", help="write a JSON + Markdown receipt for each pass here")
    w.add_argument("--state", type=Path, help="state file of scanned repo commits "
                   "(default $XDG_STATE_HOME/cold-cartridge/watch-state.json)")
    w.add_argument("--limit", type=int, default=50, help="most recently modified GGUF repos to check per base model")
    w.add_argument("--rate-limit", type=float, default=1.0, metavar="SECONDS",
                   help="minimum seconds between Hugging Face requests (default 1.0)")
    args = p.parse_args(argv)
    if args.watchlist:
        if args.files or args.hf or args.local:
            print("FAIL: --watchlist cannot be combined with files, --hf or --local", file=sys.stderr)
            return 1
        from . import watch
        if args.state is None:
            args.state = watch.default_state_path()
        try:
            return watch.run(args)
        except KeyboardInterrupt:
            return 130
    if not args.files and not args.hf and not args.local:
        print("FAIL: specify at least one file/directory path, --local, or --hf OWNER/REPO", file=sys.stderr)
        return 1
    if args.revision != "main" and not args.hf:
        print("FAIL: --revision requires --hf OWNER/REPO", file=sys.stderr)
        return 1
    try:
        reports: list[dict[str, Any]] = []
        if args.hf:
            reports.append(
                scan_hf_repo(
                    args.hf,
                    revision=args.revision,
                    max_gguf=args.max_gguf,
                    max_sidecars=args.max_sidecars,
                )
            )
        if args.local:
            reports.append(scan_local(extra_paths=args.files, compute_sha256=False))
        else:
            for fp in args.files:
                reports.append(scan_path(fp, compute_sha256=not args.no_sha256))
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"FAIL: {_sanitize_terminal(exc)}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(reports[0] if len(reports) == 1 else {"reports": reports}, indent=2))
    else:
        for i, rep in enumerate(reports):
            if i:
                print()
            print(format_report(rep))
    if any(
        r["flagged"]
        or r.get("incomplete")
        or r.get("status") in ("FLAGGED", "SUSPICIOUS", "DANGEROUS", "INCOMPLETE")
        or (args.strict and r["findings"])
        for r in reports
    ):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
