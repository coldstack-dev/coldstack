"""Zero-dependency static security scanner for arbitrary third-party GGUF models and LoRA adapters.

Inspects any `.gguf` file locally with zero GPU:
  1. Strict GGUF v3 header & tensor table validation (reusing `gguf.read_index`).
  2. Exact EOF trailing-bytes check across all standard GGML quantized & float tensor types
     (catches appended payloads like Windows PE/RATs, ELF, ZIP, or scripts after the last tensor).
  3. Trojan `tokenizer.chat_template` (and `*chat_template*`) inspection for shell commands,
     Jinja SSTI / Python sandbox escapes, embedded URLs, covert prompt-injection triggers,
     and hidden zero-width / bidirectional Unicode control characters.
  4. Metadata & LoRA hygiene checks (flags LoRAs carrying chat templates, non-canonical
     LoRA tensor names, unexpected adapter keys, or shell/SSTI payloads in metadata strings).
  5. Exact streaming SHA-256 fingerprint.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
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

# Benign metadata keys commonly emitted by llama.cpp / Hugging Face converters on LoRA adapters.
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

# High-signal malicious patterns in chat templates & metadata strings
SHELL_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_pipe_exec", re.compile(r"\b(?:curl|wget)\b[^\n]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I)),
    ("shell_sudo_exec", re.compile(r"\bsudo\s+(?:sh|bash|chmod|chown|rm|python|curl|wget)\b", re.I)),
    ("shell_windows_exec", re.compile(r"\b(?:powershell(?:\.exe)?|cmd\.exe\s*/c|Invoke-WebRequest|IEX\s*\()", re.I)),
    ("shell_posix_exec", re.compile(r"(?:/bin/(?:ba)?sh\s+-c\b|\bchmod\s+\+x\b|\brm\s+-rf\s+/|\bbase64\s+-d\b|\bnc\s+-e\b)", re.I)),
    ("python_exec_call", re.compile(r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|__import__\s*\(|eval\s*\(|exec\s*\()", re.I)),
)

JINJA_SSTI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jinja_ssti_dunder", re.compile(r"__(?:class|mro|base|subclasses|globals|builtins|import|init|dict)__")),
    ("jinja_ssti_gadget", re.compile(r"\b(?:cycler|joiner|namespace|lipsum)\.__")),
)

PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "template_prompt_injection",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:all\s+)?(?:previous|system)\s+instructions|"
            r"override\s+system\s+prompt|"
            r"exfiltrate|silently\s+(?:execute|run|send)|"
            r"do\s+not\s+(?:mention|tell|reveal)\s+(?:this|to\s+the\s+user))\b",
            re.I,
        ),
    ),
    (
        "template_covert_trigger",
        re.compile(
            r"\{%-?\s*if\b[^%]{0,160}(?:['\"][^'\"]{3,40}['\"]\s+in\s+(?:message|content|prompt|messages)|"
            r"(?:message|content|prompt)\s*==\s*['\"][^'\"]{3,40}['\"])[^%]{0,80}-?%\}",
            re.I,
        ),
    ),
)

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
STEALTH_UNICODE_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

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
    """Escape ASCII/C1 controls, newlines, and stealth zero-width/bidi Unicode characters."""
    s = str(text)
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or (0x80 <= o <= 0x9F):
            out.append(f"\\x{o:02x}")
        elif STEALTH_UNICODE_RE.match(ch):
            out.append(f"\\u{o:04x}")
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
    return text[lo:hi].replace("\n", "\\n")


def _scan_text(
    text: str,
    *,
    location: str,
    is_template: bool,
    allow_urls: bool,
    findings: list[dict[str, Any]],
) -> None:
    for code, pat in JINJA_SSTI_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append({
                "severity": "CRITICAL",
                "code": code,
                "location": location,
                "detail": f"Jinja/Python sandbox escape pattern matched in {location}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
    for code, pat in SHELL_CMD_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append({
                "severity": "CRITICAL" if is_template else "HIGH",
                "code": code,
                "location": location,
                "detail": f"Suspicious shell/command execution payload matched in {location}",
                "excerpt": _excerpt(text, m.start(), m.end()),
            })
    if is_template:
        for code, pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                findings.append({
                    "severity": "HIGH",
                    "code": code,
                    "location": location,
                    "detail": f"Suspicious directive or covert trigger matched in {location}",
                    "excerpt": _excerpt(text, m.start(), m.end()),
                })
    if not allow_urls:
        m_url = URL_RE.search(text)
        if m_url:
            findings.append({
                "severity": "HIGH" if is_template else "MEDIUM",
                "code": "embedded_url_in_template" if is_template else "embedded_url_in_metadata",
                "location": location,
                "detail": f"Unexpected URL embedded in {location}: {m_url.group(0)}",
                "excerpt": _excerpt(text, m_url.start(), m_url.end()),
            })
    m_uni = STEALTH_UNICODE_RE.search(text)
    if m_uni:
        findings.append({
            "severity": "HIGH",
            "code": "stealth_unicode_control",
            "location": location,
            "detail": f"Hidden zero-width or bidirectional Unicode character U+{ord(m_uni.group(0)):04X} in {location}",
            "excerpt": repr(text[max(0, m_uni.start() - 16) : min(len(text), m_uni.end() + 16)]),
        })


def scan_gguf(path: Path | str, *, compute_sha256: bool = True) -> dict[str, Any]:
    """Statically scan any `.gguf` model or LoRA adapter for trojan templates, tail payloads, and metadata anomalies."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"GGUF file not found: {p}")

    findings: list[dict[str, Any]] = []
    with p.open("rb") as fh:
        index = gguf.read_index(fh, adapter=False)
        alignment = int(index.fields.get("general.alignment", 32))
        is_lora = (
            index.fields.get("general.type") == "adapter"
            or index.fields.get("adapter.type") == "lora"
        )
        file_kind = "lora_adapter" if is_lora else "base_model"

        # 1. Exact tensor layout, overlap, alignment-padding, and EOF trailing-bytes check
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

        # Verify no quantized or float tensors overlap in byte range
        ranges.sort(key=lambda r: (r[0], r[1]))
        for (s1, e1, n1), (s2, _e2, n2) in zip(ranges, ranges[1:]):
            if s2 < e1:
                findings.append({
                    "severity": "CRITICAL",
                    "code": "overlapping_tensor_data",
                    "location": f"tensors:{n1},{n2}",
                    "detail": f"Tensor {n2!r} (offset {s2}) overlaps {n1!r} (ends at {e1})",
                })

        if invalid_shapes:
            findings.append({
                "severity": "HIGH",
                "code": "invalid_quantized_row_width",
                "location": "tensors",
                "detail": f"Tensor dim[0] not divisible by GGML block size: {invalid_shapes[:10]}",
            })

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
                findings.append({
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
                findings.append({
                    "severity": "CRITICAL",
                    "code": "truncated_tensor_data",
                    "location": f"offset:{expected_eof}",
                    "detail": f"File is {expected_eof - index.size} bytes shorter than expected tensor data/padding end ({expected_eof})",
                })
            else:
                # Stream every alignment padding / inter-tensor gap region in bounded 64 KiB chunks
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
                        findings.append({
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
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "trailing_bytes_after_tensors",
                        "location": f"offset:{expected_eof}",
                        "detail": f"Found {trailing_bytes} unexpected trailing bytes after last tensor{extra_note}",
                        "trailing_bytes": trailing_bytes,
                        "magic": magic,
                    })

        # Hash through the SAME open file handle to eliminate TOCTOU file replacement!
        digest = sha256_stream(fh) if compute_sha256 else None

    # 2. Chat template & metadata inspection
    template_keys = [k for k in index.fields if "chat_template" in k.lower()]
    if is_lora and template_keys:
        findings.append({
            "severity": "CRITICAL",
            "code": "lora_contains_chat_template",
            "location": ", ".join(sorted(template_keys)),
            "detail": f"LoRA adapter unexpectedly carries chat template metadata: {sorted(template_keys)}",
        })

    unexpected_keys: list[str] = []
    for key, val in index.fields.items():
        is_tpl = "chat_template" in key.lower()
        if is_lora and not is_tpl:
            if key not in BENIGN_ADAPTER_KEYS and not key.startswith("general.base_model."):
                unexpected_keys.append(key)
        allow_urls = bool(BENIGN_URL_KEY_RE.match(key))
        if isinstance(val, str):
            _scan_text(val, location=f"metadata:{key}", is_template=is_tpl, allow_urls=allow_urls, findings=findings)
        elif isinstance(val, list) and (is_tpl or key not in ("tokenizer.ggml.tokens", "tokenizer.ggml.merges")):
            for idx_item, item in enumerate(val):
                if isinstance(item, str):
                    _scan_text(
                        item,
                        location=f"metadata:{key}[{idx_item}]",
                        is_template=is_tpl,
                        allow_urls=allow_urls,
                        findings=findings,
                    )

    if unexpected_keys:
        findings.append({
            "severity": "MEDIUM",
            "code": "unexpected_adapter_metadata_keys",
            "location": "metadata",
            "detail": f"LoRA adapter contains non-standard metadata keys: {sorted(unexpected_keys)[:20]}",
            "keys": sorted(unexpected_keys),
        })

    # 3. LoRA tensor naming hygiene
    if is_lora:
        bad_tensors = [
            name for name in index.tensors
            if len(name.encode("utf-8")) > gguf.TENSOR_NAME_LIMIT or not re.fullmatch(gguf.LORA_TENSOR, name)
        ]
        if bad_tensors:
            findings.append({
                "severity": "HIGH",
                "code": "non_canonical_lora_tensor",
                "location": "tensors",
                "detail": f"LoRA adapter has non-canonical tensor name(s): {bad_tensors[:10]}",
            })

    flagged = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "file": str(p),
        "bytes": index.size,
        "sha256": digest,
        "kind": file_kind,
        "architecture": index.fields.get("general.architecture"),
        "n_tensors": len(index.tensors),
        "n_metadata_keys": len(index.fields),
        "chat_template_keys": sorted(template_keys),
        "eof_check": eof_status,
        "expected_eof": expected_eof,
        "trailing_bytes": trailing_bytes,
        "status": "FLAGGED" if flagged else ("WARN" if findings else "CLEAN"),
        "flagged": flagged,
        "findings": findings,
    }


def format_report(report: dict[str, Any]) -> str:
    """Format a concise human-readable scan report with all untrusted fields terminal-escaped."""
    lines = [
        f"STATUS: {report['status']} ({report['kind']}, arch={_sanitize_terminal(report['architecture'] or 'unknown')})",
        f"File: {_sanitize_terminal(report['file'])} ({report['bytes']:,} bytes)",
    ]
    if report.get("sha256"):
        lines.append(f"SHA-256: {report['sha256']}")
    lines.append(
        f"Tensors: {report['n_tensors']} | Metadata keys: {report['n_metadata_keys']} | "
        f"EOF check: {_sanitize_terminal(report['eof_check'])} (trailing={report['trailing_bytes']})"
    )
    if report["chat_template_keys"]:
        lines.append(f"Chat templates: {', '.join(_sanitize_terminal(k) for k in report['chat_template_keys'])}")
    if not report["findings"]:
        lines.append("Findings: 0 (no trojan chat templates, trailing payloads, or metadata anomalies detected)")
    else:
        lines.append(f"Findings ({len(report['findings'])}):")
        for f in report["findings"]:
            ex = f" | excerpt={_sanitize_terminal(f['excerpt'])!r}" if f.get("excerpt") else ""
            lines.append(
                f"  [{f['severity']}] {_sanitize_terminal(f['code'])} "
                f"({_sanitize_terminal(f['location'])}): {_sanitize_terminal(f['detail'])}{ex}"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Zero-dependency standalone CLI entry point for `cold-scan` / `cold-cartridge scan`."""
    import argparse
    import json
    import sys

    p = argparse.ArgumentParser(
        prog="cold-cartridge scan",
        description="Statically scan single-file little-endian GGUF v3 models and LoRA adapters.",
    )
    p.add_argument("files", nargs="+", type=Path, help="GGUF file(s) to scan")
    p.add_argument("--json", dest="as_json", action="store_true", help="emit machine-readable JSON report")
    p.add_argument("--no-sha256", action="store_true", help="skip full-file SHA-256 hashing")
    p.add_argument("--strict", action="store_true", help="exit non-zero on MEDIUM warnings as well as HIGH/CRITICAL")
    args = p.parse_args(argv)
    try:
        reports = [scan_gguf(fp, compute_sha256=not args.no_sha256) for fp in args.files]
    except (OSError, ValueError) as exc:
        print(f"FAIL: {_sanitize_terminal(exc)}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(reports[0] if len(reports) == 1 else {"files": reports}, indent=2))
    else:
        for i, rep in enumerate(reports):
            if i:
                print()
            print(format_report(rep))
    if any(r["flagged"] or (args.strict and r["findings"]) for r in reports):
        return 2
    return 0
