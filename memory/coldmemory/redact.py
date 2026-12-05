"""Remove credentials from text while keeping line numbers unchanged."""

import math
import re
from collections import Counter

MARK = "[REDACTED]"

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)

_TOKENS = re.compile("|".join((
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{20,}",
    r"\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"\bglpat-[\w-]{16,}",
    r"\bsk-[\w-]{16,}",
    r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}",
    r"\bwhsec_[A-Za-z0-9+/=]{16,}",
    r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
    r"\bxapp-[A-Za-z0-9-]{10,}",
    r"\bAIza[\w-]{30,}",
    r"\bya29\.[\w-]{20,}",
    r"\bhf_[A-Za-z0-9]{20,}",
    r"\bnpm_[A-Za-z0-9]{30,}",
    r"\bpypi-[\w-]{20,}",
    r"\bSG\.[\w-]{10,}\.[\w-]{10,}",
    r"\bdop_v1_[a-f0-9]{20,}",
    r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{20,}",
    r"\b(?:ntn|secret)_[A-Za-z0-9]{20,}",
    r"\blin_api_[A-Za-z0-9]{20,}",
    r"\btskey-[\w-]{16,}",
    r"\bAGE-SECRET-KEY-1[A-Z0-9]{20,}",
    r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*",
    r"https://hooks\.slack\.com/[^\s)>\]]+",
    r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/[^\s)>\]]+",
)))

_SP = r"[^\S\n]*"
_WRAP = r"[\"'`*_]*"
_KEY = (r"(?:secret|token|api[ _-]?key|access[ _-]?key|account[ _-]?key|private[ _-]?key|"
        r"signing[ _-]?key|encryption[ _-]?key|credentials?)")

_AFTER_PREFIX = (
    re.compile(r"(?P<keep>\b[a-z][a-z0-9+.-]*://[^\s/:@]*:)[^\s/@]+(?=@)", re.I),
    re.compile(r"(?P<keep>\b(?:bearer|basic)[^\S\n]+)[\w.~+/=-]{16,}", re.I),
    re.compile(rf"(?P<keep>(?:password|passphrase|passcode|passwd|pwd)\w*{_WRAP}{_SP}[:=]{_SP})[^\n]+", re.I),
    re.compile(rf"(?P<keep>(?:password|passphrase|passcode|passwd|pwd|{_KEY})\w*{_WRAP}{_SP}\|{_SP})[^|\n]+", re.I),
    re.compile(rf"(?P<keep>{_KEY}[\w.-]*{_WRAP}{_SP}=>?{_SP}{_WRAP})[^\s\"'`]+", re.I),
    re.compile(rf"(?P<keep>{_KEY}[\w.-]*{_WRAP}{_SP}:{_SP}{_WRAP})(?=[^\s\"'`]*\d|[^\s\"'`]{{16}})[^\s\"'`]{{6,}}", re.I),
    re.compile(rf"(?P<keep>\b(?:password|passphrase|passcode|pin|{_KEY}){_SP}(?:code{_SP})?(?:is|was){_SP}{_WRAP})"
               r"(?=[^\s\"'`]*\d)[^\s\"'`]{4,}", re.I),
    re.compile(r'(?P<keep>\b(?:machine\s+\S+|default(?=\s+(?:login|account|port|password)\s))'
               r'(?:\s+(?:login|account|port)\s+(?:"(?:\\.|[^"\\])*"|\S+))*\s+password\s+)'
               r'(?:"(?:\\.|[^"\\])*"|\S+)', re.I),
)

_RANDOM = re.compile(
    r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])|(?<![A-Za-z0-9])[A-Za-z0-9]{24,}(?![A-Za-z0-9])")


def _looks_random(match):
    value = match.group()
    if (re.search(r"[a-z]{8}", value) or not re.search(r"[a-z]", value)
            or not re.search(r"[A-Z]", value) or not re.search(r"\d", value)):
        return value
    size = len(value)
    entropy = -sum(n / size * math.log2(n / size) for n in Counter(value).values())
    return MARK if entropy >= 4.0 else value


_TOKEN_NEEDLES = ("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
                  "glpat-", "sk-", "k_live_", "k_test_", "whsec_", "xox", "xapp-", "AIza", "ya29.", "hf_", "npm_",
                  "pypi-", "SG.", "dop_v1_", "shp", "ntn_", "secret_", "lin_api_", "tskey-", "AGE-SECRET-KEY-1",
                  "eyJ", "https://hooks.slack.com/", "discord")
_KEY_NEEDLES = ("secret", "token", "key", "credential")
_AFTER_NEEDLES = (("://",), ("bearer", "basic"), ("pass", "pwd"), ("pass", "pwd", *_KEY_NEEDLES), _KEY_NEEDLES,
                  _KEY_NEEDLES, ("pass", "pin", *_KEY_NEEDLES), ("password",))
_IGNORECASE_ASCII = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}


_ONE_LINE_AFTER = len(_AFTER_PREFIX) - 1


def _fold(text):
    return text.translate(_IGNORECASE_ASCII).lower()


def _lines_with(haystack, needles):
    spans = {}
    for needle in needles:
        at = haystack.find(needle)
        while at != -1:
            start = haystack.rfind("\n", 0, at) + 1
            end = haystack.find("\n", at)
            end = len(haystack) if end == -1 else end
            spans[start] = end
            at = haystack.find(needle, end)
    return sorted(spans.items())


def _on_lines(text, spans, change):
    parts, last = [], 0
    for start, end in spans:
        parts += [text[last:start], change(text[start:end])]
        last = end
    return "".join(parts) + text[last:] if spans else text


def _after(text, folded, patterns):
    for pattern, needles in patterns:
        if any(needle in folded for needle in needles):
            text = pattern.sub(lambda m: m["keep"] + MARK, text)
    return text


def scrub(text):
    """Each pattern runs only where the text holds a literal that every one of its matches must contain.

    Every pattern but the last after-prefix one matches inside a single line, so it runs only on the lines
    that hold one of its literals."""
    if "PRIVATE KEY" in text:
        text = _PEM.sub(lambda m: MARK + "\n" * m.group().count("\n"), text)
    text = _on_lines(text, _lines_with(text, _TOKEN_NEEDLES), lambda line: _TOKENS.sub(MARK, line))
    folded = _fold(text)
    patterns = list(zip(_AFTER_PREFIX, _AFTER_NEEDLES))
    if len(folded) != len(text):
        return _RANDOM.sub(_looks_random, _after(text, folded, patterns))
    one_line = patterns[:_ONE_LINE_AFTER]
    spans = _lines_with(folded, {needle for _, needles in one_line for needle in needles})
    text = _on_lines(text, spans, lambda line: _after(line, _fold(line), one_line))
    return _RANDOM.sub(_looks_random, _after(text, folded, patterns[_ONE_LINE_AFTER:]))
