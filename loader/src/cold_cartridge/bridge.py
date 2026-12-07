"""Turn a Pass-1 outline into flat, label-free beats for a Pass-2 voice cartridge."""

import re
from collections.abc import Callable

__all__ = ["STAGE_BRIDGES", "apply_stage_bridge", "extract_voice_beats"]

DIGIT_TOKEN_RE = re.compile(
    r"[$€£+]?(?:[A-Za-z0-9_]+-)*-?[A-Za-z0-9_]*\d(?:[A-Za-z0-9_/:%-]|,(?=\d)|\.(?=\d))*"
)
_SECTION_LABEL_RE = re.compile(r"^(?:THESIS|BEATS?|FACTS|CAVEATS?)\s*:\s*")
_CASUAL_COLON_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z &/(),'-]{1,55}):\s+(?!//)")
_CASUAL_SINGLE_WORD_LABELS = frozenset({
    "attribution", "boundary", "caveat", "context", "disclaimer", "evidence", "finding",
    "limitation", "method", "note", "proof", "result", "results", "scope", "summary",
    "takeaway", "warning",
})
_CASUAL_LEADIN_RE = re.compile(
    r"^verified\s+receipts\s+(?:show|confirm|document|demonstrate|are)\s+(?:that\s+)?",
    re.IGNORECASE,
)
_META_THESIS_RE = re.compile(
    r"\b(?:concrete\s+artifact\s+and\s+workflow|explicit\s+scope\s+limits|bounded\s+by|documents\s+how|launches\s+on\s+arxiv)\b",
    re.IGNORECASE,
)
_STOPWORDS = frozenset({
    "about", "across", "also", "been", "both", "does", "each", "from", "have", "into",
    "keep", "keeps", "kept", "more", "most", "only", "over", "rather", "some", "such",
    "than", "that", "their", "then", "they", "this", "were", "what", "when", "which",
    "while", "will", "with",
})
_FACTS = "- FACTS:"
_FACT_SPLIT_RE = re.compile(r";\s+")


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def _content_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]{4,}", text.casefold()) if w not in _STOPWORDS}


def _token_present(text: str, token: str) -> bool:
    hay = _norm_ws(text)
    ndl = _norm_ws(token)
    if not ndl:
        return True
    prefix = ""
    if ndl[0].isdigit():
        prefix = r"(?<![0-9A-Za-z._-])(?<!\d,)"
    elif ndl[0].isalpha():
        prefix = r"(?<![A-Za-z0-9_])"
    suffix = ""
    if ndl[-1].isdigit():
        suffix = r"(?![0-9A-Za-z%]|[.,-]\d)"
    elif ndl[-1].isalpha():
        suffix = r"(?![A-Za-z0-9_])"
    return re.search(prefix + re.escape(ndl) + suffix, hay) is not None


def _thesis_is_redundant(thesis_line: str, body_blob: str) -> bool:
    """Drop a thesis line only when all its numbers appear in the body AND the body repeats the claim."""
    nums = _numeric_tokens(thesis_line)
    if any(not _token_present(body_blob, tok) for tok in nums):
        return False
    t_words = _content_words(thesis_line)
    if not t_words:
        return False
    b_words = _content_words(body_blob)
    overlap = len(t_words & b_words) / len(t_words)
    return overlap >= 0.50 or (overlap >= 0.25 and _META_THESIS_RE.search(thesis_line) is not None)


def _clean_digit_token(raw_tok: str) -> str:
    tok = raw_tok.strip(".,;:!?)'\"`([{“”‘’")
    while tok and tok[-1] in ".,;:!?)'\"`]}“”‘’-/":
        tok = tok[:-1]
    while tok and tok[0] in "(['\"`“”‘’":
        tok = tok[1:]
    return tok


def _numeric_tokens(text: str) -> list[str]:
    tokens = []
    for m in DIGIT_TOKEN_RE.finditer(re.sub(r"[=|]", " ", text)):
        tok = _clean_digit_token(m.group(0))
        if not tok or not re.search(r"\d", tok):
            continue
        if ":" in tok and not re.fullmatch(r"\d{1,2}:\d{2}(?::\d{2})?|\d+:\d+", tok):
            tokens.extend(p for p in map(_clean_digit_token, tok.split(":")) if re.search(r"\d", p))
        else:
            tokens.append(tok)
    return tokens


def _sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("# "):
            current = s
            sections.setdefault(s, [])
        elif current is not None:
            sections[current].append(s)
    return sections


def _strip_casual_prefix(text: str) -> str:
    s = text.strip()
    m = _CASUAL_COLON_PREFIX_RE.match(s)
    if m:
        label = m.group(1).strip()
        if " " in label or label.casefold() in _CASUAL_SINGLE_WORD_LABELS:
            s = s[m.end():].strip()
    s = _CASUAL_LEADIN_RE.sub("", s).strip()
    if s and re.match(r"^[a-z]+(?:\s|$)", s):
        s = s[0].upper() + s[1:]
    return s


def extract_voice_beats(raw_outline: str, *, casual: bool = True, max_bullets: int | None = 5) -> str:
    """Keep only the thesis, facts and caveats of a 6-section outline as `- ` bullets.

    Headline options, guardrails, the receipt audit, headings, section labels and
    `- BEAT:` directives are dropped. `casual` also strips formal colon labels, robotic
    "Verified receipts show" lead-ins and thesis lines whose numbers the body already
    carries. `max_bullets` merges tail items so no fact is lost. Text that is not an
    outline comes back stripped but otherwise unchanged.
    """
    text = raw_outline or ""
    sections = _sections(text)

    def clean(line: str) -> str:
        s = _SECTION_LABEL_RE.sub("", re.sub(r"^-\s+", "", _norm_ws(line)))
        if casual:
            s = _strip_casual_prefix(s)
        if s and s[-1] not in ".!?":
            s += "."
        return s

    thesis = [c for c in map(clean, sections.get("# THESIS", [])) if c]
    fact_lines = [ln for ln in sections.get("# SECTION BEATS", []) if ln.startswith(_FACTS)]
    if not fact_lines:
        fact_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(_FACTS)]
    body = [c for ln in fact_lines for c in map(clean, _FACT_SPLIT_RE.split(ln[len(_FACTS):])) if c]
    body += [c for c in map(clean, sections.get("# CAVEAT CHECKLIST", [])) if c]

    if casual and thesis and body:
        blob = " ".join(body)
        thesis = [t for t in thesis if not _thesis_is_redundant(t, blob)]

    items: list[str] = []
    seen = set()
    for s in thesis + body:
        if s.casefold() not in seen:
            seen.add(s.casefold())
            items.append(s)
    if not items:
        return text.strip()

    if max_bullets is not None and max_bullets > 0:
        while len(items) > max_bullets and len(items) >= 2:
            tail = items.pop()
            items[-1] = f"{items[-1]} {tail}"
    return "\n".join(f"- {s}" for s in items)


def _identity(text: str) -> str:
    return text


STAGE_BRIDGES: dict[str, Callable[[str], str]] = {
    "none": _identity,
    "raw": _identity,
    "voice_beats": extract_voice_beats,
    "voice_beats_raw": lambda text: extract_voice_beats(text, casual=False, max_bullets=None),
}


def apply_stage_bridge(name: str, text: str) -> str:
    if not isinstance(name, str) or name not in STAGE_BRIDGES:
        raise ValueError(f"unknown stage bridge {name!r}; use one of {sorted(STAGE_BRIDGES)}")
    return STAGE_BRIDGES[name](text)
