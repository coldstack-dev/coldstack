"""Two-pass beat rewrite: pull facts out with the base model, then rewrite from the facts alone."""

import re

from cold_cartridge import detector

TWO_PASS = "two_pass_beat_rewrite"
TYPES = frozenset((TWO_PASS,))
OPTIONS = {"fact_lock": True, "disable_thinking": True, "auto_rerank": True}
RETRY_SAMPLING = {"temperature": 0.85, "seed": 85}
DEFAULTS = {"coldvoice-rewrite-v3-9b": TWO_PASS}
OFF = "none"

NUMBER = re.compile(r"(?<![\w$€£])(?<!\d[.,])[$€£]?\d+(?:,\d{3})*(?:\.\d+)?"
                    r"(?:%|(?!(?:st|nd|rd|th)\b)[A-Za-z]{1,4}\b)?(?![\w%])(?![.,]\d)")
MAX_FACTS = 60
LIST_MARKER = re.compile(r"^[ \t]*(?:[-*+][ \t]+)?([*_]{0,2})\d{1,3}[.)](?:\1)?(?=[ \t]|$)", re.M)
HEADING = re.compile(r"^[ \t]*#+[ \t]")
BLOCK_START = re.compile(r"^[ \t]*(?:[-*+][ \t]+|([*_]{0,2})\d{1,3}[.)](?:\1)?(?=[ \t]|$))")
MARKUP = re.compile(r"\*+|__|^[ \t]*(?:#+[ \t]*|[-*+][ \t]+)")
SENTENCE = re.compile(r"(?<=[.!?])\s+")
LEAD_IN = re.compile(r"\A(?:please[ \t]+)?(?:rewrite|humani[sz]e|make[ \t]+this|fix[ \t]+this|edit[ \t]+this"
                     r"|turn[ \t]+this|polish[ \t]+this|clean[ \t]+up[ \t]+this)\b[^\n\d]*:\Z", re.I)
BEATS_PROMPT = ("List the facts in the text as short bullet points, one fact per line, each starting with '- '. "
                "Skip list numbering such as '1.' or '2)', but copy every real number, date, percentage, price, time "
                "and name exactly as written. "
                "Use plain words and no phrasing from the original. Output only the bullets.")
REWRITE_PROMPT = "Write this as fresh, natural prose for a human reader, using every fact below and nothing else:\n\n"
REPAIR_PROMPT = ("Revise the text below so it naturally includes these exact figures: {missing}. "
                 "What they mean:\n{context}\n\n"
                 "Keep everything else as it is, add no filler, and use no em-dashes. "
                 "Output only the revised text.\n\n{text}")


def normalize(value):
    """Return a pipeline dict for a manifest or CLI value, or None when off; raises ValueError when invalid."""
    if value is None or value == OFF:
        return None
    if isinstance(value, str):
        value = {"type": value}
    if (not isinstance(value, dict) or not isinstance(value.get("type"), str) or value["type"] not in TYPES
            or not value.keys() <= {"type", *OPTIONS}):
        raise ValueError(f"pipeline must be one of {sorted(TYPES)} or an object with type and {sorted(OPTIONS)}")
    if not all(isinstance(value.get(k, True), bool) for k in OPTIONS):
        raise ValueError(f"pipeline options {sorted(OPTIONS)} must be booleans")
    return {**OPTIONS, **value}


def resolve(manifest, override=None):
    """Pick a cartridge's pipeline: an explicit override, else the signed manifest, else the built-in default."""
    if override is not None:
        return normalize(override)
    return normalize(manifest.get("pipeline", DEFAULTS.get(manifest["id"])))


def numbers(text):
    """Whole numeric tokens, one per value: '$4,200' and '$4200' are the same, '0.18', '18' and '18%' are not."""
    found = {}
    for token in NUMBER.findall(LIST_MARKER.sub("", text)):
        found.setdefault(token.replace(",", ""), token)
    return list(found.values())


def kept(fact, text):
    return fact.replace(",", "") in {token.replace(",", "") for token in NUMBER.findall(text)}


def context(fact, text):
    """The source sentence holding a fact, without list numbering or markdown, so a later pass knows what it means."""
    blocks, buf = [], []
    for raw in text.splitlines():
        if not raw.strip():
            if buf:
                blocks.append(" ".join(buf))
                buf = []
            continue
        if HEADING.match(raw):
            if buf:
                blocks.append(" ".join(buf))
                buf = []
            cleaned = MARKUP.sub("", raw).strip()
            if cleaned:
                blocks.append(cleaned)
            continue
        if buf and BLOCK_START.match(raw):
            blocks.append(" ".join(buf))
            buf = []
        cleaned = MARKUP.sub("", LIST_MARKER.sub("", raw)).strip()
        if cleaned:
            buf.append(cleaned)
    if buf:
        blocks.append(" ".join(buf))
    for block in blocks:
        for sentence in SENTENCE.split(block):
            if kept(fact, sentence):
                return sentence
    return fact


def lines_with(facts, text):
    return list(dict.fromkeys(line.strip() for line in text.splitlines() if any(kept(f, line) for f in facts)))


def source_text(messages):
    """The last user message as text, without a casual 'Rewrite this:' lead-in."""
    for message in reversed(messages if isinstance(messages, list) else []):
        if isinstance(message, dict) and message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, list):
                content = "\n".join(p.get("text", "") for p in content if isinstance(p, dict))
            if isinstance(content, str) and content.strip():
                body = content.strip()
                first, sep, rest = body.partition("\n")
                head = first.strip()
                if sep and len(head) <= 80 and LEAD_IN.fullmatch(head) and rest.strip():
                    return rest.strip()
                return body
    raise ValueError("the rewrite pipeline needs a non-empty user message")


def run(config, messages, call, on_stage=None, scorer=None):
    """Run the pipeline. `call(base_only, messages, sampling)` returns (backend result dict, reply text).

    `on_stage(name)` hears each step start; `scorer(text)` replaces the local AI detector.
    """
    stage = on_stage or (lambda name: None)
    text = source_text(messages)
    stage("extracting_facts")
    extract = [{"role": "system", "content": BEATS_PROMPT}, {"role": "user", "content": text}]
    beats_result, beats = call(True, extract, {"temperature": 0.2})
    facts = numbers(text)[:MAX_FACTS]
    rescued = dict.fromkeys(f"- {context(f, text)}" for f in facts if not kept(f, beats))
    beats = "\n".join([beats.strip(), *rescued]).strip()
    stage("rewriting")
    rewrite = [{"role": "user", "content": REWRITE_PROMPT + beats}]
    result, prose = call(False, rewrite, None)
    results = [beats_result, result]
    repaired, passes, reranked, score, det_name = False, 2, False, None, None
    if config["auto_rerank"]:
        stage("scoring")
        score, det_name = detector.score_ai(prose, scorer)
        if score >= detector.THRESHOLDS.get(det_name, 0.5):
            stage("reranking")
            try:
                retry_result, retry = call(False, rewrite, RETRY_SAMPLING)
            except (RuntimeError, OSError, ValueError, KeyError):
                retry_result = None
            if retry_result is not None:
                passes += 1
                results.append(retry_result)
                retry_score = detector.score_ai(retry, scorer)[0]
                more_facts = sum(kept(f, retry) for f in facts) > sum(kept(f, prose) for f in facts)
                if retry.strip() and (retry_score < score or (abs(retry_score - score) < 0.02 and more_facts)):
                    result, prose, score, reranked = retry_result, retry, retry_score, True
    missing = [f for f in facts if not kept(f, prose)]
    if missing and config["fact_lock"]:
        stage("fact_lock")
        prompt = REPAIR_PROMPT.format(missing=", ".join(missing), context="\n".join(lines_with(missing, beats)),
                                      text=prose)
        try:
            fixed_result, fixed = call(False, [{"role": "user", "content": prompt}], None)
        except (RuntimeError, OSError, ValueError, KeyError):
            fixed_result = None
        if fixed_result is not None:
            passes += 1
            results.append(fixed_result)
            still = [f for f in facts if not kept(f, fixed)]
            if fixed.strip() and len(still) < len(missing):
                result, prose, missing, repaired = fixed_result, fixed, still, True
                if score is not None:
                    score = detector.score_ai(prose, scorer)[0]
    usage = {k: sum((r.get("usage") or {}).get(k, 0) for r in results)
             for k in ("prompt_tokens", "completion_tokens", "total_tokens")}
    out = dict(result, usage=usage)
    out["choices"] = [dict(out["choices"][0], message={"role": "assistant", "content": prose})]
    out["coldstack_pipeline"] = {"type": config["type"], "passes": passes, "facts_total": len(facts),
                                 "facts_kept": len(facts) - len(missing), "repaired": repaired,
                                 "detector": det_name, "ai_score": None if score is None else round(score, 4),
                                 "reranked": reranked}
    return out
