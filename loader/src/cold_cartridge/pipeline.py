"""Two-pass beat rewrite: pull facts out with the base model, then rewrite from the facts alone."""

import re

TWO_PASS = "two_pass_beat_rewrite"
TYPES = frozenset((TWO_PASS,))
OPTIONS = {"fact_lock": True, "disable_thinking": True}
DEFAULTS = {"coldvoice-rewrite-v3-9b": TWO_PASS}
OFF = "none"

NUMBER = re.compile(r"(?<![\w$€£])(?<!\d[.,])[$€£]?\d+(?:,\d{3})*(?:\.\d+)?%?(?![\w%])(?![.,]\d)")
LEAD_IN = re.compile(r"\A(?:please[ \t]+)?(?:rewrite|humani[sz]e|make[ \t]+this|fix[ \t]+this|edit[ \t]+this"
                     r"|turn[ \t]+this|polish[ \t]+this|clean[ \t]+up[ \t]+this)\b[^\n\d]*:\Z", re.I)
BEATS_PROMPT = ("List the facts in the text as short bullet points, one fact per line, each starting with '- '. "
                "Copy every number, date, percentage, price and name exactly as written. "
                "Use plain words and no phrasing from the original. Output only the bullets.")
REWRITE_PROMPT = "Write this as fresh, natural prose for a human reader, using every fact below and nothing else:\n\n"
REPAIR_PROMPT = ("Revise the text below so it naturally includes these exact figures: {missing}. "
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
    for token in NUMBER.findall(text):
        found.setdefault(token.replace(",", ""), token)
    return list(found.values())


def kept(fact, text):
    return fact.replace(",", "") in {token.replace(",", "") for token in NUMBER.findall(text)}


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


def run(config, messages, call):
    """Run the pipeline. `call(base_only, messages, sampling)` returns (backend result dict, reply text)."""
    text = source_text(messages)
    extract = [{"role": "system", "content": BEATS_PROMPT}, {"role": "user", "content": text}]
    beats_result, beats = call(True, extract, {"temperature": 0.2})
    result, prose = call(False, [{"role": "user", "content": REWRITE_PROMPT + beats.strip()}], None)
    results = [beats_result, result]
    facts = numbers(text)
    missing = [f for f in facts if not kept(f, prose)]
    repaired, passes = False, 2
    if missing and config["fact_lock"]:
        prompt = REPAIR_PROMPT.format(missing=", ".join(missing), text=prose)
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
    usage = {k: sum((r.get("usage") or {}).get(k, 0) for r in results)
             for k in ("prompt_tokens", "completion_tokens", "total_tokens")}
    out = dict(result, usage=usage)
    out["choices"] = [dict(out["choices"][0], message={"role": "assistant", "content": prose})]
    out["coldstack_pipeline"] = {"type": config["type"], "passes": passes, "facts_total": len(facts),
                                 "facts_kept": len(facts) - len(missing), "repaired": repaired}
    return out
