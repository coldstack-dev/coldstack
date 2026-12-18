"""Stdlib offline auditor for public per-cartridge eval receipts (sandflow-evals layout).

Zero third-party dependencies: verifies required files, strict JSON, receipt schema fields,
privacy hygiene (no local absolute paths / private IPs / internal hosts), sample file integrity,
and—when local fleet/eval directories are supplied—adapter existence, size, SHA-256, winners
manifest consistency, and exact metric recomputation from stored graded rows.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import re
import statistics
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "coldcartridge-eval-dir/v1"
INDEX_SCHEMA_VERSION = "coldcartridge-eval-index/v1"
HUMAN_FIT_THRESHOLD = 70.0

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ISO8601_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

PRIVATE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[A-Za-z]:\\"), "Windows absolute path"),
    (re.compile(r"\b[A-Za-z]:/"), "Windows absolute path"),
    (re.compile(r"\\\\[\w.-]+\\"), "network share path"),
    (re.compile(r"(?<![\w.:/])/(?:home|Users|mnt|root|srv|var|tmp|opt|media|Volumes|private)/"), "local absolute path"),
    (re.compile(r"file://"), "file URL"),
    (re.compile(r"\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "private IP address"),
    (re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"), "private IP address"),
    (re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"), "private IP address"),
    (re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"), "private IP address"),
    (re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|internal|corp|home\.arpa|ts\.net)\b"), "internal hostname"),
)

REQUIRED_RECEIPT_FIELDS = (
    "schema",
    "slug",
    "status",
    "adapter",
    "base_model",
    "eval",
    "grader",
    "metrics",
    "evaluated_at",
    "machine",
    "samples_file",
    "samples_sha256",
    "samples_count",
    "attestation",
    "gaps",
    "repro_cmd",
)

ALLOWED_ATTESTATION_PAIRS = frozenset({
    ("self", "self-attested"),
    ("coldstack.dev", "coldstack-certified"),
})


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {val!r}")


def loads_strict_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)


def sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def find_private_paths(text: str) -> list[str]:
    hits: list[str] = []
    for pat, label in PRIVATE_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return hits


def find_private_paths_in_obj(obj: Any) -> list[str]:
    """Recursively inspect decoded JSON keys and string values (avoids false hits on JSON-escaped \\n)."""
    hits: list[str] = []
    if isinstance(obj, str):
        hits.extend(find_private_paths(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(find_private_paths_in_obj(k))
            hits.extend(find_private_paths_in_obj(v))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(find_private_paths_in_obj(item))
    return hits


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def _is_non_bool_int(value: Any) -> bool:
    return type(value) is int


def _is_finite_num(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _is_valid_iso8601_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO8601_UTC_RE.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _is_valid_revocation_url(url: Any) -> bool:
    if not isinstance(url, str) or not url or len(url) > 1024:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        return False
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    if parsed.fragment:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower()
    if not host or not host.isascii() or "[" in parsed.netloc or "]" in parsed.netloc:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", lb) for lb in labels):
        return False
    return not find_private_paths(url)


def recompute_metrics_from_rows(
    rows: list[dict[str, Any]],
    *,
    human_fit_threshold: float = HUMAN_FIT_THRESHOLD,
) -> dict[str, Any]:
    """Recompute all hard-gate, human-fit, ship, clarify, and EOS counts from stored graded rows."""
    drafts = [r for r in rows if r.get("clarify") is not True]
    asks = [r for r in rows if r.get("clarify") is True]
    tastes = [r["taste"] for r in drafts if isinstance(r.get("taste"), dict)]

    def pct(n: int, d: int) -> float | None:
        return round(100.0 * n / d, 1) if d else None

    def mean(key: str) -> float | None:
        vals = [t[key] for t in tastes if _is_finite_num(t.get(key))]
        return round(statistics.mean(vals), 3) if vals else None

    tech_passed = sum(r.get("tech") is True for r in drafts)
    ship_passed = sum(r.get("ship") is True for r in drafts)
    human_fit_passed = sum(
        _is_finite_num(t.get("composite")) and t["composite"] >= human_fit_threshold
        for t in tastes
    )
    voice_copies = sum(r.get("copy") is True for r in drafts)
    clarify_asked = sum(r.get("returned_clarify") is True for r in asks)
    false_asks = sum(r.get("returned_clarify") is True for r in drafts)
    drafted_anyway = sum(r.get("draft") is True for r in asks)
    eos_passed = sum(r.get("stop") == "eos" for r in rows)

    return {
        "rows": len(rows),
        "draft_rows": len(drafts),
        "clarify_rows": len(asks),
        "hard_gates": {
            "passed": tech_passed,
            "total": len(drafts),
            "pct": pct(tech_passed, len(drafts)),
        },
        "human_fit": {
            "passed": human_fit_passed,
            "total": len(drafts),
            "pct": pct(human_fit_passed, len(drafts)),
            "taste_mean": mean("composite"),
            "voice_mean": mean("voice"),
            "voice_copies": voice_copies,
        },
        "ship": {
            "passed": ship_passed,
            "total": len(drafts),
            "pct": pct(ship_passed, len(drafts)),
        },
        "clarify": {
            "asked": clarify_asked,
            "total": len(asks),
            "pct": pct(clarify_asked, len(asks)),
            "false_asks": false_asks,
            "drafted_anyway": drafted_anyway,
        },
        "eos": {
            "passed": eos_passed,
            "total": len(rows),
            "pct": pct(eos_passed, len(rows)),
        },
    }


def _check_ratio_section(
    metrics: dict[str, Any],
    section: str,
    count_key: str,
    expected_total: int | None,
    errors: list[str],
    gaps: list[str],
    gap_label: str | None = None,
) -> None:
    obj = metrics.get(section)
    if not isinstance(obj, dict):
        errors.append(f"metrics.{section} must be an object")
        return
    num = obj.get(count_key)
    total = obj.get("total")
    if not _is_non_bool_int(num) or not _is_non_bool_int(total):
        errors.append(f"metrics.{section} missing integer {count_key}/total")
        return
    if total < 0 or num < 0 or num > total:
        errors.append(f"metrics.{section} invalid range: {num}/{total}")
    if expected_total is not None and total != expected_total:
        errors.append(f"metrics.{section}.total ({total}) != eval row count ({expected_total})")
    exp_pct = round(100.0 * num / total, 1) if total > 0 else None
    if obj.get("pct") != exp_pct:
        errors.append(f"metrics.{section}.pct mismatch: receipt={obj.get('pct')!r} expected={exp_pct!r}")
    if gap_label and total <= 0:
        gaps.append(gap_label)


def _validate_receipt_structure(slug: str, r: dict[str, Any], errors: list[str], gaps: list[str]) -> None:
    missing = [f for f in REQUIRED_RECEIPT_FIELDS if f not in r]
    if missing:
        errors.append(f"missing fields: {', '.join(missing)}")
    if r.get("schema") != SCHEMA_VERSION:
        errors.append(f"bad schema: {r.get('schema')!r}")
    if r.get("slug") != slug or not isinstance(r.get("slug"), str) or not SLUG_RE.match(r["slug"]):
        errors.append(f"slug mismatch or invalid: {r.get('slug')!r}")
    status_val = r.get("status")
    if status_val not in ("PASS", "FAIL"):
        errors.append(f"invalid status: {status_val!r}")
    elif status_val == "FAIL":
        errors.append("receipt declares status FAIL")
    if not _is_valid_iso8601_utc(r.get("evaluated_at")):
        errors.append(f"invalid evaluated_at: {r.get('evaluated_at')!r}")
    if not isinstance(r.get("machine"), str) or not r["machine"].strip():
        errors.append("missing machine")
    if not isinstance(r.get("repro_cmd"), str) or not r["repro_cmd"].strip():
        errors.append("missing repro_cmd")

    adapter = r.get("adapter")
    if not isinstance(adapter, dict):
        errors.append("adapter must be an object")
    else:
        if not isinstance(adapter.get("checkpoint"), str) or not adapter["checkpoint"]:
            errors.append("adapter.checkpoint missing")
        if adapter.get("format") != "gguf":
            errors.append(f"adapter.format must be 'gguf', got {adapter.get('format')!r}")
        if not _is_non_bool_int(adapter.get("bytes")) or adapter["bytes"] < 1:
            errors.append("adapter.bytes must be integer >= 1")
        if not _is_hex64(adapter.get("sha256")):
            errors.append("adapter.sha256 must be 64 lowercase hex")

    base = r.get("base_model")
    if not isinstance(base, dict):
        errors.append("base_model must be an object")
    else:
        if not isinstance(base.get("name"), str) or not base["name"].strip():
            errors.append("base_model.name missing")
        if not isinstance(base.get("architecture"), str) or not base["architecture"].strip():
            errors.append("base_model.architecture missing")
        if not isinstance(base.get("runtime"), str) or not base["runtime"].strip():
            errors.append("base_model.runtime missing")
        if not _is_hex64(base.get("sha256")):
            errors.append("base_model.sha256 must be 64 lowercase hex")

    ev = r.get("eval")
    draft_rows: int | None = None
    clarify_rows: int | None = None
    total_rows: int | None = None
    if not isinstance(ev, dict):
        errors.append("eval must be an object")
    else:
        if not isinstance(ev.get("eval_set_id"), str) or not ev["eval_set_id"].strip():
            errors.append("eval.eval_set_id missing")
        if not _is_hex64(ev.get("dataset_sha256")):
            errors.append("eval.dataset_sha256 must be 64 lowercase hex")
        if not _is_non_bool_int(ev.get("seed")):
            errors.append("eval.seed must be int")
        for field in ("rows", "draft_rows", "clarify_rows"):
            val = ev.get(field)
            if not _is_non_bool_int(val) or val < 0:
                errors.append(f"eval.{field} must be non-negative int")
        if (
            _is_non_bool_int(ev.get("rows"))
            and _is_non_bool_int(ev.get("draft_rows"))
            and _is_non_bool_int(ev.get("clarify_rows"))
        ):
            total_rows, draft_rows, clarify_rows = ev["rows"], ev["draft_rows"], ev["clarify_rows"]
            if total_rows != draft_rows + clarify_rows:
                errors.append(f"eval.rows ({total_rows}) != draft_rows ({draft_rows}) + clarify_rows ({clarify_rows})")

    grader = r.get("grader")
    if not isinstance(grader, dict):
        errors.append("grader must be an object")
    else:
        if not isinstance(grader.get("id"), str) or not grader["id"].strip():
            errors.append("grader.id missing")
        if not _is_hex64(grader.get("version")):
            errors.append("grader.version must be 64 lowercase hex")
        if not isinstance(grader.get("hard_gate_rule"), str) or not grader["hard_gate_rule"].strip():
            errors.append("grader.hard_gate_rule missing")
        if not isinstance(grader.get("human_fit_rule"), str) or not grader["human_fit_rule"].strip():
            errors.append("grader.human_fit_rule missing")

    metrics = r.get("metrics")
    if not isinstance(metrics, dict):
        errors.append("metrics must be an object")
    else:
        _check_ratio_section(metrics, "hard_gates", "passed", draft_rows, errors, gaps, "missing hard-gate proof (total=0)")
        _check_ratio_section(metrics, "human_fit", "passed", draft_rows, errors, gaps, "missing human-writing fit proof (total=0)")
        _check_ratio_section(metrics, "ship", "passed", draft_rows, errors, gaps)
        _check_ratio_section(metrics, "clarify", "asked", clarify_rows, errors, gaps)
        _check_ratio_section(metrics, "eos", "passed", total_rows, errors, gaps)
        hf = metrics.get("human_fit")
        if isinstance(hf, dict):
            hf_total = hf.get("total")
            vc = hf.get("voice_copies")
            if not _is_non_bool_int(vc) or vc < 0:
                errors.append("metrics.human_fit.voice_copies must be non-negative int")
            elif _is_non_bool_int(hf_total) and vc > hf_total:
                errors.append(f"metrics.human_fit.voice_copies ({vc}) > total ({hf_total})")
            for mk in ("taste_mean", "voice_mean"):
                if mk not in hf:
                    errors.append(f"metrics.human_fit.{mk} missing")
                elif hf_total == 0:
                    if hf[mk] is not None and not _is_finite_num(hf[mk]):
                        errors.append(f"metrics.human_fit.{mk} must be finite number or null")
                elif not _is_finite_num(hf[mk]):
                    errors.append(f"metrics.human_fit.{mk} must be finite number")
        cl = metrics.get("clarify")
        if isinstance(cl, dict):
            for k in ("false_asks", "drafted_anyway"):
                if not _is_non_bool_int(cl.get(k)) or cl[k] < 0:
                    errors.append(f"metrics.clarify.{k} must be non-negative int")

    att = r.get("attestation")
    if not isinstance(att, dict):
        errors.append("attestation must be an object")
    else:
        issuer = att.get("issuer")
        level = att.get("certification_level")
        pair = (issuer, level)
        if pair not in ALLOWED_ATTESTATION_PAIRS:
            errors.append(f"invalid attestation pair: {pair!r}")
        key_id = att.get("key_id")
        rev_url = att.get("revocation_url")
        if level == "coldstack-certified":
            errors.append(
                "unsigned coldstack-certified attestation is rejected; verify signed receipts with verify-receipt"
            )
            if not _is_hex64(key_id):
                errors.append("coldstack-certified attestation requires 64-hex key_id")
            if not _is_valid_revocation_url(rev_url):
                errors.append("coldstack-certified attestation requires valid https:// revocation_url")
        else:
            if key_id is not None and not _is_hex64(key_id):
                errors.append("attestation.key_id must be null or 64 lowercase hex")
            if rev_url is not None:
                errors.append("self-attested attestation must have revocation_url=null")

    if not isinstance(r.get("gaps"), list):
        errors.append("gaps must be a list")


def _find_scores_file(
    slug: str,
    checkpoint: str,
    adapter_sha: str,
    eval_dirs: list[Path],
) -> tuple[Path | None, Path | None]:
    """Return (exact_sha_match, fallback_name_match) scores.json paths."""
    name = f"{slug}-{checkpoint}.scores.json"
    name_match: Path | None = None
    for d in eval_dirs:
        p = d / name
        if not p.is_file():
            continue
        if name_match is None:
            name_match = p
        try:
            data = loads_strict_json(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        run_sha = (data.get("run") or {}).get("gguf_sha256")
        if run_sha == adapter_sha:
            return p, name_match
    return None, name_match


def _compare_metrics(receipt_m: dict[str, Any], recomputed: dict[str, Any], errors: list[str]) -> None:
    for section, keys in (
        ("hard_gates", ("passed", "total", "pct")),
        ("human_fit", ("passed", "total", "pct", "taste_mean", "voice_mean", "voice_copies")),
        ("ship", ("passed", "total", "pct")),
        ("clarify", ("asked", "total", "pct", "false_asks", "drafted_anyway")),
        ("eos", ("passed", "total", "pct")),
    ):
        rm = receipt_m.get(section)
        cm = recomputed.get(section)
        if not isinstance(rm, dict) or not isinstance(cm, dict):
            errors.append(f"metrics.{section} missing or invalid")
            continue
        for k in keys:
            if rm.get(k) != cm.get(k):
                errors.append(f"recomputed mismatch metrics.{section}.{k}: receipt={rm.get(k)!r} actual={cm.get(k)!r}")


def audit_cartridge(
    receipt_dir: Path,
    slug: str,
    *,
    fleet_run_dir: Path | None = None,
    eval_dirs: list[Path] | None = None,
    winners: dict[str, Any] | None = None,
    verify_samples: bool = True,
) -> dict[str, Any]:
    errors: list[str] = []
    gaps: list[str] = []
    cdir = receipt_dir / slug
    receipt_path = cdir / "receipt.json"
    readme_path = cdir / "README.md"

    if not cdir.is_dir():
        return {"slug": slug, "status": "FAIL", "errors": ["missing cartridge receipt dir"], "gaps": []}
    if not receipt_path.is_file():
        return {"slug": slug, "status": "FAIL", "errors": ["missing receipt.json"], "gaps": []}
    if not readme_path.is_file():
        errors.append("missing README.md")
    else:
        rm_priv = find_private_paths(readme_path.read_text(encoding="utf-8"))
        if rm_priv:
            errors.append(f"private path leaked in README.md: {', '.join(sorted(set(rm_priv)))}")

    raw_text = receipt_path.read_text(encoding="utf-8")
    try:
        r = loads_strict_json(raw_text)
    except Exception as exc:
        return {"slug": slug, "status": "FAIL", "errors": [f"invalid receipt.json: {exc}"], "gaps": []}

    if not isinstance(r, dict):
        return {"slug": slug, "status": "FAIL", "errors": ["receipt.json must be an object"], "gaps": []}

    priv_hits = find_private_paths_in_obj(r)
    if priv_hits:
        errors.append(f"private path leaked in receipt.json: {', '.join(sorted(set(priv_hits)))}")

    _validate_receipt_structure(slug, r, errors, gaps)
    if isinstance(r.get("gaps"), list):
        for g in r["gaps"]:
            if isinstance(g, str) and g not in gaps:
                gaps.append(g)

    # Samples check
    samples_rel = r.get("samples_file")
    if samples_rel != "samples.jsonl":
        errors.append(f"unexpected samples_file: {samples_rel!r}")
    samples_path = cdir / "samples.jsonl"
    if not samples_path.is_file():
        errors.append("missing samples.jsonl")
    elif verify_samples:
        try:
            _size, s_sha = sha256_file(samples_path)
            if r.get("samples_sha256") != s_sha:
                errors.append(f"samples.jsonl sha256 mismatch: receipt={r.get('samples_sha256')!r} actual={s_sha!r}")
            s_text = samples_path.read_text(encoding="utf-8")
            lines = [ln for ln in s_text.splitlines() if ln.strip()]
            if r.get("samples_count") != len(lines):
                errors.append(f"samples_count mismatch: receipt={r.get('samples_count')!r} actual={len(lines)}")
            s_priv: list[str] = []
            for i, ln in enumerate(lines, 1):
                obj = loads_strict_json(ln)
                if not isinstance(obj, dict):
                    errors.append(f"samples.jsonl line {i} is not a JSON object")
                else:
                    s_priv.extend(find_private_paths_in_obj(obj))
            if s_priv:
                errors.append(f"private path leaked in samples.jsonl: {', '.join(sorted(set(s_priv)))}")
        except Exception as exc:
            errors.append(f"samples.jsonl error: {exc}")

    adapter = r.get("adapter") if isinstance(r.get("adapter"), dict) else {}
    ckpt = adapter.get("checkpoint")
    exp_sha = adapter.get("sha256")
    exp_bytes = adapter.get("bytes")
    actual_sha: str | None = None

    # Live fleet adapter check
    if fleet_run_dir is not None and isinstance(ckpt, str):
        adapter_path = fleet_run_dir / slug / ckpt / f"{ckpt}.gguf"
        if not adapter_path.is_file():
            errors.append(f"missing adapter GGUF: {slug}/{ckpt}/{ckpt}.gguf")
        else:
            got_bytes, got_sha = sha256_file(adapter_path)
            actual_sha = got_sha
            if got_bytes != exp_bytes:
                errors.append(f"adapter bytes mismatch: receipt={exp_bytes} actual={got_bytes}")
            if got_sha != exp_sha:
                errors.append(f"adapter sha256 mismatch: receipt={exp_sha[:12]} actual={got_sha[:12]}")

    # Winners manifest consistency check (verify actual file bytes too)
    if winners is not None:
        w = winners.get(slug)
        if not isinstance(w, dict):
            errors.append("missing entry in winners manifest")
        else:
            wg = w.get("gguf")
            wsha = w.get("sha256")
            wckpt = w.get("checkpoint")
            if wckpt != ckpt:
                errors.append(f"winners checkpoint != receipt: winner={wckpt!r} receipt={ckpt!r}")
            if not isinstance(wg, str) or not Path(wg).is_file():
                errors.append("stale/broken winner gguf path")
            else:
                _wg_bytes, wg_actual_sha = sha256_file(Path(wg))
                if wg_actual_sha != wsha:
                    errors.append(f"winner gguf bytes != winner sha256: actual={wg_actual_sha[:12]} declared={str(wsha)[:12]}")
                if wg_actual_sha != exp_sha:
                    errors.append(f"winner gguf bytes != receipt sha256: actual={wg_actual_sha[:12]} receipt={str(exp_sha)[:12]}")
            if actual_sha is not None and wsha != actual_sha:
                errors.append(f"winners sha256 != fleet adapter: winner={str(wsha)[:12]} fleet={actual_sha[:12]}")
            elif wsha != exp_sha:
                errors.append(f"winners sha256 != receipt: winner={str(wsha)[:12]} receipt={str(exp_sha)[:12]}")

    # Eval scores recomputation check
    if eval_dirs and isinstance(ckpt, str) and isinstance(exp_sha, str):
        exact, fallback = _find_scores_file(slug, ckpt, exp_sha, eval_dirs)
        if exact is None:
            if fallback is not None:
                errors.append(f"no scores.json matching adapter sha256 {exp_sha[:12]} (found {fallback.name} with different sha256)")
            else:
                errors.append(f"missing scores.json for {slug}-{ckpt}")
        else:
            try:
                sd = loads_strict_json(exact.read_text(encoding="utf-8"))
                run_obj = sd.get("run") or {}
                ev = r.get("eval") if isinstance(r.get("eval"), dict) else {}
                gr = r.get("grader") if isinstance(r.get("grader"), dict) else {}
                if run_obj.get("dev_sha256") != ev.get("dataset_sha256"):
                    errors.append("dataset_sha256 mismatch vs scores.json")
                if sd.get("judge_sha256") != gr.get("version"):
                    errors.append("grader.version mismatch vs scores.json judge_sha256")
                rows = sd.get("rows")
                if not isinstance(rows, list) or not rows:
                    errors.append("scores.json missing graded rows")
                else:
                    recomputed = recompute_metrics_from_rows(rows)
                    for field in ("rows", "draft_rows", "clarify_rows"):
                        if ev.get(field) != recomputed[field]:
                            errors.append(f"recomputed mismatch eval.{field}: receipt={ev.get(field)!r} actual={recomputed[field]!r}")
                    if isinstance(r.get("metrics"), dict):
                        _compare_metrics(r["metrics"], recomputed, errors)
            except Exception as exc:
                errors.append(f"failed to recompute from {exact.name}: {exc}")

    status = "PASS" if (not errors and not gaps) else "FAIL"
    return {
        "slug": slug,
        "status": status,
        "checkpoint": ckpt,
        "adapter_sha256": exp_sha,
        "errors": errors,
        "gaps": gaps,
    }


def audit_receipt_dir(
    receipt_dir: Path,
    *,
    fleet_run_dir: Path | None = None,
    eval_dirs: list[Path] | None = None,
    winners_path: Path | None = None,
    only: set[str] | None = None,
    verify_samples: bool = True,
) -> dict[str, Any]:
    index_path = receipt_dir / "index.json"
    index_md_path = receipt_dir / "INDEX.md"
    errors: list[str] = []
    if not index_path.is_file():
        return {"status": "FAIL", "errors": ["missing index.json"], "total": 0, "pass_count": 0, "fail_count": 0, "results": []}
    if not index_md_path.is_file():
        errors.append("missing INDEX.md")
    else:
        imd_priv = find_private_paths(index_md_path.read_text(encoding="utf-8"))
        if imd_priv:
            errors.append(f"private path leaked in INDEX.md: {', '.join(sorted(set(imd_priv)))}")

    try:
        idx = loads_strict_json(index_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"status": "FAIL", "errors": [f"invalid index.json: {exc}"], "total": 0, "pass_count": 0, "fail_count": 0, "results": []}

    if not isinstance(idx, dict):
        return {"status": "FAIL", "errors": errors + ["index.json must be an object"], "total": 0, "pass_count": 0, "fail_count": 0, "results": []}

    idx_priv = find_private_paths_in_obj(idx)
    if idx_priv:
        errors.append(f"private path leaked in index.json: {', '.join(sorted(set(idx_priv)))}")

    if idx.get("schema") != INDEX_SCHEMA_VERSION:
        errors.append(f"bad index schema: {idx.get('schema')!r}")

    entries = idx.get("entries")
    if not isinstance(entries, list):
        return {"status": "FAIL", "errors": errors + ["index.json entries must be a list"], "total": 0, "pass_count": 0, "fail_count": 0, "results": []}

    slugs: list[str] = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or not isinstance(e.get("slug"), str) or not SLUG_RE.match(e["slug"]):
            errors.append(f"malformed index entry at position {i}")
            continue
        slugs.append(e["slug"])
    if len(slugs) != len(set(slugs)):
        errors.append("duplicate slugs in index.json")

    if only is None:
        disk_dirs = sorted(
            p.name for p in receipt_dir.iterdir()
            if p.is_dir() and not p.name.startswith(".")
        )
        orphans = sorted(set(disk_dirs) - set(slugs))
        if orphans:
            errors.append(f"orphan receipt dirs not in index.json: {', '.join(orphans)}")
        selected_slugs = slugs
    else:
        unknown = sorted(only - set(slugs))
        if unknown:
            errors.append(f"unknown requested slug(s): {', '.join(unknown)}")
        selected_slugs = [s for s in slugs if s in only]

    if not selected_slugs:
        errors.append("zero receipts audited")

    winners: dict[str, Any] | None = None
    if winners_path is not None:
        loaded = False
        try:
            wdata = loads_strict_json(winners_path.read_text(encoding="utf-8"))
            loaded = True
        except Exception as exc:
            errors.append(f"invalid winners manifest: {exc}")
            wdata = None
        if loaded:
            if not isinstance(wdata, dict):
                errors.append("winners manifest must be a JSON object")
            else:
                inner = wdata.get("winners", wdata)
                if isinstance(inner, dict):
                    winners = inner
                else:
                    errors.append("winners manifest 'winners' field must be an object")

    results = [
        audit_cartridge(
            receipt_dir,
            slug,
            fleet_run_dir=fleet_run_dir,
            eval_dirs=eval_dirs or [],
            winners=winners,
            verify_samples=verify_samples,
        )
        for slug in selected_slugs
    ]
    pass_count = sum(1 for res in results if res["status"] == "PASS")
    fail_count = len(results) - pass_count
    overall = "PASS" if (not errors and fail_count == 0) else "FAIL"
    return {
        "status": overall,
        "errors": errors,
        "total": len(results),
        "pass_count": pass_count,
        "fail_count": fail_count,
        "results": results,
    }


def format_markdown_table(report: dict[str, Any]) -> str:
    lines = [
        f"# Cartridge Eval Receipt Audit: {report['pass_count']}/{report['total']} PASS",
        "",
    ]
    if report["errors"]:
        lines.append("Top-level errors:")
        for e in report["errors"]:
            lines.append(f"- {e}")
        lines.append("")
    lines.extend([
        "| Slug | Status | Checkpoint | Reasons / Gaps |",
        "| --- | :---: | --- | --- |",
    ])
    for r in report["results"]:
        reasons = "; ".join(r["errors"] + [f"gap: {g}" for g in r["gaps"]]) or "ok"
        lines.append(f"| `{r['slug']}` | {r['status']} | `{r.get('checkpoint') or '-'}` | {reasons} |")
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m cold_cartridge.audit_receipts",
        description="Audit public per-cartridge eval receipts offline (stdlib only).",
    )
    p.add_argument("--receipts", type=Path, required=True, help="path to receipts/ directory")
    p.add_argument("--fleet-run-dir", type=Path, default=None, help="optional fleet-51-run/ dir for adapter SHA verification")
    p.add_argument("--eval-dir", type=Path, default=None, help="optional fleet-51-eval/ dir for row-level metric recomputation")
    p.add_argument("--fallback-eval-dir", type=Path, action="append", default=[], help="extra eval dir (repeatable)")
    p.add_argument("--winners", type=Path, default=None, help="optional winners JSON to check for stale/broken paths")
    p.add_argument("--only", action="append", default=[], help="audit only these slug(s) (repeatable)")
    p.add_argument("--skip-samples", action="store_true", help="skip samples.jsonl content/hash checks")
    p.add_argument("--json", dest="as_json", action="store_true", help="emit JSON report instead of Markdown table")
    return p


def main(argv: list[str] | None = None) -> int:
    a = _build_parser().parse_args(argv)
    eval_dirs = [d for d in ([a.eval_dir] + list(a.fallback_eval_dir)) if d is not None]
    report = audit_receipt_dir(
        a.receipts,
        fleet_run_dir=a.fleet_run_dir,
        eval_dirs=eval_dirs,
        winners_path=a.winners,
        only=set(a.only) if a.only else None,
        verify_samples=not a.skip_samples,
    )
    if a.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown_table(report), end="")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
