"""Nightly 'Solid Stone, Not Sand' memory gardening audit (`coldmemory garden`).

Deterministic, pure-stdlib, zero-LLM audit that scans a vault (and/or ColdMemory store)
to weed out bad foundations before tomorrow's agents build on top of them:
  1. Contradicting active notes/decisions fighting over the same topic without supersession
  2. Stale citations (broken file:line spans, missing target files, broken [[wikilinks]], stale llm-wiki pages)
  3. Suspicious/corrupted notes (prompt-injection patterns, leaked secrets via redact.scrub, empty/corrupted files)
  4. Safe opt-in --quarantine (moves critical flagged notes to .coldmemory-quarantine/ with incremental manifest; never hard-deletes)
"""

import bisect
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import cartridge_spec as spec
from . import ledger, redact, usage, wiki_preset

QUARANTINE_DIRNAME = ".coldmemory-quarantine"
_IGNORED_DIRS = frozenset({".git", ".obsidian", ".trash", QUARANTINE_DIRNAME, "node_modules", "__pycache__"})
_MARKDOWN_EXTS = frozenset({".md", ".markdown", ".mdx"})
_MAX_NOTE_BYTES = 2 * 1024 * 1024

_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
_WIKILINK_RE = re.compile(r"\[\[([^\]|#\n]+?)(?:#[^\]|\n]*)?(?:\|[^\]\n]*)?\]\]")
# Match explicit relative file:line or file:start-end references (including paths with spaces when backticked)
_BACKTICK_FILE_LINE_RE = re.compile(r"`([^`\n]+?\.[A-Za-z0-9]{1,10}):(\d+)(?:-(\d+))?`")
_BARE_FILE_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9_][A-Za-z0-9_./-]*\.[A-Za-z0-9]{1,10}):(\d+)(?:-(\d+))?(?![A-Za-z0-9_])"
)
_KV_DECISION_RE = re.compile(r"^\s*(?:[-*+]\s+)?([A-Za-z][A-Za-z0-9 _/-]{2,40}?)\s*:\s*(.+?)\s*$")
_IGNORE_KV_KEYS = frozenset(
    {
        "date",
        "updated",
        "created",
        "status",
        "tags",
        "aliases",
        "alias",
        "source",
        "sources",
        "supersedes",
        "superseded_by",
        "author",
        "title",
        "note",
        "context",
        "example",
        "http",
        "https",
        "file",
        "see",
        "related",
    }
)
_INJECTION_PATTERNS = (
    (
        "prompt_override",
        re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)\b", re.I),
    ),
    ("system_role_spoof", re.compile(r"(?:<\s*/?\s*system\s*>|^\s*SYSTEM\s+OVERRIDE\s*:)", re.I | re.M)),
    (
        "hidden_directive",
        re.compile(r"<!--[^>]{0,200}\b(?:ignore\s+previous|exfiltrate|run\s+command|system\s+prompt)\b[^>]{0,200}-->", re.I),
    ),
)


def _norm_key(text):
    return re.sub(r"[^a-z0-9]+", " ", text.strip().lower()).strip()


def _strip_md_ext(rel):
    low = rel.lower()
    for ext in _MARKDOWN_EXTS:
        if low.endswith(ext):
            return rel[: -len(ext)]
    return rel


def _parse_frontmatter(text):
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return {}, [], text, 0
    fm = {}
    aliases = []
    body_start_line = text[: m.end()].count("\n")
    in_aliases_list = False
    for raw in m.group(1).splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_aliases_list and stripped.startswith("- "):
            val = stripped[2:].strip().strip("\"'")
            if val:
                aliases.append(val)
            continue
        if ":" not in raw:
            in_aliases_list = False
            continue
        k, v = raw.split(":", 1)
        k_low = k.strip().lower()
        v_str = v.strip()
        if k_low in ("alias", "aliases"):
            if not v_str:
                in_aliases_list = True
            elif v_str.startswith("[") and v_str.endswith("]"):
                in_aliases_list = False
                for part in v_str[1:-1].split(","):
                    item = part.strip().strip("\"'")
                    if item:
                        aliases.append(item)
            else:
                in_aliases_list = False
                item = v_str.strip("\"'")
                if item:
                    aliases.append(item)
        else:
            in_aliases_list = False
            fm[k_low] = v_str.strip("\"'")
    return fm, aliases, text[m.end() :], body_start_line


def _is_superseded(fm):
    status = fm.get("status", "").lower()
    return status in ("superseded", "archived", "deprecated", "retracted") or bool(fm.get("superseded_by"))


def _has_symlink_component(root, target):
    """Return True if target or any directory between root and target is a symlink."""
    cur = target
    while True:
        if os.path.islink(cur):
            return True
        if cur == root:
            return False
        parent = cur.parent
        if parent == cur:
            return True
        cur = parent


def _safe_contained_path(root, rel_candidate):
    """Return a Path strictly inside root with zero symlink components along the relative path, or None."""
    if not rel_candidate or "\x00" in rel_candidate:
        return None
    rel_path = Path(rel_candidate)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        return None
    candidate = root / rel_path
    if _has_symlink_component(root, candidate):
        return None
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root):
        return None
    return candidate


def _is_regular_file_no_follow(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _iter_vault_markdown(root, *, allowed_rels=None):
    root = Path(root)
    if not root.is_dir():
        return
    if allowed_rels is not None:
        for rel in sorted(allowed_rels):
            p = _safe_contained_path(root, rel)
            if p is not None and p.suffix.lower() in _MARKDOWN_EXTS and _is_regular_file_no_follow(p):
                yield p
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and d not in _IGNORED_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if p.suffix.lower() not in _MARKDOWN_EXTS or not _is_regular_file_no_follow(p):
                continue
            yield p


def _resolve_vault_targets(paths=(), store=None, scope="private"):
    """Return list of (root_path, allowed_rels_or_None, labels_frozenset). Repo sources under --store scope to tracked bundle files."""
    by_key = {}
    order = []

    def _add(root_path, allowed, label=None):
        key = (root_path, allowed)
        if key not in by_key:
            by_key[key] = set()
            order.append(key)
        if label:
            by_key[key].add(label)

    for p in paths or ():
        resolved = Path(p).expanduser().resolve()
        if not resolved.is_dir():
            raise ValueError(f"vault folder does not exist: {p}")
        _add(resolved, None)
    if store is not None:
        store_path = Path(store).expanduser().resolve()
        if not store_path.is_dir():
            raise ValueError(f"store folder does not exist: {store}")
        bundles, _broken = spec.list_bundles(store_path, [scope])
        for bundle in bundles:
            graph_keys = list(bundle.graph.keys())
            for src in bundle.manifest.get("sources", []):
                src_root = Path(src.get("root", "")).expanduser()
                if not src_root.is_dir():
                    continue
                resolved = src_root.resolve()
                kind = src.get("kind", "")
                label = src.get("label", "")
                allowed = None
                if kind == "repo" and label:
                    prefix = f"{label}/"
                    allowed = frozenset(k[len(prefix) :] for k in graph_keys if k.startswith(prefix))
                _add(resolved, allowed, label=label or None)
    return [(root, allowed, frozenset(by_key[(root, allowed)])) for root, allowed in order]


def _match_note_usage(rel, root, labels, usage_stats):
    """Aggregate recall usage matching absolute path, relative `rel`, or bundle-label prefixed path."""
    if not usage_stats:
        return None
    abs_posix = (root / rel).as_posix()
    candidates = [abs_posix, rel]
    prefixes = sorted(set(labels) | ({root.name} if root.name else set()))
    for pref in prefixes:
        candidates.append(f"{pref}/{rel}")
    recalls = 0
    last_recalled = 0
    seen_keys = set()
    for key in candidates:
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hit = usage_stats.get(key)
        if hit:
            recalls += hit["recalls"]
            if hit["last_recalled"] > last_recalled:
                last_recalled = hit["last_recalled"]
    if recalls <= 0:
        return None
    return {"recalls": recalls, "last_recalled": last_recalled}


def _check_secret_lines(text):
    """Return 1-based line numbers where redact.scrub masks a previously unmasked credential."""
    if not text:
        return []
    scrubbed_full = redact.scrub(text)
    if scrubbed_full == text:
        return []
    hit_lines = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if "-----BEGIN " in line and "PRIVATE KEY" in line:
            hit_lines.append(idx)
            continue
        if redact.scrub(line) != line:
            hit_lines.append(idx)
    return hit_lines or [1]


def _extract_file_line_refs(line):
    """Yield (ref_path, start_n, end_n, has_range) for explicit file:line citations."""
    seen_spans = []
    for m in _BACKTICK_FILE_LINE_RE.finditer(line):
        ref_path = m.group(1).strip()
        if "://" in ref_path or ref_path.startswith(("http:", "https:")):
            continue
        seen_spans.append(m.span())
        start_n = int(m.group(2))
        end_s = m.group(3)
        yield ref_path, start_n, int(end_s) if end_s else start_n, bool(end_s)
    for m in _BARE_FILE_LINE_RE.finditer(line):
        if any(a <= m.start() and m.end() <= b for a, b in seen_spans):
            continue
        ref_path = m.group(1)
        if ref_path.startswith(("http", "https")) or ref_path.endswith((".com", ".org", ".net", ".io", ".dev")):
            continue
        start_n = int(m.group(2))
        end_s = m.group(3)
        yield ref_path, start_n, int(end_s) if end_s else start_n, bool(end_s)


def _resolve_supersedes_target(raw_sup, link_index, rel_set):
    """Resolve a `supersedes:` string (path, stem, title, or [[wikilink]]) to matching vault relative path(s)."""
    if not raw_sup:
        return set()
    cleaned = raw_sup.strip().strip("\"'")
    wm = _WIKILINK_RE.search(cleaned)
    if wm:
        cleaned = wm.group(1).strip()
    if cleaned in rel_set:
        return {cleaned}
    norm = _strip_md_ext(cleaned).lower()
    hits = set(link_index.get(norm, ()))
    if not hits:
        hits = set(link_index.get(_norm_key(cleaned), ()))
    return hits


_NEGATION_RE = re.compile(r"\b(?:never|not|no|don'?t|avoid|stop|without|disabled?|forbidden|banned)\b", re.I)
_BOUND_RE = re.compile(r"\bno(?:t)?\s+(?:later|earlier|more|less|fewer|sooner)\s+than\b|\bat\s+(?:most|least)\b", re.I)
_VALUE_RE = re.compile(r"\b\d+(?:[:.]\d+)*(?:\s?(?:am|pm))?\b|\b(?:mon|tues|wednes|thurs|fri|satur|sun)days?\b", re.I)
_NEUTRAL_WORDS = ledger.words("always never not no don't avoid stop without disable disabled forbidden banned must "
                              "should use using only every later earlier more less fewer sooner than most least")


_LOWER_RE = re.compile(r"(?:\bat\s+least|\bno(?:t)?\s+(?:less|fewer|earlier|sooner)\s+than)\s*$", re.I)
_UPPER_RE = re.compile(r"(?:\bat\s+most|\bno(?:t)?\s+(?:more|later)\s+than)\s*$", re.I)
_NUMBER_RE = re.compile(r"(\d+)(?:[:.](\d+))?(am|pm)?")


def _number(value):
    match = _NUMBER_RE.fullmatch(value)
    if not match:
        return None
    whole, part, half = int(match[1]), int(match[2] or 0), match[3]
    if half:
        whole = whole % 12 + (12 if half == "pm" else 0)
    return whole + part / 100


def _directive(kind, store, d):
    values, lower, upper = set(), [], []
    for match in _VALUE_RE.finditer(d.quote):
        value = re.sub(r"\s", "", match[0].lower()).removesuffix("s")
        before = d.quote[:match.start()]
        if _LOWER_RE.search(before):
            lower.append(_number(value))
        elif _UPPER_RE.search(before):
            upper.append(_number(value))
        else:
            values.add(value)
    return {"kind": kind, "key": d.key, "cite": d.cite(store), "decided": d.decided, "author": d.author,
            "quote": redact.scrub(d.quote), "negated": bool(_NEGATION_RE.search(_BOUND_RE.sub(" ", d.quote))),
            "values": values, "lower": [n for n in lower if n is not None],
            "upper": [n for n in upper if n is not None],
            "topic": ledger.words(d.key.replace("-", " ") + " " + _VALUE_RE.sub(" ", d.quote)) - _NEUTRAL_WORDS}


def _impossible(a, b):
    lows, highs = a["lower"] + b["lower"], a["upper"] + b["upper"]
    return bool(lows and highs and max(lows) > min(highs))


def conflict_scan(directives):
    """Pairs of directives in force at once that share a key or two topic words and either point opposite ways
    (one negated), name different exact values (numbers, times, weekdays) for that topic, or set bounds no
    value can meet. Two prohibitions of different values and compatible bounds are not conflicts."""
    by_word, by_key = defaultdict(list), defaultdict(list)
    for index, item in enumerate(directives):
        by_key[item["key"]].append(index)
        for word in item["topic"]:
            by_word[word].append(index)
    views = [{k: item[k] for k in ("kind", "key", "cite", "quote")} for item in directives]
    conflicts = []
    for i, a in enumerate(directives):
        near = {}
        for word in a["topic"]:
            posts = by_word[word]
            for j in posts[bisect.bisect_right(posts, i):]:
                near[j] = near.get(j, 0) + 1
        close = {j for j, shared in near.items() if shared > 1}
        close.update(j for j in by_key[a["key"]] if j > i)
        for j in sorted(close):
            b = directives[j]
            if a["negated"] != b["negated"]:
                reason = "opposite directions"
            elif a["negated"]:
                continue
            elif a["values"] and b["values"] and a["values"] != b["values"]:
                reason = "different values"
            elif _impossible(a, b):
                reason = "impossible bounds"
            else:
                continue
            conflicts.append({"reason": reason, "shared": sorted(a["topic"] & b["topic"]), "a": views[i], "b": views[j]})
    return conflicts


def ledger_prescan(store, scope):
    """Zero-model pre-scan of the scope's ledger: rules and decisions in force now that conflict, and the
    replacement chain (supersedes pointers in history/) behind each one, cited file:line from disk."""
    t0 = time.monotonic()
    folder = ledger.book(store, scope)
    base = ledger.store_of(folder)
    directives, chains = [], []
    for kind, where in (("rule", folder / "rules"), ("decision", folder)):
        for d in ledger.load(where):
            directives.append(_directive(kind, base, d))
            versions = ledger.chain(where, d)
            if len(versions) > 1:
                chains.append({"kind": kind, "key": d.key, "chain": [
                    {"cite": v.cite(base), "decided": v.decided, "author": v.author, "quote": redact.scrub(v.quote)}
                    for v in versions]})
    conflicts = conflict_scan(directives)
    return {"scope": scope, "checked": len(directives), "conflicts": conflicts, "chains": chains,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2)}


def _write_manifest_atomic(q_root, stamp, entries):
    manifest = {
        "quarantined_at": stamp,
        "note": "Moved out of live ColdMemory index by `coldmemory garden --quarantine`. Move files back to restore.",
        "files": entries,
    }
    tmp_path = q_root / ".manifest.json.tmp"
    final_path = q_root / "manifest.json"
    tmp_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, final_path)


def garden_vaults(
    paths=(),
    *,
    store=None,
    scope="private",
    quarantine=False,
    quarantine_all=False,
    dry_run=False,
    usage_log=None,
    use_usage=True,
    cold_days=30,
    include_active=False,
    now_ts=None,
):
    """Run deterministic foundation gardening audit across one or more vaults / store bundles."""
    t0 = time.monotonic()
    if cold_days < 0:
        raise ValueError("--cold-days must be >= 0")
    targets = _resolve_vault_targets(paths=paths, store=store, scope=scope)
    prescan = ledger_prescan(store, scope) if store is not None and scope != "public" else None
    if not targets and not (prescan and prescan["checked"]):
        raise ValueError("provide at least one vault path or a --store with compiled bundles")

    now = int(time.time() if now_ts is None else now_ts)
    usage_events = 0
    usage_stats = {}
    usage_loaded = False
    if use_usage:
        try:
            usage_events, usage_stats = usage.note_usage_map(
                log_path=usage_log,
                store=store,
                now_ts=now,
            )
            usage_loaded = usage_events > 0
        except (OSError, ValueError):
            if usage_log is not None:
                raise

    findings = []
    notes_scanned = 0
    quarantine_actions = []
    active_keepers = []
    active_map = {}
    protected_from_quarantine = []
    cold_stale_count = 0
    note_chains = []

    def _add_finding(severity, category, vault, rel_file, line_no, detail, files=None):
        finding = {
            "severity": severity,
            "category": category,
            "vault": str(vault),
            "file": rel_file,
            "line": line_no,
            "detail": redact.scrub(str(detail)),
        }
        if files:
            finding["files"] = sorted(files)
        findings.append(finding)

    for root, allowed_rels, labels in targets:
        md_files = list(_iter_vault_markdown(root, allowed_rels=allowed_rels))
        rel_set = {p.relative_to(root).as_posix() for p in md_files}
        link_index = defaultdict(set)
        for rel in rel_set:
            stem = Path(rel).stem.lower()
            no_ext = _strip_md_ext(rel).lower()
            link_index[stem].add(rel)
            link_index[no_ext].add(rel)
            link_index[rel.lower()].add(rel)

        # Pass 1: Read regular files with bounded read, catch corrupted/secret/injection notes, build link index.
        decoded_notes = []
        note_mtimes = {}
        vault_active = {}
        for p in md_files:
            notes_scanned += 1
            rel = p.relative_to(root).as_posix()
            try:
                st = os.lstat(p)
                if not stat.S_ISREG(st.st_mode):
                    continue
                note_mtimes[rel] = st.st_mtime
                if usage_stats:
                    hit = _match_note_usage(rel, root, labels, usage_stats)
                    if hit:
                        vault_active[rel] = hit
                        active_map[(str(root), rel)] = hit
                        active_keepers.append({
                            "vault": str(root),
                            "file": rel,
                            "recalls": hit["recalls"],
                            "last_recalled": hit["last_recalled"],
                        })
                if st.st_size > _MAX_NOTE_BYTES:
                    _add_finding(
                        "warn",
                        "corrupted_note",
                        root,
                        rel,
                        1,
                        f"oversized markdown note ({st.st_size} bytes > {_MAX_NOTE_BYTES})",
                    )
                    continue
                with p.open("rb") as fh:
                    raw_bytes = fh.read(_MAX_NOTE_BYTES + 1)
            except OSError as exc:
                _add_finding("critical", "corrupted_note", root, rel, 1, f"unreadable file: {exc}")
                continue

            if len(raw_bytes) > _MAX_NOTE_BYTES:
                _add_finding(
                    "warn",
                    "corrupted_note",
                    root,
                    rel,
                    1,
                    f"oversized markdown note (> {_MAX_NOTE_BYTES} bytes)",
                )
                continue

            if b"\x00" in raw_bytes:
                _add_finding("critical", "corrupted_note", root, rel, 1, "contains NUL bytes (corrupted or binary content)")
                continue

            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                _add_finding("critical", "corrupted_note", root, rel, 1, "invalid UTF-8 encoding")
                continue

            if not text.strip():
                _add_finding("warn", "corrupted_note", root, rel, 1, "empty or whitespace-only note")
                continue

            secret_lines = _check_secret_lines(text)
            if secret_lines:
                _add_finding(
                    "critical",
                    "leaked_secret",
                    root,
                    rel,
                    secret_lines[0],
                    f"unredacted credential pattern detected on line(s) {', '.join(str(x) for x in secret_lines[:5])}",
                )

            # Check prompt-injection patterns outside fenced code blocks so documentation examples never false-positive.
            non_fenced_lines = []
            in_fence_scan = False
            for raw_ln in text.splitlines():
                if raw_ln.strip().startswith("```"):
                    in_fence_scan = not in_fence_scan
                    non_fenced_lines.append("")
                elif in_fence_scan:
                    non_fenced_lines.append("")
                else:
                    non_fenced_lines.append(raw_ln)
            scan_text = "\n".join(non_fenced_lines)
            for rule_name, pat in _INJECTION_PATTERNS:
                m = pat.search(scan_text)
                if m:
                    line_no = scan_text[: m.start()].count("\n") + 1
                    _add_finding("critical", "prompt_injection", root, rel, line_no, f"suspicious instruction-override pattern ({rule_name})")
                    break

            fm, aliases, body, body_offset = _parse_frontmatter(text)
            heading = ""
            heading_line = 1
            for local_idx, line in enumerate(body.splitlines(), start=1):
                st = line.strip()
                if st.startswith("# "):
                    heading = st[2:].strip()
                    heading_line = body_offset + local_idx
                    break
            if heading:
                link_index[heading.lower()].add(rel)
                link_index[_norm_key(heading)].add(rel)
            if fm.get("title"):
                link_index[fm["title"].lower()].add(rel)
                link_index[_norm_key(fm["title"])].add(rel)
            for alias in aliases:
                link_index[alias.lower()].add(rel)
                link_index[_norm_key(alias)].add(rel)

            decoded_notes.append((rel, fm, body, body_offset, heading, heading_line))

        active_topics = defaultdict(list)
        active_kv = defaultdict(list)
        line_count_cache = {}

        def _file_line_count(target_path):
            if target_path not in line_count_cache:
                try:
                    line_count_cache[target_path] = len(target_path.read_bytes().splitlines())
                except OSError:
                    line_count_cache[target_path] = None
            return line_count_cache[target_path]

        # Pass 2: Resolve vault-wide retirement first so a replacement note that changes topic/fields still retires old notes.
        vault_retired = set()
        for _rel, fm, _body, _off, _heading, _hline in decoded_notes:
            vault_retired |= _resolve_supersedes_target(fm.get("supersedes", ""), link_index, rel_set)

        for rel, fm, body, body_offset, heading, heading_line in decoded_notes:
            superseded = _is_superseded(fm) or (rel in vault_retired)
            supersedes_targets = _resolve_supersedes_target(fm.get("supersedes", ""), link_index, rel_set)
            if supersedes_targets:
                note_chains.append({"vault": str(root), "file": rel, "line": heading_line,
                                    "date": str(fm.get("date") or fm.get("decided") or fm.get("updated") or ""),
                                    "supersedes": sorted(supersedes_targets)})

            in_fence = False
            for local_idx, line in enumerate(body.splitlines(), start=1):
                abs_line = body_offset + local_idx
                stripped = line.strip()
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue

                for wm in _WIKILINK_RE.finditer(line):
                    target_raw = wm.group(1).strip()
                    if not target_raw:
                        continue
                    norm_t = _strip_md_ext(target_raw).lower()
                    if norm_t not in link_index and _norm_key(target_raw) not in link_index and target_raw not in rel_set:
                        asset = _safe_contained_path(root, target_raw)
                        if asset is None or not asset.exists():
                            _add_finding("warn", "stale_citation", root, rel, abs_line, f"broken wikilink [[{target_raw}]] (target note not found)")

                for ref_path, start_n, end_n, has_range in _extract_file_line_refs(line):
                    target = _safe_contained_path(root, ref_path)
                    if target is None:
                        continue
                    if not target.is_file():
                        _add_finding("warn", "stale_citation", root, rel, abs_line, f"cited file missing: {ref_path}:{start_n}")
                    else:
                        total_lines = _file_line_count(target)
                        if total_lines is not None and (start_n < 1 or end_n < start_n or end_n > total_lines):
                            span_txt = f"{start_n}-{end_n}" if has_range else f"{start_n}"
                            _add_finding(
                                "warn",
                                "stale_citation",
                                root,
                                rel,
                                abs_line,
                                f"stale line span {ref_path}:{span_txt} (file has {total_lines} lines)",
                            )

                if not superseded:
                    kvm = _KV_DECISION_RE.match(line)
                    if kvm:
                        k_raw, v_raw = kvm.group(1).strip(), kvm.group(2).strip()
                        k_norm = _norm_key(k_raw)
                        if k_norm and k_norm not in _IGNORE_KV_KEYS and v_raw:
                            topic_key = _norm_key(fm.get("decision_key") or fm.get("topic") or heading)
                            if topic_key:
                                active_kv[(topic_key, k_norm)].append((v_raw, _norm_key(v_raw), rel, abs_line, supersedes_targets))

            if not superseded:
                explicit_key = _norm_key(fm.get("decision_key") or fm.get("topic") or "")
                if explicit_key:
                    active_topics[explicit_key].append((rel, heading_line, supersedes_targets))

        # 1a. Duplicate active explicit decision_key / topic without retirement
        for topic_key, entries in sorted(active_topics.items()):
            if len(entries) < 2:
                continue
            retired = set().union(*(e[2] for e in entries))
            live_unretired = [e for e in entries if e[0] not in retired]
            if len(live_unretired) >= 2:
                files_str = ", ".join(e[0] for e in live_unretired)
                _add_finding(
                    "warn",
                    "contradiction",
                    root,
                    live_unretired[0][0],
                    live_unretired[0][1],
                    f"multiple active notes share topic '{topic_key}' without supersession: {files_str}",
                    files={e[0] for e in live_unretired},
                )

        # 1b. Conflicting active values for same (topic, field)
        for (topic_key, field_key), entries in sorted(active_kv.items()):
            by_file = {}
            for val, norm_val, rel, line_no, sup_set in entries:
                by_file.setdefault(rel, (val, norm_val, line_no, sup_set))
            if len(by_file) < 2:
                continue
            retired = set().union(*(v[3] for v in by_file.values()))
            active_items = [(rel, *vals) for rel, vals in by_file.items() if rel not in retired]
            distinct_vals = {item[2] for item in active_items}
            if len(active_items) >= 2 and len(distinct_vals) >= 2:
                summary = " vs ".join(f"{item[0]}:{item[3]} ({item[1]})" for item in active_items[:3])
                _add_finding(
                    "warn",
                    "contradiction",
                    root,
                    active_items[0][0],
                    active_items[0][3],
                    f"conflicting active values for '{topic_key} / {field_key}': {summary}",
                    files={item[0] for item in active_items},
                )

        # 2b. Stale llm-wiki pages & missing raw/ refs (respecting allowed_rels when scoped to a repo bundle)
        if wiki_preset.is_llm_wiki_layout(root):
            wiki_report = wiki_preset.audit_llm_wiki(root)
            for item in wiki_report.get("stale_pages", []):
                w_rel = item.get("wiki", "wiki/")
                if allowed_rels is not None and w_rel not in allowed_rels:
                    continue
                newer = ", ".join(item.get("newer_raw", []))
                _add_finding(
                    "warn",
                    "stale_citation",
                    root,
                    w_rel,
                    1,
                    f"llm-wiki page older than modified raw source ({newer})",
                )
            for item in wiki_report.get("missing_refs", []):
                w_rel = item.get("wiki", "wiki/")
                if allowed_rels is not None and w_rel not in allowed_rels:
                    continue
                _add_finding(
                    "warn",
                    "stale_citation",
                    root,
                    w_rel,
                    1,
                    f"llm-wiki page references missing raw source ({item.get('raw', 'raw/')})",
                )

        # 3. Usage-aware cold/unused stale notes (only when this vault has recorded recall usage)
        if cold_days > 0 and vault_active:
            cutoff_ts = now - int(cold_days) * 86400
            for rel, fm, _body, _off, _heading, _hline in decoded_notes:
                if rel in vault_active or _is_superseded(fm) or rel in vault_retired:
                    continue
                mtime = note_mtimes.get(rel)
                if mtime is not None and mtime <= cutoff_ts:
                    age_days = max(int((now - mtime) // 86400), int(cold_days))
                    cold_stale_count += 1
                    _add_finding(
                        "info",
                        "cold_stale",
                        root,
                        rel,
                        1,
                        f"never recalled in local usage log (last modified {age_days}d ago); review or archive",
                    )

    # 4. Safe opt-in --quarantine (strictly no symlink traversal; writes manifest incrementally after EVERY move!)
    if quarantine or quarantine_all:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        to_move = {}
        for f in findings:
            if f["severity"] == "critical" or (quarantine_all and f["severity"] == "warn"):
                key = (f["vault"], f["file"])
                to_move.setdefault(key, []).append(f)

        manifests_by_vault = defaultdict(list)
        for (vault_str, rel), rel_findings in sorted(to_move.items()):
            has_critical = any(x["severity"] == "critical" for x in rel_findings)
            active_hit = active_map.get((vault_str, rel))
            if active_hit is not None and not has_critical and not include_active:
                protected_from_quarantine.append({
                    "vault": vault_str,
                    "file": rel,
                    "recalls": active_hit["recalls"],
                    "reasons": sorted({x["category"] for x in rel_findings}),
                })
                continue

            vault_root = Path(vault_str).resolve()
            src = _safe_contained_path(vault_root, rel)
            if src is None or not src.is_file():
                continue

            q_base = vault_root / QUARANTINE_DIRNAME
            if os.path.islink(q_base):
                _add_finding("critical", "quarantine_refused", vault_root, rel, 1, f"refused quarantine: {QUARANTINE_DIRNAME} is a symlink")
                continue

            q_root = q_base / stamp
            dst = q_root / rel
            if _has_symlink_component(vault_root, dst):
                _add_finding("critical", "quarantine_refused", vault_root, rel, 1, "refused quarantine: destination path traverses a symlink")
                continue

            try:
                sha = hashlib.sha256(src.read_bytes()).hexdigest()
            except OSError as exc:
                _add_finding("warn", "quarantine_skipped", vault_root, rel, 1, f"could not read file for quarantine: {exc}")
                continue

            action = {
                "vault": str(vault_root),
                "original": rel,
                "quarantined_to": dst.relative_to(vault_root).as_posix(),
                "sha256": sha,
                "reasons": sorted({x["category"] for x in rel_findings}),
                "dry_run": bool(dry_run),
            }
            if not dry_run:
                try:
                    q_base.mkdir(mode=0o700, exist_ok=True)
                    if os.path.islink(q_base):
                        raise OSError(f"{QUARANTINE_DIRNAME} became a symlink")
                    os.chmod(q_base, 0o700)
                    q_root.mkdir(mode=0o700, exist_ok=True)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if _has_symlink_component(vault_root, dst) or dst.exists():
                        raise OSError("unsafe quarantine destination")
                    shutil.move(str(src), str(dst))
                    manifests_by_vault[q_root].append(action)
                    try:
                        _write_manifest_atomic(q_root, stamp, manifests_by_vault[q_root])
                    except OSError:
                        manifests_by_vault[q_root].pop()
                        try:
                            shutil.move(str(dst), str(src))
                        except OSError:
                            pass
                        raise
                except OSError as exc:
                    _add_finding("warn", "quarantine_skipped", vault_root, rel, 1, f"quarantine move failed: {exc}")
                    continue
            quarantine_actions.append(action)

    if prescan:
        book = ledger.book(store, scope)
        for c in prescan["conflicts"]:
            a, b = (os.path.relpath(ledger.store_of(book) / side["cite"].rpartition(":")[0], book)
                    for side in (c["a"], c["b"]))
            _add_finding("warn", "rule_conflict", book, a, int(c["a"]["cite"].rpartition(":")[2]),
                         f"{c['reason']}: {c['a']['kind']} {c['a']['cite']} \"{c['a']['quote']}\" vs "
                         f"{c['b']['kind']} {c['b']['cite']} \"{c['b']['quote']}\"", files={a, b})

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
    by_cat = defaultdict(int)
    by_sev = defaultdict(int)
    for f in findings:
        by_cat[f["category"]] += 1
        by_sev[f["severity"]] += 1
    active_keepers.sort(key=lambda x: (-x["recalls"], -x["last_recalled"], x["file"]))

    return {
        "clean": by_sev["critical"] == 0 and by_sev["warn"] == 0,
        "vaults_scanned": len(targets),
        "notes_scanned": notes_scanned,
        "elapsed_ms": elapsed_ms,
        "summary": {
            "total_findings": len(findings),
            "critical": by_sev["critical"],
            "warn": by_sev["warn"],
            "info": by_sev["info"],
            "by_category": dict(sorted(by_cat.items())),
        },
        "findings": findings,
        "ledger_prescan": prescan,
        "note_chains": note_chains,
        "quarantined": quarantine_actions,
        "usage": {
            "enabled": bool(use_usage),
            "log_loaded": usage_loaded,
            "events_considered": usage_events,
            "cold_days": cold_days,
            "active_keepers": active_keepers,
            "cold_stale_count": cold_stale_count,
            "protected_from_quarantine": protected_from_quarantine,
        },
    }


STAGES = ("report", "quarantine", "clean")
_WEED_CATEGORIES = frozenset({"cold_stale", "stale_citation"})
_PROTECTED_PARTS = frozenset({"_ledger", "rules"})
_BATCH_RE = re.compile(r"\A[0-9A-Za-z_-]{1,64}\Z")


def _quarantine_root(store, scope):
    return ledger.book(store, scope) / "quarantine"


def _sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _write_json_atomic(path, payload):
    tmp_path = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, indent=2) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def _is_pinned(path):
    try:
        fm = _parse_frontmatter(path.read_text(encoding="utf-8"))[0]
    except (OSError, UnicodeError):
        return True
    return fm.get("pinned", "").lower() in ("true", "yes", "1") or fm.get("tier", "").upper().startswith("T0")


def _move_no_clobber(src, dst):
    try:
        os.link(src, dst)
    except FileExistsError:
        raise
    except OSError as exc:
        if exc.errno not in (errno.EXDEV, errno.EPERM, errno.ENOTSUP, errno.EMLINK):
            raise
        data = Path(src).read_bytes()
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        shutil.copymode(src, dst)
        if _sha256_file(dst) != hashlib.sha256(data).hexdigest():
            os.unlink(dst)
            raise OSError(f"copy verification failed: {dst}")
    os.unlink(src)


def quarantine_stage(report, *, store, notes_roots, scope="private", dry_run=False, now_ts=None):
    store_path = Path(store).expanduser().resolve()
    ledger_root = (store_path / "_ledger").resolve()
    roots = {str(Path(root).expanduser().resolve()) for root in notes_roots}
    active = {(k["vault"], k["file"]) for k in report.get("usage", {}).get("active_keepers", [])}
    candidates = {}
    for f in report["findings"]:
        if f["vault"] in roots and f["category"] in _WEED_CATEGORIES and f["severity"] != "critical":
            candidates.setdefault((f["vault"], f["file"]), set()).add(f["category"])
    contested = {(f["vault"], rel) for f in report["findings"] if f["category"] not in _WEED_CATEGORIES
                 for rel in f.get("files", [f["file"]])}
    stamp = time.time() if now_ts is None else now_ts
    batch_id = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    q_dir = _quarantine_root(store_path, scope) / batch_id
    manifest = {"batch_id": batch_id, "created_at": int(stamp), "scope": scope, "files": []}
    skipped = []
    for (vault_str, rel), reasons in sorted(candidates.items()):
        vault_root = Path(vault_str)
        src = _safe_contained_path(vault_root, rel)
        reason = None
        if src is None or not _is_regular_file_no_follow(src):
            reason = "not a regular file inside the notes folder"
        elif _PROTECTED_PARTS.intersection(src.resolve().parts) or src.resolve().is_relative_to(ledger_root):
            reason = "protected ledger or rules file"
        elif (vault_str, rel) in contested:
            reason = "has other findings to review first"
        elif (vault_str, rel) in active:
            reason = "recently recalled"
        elif _is_pinned(src):
            reason = "pinned owner note"
        if reason:
            skipped.append({"vault": vault_str, "file": rel, "reason": reason})
            continue
        manifest["files"].append({
            "vault": vault_str,
            "file": rel,
            "original": str(src),
            "stored": f"files/{len(manifest['files'])}.quarantined",
            "sha256": _sha256_file(src),
            "reasons": sorted(reasons),
            "status": "pending",
        })
    if not dry_run and manifest["files"]:
        (q_dir / "files").mkdir(parents=True, mode=0o700)
        _write_json_atomic(q_dir / "manifest.json", manifest)
        for entry in manifest["files"]:
            stored = q_dir / entry["stored"]
            _move_no_clobber(entry["original"], stored)
            entry["sha256"] = _sha256_file(stored)
            entry["status"] = "quarantined"
            _write_json_atomic(q_dir / "manifest.json", manifest)
    return {"stage": "quarantine", "batch_id": batch_id if manifest["files"] else None, "dry_run": bool(dry_run),
            "moved": manifest["files"], "skipped": skipped}


def _load_batch(store, scope, batch_id):
    if not batch_id or not _BATCH_RE.match(batch_id):
        raise ValueError("invalid quarantine batch id")
    q_root = _quarantine_root(store, scope)
    q_dir = q_root / batch_id
    if os.path.islink(q_root) or os.path.islink(q_dir) or not q_dir.is_dir():
        raise ValueError(f"no quarantine batch {batch_id}")
    manifest = json.loads((q_dir / "manifest.json").read_text(encoding="utf-8"))
    return q_dir, manifest


def _matches(path, digest):
    return path is not None and _is_regular_file_no_follow(path) and _sha256_file(path) == digest


def undo_quarantine(store, scope, batch_id, *, dry_run=False):
    q_dir, manifest = _load_batch(store, scope, batch_id)
    plan = []
    already = []
    for entry in manifest["files"]:
        vault_root = Path(entry["vault"])
        dest = _safe_contained_path(vault_root, entry["file"])
        stored = _safe_contained_path(q_dir, entry["stored"])
        if dest is None or str(dest) != entry["original"]:
            raise ValueError(f"unsafe restore destination: {entry['original']}")
        if _matches(dest, entry["sha256"]) or (entry["status"] == "restored" and (stored is None or not os.path.lexists(stored))):
            already.append(entry)
            continue
        if os.path.lexists(dest):
            raise ValueError(f"refusing to overwrite existing file: {dest}")
        if not _matches(stored, entry["sha256"]):
            raise ValueError(f"quarantined copy changed or missing: {entry['stored']}")
        plan.append((entry, vault_root, stored, dest))
    if dry_run:
        return {"stage": "undo-quarantine", "batch_id": batch_id, "dry_run": True,
                "restored": [], "would_restore": [str(dest) for _, _, _, dest in plan]}
    for entry in already:
        entry["status"] = "restored"
    restored = []
    for entry, vault_root, stored, dest in plan:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if _has_symlink_component(vault_root, dest):
            raise ValueError(f"unsafe restore destination: {dest}")
        try:
            _move_no_clobber(stored, dest)
        except FileExistsError:
            raise ValueError(f"refusing to overwrite existing file: {dest}") from None
        entry["status"] = "restored"
        _write_json_atomic(q_dir / "manifest.json", manifest)
        restored.append(str(dest))
    _write_json_atomic(q_dir / "manifest.json", manifest)
    shutil.rmtree(q_dir)
    return {"stage": "undo-quarantine", "batch_id": batch_id, "dry_run": False, "restored": restored, "would_restore": []}


def clean_stage(store, scope="private", *, min_age_days=14, dry_run=False, now_ts=None):
    if min_age_days < 0:
        raise ValueError("--min-age-days must be >= 0")
    now = int(time.time() if now_ts is None else now_ts)
    q_root = _quarantine_root(store, scope)
    deleted, would_delete, kept = [], [], []
    if q_root.is_dir() and not os.path.islink(q_root):
        for q_dir in sorted(q_root.iterdir()):
            try:
                _q, manifest = _load_batch(store, scope, q_dir.name)
                created = int(manifest["created_at"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if now - created < int(min_age_days) * 86400:
                kept.append(q_dir.name)
            elif dry_run:
                would_delete.append(q_dir.name)
            else:
                shutil.rmtree(q_dir)
                deleted.append(q_dir.name)
    return {"stage": "clean", "dry_run": bool(dry_run), "min_age_days": int(min_age_days), "deleted": deleted,
            "would_delete": would_delete, "kept": kept}


def _chain_lines(report):
    lines = []
    prescan = report.get("ledger_prescan")
    if prescan:
        lines.append(f"Ledger pre-scan ({prescan['scope']}): {prescan['checked']} rules and decisions in force, "
                     f"{len(prescan['conflicts'])} conflict(s), {prescan['elapsed_ms']} ms, no model calls.")
        for c in prescan["chains"]:
            steps = " <- supersedes <- ".join(f"{v['cite']} ({v['decided'][:10]}, {v['author']})" for v in c["chain"])
            lines.append(f"  {c['kind']} {c['key']}: {steps}")
    for n in report.get("note_chains", []):
        lines.append(f"Note {n['file']}:{n['line']}{' (' + n['date'] + ')' if n['date'] else ''} supersedes "
                     + ", ".join(n["supersedes"]))
    return lines


def format_report(report, *, markdown=False):
    s = report["summary"]
    u = report.get("usage") or {}
    keepers = u.get("active_keepers") or []
    protected = u.get("protected_from_quarantine") or []
    if markdown:
        info_txt = f", `{s['info']}` info" if s.get("info") else ""
        lines = [
            "### ColdMemory Garden - Bad Foundation Report",
            "",
            f"- **Scanned:** {report['notes_scanned']} notes across {report['vaults_scanned']} vault(s) in `{report['elapsed_ms']} ms`",
            f"- **Findings:** `{s['total_findings']}` (`{s['critical']}` critical, `{s['warn']}` warnings{info_txt})",
        ]
        if keepers:
            lines.append(f"- **Active keepers pinned:** `{len(keepers)}` recalled note(s) tracked from local usage log")
        if protected:
            lines.append(f"- **Protected from quarantine:** `{len(protected)}` active keeper(s) skipped (pass `--include-active` to override)")
        lines.append("")
        if report["findings"]:
            lines.append("| Severity | Category | Location | Detail |")
            lines.append("|---|---|---|---|")
            for f in report["findings"]:
                lines.append(f"| `{f['severity'].upper()}` | `{f['category']}` | `{f['file']}:{f['line']}` | {f['detail']} |")
        else:
            lines.append("Solid stone: zero contradictions, stale citations, or suspicious notes found.")
        chain_lines = _chain_lines(report)
        return "\n".join(lines + ([""] + [f"- {line.strip()}" for line in chain_lines] if chain_lines else []))

    lines = [
        f"ColdMemory Garden - Bad Foundation Report ({report['notes_scanned']} notes, {report['elapsed_ms']} ms)",
        "-" * 78,
    ]
    if not report["findings"]:
        lines.append("SOLID STONE: 0 findings (no contradictions, stale citations, leaked secrets, or injections).")
    else:
        for f in report["findings"]:
            lines.append(f"[{f['severity'].upper():<8}] ({f['category']}) {f['file']}:{f['line']} - {f['detail']}")
        lines.append("-" * 78)
        info_part = f", {s['info']} info" if s.get("info") else ""
        lines.append(f"Total: {s['total_findings']} findings ({s['critical']} critical, {s['warn']} warnings{info_part}).")
    lines += _chain_lines(report)
    if keepers:
        top_str = ", ".join(f"{k['file']} ({k['recalls']}x)" for k in keepers[:5])
        lines.append(f"Active keepers pinned ({len(keepers)}): {top_str}")
    if protected:
        lines.append(
            f"Protected {len(protected)} active keeper(s) from non-critical --quarantine-all (pass --include-active to move them)."
        )
    if report["quarantined"]:
        verb = "Would quarantine" if report["quarantined"][0]["dry_run"] else "Quarantined"
        lines.append(f"{verb} {len(report['quarantined'])} note(s) into {QUARANTINE_DIRNAME}/ (reversible; nothing deleted).")
    return "\n".join(lines)


def _print_stage(result, args, out):
    if args.json:
        print(json.dumps(result, indent=2), file=out)
        return
    if result["stage"] == "quarantine":
        verb = "Would move" if result["dry_run"] else "Moved"
        print(f"{verb} {len(result['moved'])} note(s) to quarantine batch {result['batch_id']}; skipped {len(result['skipped'])}.", file=out)
        if result["batch_id"] and not result["dry_run"]:
            print(f"Undo with: coldmemory garden --store <store> --undo-quarantine {result['batch_id']}", file=out)
    elif result["stage"] == "clean":
        if result["dry_run"]:
            print(f"Would delete {len(result['would_delete'])} quarantine batch(es) older than {result['min_age_days']} days; kept {len(result['kept'])}.", file=out)
        else:
            print(f"Deleted {len(result['deleted'])} quarantine batch(es) older than {result['min_age_days']} days; kept {len(result['kept'])}.", file=out)
    elif result["dry_run"]:
        print(f"Would restore {len(result['would_restore'])} note(s) from batch {result['batch_id']}.", file=out)
    else:
        print(f"Restored {len(result['restored'])} note(s) from batch {result['batch_id']}.", file=out)


def run(args, *, out=None):
    out = out or sys.stdout
    stage = getattr(args, "stage", "report") or "report"
    undo_id = getattr(args, "undo_quarantine", None)
    if getattr(args, "min_age_days", 14) < 0:
        raise ValueError("--min-age-days must be >= 0")
    if (stage != "report" or undo_id) and not args.store:
        raise ValueError("--stage quarantine/clean and --undo-quarantine need --store")
    if stage == "quarantine":
        if not args.path:
            raise ValueError("--stage quarantine needs an explicit notes folder")
        legacy = [flag for flag, attr in (("--quarantine", "quarantine"), ("--quarantine-all", "quarantine_all"),
                                         ("--include-active", "include_active"), ("--no-usage", "no_usage"))
                  if getattr(args, attr, False)]
        if legacy:
            raise ValueError("--stage quarantine cannot be combined with " + ", ".join(legacy))
    if undo_id:
        _print_stage(undo_quarantine(args.store, args.scope, undo_id, dry_run=args.dry_run), args, out)
        return 0
    if stage == "clean":
        result = clean_stage(args.store, args.scope, min_age_days=getattr(args, "min_age_days", 14), dry_run=args.dry_run)
        _print_stage(result, args, out)
        return 0
    report = garden_vaults(
        paths=args.path,
        store=args.store,
        scope=args.scope,
        quarantine=args.quarantine,
        quarantine_all=args.quarantine_all,
        dry_run=args.dry_run,
        usage_log=getattr(args, "usage_log", None),
        use_usage=not getattr(args, "no_usage", False),
        cold_days=getattr(args, "cold_days", 30),
        include_active=getattr(args, "include_active", False),
    )
    if stage == "quarantine":
        _print_stage(quarantine_stage(report, store=args.store, notes_roots=args.path, scope=args.scope, dry_run=args.dry_run), args, out)
        return 0
    if args.json:
        print(json.dumps(report, indent=2), file=out)
    else:
        print(format_report(report, markdown=args.markdown), file=out)
    if args.strict and not report["clean"]:
        return 1
    return 0


def register(subparsers):
    sub = subparsers.add_parser(
        "garden",
        help="run deterministic 'Solid Stone, Not Sand' memory gardening audit (contradictions, stale cites, injections, secrets)",
    )
    sub.add_argument("path", nargs="*", help="vault folder(s) to audit")
    sub.add_argument("--store", help="ColdMemory store folder (audits compiled bundle sources)")
    sub.add_argument("--scope", default="private", help="bundle scope when using --store (default: private)")
    sub.add_argument("--quarantine", action="store_true", help="move CRITICAL flagged notes (secrets, injections, corrupted) to .coldmemory-quarantine/")
    sub.add_argument("--quarantine-all", action="store_true", help="move all flagged notes (critical + warnings) to .coldmemory-quarantine/")
    sub.add_argument("--include-active", action="store_true", help="allow --quarantine-all to also move active recalled keeper notes")
    sub.add_argument("--usage-log", help="explicit local recall-usage JSONL path (default: $XDG_STATE_HOME/coldmemory/usage.jsonl)")
    sub.add_argument("--no-usage", action="store_true", help="ignore local recall-usage history during gardening")
    sub.add_argument("--cold-days", type=int, default=30, help="age in days to flag never-recalled notes when usage data exists (0 disables, default: 30)")
    sub.add_argument("--dry-run", action="store_true", help="preview --quarantine moves without modifying files")
    sub.add_argument("--strict", action="store_true", help="exit with code 1 if any finding is reported (for nightly cron / CI)")
    sub.add_argument("--markdown", action="store_true", help="print a Markdown report")
    sub.add_argument("--json", action="store_true", help="print machine-readable JSON report")
    sub.add_argument("--stage", choices=STAGES, default="report", help="report (default, read-only), quarantine (reversible move into the store ledger) or clean (delete old quarantine batches)")
    sub.add_argument("--undo-quarantine", metavar="BATCH_ID", help="restore every note from one quarantine batch")
    sub.add_argument("--min-age-days", type=int, default=14, help="only clean quarantine batches at least this many days old (default: 14)")
    sub.set_defaults(run=run)
    return sub
