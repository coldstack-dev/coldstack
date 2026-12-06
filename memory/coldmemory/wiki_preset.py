"""LLM Wiki preset (raw/ + wiki/ + CLAUDE.md): verify wiki -> raw citations and flag stale wiki pages."""

import os
import re
from pathlib import Path
from urllib.parse import unquote

from .ingest import SKIP_DIRS

_MD_LINK = re.compile(r"!?\[[^\]]*\]\((?:<([^>\n]+)>|([^)\s]+))(?:\s+[\"'][^\"']*[\"'])?\)")
_WIKI_LINK = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]")
_INLINE_RAW = re.compile(r"(?:^|[\s`(\"'[])((?:(?:\.\./)+|\./)?raw/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)")


def is_llm_wiki_layout(root):
    root = Path(root)
    return (
        root.is_dir()
        and not root.is_symlink()
        and (root / "raw").is_dir()
        and not (root / "raw").is_symlink()
        and (root / "wiki").is_dir()
        and not (root / "wiki").is_symlink()
    )


def _walk_regular_files(base):
    found = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        cur = Path(dirpath)
        for name in sorted(filenames):
            if name.startswith("."):
                continue
            p = cur / name
            if p.is_symlink() or not p.is_file():
                continue
            found.append(p)
    return found


def _path_under_raw(raw_resolved, candidate):
    if candidate == raw_resolved or raw_resolved not in candidate.parents:
        return None
    return candidate.relative_to(raw_resolved).as_posix()


def _resolve_md_or_inline_ref(raw_dir, wiki_file, target):
    """Resolve a Markdown link or inline raw/ path if it points inside raw/ (any nesting depth)."""
    cleaned = unquote(target.strip()).split("#", 1)[0].split("?", 1)[0].strip()
    if not cleaned or cleaned.startswith(("http://", "https://", "mailto:")):
        return None
    raw_resolved = raw_dir.resolve(strict=False)
    if cleaned.startswith(("raw/", "./raw/")):
        candidate = (raw_dir.parent / cleaned).resolve(strict=False)
        return _path_under_raw(raw_resolved, candidate)
    candidate = (wiki_file.parent / cleaned).resolve(strict=False)
    return _path_under_raw(raw_resolved, candidate)


def _resolve_wikilink_ref(raw_dir, target, *, stem_index):
    """Resolve an Obsidian [[...]] wikilink to a raw/ path."""
    cleaned = unquote(target.strip()).split("#", 1)[0].split("?", 1)[0].strip()
    if not cleaned or cleaned.startswith(("http://", "https://", "mailto:")):
        return None
    raw_resolved = raw_dir.resolve(strict=False)
    if cleaned.startswith(("raw/", "./raw/")):
        rel = _path_under_raw(raw_resolved, (raw_dir.parent / cleaned).resolve(strict=False))
        if rel is None:
            return None
        # Allow [[raw/paper]] without extension when matching an indexed raw file stem
        if rel in stem_index:
            return stem_index[rel][0] if len(stem_index[rel]) == 1 else rel
        return rel
    if "/" not in cleaned:
        matches = stem_index.get(cleaned.lower(), ())
        if len(matches) == 1:
            return matches[0]
    return None


def _extract_raw_refs(raw_dir, wiki_file, text, *, stem_index):
    refs = []
    seen = set()

    def add(rel):
        if rel and rel not in seen:
            seen.add(rel)
            refs.append(rel)

    for m in _MD_LINK.finditer(text):
        add(_resolve_md_or_inline_ref(raw_dir, wiki_file, m.group(1) or m.group(2)))
    for m in _WIKI_LINK.finditer(text):
        add(_resolve_wikilink_ref(raw_dir, m.group(1), stem_index=stem_index))
    for m in _INLINE_RAW.finditer(text):
        add(_resolve_md_or_inline_ref(raw_dir, wiki_file, m.group(1)))
    return refs


def audit_llm_wiki(root):
    """Audit a raw/ + wiki/ (+ CLAUDE.md) vault for stale wiki pages and missing raw/ sources."""
    root = Path(root).resolve()
    if not is_llm_wiki_layout(root):
        return {
            "root": str(root),
            "is_llm_wiki": False,
            "raw_files": 0,
            "wiki_pages": 0,
            "has_claude_md": False,
            "verified_refs": 0,
            "stale_pages": [],
            "missing_refs": [],
        }

    raw_dir = root / "raw"
    wiki_dir = root / "wiki"
    raw_files = _walk_regular_files(raw_dir)
    wiki_files = sorted(
        (p for p in _walk_regular_files(wiki_dir) if p.suffix.lower() in (".md", ".markdown")),
        key=lambda p: p.relative_to(root).as_posix(),
    )

    raw_mtime = {}
    stem_buckets = {}
    for rf in raw_files:
        rel = rf.relative_to(raw_dir).as_posix()
        try:
            raw_mtime[rel] = rf.stat().st_mtime_ns
        except OSError:
            continue
        stem_buckets.setdefault(rf.stem.lower(), []).append(rel)
        stem_buckets.setdefault(rf.name.lower(), []).append(rel)
        stem_buckets.setdefault(str(Path(rel).with_suffix("")), []).append(rel)
    stem_index = {k: tuple(sorted(set(v))) for k, v in stem_buckets.items()}

    verified_refs = 0
    stale_pages = []
    missing_refs = []

    for wf in wiki_files:
        rel_wiki = wf.relative_to(root).as_posix()
        try:
            wiki_mtime = wf.stat().st_mtime_ns
            text = wf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        refs = _extract_raw_refs(raw_dir, wf, text, stem_index=stem_index)
        stale_sources = []
        for raw_rel in refs:
            if raw_rel not in raw_mtime:
                missing_refs.append({"wiki": rel_wiki, "raw": f"raw/{raw_rel}"})
            elif raw_mtime[raw_rel] > wiki_mtime:
                stale_sources.append(f"raw/{raw_rel}")
            else:
                verified_refs += 1
        if stale_sources:
            stale_pages.append({"wiki": rel_wiki, "newer_raw": stale_sources})

    has_claude_md = any(
        (root / name).is_file() and not (root / name).is_symlink()
        for name in ("CLAUDE.md", "AGENTS.md")
    )

    return {
        "root": str(root),
        "is_llm_wiki": True,
        "raw_files": len(raw_files),
        "wiki_pages": len(wiki_files),
        "has_claude_md": has_claude_md,
        "verified_refs": verified_refs,
        "stale_pages": stale_pages,
        "missing_refs": missing_refs,
    }


def format_wiki_audit_lines(report):
    lines = [
        f"LLM Wiki audit ({report['root']}): {report['raw_files']} raw/ sources, "
        f"{report['wiki_pages']} wiki/ pages, {report['verified_refs']} fresh wiki->raw link(s)"
        + (", CLAUDE.md present" if report["has_claude_md"] else ", no CLAUDE.md/AGENTS.md found")
    ]
    for item in report["stale_pages"]:
        joined = ", ".join(item["newer_raw"])
        lines.append(f"  [STALE] {item['wiki']} is older than {joined}")
    for item in report["missing_refs"]:
        lines.append(f"  [MISSING] {item['wiki']} references missing {item['raw']}")
    return lines
