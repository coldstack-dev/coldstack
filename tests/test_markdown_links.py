"""Verify relative markdown links and heading anchors across the repository."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
IGNORED_PARTS = {".git", ".pytest_cache", ".ruff_cache", ".venv", "__pycache__"}


def _github_heading_slug(heading: str) -> str:
    text = heading.strip()
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    return text.replace(" ", "-")


def _extract_anchors(md_path: Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in md_path.read_text(encoding="utf-8").splitlines():
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence:
            tok = fence.group(1)
            if not in_fence:
                in_fence = True
                fence_char = tok[0]
                fence_len = len(tok)
            elif tok[0] == fence_char and len(tok) >= fence_len and line.strip() == tok:
                in_fence = False
            continue
        if in_fence:
            continue
        heading = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if heading:
            slug = _github_heading_slug(heading.group(1))
            if slug in counts:
                counts[slug] += 1
                anchors.add(f"{slug}-{counts[slug]}")
            else:
                counts[slug] = 0
                anchors.add(slug)
        for attr_id in re.findall(r'(?:id|name)=["\']([^"\']+)["\']', line):
            anchors.add(attr_id)
    return anchors


def test_markdown_relative_links_and_anchors() -> None:
    anchor_cache: dict[Path, set[str]] = {}
    errors: list[str] = []
    checked_links = 0

    for md_path in sorted(ROOT.rglob("*.md")):
        rel = md_path.relative_to(ROOT)
        if any(part in IGNORED_PARTS for part in rel.parts):
            continue
        if rel.parts[:3] == ("memory", "tests", "fixtures"):
            continue
        in_fence = False
        fence_char = ""
        fence_len = 0
        for lineno, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), start=1):
            fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
            if fence:
                tok = fence.group(1)
                if not in_fence:
                    in_fence = True
                    fence_char = tok[0]
                    fence_len = len(tok)
                elif tok[0] == fence_char and len(tok) >= fence_len and line.strip() == tok:
                    in_fence = False
                continue
            if in_fence:
                continue
            clean = re.sub(r"`[^`]*`", "", line)
            for match in re.finditer(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", clean):
                target = match.group(1).strip("<>")
                if target.startswith(("http://", "https://", "mailto:", "data:")):
                    continue
                checked_links += 1
                path_part, _, anchor = target.partition("#")
                path_part = unquote(path_part)
                if not path_part:
                    resolved = md_path
                elif path_part.startswith("/"):
                    resolved = (ROOT / path_part.lstrip("/")).resolve()
                else:
                    resolved = (md_path.parent / path_part).resolve()
                if not resolved.exists():
                    errors.append(f"{rel.as_posix()}:{lineno}: dead relative link {target!r}")
                    continue
                if anchor:
                    anchor_file = resolved / "README.md" if resolved.is_dir() else resolved
                    if not anchor_file.is_file():
                        errors.append(f"{rel.as_posix()}:{lineno}: anchor target missing {target!r}")
                        continue
                    if anchor_file.suffix.lower() == ".md":
                        if anchor_file not in anchor_cache:
                            anchor_cache[anchor_file] = _extract_anchors(anchor_file)
                        if anchor not in anchor_cache[anchor_file]:
                            errors.append(f"{rel.as_posix()}:{lineno}: broken anchor {target!r}")

    assert checked_links > 0, "Expected at least one relative markdown link to validate"
    assert errors == [], "Broken markdown links/anchors:\n" + "\n".join(errors)
