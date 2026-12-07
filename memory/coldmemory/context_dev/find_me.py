"""'Find Me' One-Link Dual-Harvest into a shared ColdMemory + ColdVoice Footprint Vault (pure stdlib)."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .api import MAX_PARSE_FILE_BYTES, ContextApiClient, ContextApiError, ZdrOcrConflictError
from .oauth import AuthMode
from .security import (
    SecurityError,
    atomic_write_text,
    ensure_safe_child_path,
    read_regular_file_bytes,
    safe_slug,
    validate_public_url,
)

_WORD_RE = re.compile(r"\w+(?:['’-]\w+)*")
_REDDIT_USER_RE = re.compile(r"^[A-Za-z0-9_-]{3,20}$")
_FIRST_H1_RE = re.compile(r"^\s*#\s+(.+?)\s*$", re.M)
_YT_VIDEO_HOSTS = frozenset({"youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "music.youtube.com"})
_NON_POST_SEGMENTS = frozenset(
    {"tag", "tags", "category", "categories", "author", "authors", "login", "signin", "signup", "subscribe", "feed", "rss", "search", "privacy", "terms", "legal", "cookie", "cookies", "contact", "about", "archive", "sitemap", "wp-json", "wp-admin"}
)
_ASSET_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".js", ".xml", ".json", ".zip", ".gz", ".mp4", ".mp3", ".woff", ".woff2")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _yaml_scalar(value: Any) -> str:
    """Safely encode a scalar for YAML frontmatter (prevents newline/frontmatter injection)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "null"
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    return json.dumps(cleaned, ensure_ascii=False)


def _count_words(text: str) -> int:
    return len(_WORD_RE.findall(text))


def _extract_year(iso_ts: str | None) -> int | None:
    if not iso_ts or len(iso_ts) < 4:
        return None
    try:
        return int(iso_ts[:4])
    except ValueError:
        return None


def _normalize_iso_date(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        ts = float(val)
        if ts > 1e11:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError, OverflowError):
            return None
    text = str(val).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        m = re.search(r"\b(19[89]\d|20[0-3]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b", text)
        if m:
            return f"{m.group(0)}T00:00:00Z"
        return None


def _extract_markdown_from_scrape(resp: dict[str, Any], url: str) -> tuple[str, dict[str, Any]]:
    md_field = resp.get("markdown")
    md_text = ""
    if isinstance(md_field, str):
        md_text = md_field.strip()
    elif isinstance(md_field, dict):
        if md_field.get("success") is False:
            raise ContextApiError(f"Markdown scrape failed for {url}: {md_field.get('error') or 'unknown error'}")
        data = md_field.get("data")
        if isinstance(data, str):
            md_text = data.strip()
        elif isinstance(data, dict):
            for k in ("markdown", "content", "text"):
                if isinstance(data.get(k), str) and data[k].strip():
                    md_text = data[k].strip()
                    break
    if not md_text:
        raise ContextApiError(f"Empty markdown returned for {url}.")
    meta = resp.get("metadata") if isinstance(resp.get("metadata"), dict) else {}
    return md_text, meta


def validate_youtube_video_url(raw_url: str, *, resolve_dns: bool = True) -> str:
    """Validate a single YouTube video URL (reject playlists, channels, and non-YouTube hosts)."""
    clean = validate_public_url(raw_url, label="YouTube video URL", resolve_dns=resolve_dns)
    parts = urllib.parse.urlsplit(clean)
    host = (parts.hostname or "").lower()
    if host not in _YT_VIDEO_HOSTS:
        raise SecurityError(f"Not a YouTube video URL: {clean!r}")
    path = parts.path.rstrip("/")
    qs = urllib.parse.parse_qs(parts.query)
    if host == "youtu.be":
        vid = path.lstrip("/")
        if not vid or "/" in vid:
            raise SecurityError(f"Invalid youtu.be video URL: {clean!r}")
        return clean
    if path == "/watch" and qs.get("v"):
        return clean
    if path.startswith(("/shorts/", "/live/", "/embed/")) and not path.startswith("/embed/videoseries"):
        seg = path.split("/", 2)[-1]
        if seg and "/" not in seg:
            return clean
    raise SecurityError(
        f"Expected a single YouTube video URL (/watch?v=, youtu.be/, /shorts/, /live/), got: {clean!r}"
    )


def normalize_reddit_username(raw: str, *, resolve_dns: bool = True) -> str:
    """Normalize 'u/name', '/u/name', 'name', or 'https://www.reddit.com/user/name' to a validated username."""
    text = (raw or "").strip()
    if text.startswith(("http://", "https://")):
        clean = validate_public_url(text, label="Reddit profile URL", resolve_dns=resolve_dns)
        parts = urllib.parse.urlsplit(clean)
        host = (parts.hostname or "").lower()
        if not (host == "reddit.com" or host.endswith(".reddit.com")):
            raise SecurityError(f"Not a Reddit URL: {clean!r}")
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) >= 2 and segs[0].lower() in ("u", "user"):
            text = segs[1]
        else:
            raise SecurityError(f"Could not extract Reddit username from URL: {clean!r}")
    else:
        text = re.sub(r"^/?u/", "", text, flags=re.IGNORECASE).strip("/")
    if not _REDDIT_USER_RE.match(text):
        raise SecurityError(f"Invalid Reddit username: {raw!r}")
    return text


@dataclass(frozen=True)
class HarvestItem:
    native_id: str
    source_url: str
    file_rel: str
    title: str
    source_kind: str
    channel: str
    spoken_or_written: str
    author_verified: bool
    solo_speaker_confirmed: bool
    voice_eligible: bool
    memory_only: bool
    created_at: str | None
    fetched_at: str
    word_count: int
    sha256: str
    text: str
    parent_context: str | None = None

    def to_voice_document_kwargs(self) -> dict[str, Any]:
        """Return exact kwargs accepted by `coldvoice_app.schema.make_doc(...)`; refuses memory-only items."""
        if not self.voice_eligible:
            raise ValueError(f"Refusing to export memory-only item {self.native_id!r} as a ColdVoice document.")
        return {
            "source_kind": self.source_kind,
            "channel": self.channel,
            "text": self.text,
            "native_id": self.native_id,
            "author_verified": self.author_verified,
            "created_at": self.created_at,
            "title": self.title,
            "group_key": self.source_url,
        }

    def to_manifest_entry(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("text", None)
        return data


def eligible_voice_document_kwargs(items: Iterable[HarvestItem]) -> list[dict[str, Any]]:
    """Return ColdVoice `make_doc` kwargs for voice-eligible items only."""
    return [it.to_voice_document_kwargs() for it in items if it.voice_eligible]


@dataclass
class HarvestSummary:
    vault_dir: str
    manifest_path: str
    total_items: int = 0
    total_words: int = 0
    written_words: int = 0
    spoken_words: int = 0
    voice_eligible_words: int = 0
    memory_only_words: int = 0
    essay_words: int = 0
    reply_words: int = 0
    pre_2022_words: int = 0
    post_2022_words: int = 0
    undated_words: int = 0
    credits_used: int = 0
    readiness_tier: str = "none"
    items: list[HarvestItem] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_dir": self.vault_dir,
            "manifest_path": self.manifest_path,
            "total_items": self.total_items,
            "total_words": self.total_words,
            "written_words": self.written_words,
            "spoken_words": self.spoken_words,
            "voice_eligible_words": self.voice_eligible_words,
            "memory_only_words": self.memory_only_words,
            "essay_words": self.essay_words,
            "reply_words": self.reply_words,
            "pre_2022_words": self.pre_2022_words,
            "post_2022_words": self.post_2022_words,
            "undated_words": self.undated_words,
            "credits_used": self.credits_used,
            "readiness_tier": self.readiness_tier,
            "items": [it.to_manifest_entry() for it in self.items],
            "errors": list(self.errors),
        }


class FindMeHarvester:
    """One-Link Dual-Harvest engine writing one canonical Footprint Vault for ColdMemory + ColdVoice."""

    def __init__(self, client: ContextApiClient, vault_dir: str | Path) -> None:
        self.client = client
        self.vault_dir = Path(vault_dir).expanduser()
        if self.vault_dir.is_symlink():
            raise SecurityError(f"Refusing symlinked vault_dir: {self.vault_dir}")
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.base_rel = Path("raw") / "find-me"
        self.base_dir = ensure_safe_child_path(self.vault_dir, self.base_rel)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _write_vault_note(
        self,
        *,
        subdir: str,
        slug_seed: str,
        native_id: str,
        source_url: str,
        title: str,
        source_kind: str,
        channel: str,
        spoken_or_written: str,
        author_verified: bool,
        solo_speaker_confirmed: bool,
        voice_eligible: bool,
        created_at: str | None,
        body_markdown: str,
        parent_context: str | None = None,
    ) -> HarvestItem:
        fetched_at = _utc_now()
        h8 = hashlib.sha256(native_id.encode("utf-8")).hexdigest()[:8]
        fname = f"{safe_slug(slug_seed, max_len=64)}-{h8}.md"
        rel = (self.base_rel / subdir / fname).as_posix()
        dest = ensure_safe_child_path(self.vault_dir, rel)
        dest.parent.mkdir(parents=True, exist_ok=True)

        wc = _count_words(body_markdown)
        fm_lines = [
            "---",
            f"title: {_yaml_scalar(title)}",
            f"source_url: {_yaml_scalar(source_url)}",
            f"fetched_at: {_yaml_scalar(fetched_at)}",
            f"date: {_yaml_scalar(created_at or fetched_at[:10])}",
            f"source_kind: {_yaml_scalar(source_kind)}",
            f"channel: {_yaml_scalar(channel)}",
            f"spoken_or_written: {_yaml_scalar(spoken_or_written)}",
            f"author_verified: {_yaml_scalar(author_verified)}",
            f"solo_speaker_confirmed: {_yaml_scalar(solo_speaker_confirmed)}",
            f"voice_eligible: {_yaml_scalar(voice_eligible)}",
            f"memory_only: {_yaml_scalar(not voice_eligible)}",
            f"word_count: {wc}",
            'status: "active"',
        ]
        if parent_context:
            fm_lines.append(f"parent_context: {_yaml_scalar(parent_context)}")
        fm_lines.append("---")

        content = "\n".join(fm_lines) + "\n\n" + body_markdown.strip() + "\n"
        content_bytes = content.encode("utf-8")
        digest = hashlib.sha256(content_bytes).hexdigest()
        atomic_write_text(dest, content)

        return HarvestItem(
            native_id=native_id,
            source_url=source_url,
            file_rel=rel,
            title=title,
            source_kind=source_kind,
            channel=channel,
            spoken_or_written=spoken_or_written,
            author_verified=author_verified,
            solo_speaker_confirmed=solo_speaker_confirmed,
            voice_eligible=voice_eligible,
            memory_only=not voice_eligible,
            created_at=created_at,
            fetched_at=fetched_at,
            word_count=wc,
            sha256=digest,
            text=body_markdown.strip(),
            parent_context=parent_context,
        )

    def harvest_youtube_talk(
        self,
        url: str,
        *,
        solo_speaker_confirmed: bool = False,
        author_verified: bool = False,
        channel: str = "note",
        allow_keyless: bool = True,
    ) -> HarvestItem:
        """Harvest a single YouTube video transcript with inline timestamps into talks/.

        Hard safety rule: YouTube captions carry no speaker labels. `voice_eligible` is ONLY True
        when BOTH `solo_speaker_confirmed=True` and `author_verified=True`. Otherwise the talk is
        stored as `memory_only=True` so multi-speaker interviews never poison personal voice weights.
        """
        if channel not in ("note", "essay"):
            raise ValueError("YouTube talk channel must be 'note' or 'essay'.")
        clean_url = validate_youtube_video_url(url, resolve_dns=self.client.resolve_dns)

        md_text = ""
        meta: dict[str, Any] = {}
        try:
            resp = self.client.scrape(
                clean_url,
                markdown=True,
                main_content_only=False,
                allow_keyless=allow_keyless,
                note="find_me:youtube_talk",
            )
            md_text, meta = _extract_markdown_from_scrape(resp, clean_url)
        except ContextApiError:
            if not allow_keyless:
                raise
            md_text = self.client.shortcut_read(clean_url)

        title = str(meta.get("title") or "").strip()
        if not title:
            m = _FIRST_H1_RE.search(md_text)
            title = m.group(1).strip() if m else f"YouTube Talk ({clean_url})"
        created_at = _normalize_iso_date(meta.get("publishedTime") or meta.get("published_at") or meta.get("date"))
        voice_eligible = bool(solo_speaker_confirmed and author_verified)

        return self._write_vault_note(
            subdir="talks",
            slug_seed=title,
            native_id=f"youtube:{clean_url}",
            source_url=clean_url,
            title=title,
            source_kind="youtube_talk",
            channel=channel,
            spoken_or_written="spoken",
            author_verified=author_verified,
            solo_speaker_confirmed=solo_speaker_confirmed,
            voice_eligible=voice_eligible,
            created_at=created_at,
            body_markdown=md_text,
        )

    def harvest_blog_or_substack(
        self,
        url: str,
        *,
        max_pages: int = 50,
        url_regex: str | None = None,
        author_verified: bool = True,
        allow_keyless_single: bool = True,
    ) -> tuple[list[HarvestItem], list[dict[str, str]]]:
        """Harvest a full blog/Substack archive (Map + Scrape when authenticated; single page when keyless)."""
        if max_pages < 1 or max_pages > 500:
            raise ValueError("max_pages must be between 1 and 500.")
        clean_url = validate_public_url(url, label="blog/Substack URL", resolve_dns=self.client.resolve_dns)
        parts = urllib.parse.urlsplit(clean_url)
        host = (parts.hostname or "").lower()
        if host in _YT_VIDEO_HOSTS or host.endswith(".youtube.com"):
            raise SecurityError(
                "YouTube URLs cannot be harvested via harvest_blog_or_substack; use harvest_youtube_talk(..., solo_speaker_confirmed=...) so speaker confirmation is enforced."
            )
        is_substack = host == "substack.com" or host.endswith(".substack.com")
        source_kind = "substack_rss" if is_substack else "markdown_folder"

        auth_mode = self.client.auth.current_auth_mode()
        if auth_mode == AuthMode.KEYLESS:
            if not allow_keyless_single:
                raise ContextApiError("Full blog/Substack archive mapping requires OAuth or API key.")
            targets = [clean_url]
        else:
            mapped = self.client.map_urls(host, url_regex=url_regex, note=f"find_me:map:{host}")
            filtered: list[str] = []
            for u in mapped:
                up = urllib.parse.urlsplit(u)
                u_host = (up.hostname or "").lower()
                if u_host in _YT_VIDEO_HOSTS or u_host.endswith(".youtube.com"):
                    continue
                if u_host != host and not u_host.endswith(f".{host}"):
                    continue
                path_low = up.path.lower()
                if path_low.endswith(_ASSET_EXTS):
                    continue
                segs = [s for s in path_low.split("/") if s]
                if not segs:
                    continue
                if segs[0] in _NON_POST_SEGMENTS:
                    continue
                if is_substack and "/p/" not in path_low:
                    continue
                filtered.append(u)
            targets = filtered[:max_pages] if filtered else [clean_url]

        items: list[HarvestItem] = []
        errors: list[dict[str, str]] = []
        for target in targets:
            try:
                resp = self.client.scrape(
                    target,
                    markdown=True,
                    main_content_only=True,
                    allow_keyless=(auth_mode == AuthMode.KEYLESS),
                    note="find_me:essay_scrape",
                )
                md_text, meta = _extract_markdown_from_scrape(resp, target)
                resolved_raw = str(meta.get("sourceURL") or meta.get("source_url") or meta.get("url") or "").strip()
                if resolved_raw:
                    r_parts = urllib.parse.urlsplit(resolved_raw)
                    r_host = (r_parts.hostname or "").lower()
                    if r_host in _YT_VIDEO_HOSTS or r_host.endswith(".youtube.com"):
                        raise SecurityError(f"Refused blog scrape that redirected to YouTube host: {r_host!r}")
                    if r_host and r_host != host and not r_host.endswith(f".{host}"):
                        raise SecurityError(f"Refused cross-host blog redirect from {host!r} to {r_host!r}")
                title = str(meta.get("title") or "").strip()
                if not title:
                    m = _FIRST_H1_RE.search(md_text)
                    title = m.group(1).strip() if m else target
                created_at = _normalize_iso_date(
                    meta.get("publishedTime") or meta.get("published_at") or meta.get("date")
                )
                item = self._write_vault_note(
                    subdir="essays",
                    slug_seed=f"{host}-{urllib.parse.urlsplit(target).path.strip('/') or 'post'}",
                    native_id=f"essay:{target}",
                    source_url=target,
                    title=title,
                    source_kind=source_kind,
                    channel="essay",
                    spoken_or_written="written",
                    author_verified=author_verified,
                    solo_speaker_confirmed=False,
                    voice_eligible=bool(author_verified),
                    created_at=created_at,
                    body_markdown=md_text,
                )
                items.append(item)
            except (ContextApiError, SecurityError) as exc:
                errors.append({"url": target, "error": str(exc)})
        return items, errors

    def harvest_reddit_user(
        self,
        handle: str,
        *,
        limit: int = 1000,
        author_verified: bool = True,
    ) -> list[HarvestItem]:
        """Harvest up to 1,000 dated Reddit comments (channel='reply') and submitted posts (channel='post')."""
        username = normalize_reddit_username(handle, resolve_dns=self.client.resolve_dns)
        if limit < 1 or limit > 1000:
            raise ValueError("Reddit limit must be between 1 and 1000.")
        profile_url = f"https://www.reddit.com/user/{username}"
        resp = self.client.scrape(
            profile_url,
            parser="reddit-user",
            parser_params={"limit": int(limit)},
            allow_keyless=False,
            note=f"find_me:reddit_user:{username}",
        )
        parsed = resp.get("parsed")
        if not isinstance(parsed, dict) or parsed.get("success") is False or not isinstance(parsed.get("data"), dict):
            err = parsed.get("error") if isinstance(parsed, dict) else None
            raise ContextApiError(f"reddit-user parse failed for u/{username}: {err or 'missing parsed.data'}")
        data = parsed["data"]
        rows: list[tuple[str, dict[str, Any]]] = []
        for kind, channel in (("comments", "reply"), ("posts", "post")):
            entries = data.get(kind) or []
            if not isinstance(entries, list):
                raise ContextApiError(f"Unexpected reddit-user parsed.data.{kind} for u/{username}.")
            rows.extend((channel, row) for row in entries if isinstance(row, dict))

        items: list[HarvestItem] = []
        for idx, (channel, row) in enumerate(rows, start=1):
            body = str(row.get("body") or row.get("selftext") or row.get("text") or "").strip()
            if _count_words(body) < 8:
                continue
            subreddit = str(row.get("subreddit") or "").strip()
            post = row.get("post") if isinstance(row.get("post"), dict) else {}
            if channel == "reply":
                title = str(post.get("title") or row.get("link_title") or row.get("title") or "").strip()
            else:
                title = str(row.get("title") or "").strip()
            link = str(row.get("url") or row.get("permalink") or "").strip()
            if link.startswith("/"):
                item_url = f"https://www.reddit.com{link}"
            elif link.startswith(("http://", "https://")):
                item_url = link
            else:
                item_url = f"{profile_url}#item-{idx}"
            created_at = _normalize_iso_date(row.get("posted_at") or row.get("created_utc") or row.get("created_at"))
            parent_ctx = f"{subreddit}: {title}".strip(": ") if channel == "reply" and (subreddit or title) else (subreddit or None)
            label = "reply" if channel == "reply" else "post"
            heading = title or f"Reddit {label} by u/{username} #{idx}"
            md_parts = [f"# {heading}"]
            if parent_ctx:
                md_parts.append(f"> Context: {parent_ctx}")
            md_parts.append("")
            md_parts.append(body)
            stable_raw = str(row.get("id") or "").strip()
            stable_ref = stable_raw or hashlib.sha256(item_url.encode("utf-8")).hexdigest()[:10]
            items.append(
                self._write_vault_note(
                    subdir="reddit",
                    slug_seed=f"u-{username}-{label}-{subreddit or 'reddit'}-{stable_ref}",
                    native_id=f"reddit:{username}:{stable_raw or item_url}",
                    source_url=item_url,
                    title=heading,
                    source_kind="reddit",
                    channel=channel,
                    spoken_or_written="written",
                    author_verified=author_verified,
                    solo_speaker_confirmed=False,
                    voice_eligible=bool(author_verified),
                    created_at=created_at,
                    body_markdown="\n".join(md_parts),
                    parent_context=parent_ctx,
                )
            )
        return items

    def harvest_document(
        self,
        file_path: str | Path,
        *,
        ocr: bool = False,
        zdr: bool = True,
        allow_non_zdr_ocr: bool = False,
        author_verified: bool = True,
        start_page: int | None = None,
        end_page: int | None = None,
    ) -> HarvestItem:
        """Parse a local PDF/DOCX via Context.dev /v1/parse preserving `<!-- page N -->` citations.

        Hard fail-closed rule: if `ocr=True` without explicit `allow_non_zdr_ocr=True` and `zdr=False`,
        refuse immediately rather than silently dropping Zero Data Retention on private documents.
        """
        if ocr and (zdr or not allow_non_zdr_ocr):
            raise ZdrOcrConflictError(
                "Refused remote OCR without explicit allow_non_zdr_ocr=True and zdr=False: "
                "Context.dev skips OCR when zdr=enabled. Keep confidential scans on local offline OCR."
            )
        p = Path(file_path).expanduser()
        file_bytes = read_regular_file_bytes(p, require_0600=False, reject_hardlinks=True, max_bytes=MAX_PARSE_FILE_BYTES)
        file_sha = hashlib.sha256(file_bytes).hexdigest()
        resp = self.client.parse_document(
            p,
            ocr=ocr,
            include_numbered_pages=True,
            start_page=start_page,
            end_page=end_page,
            zdr=zdr,
            note=f"find_me:parse:{p.name}",
            raw_bytes=file_bytes,
        )
        md_text = str(resp.get("markdown") or "").strip()
        if not md_text:
            raise ContextApiError(f"/v1/parse returned empty markdown for {p.name}.")
        return self._write_vault_note(
            subdir="docs",
            slug_seed=p.stem,
            native_id=f"doc:{p.name}:{file_sha[:16]}",
            source_url=f"file://{p.name}",
            title=p.stem,
            source_kind="docx_pdf",
            channel="essay",
            spoken_or_written="written",
            author_verified=author_verified,
            solo_speaker_confirmed=False,
            voice_eligible=bool(author_verified),
            created_at=None,
            body_markdown=md_text,
        )

    def summarize_and_save_manifest(
        self,
        items: list[HarvestItem],
        *,
        errors: list[dict[str, str]] | None = None,
    ) -> HarvestSummary:
        """Compute deterministic Voice Readiness stats and atomically write VAULT_MANIFEST.json."""
        manifest_rel = (self.base_rel / "VAULT_MANIFEST.json").as_posix()
        manifest_path = ensure_safe_child_path(self.vault_dir, manifest_rel)
        summary = HarvestSummary(
            vault_dir=str(self.vault_dir),
            manifest_path=str(manifest_path),
            credits_used=self.client.ledger.total_credits,
            items=list(items),
            errors=list(errors or []),
        )
        for it in items:
            summary.total_items += 1
            summary.total_words += it.word_count
            if it.spoken_or_written == "spoken":
                summary.spoken_words += it.word_count
            else:
                summary.written_words += it.word_count
            if it.voice_eligible:
                summary.voice_eligible_words += it.word_count
            else:
                summary.memory_only_words += it.word_count
            if it.channel == "essay":
                summary.essay_words += it.word_count
            elif it.channel == "reply":
                summary.reply_words += it.word_count
            yr = _extract_year(it.created_at)
            if yr is None:
                summary.undated_words += it.word_count
            elif yr < 2022:
                summary.pre_2022_words += it.word_count
            else:
                summary.post_2022_words += it.word_count

        if summary.voice_eligible_words >= 40000:
            summary.readiness_tier = "standard_9b"
        elif summary.voice_eligible_words >= 5000:
            summary.readiness_tier = "lite_preview"
        else:
            summary.readiness_tier = "none"

        atomic_write_text(
            manifest_path,
            json.dumps(summary.to_dict(), indent=2, ensure_ascii=False) + "\n",
        )
        return summary
