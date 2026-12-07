"""'Living ColdMemory' NAT-friendly monitor poller (pure stdlib).

`GET /v1/monitors/changes` is described by Context.dev as a 0-credit check; when a tracked URL
changes, the poller refetches the updated page via an authenticated scrape.

Supersession contract verified with ColdMemory (`ingest.py` + `garden_cmd.py`):
  - Archived superseded snapshots carry BOTH:
      1. YAML frontmatter: `status: superseded` and `superseded_by: <active_rel>`
      2. Body line right below H1 heading: `Superseded by: [[<active_rel>]]`
  - Owner-withdrawn URLs are recorded as `status: withdrawn` and no monitor event can resurrect
    them; only a fresh owner `subscribe()` does.
  - Upstream fetch/login/timeout failures mark `freshness: unknown` without falsely withdrawing
    the active policy.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .api import ContextApiClient, ContextApiError
from .oauth import ContextAuthError
from .find_me import _extract_markdown_from_scrape, _yaml_scalar
from .security import (
    DnsResolutionError,
    SecurityError,
    atomic_write_text,
    ensure_safe_child_path,
    exclusive_file_lock,
    safe_slug,
    validate_public_url,
)

_SCHEDULE_RUNS_PER_MONTH = {
    "hourly": 720,
    "every_6_hours": 120,
    "daily": 30,
    "weekly": 4,
    "monthly": 1,
}
_FIRST_H1_RE = re.compile(r"^\s*#\s+(.+?)\s*$", re.M)
_FRESHNESS_LINE_RE = re.compile(r"^freshness:.*$", re.M)
_ERROR_STATUSES = frozenset({"error", "failed", "timeout", "blocked", "unauthorized", "skipped"})
_MAX_REMEMBERED_IDS = 5000
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc_now() -> str:
    return _iso(_now_dt())


def _parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _canonical_url_key(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    if parts.port is not None and parts.port != _DEFAULT_PORTS.get(scheme):
        host = f"{host}:{parts.port}"
    return urllib.parse.urlunsplit((scheme, host, parts.path, parts.query, parts.fragment))


def _set_frontmatter_freshness(path: Path, value: str) -> None:
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return
    end = text.find("\n---\n", 4)
    if end == -1:
        return
    fm, rest = text[:end], text[end:]
    line = f"freshness: {_yaml_scalar(value)}"
    new_fm = _FRESHNESS_LINE_RE.sub(line, fm, count=1) if _FRESHNESS_LINE_RE.search(fm) else f"{fm}\n{line}"
    if new_fm != fm:
        atomic_write_text(path, new_fm + rest)


def estimate_monthly_monitor_credits(monitor_type: str = "page", schedule: str = "daily") -> int:
    """Return transparent estimated monthly Context.dev credits for a managed monitor."""
    per_run = 1 if monitor_type in ("page", "sitemap") else (2 if monitor_type == "search" else 10)
    runs = _SCHEDULE_RUNS_PER_MONTH.get(schedule.lower(), 30)
    return per_run * runs


def _same_site(parent_url: str, child_url: str) -> bool:
    p_host = (urllib.parse.urlsplit(parent_url).hostname or "").lower()
    c_host = (urllib.parse.urlsplit(child_url).hostname or "").lower()
    return bool(p_host and c_host and (c_host == p_host or c_host.endswith(f".{p_host}")))


@dataclass(frozen=True)
class RevisionResult:
    url: str
    action: str  # "created" | "superseded" | "unchanged" | "ignored_withdrawn" | "freshness_unknown" | "change_detected"
    active_rel: str | None
    archived_rel: str | None
    sha256: str | None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _ignored_withdrawn(url: str) -> RevisionResult:
    return RevisionResult(
        url=url,
        action="ignored_withdrawn",
        active_rel=None,
        archived_rel=None,
        sha256=None,
        detail="Source was withdrawn by owner; only a fresh subscribe() can restore it.",
    )


class LivingMemoryPoller:
    """Manages Context.dev Monitors + NAT-friendly polling (`GET /v1/monitors/changes`) into a ColdMemory vault."""

    def __init__(self, client: ContextApiClient, vault_dir: str | Path) -> None:
        self.client = client
        self.vault_dir = Path(vault_dir).expanduser()
        if self.vault_dir.is_symlink():
            raise SecurityError(f"Refusing symlinked vault_dir: {self.vault_dir}")
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.web_rel = Path("raw") / "web"
        self.history_rel = self.web_rel / "history"
        ensure_safe_child_path(self.vault_dir, self.web_rel).mkdir(parents=True, exist_ok=True)
        ensure_safe_child_path(self.vault_dir, self.history_rel).mkdir(parents=True, exist_ok=True)
        self.manifest_path = ensure_safe_child_path(self.vault_dir, self.web_rel / "LIVING_MANIFEST.json")
        self.lock_path = self.manifest_path.with_name(".LIVING_MANIFEST.json.lock")

    @contextlib.contextmanager
    def _locked_manifest(self) -> Iterator[dict[str, Any]]:
        """Hold the manifest lock, yield the manifest, and save it when the block exits (even on error)."""
        with exclusive_file_lock(self.lock_path):
            manifest = self._load_manifest()
            try:
                yield manifest
            finally:
                self._save_manifest(manifest)

    def _load_manifest(self) -> dict[str, Any]:
        if not self.manifest_path.exists():
            return {"schema_version": "coldmemory-living-web/v1", "sources": {}, "last_polled_at": None}
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SecurityError(f"Corrupt LIVING_MANIFEST.json: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("sources"), dict):
            raise SecurityError("Invalid LIVING_MANIFEST.json structure.")
        return data

    def _save_manifest(self, data: dict[str, Any]) -> None:
        atomic_write_text(self.manifest_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    def _active_rel_for_url(self, clean_url: str) -> str:
        parts = urllib.parse.urlsplit(clean_url)
        stem = safe_slug(f"{parts.hostname or 'web'}-{parts.path.strip('/') or 'index'}", max_len=64)
        h8 = hashlib.sha256(clean_url.encode("utf-8")).hexdigest()[:8]
        return (self.web_rel / f"{stem}-{h8}.md").as_posix()

    def _archive_rel(self, active_rel: str, now_dt: datetime, body_sha: str) -> str:
        stamp = now_dt.strftime("%Y%m%dT%H%M%S") + f"{now_dt.microsecond // 1000:03d}"
        base = f"{Path(active_rel).stem}-{stamp}-{body_sha[:8]}"
        counter = 0
        while True:
            name = f"{base}.md" if counter == 0 else f"{base}-{counter}.md"
            rel = (self.history_rel / name).as_posix()
            if not ensure_safe_child_path(self.vault_dir, rel).exists():
                return rel
            counter += 1

    def _validate(self, url: str, label: str) -> str:
        return _canonical_url_key(validate_public_url(url, label=label, resolve_dns=self.client.resolve_dns))

    def _render_active_doc(
        self,
        *,
        title: str,
        source_url: str,
        fetched_at: str,
        body_markdown: str,
        monitor_id: str | None,
        supersedes_rel: str | None = None,
    ) -> str:
        fm = [
            "---",
            f"title: {_yaml_scalar(title)}",
            f"source_url: {_yaml_scalar(source_url)}",
            f"fetched_at: {_yaml_scalar(fetched_at)}",
            f"date: {_yaml_scalar(fetched_at[:10])}",
            'status: "active"',
            'freshness: "current"',
        ]
        if monitor_id:
            fm.append(f"monitor_id: {_yaml_scalar(monitor_id)}")
        if supersedes_rel:
            fm.append(f"supersedes: {_yaml_scalar(supersedes_rel)}")
        fm.append("---")
        header_lines = [f"# {title}"]
        if supersedes_rel:
            header_lines.append(f"Supersedes: [[{supersedes_rel}]]")
        header_lines.append(f"> Source: {source_url} (observed {fetched_at})")
        header_lines.append("")
        return "\n".join(fm) + "\n\n" + "\n".join(header_lines) + "\n" + body_markdown.strip() + "\n"

    def _render_superseded_archive(
        self,
        *,
        prior_text: str,
        title: str,
        source_url: str,
        prior_fetched_at: str,
        superseded_at: str,
        active_rel: str,
    ) -> str:
        body = prior_text
        if body.startswith("---\n"):
            end = body.find("\n---\n", 4)
            if end != -1:
                body = body[end + 5 :].lstrip()
        fm = [
            "---",
            f"title: {_yaml_scalar(title + ' (Superseded)')}",
            f"source_url: {_yaml_scalar(source_url)}",
            f"fetched_at: {_yaml_scalar(prior_fetched_at)}",
            f"superseded_at: {_yaml_scalar(superseded_at)}",
            'status: "superseded"',
            f"superseded_by: {_yaml_scalar(active_rel)}",
            "---",
        ]
        header = [
            f"# {title} (Superseded Snapshot)",
            f"Superseded by: [[{active_rel}]]",
            f"> Archived on {superseded_at}; do not quote over [[{active_rel}]].",
            "",
        ]
        return "\n".join(fm) + "\n\n" + "\n".join(header) + "\n" + body.strip() + "\n"

    def subscribe(
        self,
        url: str,
        *,
        name: str | None = None,
        monitor_type: str = "page",
        schedule: str = "daily",
        instructions: str | None = None,
    ) -> dict[str, Any]:
        """Register or reuse a managed Context.dev monitor and capture the baseline snapshot.

        Reuses an active local monitor when `(monitor_type, schedule, instructions)` is unchanged;
        replaces and deletes the old remote monitor when settings change; cleans up a newly created
        remote monitor if the baseline scrape or local persistence fails.
        This explicit owner action is the only path that clears a prior `withdrawn` status.
        """
        clean_url = self._validate(url, "subscribe URL")
        est_credits = estimate_monthly_monitor_credits(monitor_type, schedule)
        mon_name = (name or f"ColdMemory: {urllib.parse.urlsplit(clean_url).hostname}").strip()
        norm_instructions = instructions.strip() if isinstance(instructions, str) and instructions.strip() else None

        created_monitor_id: str | None = None
        replaced_monitor_id: str | None = None
        with self._locked_manifest() as manifest:
            existing = manifest["sources"].get(clean_url)
            active_existing = existing if isinstance(existing, dict) and existing.get("status") != "withdrawn" else None
            existing_mon_id = str(active_existing.get("monitor_id") or "").strip() if active_existing else ""
            same_config = bool(
                active_existing
                and existing_mon_id
                and active_existing.get("monitor_type") == monitor_type
                and active_existing.get("schedule") == schedule
                and (active_existing.get("instructions") or None) == norm_instructions
            )

            if same_config:
                monitor_id = existing_mon_id
            else:
                if existing_mon_id:
                    replaced_monitor_id = existing_mon_id
                mon_resp = self.client.create_monitor(
                    url=clean_url,
                    name=mon_name,
                    monitor_type=monitor_type,
                    schedule=schedule,
                    instructions=norm_instructions,
                )
                monitor_id = str(
                    mon_resp.get("id")
                    or (mon_resp.get("monitor") or {}).get("id")
                    or (mon_resp.get("data") or {}).get("id")
                    or ""
                ).strip()
                if not monitor_id:
                    raise ContextApiError("Context.dev POST /monitors response missing monitor id.")
                created_monitor_id = monitor_id

            try:
                scrape_resp = self.client.scrape(
                    clean_url,
                    markdown=True,
                    main_content_only=True,
                    max_age_ms=0,
                    allow_keyless=False,
                    note="living_memory:baseline_scrape",
                )
                md_text, meta = _extract_markdown_from_scrape(scrape_resp, clean_url)
                title = str(meta.get("title") or "").strip()
                if not title:
                    m = _FIRST_H1_RE.search(md_text)
                    title = m.group(1).strip() if m else clean_url

                rev = self._apply_revision(
                    manifest,
                    clean_url,
                    new_markdown=md_text,
                    title=title,
                    monitor_id=monitor_id,
                    schedule=schedule,
                    monitor_type=monitor_type,
                    instructions=norm_instructions,
                    owner_subscribe=True,
                )
            except BaseException:
                if created_monitor_id:
                    with contextlib.suppress(ContextApiError, ContextAuthError, OSError, ValueError):
                        self.client.delete_monitor(created_monitor_id)
                raise

        if replaced_monitor_id and replaced_monitor_id != monitor_id:
            with contextlib.suppress(ContextApiError, ContextAuthError, OSError, ValueError):
                self.client.delete_monitor(replaced_monitor_id)

        return {
            "url": clean_url,
            "monitor_id": monitor_id,
            "monitor_type": monitor_type,
            "schedule": schedule,
            "estimated_monthly_credits": est_credits,
            "revision": rev.to_dict(),
        }

    def apply_revision(
        self,
        url: str,
        *,
        new_markdown: str,
        title: str | None = None,
        monitor_id: str | None = None,
        schedule: str | None = None,
        monitor_type: str | None = None,
        event_timestamp: str | None = None,
    ) -> RevisionResult:
        """Atomically write or supersede a tracked URL snapshot; withdrawn sources are never resurrected."""
        clean_url = self._validate(url, "source URL")
        with self._locked_manifest() as manifest:
            return self._apply_revision(
                manifest,
                clean_url,
                new_markdown=new_markdown,
                title=title,
                monitor_id=monitor_id,
                schedule=schedule,
                monitor_type=monitor_type,
                event_timestamp=event_timestamp,
            )

    def _apply_revision(
        self,
        manifest: dict[str, Any],
        clean_url: str,
        *,
        new_markdown: str,
        title: str | None = None,
        monitor_id: str | None = None,
        parent_monitor_id: str | None = None,
        schedule: str | None = None,
        monitor_type: str | None = None,
        instructions: str | None = None,
        event_timestamp: str | None = None,
        owner_subscribe: bool = False,
    ) -> RevisionResult:
        sources = manifest["sources"]
        prior_entry = sources.get(clean_url)
        existing = prior_entry if isinstance(prior_entry, dict) else None
        if existing and existing.get("status") == "withdrawn":
            if not owner_subscribe:
                return _ignored_withdrawn(clean_url)
            existing = None

        body_clean = new_markdown.strip()
        body_sha = hashlib.sha256(body_clean.encode("utf-8")).hexdigest()
        now_dt = _now_dt()
        now = _iso(now_dt)
        event_dt = _parse_ts(event_timestamp)
        active_rel = self._active_rel_for_url(clean_url)
        active_path = ensure_safe_child_path(self.vault_dir, active_rel)
        resolved_title = (title or (existing.get("title") if existing else None) or clean_url).strip()
        resolved_mon_id = monitor_id if monitor_id is not None else (existing.get("monitor_id") if existing else None)
        resolved_parent_mon_id = (
            parent_monitor_id
            if parent_monitor_id is not None
            else (existing.get("parent_monitor_id") if existing else None)
        )
        if owner_subscribe:
            resolved_parent_mon_id = None

        if existing and existing.get("body_sha256") == body_sha and active_path.exists():
            existing["last_checked_at"] = now
            existing["freshness"] = "current"
            existing.pop("last_error", None)
            if event_dt:
                existing["last_event_at"] = _iso(event_dt)
            if owner_subscribe:
                if resolved_mon_id:
                    existing["monitor_id"] = resolved_mon_id
                existing.pop("parent_monitor_id", None)
                if monitor_type:
                    existing["monitor_type"] = monitor_type
                if schedule:
                    existing["schedule"] = schedule
                existing["instructions"] = instructions
            _set_frontmatter_freshness(active_path, "current")
            return RevisionResult(
                url=clean_url,
                action="unchanged",
                active_rel=active_rel,
                archived_rel=None,
                sha256=body_sha,
                detail="Content digest unchanged.",
            )

        archived_rel: str | None = None
        archived_path: Path | None = None
        prior_text: str | None = None
        if existing and active_path.exists():
            prior_text = active_path.read_text(encoding="utf-8")
            prior_sha = str(existing.get("body_sha256") or hashlib.sha256(prior_text.encode("utf-8")).hexdigest())
            archived_rel = self._archive_rel(active_rel, now_dt, prior_sha)
            archived_path = ensure_safe_child_path(self.vault_dir, archived_rel)
            archived_doc = self._render_superseded_archive(
                prior_text=prior_text,
                title=str(existing.get("title") or resolved_title),
                source_url=clean_url,
                prior_fetched_at=str(existing.get("fetched_at") or now),
                superseded_at=now,
                active_rel=active_rel,
            )
            atomic_write_text(archived_path, archived_doc)

        active_doc = self._render_active_doc(
            title=resolved_title,
            source_url=clean_url,
            fetched_at=now,
            body_markdown=body_clean,
            monitor_id=resolved_mon_id or resolved_parent_mon_id,
            supersedes_rel=archived_rel,
        )
        active_written = False
        try:
            atomic_write_text(active_path, active_doc)
            active_written = True
            history_list = list(existing.get("history") or []) if existing else []
            if archived_rel:
                history_list.append({"archived_rel": archived_rel, "superseded_at": now})

            resolved_instructions = instructions if owner_subscribe else (existing.get("instructions") if existing else None)
            new_entry: dict[str, Any] = {
                "url": clean_url,
                "title": resolved_title,
                "active_rel": active_rel,
                "status": "current",
                "freshness": "current",
                "body_sha256": body_sha,
                "fetched_at": now,
                "last_checked_at": now,
                "last_event_at": _iso(event_dt) if event_dt else None,
                "monitor_id": resolved_mon_id,
                "monitor_type": monitor_type or (existing.get("monitor_type") if existing else "page"),
                "schedule": schedule or (existing.get("schedule") if existing else "daily"),
                "instructions": resolved_instructions,
                "history": history_list,
            }
            if resolved_parent_mon_id:
                new_entry["parent_monitor_id"] = resolved_parent_mon_id
            sources[clean_url] = new_entry
            self._save_manifest(manifest)
        except BaseException:
            if prior_entry is None:
                sources.pop(clean_url, None)
            else:
                sources[clean_url] = prior_entry
            if active_written:
                with contextlib.suppress(OSError, SecurityError):
                    if prior_text is not None:
                        atomic_write_text(active_path, prior_text)
                    else:
                        active_path.unlink(missing_ok=True)
            if archived_path is not None:
                with contextlib.suppress(OSError):
                    archived_path.unlink(missing_ok=True)
            raise
        return RevisionResult(
            url=clean_url,
            action="superseded" if archived_rel else "created",
            active_rel=active_rel,
            archived_rel=archived_rel,
            sha256=body_sha,
            detail="Previous snapshot archived with status: superseded." if archived_rel else "Initial snapshot created.",
        )

    def mark_freshness_unknown(self, url: str, *, reason: str) -> RevisionResult:
        """Mark source freshness unknown on upstream timeout/login-wall without falsely withdrawing it."""
        clean_url = self._validate(url, "source URL")
        with self._locked_manifest() as manifest:
            return self._mark_unknown(manifest, clean_url, reason)

    def _mark_unknown(self, manifest: dict[str, Any], clean_url: str, reason: str) -> RevisionResult:
        entry = manifest["sources"].get(clean_url)
        if not isinstance(entry, dict) or entry.get("status") == "withdrawn":
            return RevisionResult(
                url=clean_url, action="freshness_unknown", active_rel=None, archived_rel=None, sha256=None, detail=reason[:240]
            )
        entry["freshness"] = "unknown"
        entry["last_error"] = reason[:240]
        entry["last_checked_at"] = _utc_now()
        active_rel = entry.get("active_rel")
        if isinstance(active_rel, str) and active_rel:
            _set_frontmatter_freshness(ensure_safe_child_path(self.vault_dir, active_rel), "unknown")
        return RevisionResult(
            url=clean_url,
            action="freshness_unknown",
            active_rel=active_rel,
            archived_rel=None,
            sha256=entry.get("body_sha256"),
            detail=reason[:240],
        )

    def remove_source(self, url: str, *, delete_remote_monitor: bool = True) -> dict[str, Any]:
        """Withdraw a tracked source: stop remote monitor, delete active file, block future resurrection."""
        clean_url = self._validate(url, "remove URL")
        with self._locked_manifest() as manifest:
            entry = manifest["sources"].get(clean_url)
            if not isinstance(entry, dict):
                return {"url": clean_url, "status": "not_tracked", "monitor_deleted": False}
            mon_id = entry.get("monitor_id")
            monitor_deleted = False
            if delete_remote_monitor and mon_id:
                self.client.delete_monitor(str(mon_id))
                monitor_deleted = True
            active_rel = entry.get("active_rel")
            if isinstance(active_rel, str) and active_rel:
                ensure_safe_child_path(self.vault_dir, active_rel).unlink(missing_ok=True)
            entry["status"] = "withdrawn"
            entry["freshness"] = "withdrawn"
            entry["withdrawn_at"] = _utc_now()
            entry["monitor_id"] = None if monitor_deleted else mon_id
            return {"url": clean_url, "status": "withdrawn", "monitor_deleted": monitor_deleted}

    @staticmethod
    def _drain(fetch: Callable[[str | None], dict[str, Any]], label: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        while True:
            resp = fetch(cursor)
            page = resp.get(label) or resp.get("data") or resp.get("items") or []
            if not isinstance(page, list):
                raise ContextApiError(f"Unexpected /monitors/{label} response format.")
            rows.extend(r for r in page if isinstance(r, dict))
            if not resp.get("has_more"):
                return rows
            nxt = resp.get("next_cursor")
            if not (isinstance(nxt, str) and nxt) or nxt in seen_cursors:
                raise ContextApiError("Monitor pagination stalled on repeated or missing cursor")
            seen_cursors.add(nxt)
            cursor = nxt

    def url_for_monitor(self, monitor_id: str) -> str | None:
        return self._source_for_monitor(self._load_manifest(), monitor_id)

    def _source_for_monitor(self, manifest: dict[str, Any], monitor_id: str) -> str | None:
        for src_url, entry in manifest["sources"].items():
            if isinstance(entry, dict) and monitor_id and entry.get("monitor_id") == monitor_id:
                return src_url
        return None

    def poll_changes(self, *, since: str | None = None, refetch_changed: bool = True) -> list[RevisionResult]:
        """Drain GET /v1/monitors/changes + failed/skipped runs for this vault's subscriptions under the manifest lock.

        Only events matching an active or withdrawn subscription in this vault (including same-site child URLs
        for subscribed sitemap monitors) are acted upon; unrelated monitors on the same account are ignored.
        """
        poll_started_at = _now_dt()
        with self._locked_manifest() as manifest:
            sources = manifest["sources"]
            effective_since = since or manifest.get("last_polled_at")
            try:
                changes = self._drain(
                    lambda cur: self.client.get_monitor_changes(since=effective_since, limit=100, cursor=cur), "changes"
                )
                runs: list[dict[str, Any]] = []
                if any(isinstance(e, dict) and e.get("monitor_id") and e.get("status") != "withdrawn" for e in sources.values()):
                    for run_status in ("failed", "skipped"):
                        runs.extend(
                            self._drain(
                                lambda cur, st=run_status: self.client.get_monitor_runs(status=st, limit=100, cursor=cur),
                                "runs",
                            )
                        )
            except (ContextApiError, ContextAuthError) as exc:
                for src_url, entry in sources.items():
                    if isinstance(entry, dict) and entry.get("status") != "withdrawn":
                        self._mark_unknown(manifest, src_url, f"Monitor polling failed: {exc}")
                raise

            mon_index: dict[str, tuple[str, dict[str, Any]]] = {}
            for src_url, entry in sources.items():
                if isinstance(entry, dict) and entry.get("monitor_id"):
                    mon_index[str(entry["monitor_id"])] = (src_url, entry)

            old_change_ids = [str(x) for x in manifest.get("processed_change_ids") or []]
            old_run_ids = [str(x) for x in manifest.get("processed_run_ids") or []]
            seen_changes, seen_runs = set(old_change_ids), set(old_run_ids)
            new_change_ids: list[str] = []
            new_run_ids: list[str] = []
            results: list[RevisionResult] = []
            max_processed: datetime | None = None
            earliest_failed: datetime | None = None
            matched_any = False

            for ch in changes:
                change_id = str(ch.get("id") or "")
                if change_id and change_id in seen_changes:
                    continue
                mon_id = str(ch.get("monitor_id") or ch.get("monitorId") or "")
                raw_url = str(ch.get("url") or ch.get("pageUrl") or "").strip() or (self._source_for_monitor(manifest, mon_id) or "")
                if not raw_url:
                    continue
                detected_dt = _parse_ts(ch.get("detected_at") or ch.get("detectedAt") or ch.get("created_at") or ch.get("createdAt"))
                try:
                    clean_url = self._validate(raw_url, "monitor change URL")
                except DnsResolutionError as exc:
                    tracked_src = self._source_for_monitor(manifest, mon_id) if mon_id else None
                    if tracked_src:
                        matched_any = True
                        results.append(self._mark_unknown(manifest, tracked_src, str(exc)))
                        if detected_dt and (earliest_failed is None or detected_dt < earliest_failed):
                            earliest_failed = detected_dt
                    continue
                except SecurityError:
                    continue

                existing = sources.get(clean_url)
                tracked_withdrawn = False
                is_sitemap_child = False
                if isinstance(existing, dict):
                    if existing.get("status") == "withdrawn":
                        tracked_withdrawn = True
                    else:
                        own_mon = existing.get("monitor_id")
                        parent_mon = existing.get("parent_monitor_id")
                        if mon_id and own_mon and mon_id != own_mon:
                            continue
                        if mon_id and not own_mon and parent_mon and mon_id != parent_mon:
                            continue
                        if parent_mon and not own_mon:
                            is_sitemap_child = True
                elif mon_id and mon_id in mon_index:
                    parent_url, parent_entry = mon_index[mon_id]
                    if parent_entry.get("status") == "withdrawn":
                        tracked_withdrawn = True
                    elif parent_entry.get("monitor_type") == "sitemap" and _same_site(parent_url, clean_url):
                        is_sitemap_child = True
                    else:
                        continue
                else:
                    continue

                matched_any = True
                if change_id:
                    seen_changes.add(change_id)
                status_str = str(ch.get("status") or ch.get("change_type") or ch.get("changeType") or "changed").lower()
                processed = True

                if tracked_withdrawn:
                    results.append(_ignored_withdrawn(clean_url))
                elif status_str in _ERROR_STATUSES:
                    results.append(self._mark_unknown(manifest, clean_url, f"Monitor reported {status_str}"))
                elif not refetch_changed:
                    processed = False
                    results.append(
                        RevisionResult(
                            url=clean_url,
                            action="change_detected",
                            active_rel=existing.get("active_rel") if isinstance(existing, dict) else None,
                            archived_rel=None,
                            sha256=None,
                            detail=f"Detected {status_str}; refetch skipped.",
                        )
                    )
                else:
                    try:
                        scrape_resp = self.client.scrape(
                            clean_url,
                            markdown=True,
                            main_content_only=True,
                            max_age_ms=0,
                            allow_keyless=False,
                            note="living_memory:refetch_on_change",
                        )
                        md_text, meta = _extract_markdown_from_scrape(scrape_resp, clean_url)
                        results.append(
                            self._apply_revision(
                                manifest,
                                clean_url,
                                new_markdown=md_text,
                                title=str(meta.get("title") or "").strip() or None,
                                monitor_id=None if is_sitemap_child else (mon_id or None),
                                parent_monitor_id=mon_id if is_sitemap_child else None,
                                event_timestamp=_iso(detected_dt) if detected_dt else None,
                            )
                        )
                    except ContextApiError as exc:
                        processed = False
                        results.append(self._mark_unknown(manifest, clean_url, str(exc)))

                if processed:
                    if change_id:
                        new_change_ids.append(change_id)
                    if detected_dt and (max_processed is None or detected_dt > max_processed):
                        max_processed = detected_dt
                elif detected_dt and (earliest_failed is None or detected_dt < earliest_failed):
                    earliest_failed = detected_dt

            for run in runs:
                run_id = str(run.get("id") or "")
                if run_id and run_id in seen_runs:
                    continue
                src_url = self._source_for_monitor(manifest, str(run.get("monitor_id") or run.get("monitorId") or ""))
                run_dt = _parse_ts(run.get("completed_at") or run.get("finished_at") or run.get("started_at") or run.get("created_at"))
                fetched_dt = _parse_ts(sources[src_url].get("fetched_at")) if src_url else None
                newer_than_fetch = run_dt is None or fetched_dt is None or run_dt > fetched_dt
                if src_url and sources[src_url].get("status") != "withdrawn" and newer_than_fetch:
                    run_status = str(run.get("status") or "failed").lower()
                    results.append(self._mark_unknown(manifest, src_url, f"Monitor run {run_status}"))
                if run_id:
                    new_run_ids.append(run_id)

            manifest["processed_change_ids"] = (old_change_ids + new_change_ids)[-_MAX_REMEMBERED_IDS:]
            manifest["processed_run_ids"] = (old_run_ids + new_run_ids)[-_MAX_REMEMBERED_IDS:]
            if earliest_failed:
                earliest_failed -= timedelta(milliseconds=1)
            if not matched_any:
                mark = poll_started_at
            elif max_processed and earliest_failed:
                mark = min(max_processed, earliest_failed)
            else:
                mark = max_processed or earliest_failed
            previous = _parse_ts(manifest.get("last_polled_at"))
            if mark and (previous is None or mark > previous):
                manifest["last_polled_at"] = _iso(mark)
            return results
