"""coldmemory sync-links: turn saved links into local Markdown notes through Context.dev, then reindex them.

Links come from --url, --from-file, or the store's links:owner stream. Each page becomes one note with source_url,
fetched_at and source_tool frontmatter in --out. Notes already synced are skipped (--force fetches again), images,
media and social posts are skipped, and a file this command did not write is never overwritten."""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

BUNDLE = "links"
SKIP_HOSTS = {"x.com", "twitter.com", "t.co", "youtube.com", "m.youtube.com", "youtu.be", "instagram.com",
              "tiktok.com", "linkedin.com", "discord.gg", "discord.com"}
SKIP_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mov", ".webm", ".mp3", ".wav",
             ".zip", ".gz", ".pdf")
MAX_CHARS = 200_000


def saved_links(store):
    try:
        streams = json.loads((Path(store) / "_ledger/private/views/streams.json").read_text(encoding="utf-8"))
        links = streams.get("links:owner", {}).get("links", [])
    except (OSError, ValueError, AttributeError):
        return []
    return [item["url"] for item in links if isinstance(item, dict) and isinstance(item.get("url"), str)]


def article_urls(raw_urls):
    """Canonical, deduplicated article URLs in input order, without media files or social posts."""
    from .seen_links import canonicalize_url, extract_urls

    found = []
    for raw in raw_urls:
        for url in extract_urls(raw) or [raw]:
            url = canonicalize_url(url)
            if not url or url in found:
                continue
            parts = urlsplit(url)
            host = parts.hostname.removeprefix("www.")
            if host in SKIP_HOSTS or parts.path.lower().endswith(SKIP_EXTS):
                continue
            found.append(url)
    return found


def note_path(out, url):
    from .context_dev.security import safe_slug

    parts = urlsplit(url)
    slug = safe_slug(f"{parts.hostname}-{parts.path}", max_len=56)
    return Path(out) / f"{slug}-{hashlib.sha256(url.encode()).hexdigest()[:10]}.md"


def _ours(path, url):
    head = path.read_text(encoding="utf-8", errors="replace")[:2000]
    return f"source_url: {json.dumps(url)}\n" in head and "\nsource_tool: context.dev\n" in head


def _fetch(client, url, keyless):
    from .context_dev.find_me import _extract_markdown_from_scrape

    if keyless:
        return client.shortcut_read(url), {}
    return _extract_markdown_from_scrape(client.scrape(url, note="sync-links"), url)


def _note(url, markdown, meta):
    from .redact import scrub

    body = scrub(markdown)[:MAX_CHARS].strip()
    title = str(meta.get("title") or next((line[2:].strip() for line in body.splitlines() if line.startswith("# ")),
                                          url))[:200]
    fetched = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    heading = "" if body.startswith("# ") else f"# {title}\n\n"
    return (f"---\ntitle: {json.dumps(title)}\nsource_url: {json.dumps(url)}\nfetched_at: {json.dumps(fetched)}\n"
            f"source_tool: context.dev\nstatus: current\ntags: [synced-links, context-dev]\n---\n{heading}{body}\n")


def _write(path, text, replace):
    if replace:
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    else:
        tmp, fd = None, os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    if tmp:
        os.replace(tmp, path)


def sync(store, urls, out, client, *, keyless=False, force=False):
    """Fetch each URL into a note under out. Returns {"written", "skipped", "failed"} lists."""
    from .ledger import book
    from .write_receipts import record

    from .init_cmd import _ensure_private_store

    folder, done = book(store, "private"), {"written": [], "skipped": [], "failed": []}
    _ensure_private_store(store)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    for url in urls:
        path = note_path(out, url)
        exists = path.exists() or path.is_symlink()
        if exists and not force:
            done["skipped"].append(url)
            continue
        try:
            if exists and (path.is_symlink() or not _ours(path, url)):
                raise ValueError(f"{path.name} exists and was not written by sync-links; left it alone")
            _write(path, _note(url, *_fetch(client, url, keyless)), replace=exists)
        except Exception as error:
            from .redact import scrub

            done["failed"].append({"url": url, "reason": scrub(str(error))[:300]})
            record(folder, "sync_link", url, "failed", str(error))
            continue
        done["written"].append(str(path))
        record(folder, "sync_link", url, "applied")
    return done


def reindex(store, out):
    from . import cartridge_spec as spec
    from .ingest import parse_source

    bundle = spec.compile_bundle(store, BUNDLE, [parse_source(f"obsidian:{out}")], "private")
    try:
        if spec._pointer(spec._home(store, BUNDLE))["active"] == bundle.revision:
            spec.warm_index(bundle)
    except (OSError, ValueError):
        pass
    return bundle.manifest["counts"]["notes"]


def run(args):
    from .context_dev.api import ContextApiClient

    store = Path(args.store).expanduser().absolute()
    raw = list(args.url)
    if args.from_file:
        raw.append(Path(args.from_file).read_text(encoding="utf-8"))
    urls = article_urls(raw if raw else saved_links(store))
    out = Path(args.out).expanduser().absolute() if args.out else store / "synced-links"
    base = args.api_base.rstrip("/") if args.api_base else None
    client = (ContextApiClient(api_base=f"{base}/v1", reader_base=f"{base}/r", allow_loopback_http=True) if base
              else ContextApiClient())
    done = sync(store, urls, out, client, keyless=args.keyless, force=args.force)
    if not args.no_reindex and (done["written"] or any(out.glob("*.md"))):
        done["indexed_notes"] = reindex(store, out)
    if args.json:
        print(json.dumps(done))
        return 1 if done["failed"] else 0
    for path in done["written"]:
        print(f"wrote {path}")
    for failed in done["failed"]:
        print(f"failed {failed['url']}: {failed['reason']}")
    print(f"sync-links: {len(done['written'])} written, {len(done['skipped'])} already synced, "
          f"{len(done['failed'])} failed" + (f", {done['indexed_notes']} notes indexed" if "indexed_notes" in done
                                             else "") + f" ({out})")
    return 1 if done["failed"] else 0


def register(commands):
    import argparse

    from .hook_cmd import default_store

    sub = commands.add_parser("sync-links", help="turn saved links into local Markdown notes via Context.dev "
                                                 "(CONTEXT_DEV_API_KEY, OAuth, or --keyless), then reindex")
    sub.set_defaults(run=run)
    sub.add_argument("--store", default=str(default_store()), help=f"default: {default_store()}")
    sub.add_argument("--url", action="append", default=[], help="a link to sync (repeatable)")
    sub.add_argument("--from-file", help="sync every link found in this text file")
    sub.add_argument("--out", help="notes folder (default: STORE/synced-links)")
    sub.add_argument("--keyless", action="store_true", help="use the free keyless reader instead of the API")
    sub.add_argument("--force", action="store_true", help="fetch links that were already synced again")
    sub.add_argument("--no-reindex", action="store_true", help="write notes but do not rebuild the index")
    sub.add_argument("--json", action="store_true")
    sub.add_argument("--api-base", help=argparse.SUPPRESS)
