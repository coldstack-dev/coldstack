#!/usr/bin/env python3
"""Scrape or crawl web docs via Context.dev into a ColdMemory llm-wiki vault (raw/ + wiki/).

Pure Python 3.11+ standard library (zero external dependencies). Single/multi-URL scraping works
out of the box in Context.dev keyless mode, or with `CONTEXT_DEV_API_KEY` set in the environment.
Whole-site bounded crawling (`--crawl` via `/v1/web/crawl`) uses `CONTEXT_DEV_API_KEY`.
"""

import argparse
from datetime import datetime, timezone
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ENDPOINT = "https://api.context.dev/v1/web/scrape"
DEFAULT_CRAWL_ENDPOINT = "https://api.context.dev/v1/web/crawl"
DEFAULT_API_HOST = "api.context.dev"
DEFAULT_TIMEOUT = 30.0
DEFAULT_CRAWL_TIMEOUT = 90.0
DEFAULT_VAULT = "./context-vault"
DEFAULT_MAX_PAGES = 5
MAX_CRAWL_PAGES = 500
MAX_CRAWL_REGEX_LEN = 256
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_CRAWL_RESPONSE_BYTES = 50 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SLUG_SAFE = re.compile(r"[^a-z0-9]+")
_FIRST_H1 = re.compile(r"^\s*#\s+(.+?)\s*$", re.M)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects on POST API calls so credentials and requests cannot be redirected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"refusing HTTP {code} redirect from API endpoint",
            headers,
            fp,
        )


def validate_http_url(raw_url, *, label="URL"):
    """Validate an http(s) URL with a valid host/port and no userinfo or control characters."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"{label} must be a non-empty http(s) URL")
    url = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError(f"{label} must not contain control characters")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"{label} must use http:// or https://: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{label} must not include embedded userinfo credentials")
    if not parts.hostname:
        raise ValueError(f"{label} must include a valid hostname: {url!r}")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port: {url!r}") from exc
    return url


def validate_endpoint_for_auth(endpoint, *, keyed, allow_custom_endpoint=False):
    """Ensure API keys are sent only over HTTPS to api.context.dev unless explicitly allowed."""
    clean = validate_http_url(endpoint, label="endpoint")
    parts = urllib.parse.urlsplit(clean)
    host = (parts.hostname or "").lower()
    is_loopback = host in _LOOPBACK_HOSTS
    if not keyed:
        if parts.scheme != "https" and not (allow_custom_endpoint and is_loopback):
            raise ValueError("endpoint must use https:// (or pass --allow-custom-endpoint for local loopback testing)")
        return clean
    if parts.scheme != "https" and not (allow_custom_endpoint and is_loopback):
        raise ValueError("refusing to send CONTEXT_DEV_API_KEY over non-HTTPS endpoint")
    if host != DEFAULT_API_HOST and not allow_custom_endpoint:
        raise ValueError(
            f"refusing to send CONTEXT_DEV_API_KEY to custom host {host!r} without --allow-custom-endpoint"
        )
    return clean


def slug_for_url(url):
    """Build a deterministic, collision-resistant Markdown filename stem for `url`."""
    parts = urllib.parse.urlsplit(url)
    raw = f"{parts.hostname or ''}{parts.path}".lower()
    base = _SLUG_SAFE.sub("-", raw).strip("-")[:56].strip("-") or "page"
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]
    return f"{base}-{digest}"


def _clean_scalar(value):
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", value).strip()


def _scrub_secret(text, token):
    if token and isinstance(text, str):
        return text.replace(token, "[REDACTED]")
    return text


def _post_json(
    endpoint,
    req_payload,
    *,
    label_url,
    api_key=None,
    allow_custom_endpoint=False,
    timeout=DEFAULT_TIMEOUT,
    max_bytes=MAX_RESPONSE_BYTES,
):
    token = (api_key or "").strip()
    clean_endpoint = validate_endpoint_for_auth(
        endpoint,
        keyed=bool(token),
        allow_custom_endpoint=allow_custom_endpoint,
    )
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("--timeout must be a finite positive number")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "coldmemory-context-dev-example/0.2",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        clean_endpoint,
        data=json.dumps(req_payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler)
    started = time.perf_counter()
    try:
        with opener.open(req, timeout=float(timeout)) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"Context.dev response exceeded {max_bytes} bytes for {label_url}")
            text = _scrub_secret(raw.decode("utf-8"), token)
            body = json.loads(text)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_bytes = exc.read(4096)
            err_text = err_bytes.decode("utf-8", errors="replace").strip()
            try:
                parsed = json.loads(err_text)
                if isinstance(parsed, dict):
                    detail = str(parsed.get("message") or parsed.get("error") or err_text)
                else:
                    detail = err_text
            except ValueError:
                detail = err_text
        except OSError:
            detail = exc.reason or f"HTTP {exc.code}"
        detail = _scrub_secret(detail, token)
        raise OSError(f"Context.dev HTTP {exc.code} for {label_url}: {detail[:240]}") from None
    except urllib.error.URLError as exc:
        reason = _scrub_secret(str(exc.reason), token)
        raise OSError(f"Context.dev request failed for {label_url}: {reason}") from None

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    return body, elapsed_ms


def extract_scrape_result(body, requested_url, *, api_key=None):
    """Extract normalized Markdown content and metadata from a Context.dev /v1/web/scrape response."""
    if not isinstance(body, dict):
        raise ValueError("Context.dev response must be a JSON object")

    token = (api_key or "").strip()
    md_field = body.get("markdown")
    markdown_text = None
    if isinstance(md_field, str) and md_field.strip():
        markdown_text = md_field
    elif isinstance(md_field, dict):
        if md_field.get("success") is False:
            reason = _scrub_secret(
                str(md_field.get("error") or md_field.get("message") or "markdown extraction failed"),
                token,
            )
            raise ValueError(f"Context.dev markdown scrape failed for {requested_url}: {reason}")
        data = md_field.get("data")
        if isinstance(data, str) and data.strip():
            markdown_text = data
        elif isinstance(data, dict):
            for key in ("markdown", "content", "text"):
                candidate = data.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    markdown_text = candidate
                    break
    if not isinstance(markdown_text, str) or not markdown_text.strip():
        raise ValueError(f"Context.dev returned empty markdown for {requested_url}")

    markdown_text = _scrub_secret(markdown_text, token)
    meta = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
    raw_title = _clean_scalar(_scrub_secret(meta.get("title") or "", token))
    if not raw_title:
        m = _FIRST_H1.search(markdown_text)
        raw_title = _clean_scalar(m.group(1)) if m else _clean_scalar(urllib.parse.urlsplit(requested_url).hostname or "")

    canonical_raw = _clean_scalar(_scrub_secret(body.get("url") or "", token))
    try:
        canonical_url = validate_http_url(canonical_raw, label="response URL") if canonical_raw else requested_url
    except ValueError:
        canonical_url = requested_url
    cache_meta = body.get("cache_metadata") if isinstance(body.get("cache_metadata"), dict) else {}
    return {
        "title": raw_title or "Untitled Page",
        "source_url": canonical_url,
        "markdown": markdown_text.strip(),
        "request_id": _clean_scalar(_scrub_secret(body.get("request_id") or "", token)) or None,
        "cache_status": _clean_scalar(_scrub_secret(cache_meta.get("status") or "", token)) or None,
    }


def extract_crawl_results(body, start_url, *, api_key=None):
    """Extract normalized page results from a Context.dev /v1/web/crawl response."""
    if not isinstance(body, dict):
        raise ValueError("Context.dev crawl response must be a JSON object")
    raw_results = body.get("results")
    if not isinstance(raw_results, list):
        raise ValueError(f"Context.dev crawl response missing results list for {start_url}")

    token = (api_key or "").strip()
    pages = []
    skipped = 0
    for item in raw_results:
        if not isinstance(item, dict):
            skipped += 1
            continue
        md = item.get("markdown")
        if not isinstance(md, str) or not md.strip():
            skipped += 1
            continue
        md = _scrub_secret(md, token).strip()
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        page_url_raw = _clean_scalar(_scrub_secret(meta.get("url") or "", token))
        try:
            page_url = validate_http_url(page_url_raw, label="crawled URL") if page_url_raw else start_url
        except ValueError:
            page_url = start_url
        title = _clean_scalar(_scrub_secret(meta.get("title") or "", token))
        if not title:
            m = _FIRST_H1.search(md)
            title = _clean_scalar(m.group(1)) if m else _clean_scalar(urllib.parse.urlsplit(page_url).hostname or "")
        depth = meta.get("crawlDepth")
        pages.append({
            "title": title or "Untitled Page",
            "source_url": page_url,
            "markdown": md,
            "crawl_depth": depth if isinstance(depth, int) and not isinstance(depth, bool) else None,
            "cache_status": None,
        })
    return {
        "partial": bool(body.get("partial", False)),
        "pages": pages,
        "skipped": skipped,
    }


def scrape_url(
    url,
    *,
    api_key=None,
    endpoint=DEFAULT_ENDPOINT,
    allow_custom_endpoint=False,
    timeout=DEFAULT_TIMEOUT,
    max_age_ms=None,
):
    """Call POST /v1/web/scrape on Context.dev (keyless when `api_key` is None/empty)."""
    clean_url = validate_http_url(url, label="URL")
    req_payload = {
        "url": clean_url,
        "formats": {"markdown": True},
        "sharedParams": {"mainContentOnly": True},
    }
    if max_age_ms is not None:
        if isinstance(max_age_ms, bool) or not isinstance(max_age_ms, int) or max_age_ms < 0:
            raise ValueError("--max-age-ms must be a non-negative integer")
        req_payload["maxAgeMs"] = max_age_ms

    body, elapsed_ms = _post_json(
        endpoint,
        req_payload,
        label_url=clean_url,
        api_key=api_key,
        allow_custom_endpoint=allow_custom_endpoint,
        timeout=timeout,
        max_bytes=MAX_RESPONSE_BYTES,
    )
    result = extract_scrape_result(body, clean_url, api_key=api_key)
    result["scrape_ms"] = elapsed_ms
    return result


def _validate_regex_arg(value, flag_name):
    if not isinstance(value, str) or not value or len(value) > MAX_CRAWL_REGEX_LEN:
        raise ValueError(f"{flag_name} must be a non-empty string of at most {MAX_CRAWL_REGEX_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{flag_name} must not contain control characters")
    return value


def crawl_url(
    url,
    *,
    api_key,
    max_pages=DEFAULT_MAX_PAGES,
    max_depth=None,
    url_regex=None,
    exclude_url_regex=None,
    endpoint=DEFAULT_CRAWL_ENDPOINT,
    allow_custom_endpoint=False,
    timeout=DEFAULT_CRAWL_TIMEOUT,
    max_age_ms=None,
):
    """Call POST /v1/web/crawl on Context.dev with bounded page/depth controls (requires CONTEXT_DEV_API_KEY)."""
    token = (api_key or "").strip()
    if not token:
        raise ValueError("--crawl requires CONTEXT_DEV_API_KEY to be set in the environment")
    clean_url = validate_http_url(url, label="URL")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not (1 <= max_pages <= MAX_CRAWL_PAGES):
        raise ValueError(f"--max-pages must be an integer between 1 and {MAX_CRAWL_PAGES}")

    req_payload = {
        "url": clean_url,
        "maxPages": max_pages,
        "useMainContentOnly": True,
    }
    if max_depth is not None:
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
            raise ValueError("--max-depth must be a non-negative integer")
        req_payload["maxDepth"] = max_depth
    if url_regex is not None:
        req_payload["urlRegex"] = _validate_regex_arg(url_regex, "--url-regex")
    if exclude_url_regex is not None:
        req_payload["excludeUrlRegex"] = _validate_regex_arg(exclude_url_regex, "--exclude-url-regex")
    if max_age_ms is not None:
        if isinstance(max_age_ms, bool) or not isinstance(max_age_ms, int) or max_age_ms < 0:
            raise ValueError("--max-age-ms must be a non-negative integer")
        req_payload["maxAgeMs"] = max_age_ms

    body, elapsed_ms = _post_json(
        endpoint,
        req_payload,
        label_url=clean_url,
        api_key=token,
        allow_custom_endpoint=allow_custom_endpoint,
        timeout=timeout,
        max_bytes=MAX_CRAWL_RESPONSE_BYTES,
    )
    extracted = extract_crawl_results(body, clean_url, api_key=token)
    extracted["crawl_ms"] = elapsed_ms
    return extracted


def render_markdown_note(result, *, fetched_at):
    """Format scraped/crawled Markdown with YAML-quoted frontmatter scalars for ColdMemory ingestion."""
    title = _clean_scalar(result["title"]) or "Untitled Page"
    source_url = _clean_scalar(result["source_url"])
    stamp = _clean_scalar(fetched_at)
    lines = [
        "---",
        f"title: {json.dumps(title, ensure_ascii=False)}",
        f"source_url: {json.dumps(source_url, ensure_ascii=False)}",
        f"fetched_at: {json.dumps(stamp, ensure_ascii=False)}",
        'fetched_via: "context.dev"',
        "---",
        "",
    ]
    body = result["markdown"].lstrip("\n")
    if not body.startswith("# "):
        lines += [f"# {title}", ""]
    lines.append(body.rstrip("\n"))
    return "\n".join(lines) + "\n"


def _dir_open_flags():
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _is_symlink_at(name, dir_fd=None):
    try:
        info = os.lstat(name) if dir_fd is None else os.lstat(name, dir_fd=dir_fd)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode)


def _open_non_symlink_dir(path, *, mode=0o700, dir_fd=None, display_path=None):
    """Open (creating if absent) a directory without following symlinks."""
    shown = str(display_path or path)
    flags = _dir_open_flags()
    if dir_fd is None:
        p = Path(path).absolute()
        if p.is_symlink():
            raise ValueError(f"refusing symlinked directory: {shown}")
        if not p.exists():
            p.mkdir(mode=mode, parents=True, exist_ok=True)
            os.chmod(p, mode)
        try:
            return os.open(p, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR) and _is_symlink_at(p):
                raise ValueError(f"refusing symlinked directory: {shown}") from exc
            if exc.errno == errno.ENOTDIR:
                raise ValueError(f"expected a directory, found a file: {shown}") from exc
            raise
    try:
        os.mkdir(path, mode, dir_fd=dir_fd)
    except FileExistsError:
        pass
    try:
        return os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and _is_symlink_at(path, dir_fd=dir_fd):
            raise ValueError(f"refusing symlinked directory: {shown}") from exc
        if exc.errno == errno.ENOTDIR:
            raise ValueError(f"expected a directory, found a file: {shown}") from exc
        raise


def _write_atomic_in_dir_fd(dir_fd, filename, text, *, display_path):
    """Atomically write a 0600 regular file inside verified `dir_fd` without following symlinks."""
    try:
        info = os.lstat(filename, dir_fd=dir_fd)
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"refusing symlinked file: {display_path}")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing non-regular target file: {display_path}")
    except FileNotFoundError:
        pass

    data = text.encode("utf-8")
    tmp_name = None
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(16):
        candidate = f".{filename}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_name is None:
        raise OSError(f"unable to allocate temporary file for {display_path}")

    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            info = os.lstat(filename, dir_fd=dir_fd)
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"refusing symlinked file: {display_path}")
        except FileNotFoundError:
            pass
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _coldmemory_argv(*, which=shutil.which, python=sys.executable):
    found = which("coldmemory")
    if found:
        return [found]
    return [python, "-m", "coldmemory"]


def _default_store_path(env=None):
    env_map = os.environ if env is None else env
    xdg = env_map.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".local" / "share"
    return (base / "coldmemory").absolute()


def run(args, *, env=None, stdout=None, which=shutil.which, python=sys.executable):
    out = sys.stdout if stdout is None else stdout
    env_map = os.environ if env is None else env
    started = time.perf_counter()

    is_crawl = bool(getattr(args, "crawl", False))
    crawl_only_set = any([
        getattr(args, "max_pages", None) is not None,
        getattr(args, "max_depth", None) is not None,
        getattr(args, "url_regex", None) is not None,
        getattr(args, "exclude_url_regex", None) is not None,
    ])
    if crawl_only_set and not is_crawl:
        raise ValueError("--max-pages, --max-depth, --url-regex, and --exclude-url-regex require --crawl")

    endpoint = args.endpoint or (DEFAULT_CRAWL_ENDPOINT if is_crawl else DEFAULT_ENDPOINT)
    timeout = args.timeout if args.timeout is not None else (DEFAULT_CRAWL_TIMEOUT if is_crawl else DEFAULT_TIMEOUT)

    vault_dir = Path(args.vault).expanduser().absolute()
    raw_dir = vault_dir / "raw"
    wiki_dir = vault_dir / "wiki"

    api_key = env_map.get("CONTEXT_DEV_API_KEY", "").strip()
    mode = "keyed" if api_key else "keyless"
    fetched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    vault_fd = _open_non_symlink_dir(vault_dir, mode=0o700, display_path=vault_dir)
    raw_fd = None
    wiki_fd = None
    files = []
    seen_files = set()
    crawl_runs = []
    try:
        raw_fd = _open_non_symlink_dir("raw", mode=0o700, dir_fd=vault_fd, display_path=raw_dir)
        wiki_fd = _open_non_symlink_dir("wiki", mode=0o700, dir_fd=vault_fd, display_path=wiki_dir)
        os.close(wiki_fd)
        wiki_fd = None

        if is_crawl:
            max_pages = DEFAULT_MAX_PAGES if args.max_pages is None else args.max_pages
            for start_url in args.urls:
                crawled = crawl_url(
                    start_url,
                    api_key=api_key,
                    max_pages=max_pages,
                    max_depth=args.max_depth,
                    url_regex=args.url_regex,
                    exclude_url_regex=args.exclude_url_regex,
                    endpoint=endpoint,
                    allow_custom_endpoint=bool(getattr(args, "allow_custom_endpoint", False)),
                    timeout=timeout,
                    max_age_ms=args.max_age_ms,
                )
                crawl_runs.append({
                    "start_url": start_url,
                    "pages_returned": len(crawled["pages"]),
                    "skipped": crawled["skipped"],
                    "partial": crawled["partial"],
                    "crawl_ms": crawled["crawl_ms"],
                })
                for page in crawled["pages"]:
                    filename = f"{slug_for_url(page['source_url'])}.md"
                    if filename in seen_files:
                        continue
                    seen_files.add(filename)
                    dest = raw_dir / filename
                    note_text = render_markdown_note(page, fetched_at=fetched_at)
                    _write_atomic_in_dir_fd(raw_fd, filename, note_text, display_path=dest)
                    files.append({
                        "requested_url": start_url,
                        "source_url": page["source_url"],
                        "title": page["title"],
                        "path": str(dest),
                        "relative_path": f"raw/{filename}",
                        "bytes": len(note_text.encode("utf-8")),
                        "scrape_ms": crawled["crawl_ms"],
                        "crawl_depth": page["crawl_depth"],
                        "cache_status": None,
                    })
            if not files:
                raise ValueError("Context.dev crawl returned 0 non-empty Markdown pages")
        else:
            for raw_url in args.urls:
                scraped = scrape_url(
                    raw_url,
                    api_key=api_key or None,
                    endpoint=endpoint,
                    allow_custom_endpoint=bool(getattr(args, "allow_custom_endpoint", False)),
                    timeout=timeout,
                    max_age_ms=args.max_age_ms,
                )
                filename = f"{slug_for_url(scraped['source_url'])}.md"
                dest = raw_dir / filename
                note_text = render_markdown_note(scraped, fetched_at=fetched_at)
                _write_atomic_in_dir_fd(raw_fd, filename, note_text, display_path=dest)
                files.append({
                    "requested_url": raw_url,
                    "source_url": scraped["source_url"],
                    "title": scraped["title"],
                    "path": str(dest),
                    "relative_path": f"raw/{filename}",
                    "bytes": len(note_text.encode("utf-8")),
                    "scrape_ms": scraped["scrape_ms"],
                    "cache_status": scraped["cache_status"],
                })
    finally:
        if wiki_fd is not None:
            os.close(wiki_fd)
        if raw_fd is not None:
            os.close(raw_fd)
        os.close(vault_fd)

    store_path = (
        Path(args.store).expanduser().absolute()
        if args.store
        else _default_store_path(env_map)
    )
    cm_argv = _coldmemory_argv(which=which, python=python)
    sub_env = dict(env_map)
    sub_env.pop("CONTEXT_DEV_API_KEY", None)

    init_info = None
    if args.init:
        init_cmd = [*cm_argv, "init", "--preset", "llm-wiki", str(vault_dir), "--store", str(store_path)]
        t0 = time.perf_counter()
        res = subprocess.run(init_cmd, capture_output=True, text=True, check=False, env=sub_env)
        if res.returncode != 0:
            detail = _scrub_secret((res.stderr or res.stdout or "").strip(), api_key)
            raise OSError(f"{shlex.join(init_cmd)} failed: {detail}")
        init_info = {
            "command": init_cmd,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "stdout": _scrub_secret(res.stdout.strip(), api_key),
        }

    ask_info = None
    if args.ask:
        ask_cmd = [*cm_argv, "ask", "--local-unsigned", "--store", str(store_path), "--", args.ask]
        t0 = time.perf_counter()
        res = subprocess.run(ask_cmd, capture_output=True, text=True, check=False, env=sub_env)
        if res.returncode != 0:
            detail = _scrub_secret((res.stderr or res.stdout or "").strip(), api_key)
            raise OSError(f"{shlex.join(ask_cmd)} failed: {detail}")
        ask_info = {
            "command": ask_cmd,
            "query": args.ask,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "stdout": _scrub_secret(res.stdout.strip(), api_key),
        }

    total_ms = round((time.perf_counter() - started) * 1000.0, 1)
    payload = {
        "operation": "crawl" if is_crawl else "scrape",
        "mode": mode,
        "endpoint": endpoint,
        "vault": str(vault_dir),
        "store": str(store_path),
        "files": files,
        "crawl_runs": crawl_runs,
        "init": init_info,
        "ask": ask_info,
        "elapsed_ms": total_ms,
    }

    if args.json:
        print(json.dumps(payload, indent=2), file=out)
        return 0

    verb = "Crawled" if is_crawl else "Scraped"
    print(f"{verb} {len(files)} page(s) via Context.dev ({mode} mode) into {raw_dir} ({total_ms:.1f} ms)", file=out)
    for item in files:
        extra = ""
        if item.get("cache_status"):
            extra = f", cache={item['cache_status']}"
        elif item.get("crawl_depth") is not None:
            extra = f", depth={item['crawl_depth']}"
        print(
            f"  - {item['relative_path']} ({item['bytes']} B{extra}) <- {item['source_url']}",
            file=out,
        )
    if init_info:
        print(f"\nColdMemory indexed vault ({init_info['elapsed_ms']:.1f} ms) -> store {store_path}", file=out)
    if ask_info:
        print(f"\nColdMemory ask ({ask_info['elapsed_ms']:.1f} ms): {ask_info['query']}", file=out)
        print(ask_info["stdout"], file=out)
    if not init_info:
        print("\nNext steps:", file=out)
        print(f"  coldmemory init --preset llm-wiki {shlex.quote(str(vault_dir))} --store {shlex.quote(str(store_path))}", file=out)
        print(f"  coldmemory ask --local-unsigned --store {shlex.quote(str(store_path))} \"<your question>\"", file=out)
    if files:
        first_file = shlex.quote(files[0]["path"])
        print(f"\nTest instant forget:\n  rm {first_file} && coldmemory ask --local-unsigned --store {shlex.quote(str(store_path))} \"<same question>\"", file=out)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ingest_urls.py",
        description="Scrape or crawl web docs with Context.dev into a ColdMemory llm-wiki vault (raw/ + wiki/).",
    )
    parser.add_argument("urls", nargs="+", help="one or more http(s) URLs to scrape (or start URLs with --crawl)")
    parser.add_argument("--vault", default=DEFAULT_VAULT, help=f"target vault directory (default: {DEFAULT_VAULT})")
    parser.add_argument("--store", help="ColdMemory store directory (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    parser.add_argument("--init", action="store_true", help="compile/index the vault with `coldmemory init --preset llm-wiki`")
    parser.add_argument("--ask", help="run `coldmemory ask --local-unsigned` with this query after scraping/crawling")
    parser.add_argument("--crawl", action="store_true", help="crawl linked pages via Context.dev /v1/web/crawl (requires CONTEXT_DEV_API_KEY)")
    parser.add_argument("--max-pages", type=int, default=None, help=f"with --crawl, max pages to crawl (1-{MAX_CRAWL_PAGES}, default: {DEFAULT_MAX_PAGES})")
    parser.add_argument("--max-depth", type=int, default=None, help="with --crawl, max link depth from start URL (0 = start URL only)")
    parser.add_argument("--url-regex", default=None, help="with --crawl, only follow URLs matching this regex")
    parser.add_argument("--exclude-url-regex", default=None, help="with --crawl, exclude URLs matching this regex")
    parser.add_argument("--endpoint", default=None, help="override Context.dev endpoint (default: /v1/web/scrape or /v1/web/crawl)")
    parser.add_argument(
        "--allow-custom-endpoint",
        action="store_true",
        help="allow sending requests (including CONTEXT_DEV_API_KEY) to a non-default HTTPS host or local loopback test server",
    )
    parser.add_argument("--timeout", type=float, default=None, help="HTTP timeout in seconds (default: 30 scrape, 90 crawl)")
    parser.add_argument("--max-age-ms", type=int, default=None, help="optional Context.dev cache maxAgeMs (0 forces fresh fetch)")
    parser.add_argument("--json", action="store_true", help="emit structured JSON output")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError) as error:
        sys.exit(f"ingest_urls: {error}")


if __name__ == "__main__":
    raise SystemExit(main())
