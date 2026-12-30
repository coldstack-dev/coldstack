"""Watchlist scanner: find new GGUF uploads derived from watched base models on the Hugging Face Hub
and scan each file's metadata (chat templates included) with byte-range reads, never the weights.

Each pass lists the most recently modified GGUF repos tagged with a watched base model, skips repos
whose commit SHA is already in the state file, reads only the GGUF header of every `.gguf` file at that
pinned commit, runs the chat-template and metadata checks of `scan` on it and writes a JSON + Markdown receipt.
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__, gguf, scan

ENDPOINT = "https://huggingface.co"
USER_AGENT = f"cold-loader/{__version__} (gguf-watchlist-scanner)"
RECEIPT_SCHEMA = "cold-cartridge/watch-receipt/v1"
FIXED_HEADER = 24  # magic, version, tensor count, metadata count
MAX_FETCH = 4 << 20
JSON_LIMIT = 32 << 20
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SHARD_RE = re.compile(r"-(\d{5})-of-\d{5}\.gguf$", re.I)
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")
SECRETISH_RE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
URL_HOST_RE = re.compile(r"\b(https?)://([^/\s'\"<>]+)", re.I)
SNIPPET_LIMIT = 200


class WatchError(Exception):
    pass


class _HubRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to the Hugging Face hosts `scan --hf` allows."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            scan._validate_hf_url(newurl)
        except ValueError as exc:
            raise WatchError(f"refused redirect from {_short(req.full_url)}: {exc}") from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_urlopen = urllib.request.build_opener(_HubRedirects()).open


class HubClient:
    """Minimal rate-limited Hugging Face Hub HTTP client (public, unauthenticated reads only)."""

    def __init__(self, *, endpoint: str = ENDPOINT, min_interval: float = 1.0, retries: int = 3,
                 timeout: float = 30.0, opener: Callable | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.endpoint = endpoint.rstrip("/")
        self.min_interval, self.retries, self.timeout = min_interval, retries, timeout
        self.opener, self.sleep, self.clock = opener or _urlopen, sleep, clock
        self._last: float | None = None
        self.requests = 0

    def _open(self, url: str, headers: dict[str, str], limit: int) -> tuple[int, Any, bytes]:
        for attempt in range(self.retries + 1):
            if self._last is not None:
                wait = self.min_interval - (self.clock() - self._last)
                if wait > 0:
                    self.sleep(wait)
            self._last = self.clock()
            self.requests += 1
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
            try:
                with self.opener(req, timeout=self.timeout) as resp:
                    return resp.status, resp.headers, resp.read(limit)
            except urllib.error.HTTPError as exc:
                if exc.code not in RETRY_STATUSES or attempt == self.retries:
                    raise WatchError(f"HTTP {exc.code} for {_short(url)}") from None
                self.sleep(_retry_after(exc.headers, self.min_interval * 2 ** (attempt + 1)))
            except (urllib.error.URLError, OSError) as exc:
                if attempt == self.retries:
                    raise WatchError(f"network error for {_short(url)}: {getattr(exc, 'reason', exc)}") from None
                self.sleep(self.min_interval * 2 ** (attempt + 1))
        raise WatchError(f"giving up on {_short(url)}")

    def get_json(self, path: str, params: list[tuple[str, str]] | None = None) -> Any:
        url = f"{self.endpoint}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")
        _status, _headers, body = self._open(url, {"Accept": "application/json"}, JSON_LIMIT)
        try:
            return json.loads(body)
        except ValueError:
            raise WatchError(f"invalid JSON from {_short(url)}") from None

    def get_range(self, url: str, start: int, end: int) -> tuple[bytes, int]:
        """Fetch bytes [start, end] and return them with the total file size."""
        status, headers, body = self._open(url, {"Range": f"bytes={start}-{end}"}, end - start + 1)
        if status == 206:
            m = re.fullmatch(r"bytes (\d+)-\d+/(\d+)", headers.get("Content-Range", "").strip())
            if not m or int(m.group(1)) != start:
                raise WatchError(f"bad Content-Range from {_short(url)}")
            return body, int(m.group(2))
        if status == 200 and start == 0 and headers.get("Content-Length", "").isdigit():
            return body, int(headers["Content-Length"])
        raise WatchError(f"server ignored byte range for {_short(url)} (HTTP {status})")


class RemoteFile:
    """Forward-only view of a remote GGUF that fetches only bytes known to belong to its header.

    Before each read, the parser calls `expect` with the fewest header bytes that must still follow, worked out from the
    entry counts and string lengths it has already read. No range asks for more than that, so a request ends before the
    tensor data however small the file is.
    """

    def __init__(self, client: HubClient, url: str):
        self.client, self.url, self.pos, self.ahead, self.start = client, url, 0, 0, 0
        self.buf, self.size = client.get_range(url, 0, FIXED_HEADER - 1)
        self.fetched = len(self.buf)

    def expect(self, n: int) -> None:
        self.ahead = min(n, MAX_FETCH)

    def read(self, n: int) -> bytes:
        end, buffered = min(self.pos + n, self.size), self.start + len(self.buf)
        if end > max(self.pos, buffered):
            stop = min(max(end, self.pos + self.ahead), self.size)
            data, _size = self.client.get_range(self.url, max(self.pos, buffered), stop - 1)
            self.buf, self.start = self.buf[self.pos - self.start:] + data, self.pos
            self.fetched += len(data)
        chunk = self.buf[self.pos - self.start:end - self.start]
        self.pos += len(chunk)
        return chunk

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self.pos, os.SEEK_END: self.size}[whence]
        self.pos = base + offset
        return self.pos

    def tell(self) -> int:
        return self.pos


def _short(url: str) -> str:
    return url.split("?", 1)[0]


def _retry_after(headers: Any, default: float) -> float:
    value = str(headers.get("Retry-After", "")).strip() if headers is not None else ""
    return min(float(value), 300.0) if value.isdigit() else default


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_watchlist(spec: str) -> list[str]:
    """Read base model IDs from a file (one per line, `#` comments) or a comma-separated list."""
    p = Path(spec)
    text = p.read_text(encoding="utf-8") if p.is_file() else spec.replace(",", "\n")
    bases = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if not REPO_RE.fullmatch(entry):
            raise ValueError(f"invalid base model id in watchlist: {entry!r}")
        if entry not in bases:
            bases.append(entry)
    if not bases:
        raise ValueError("watchlist is empty")
    return bases


def load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"repos": {}}
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or not isinstance(state.get("repos"), dict):
        raise ValueError(f"invalid watch state file: {path}")
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def gguf_files(siblings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """GGUF files worth scanning: every single-file GGUF and the first shard of split GGUFs."""
    out = []
    for s in siblings:
        name = s.get("rfilename", "")
        if not name.lower().endswith(".gguf"):
            continue
        shard = SHARD_RE.search(name)
        if shard and int(shard.group(1)) != 1:
            continue
        out.append(s)
    return out


def redact(text: str) -> str:
    """Make a matched excerpt safe to share: escape controls, defang URLs, mask long tokens, truncate."""
    s = scan._sanitize_terminal(text)
    s = URL_HOST_RE.sub(lambda m: f"{m.group(1).lower().replace('http', 'hxxp')}://{m.group(2).replace('.', '[.]')}", s)
    s = scan.SCHEMELESS_HOST_RE.sub(lambda m: m.group(0).replace(".", "[.]"), s)
    s = SECRETISH_RE.sub(lambda m: f"[redacted {len(m.group(0))} chars]", s)
    return s if len(s) <= SNIPPET_LIMIT else s[:SNIPPET_LIMIT] + "…"


def scan_remote_file(client: HubClient, repo: str, commit: str, sibling: dict[str, Any]) -> dict[str, Any]:
    name = sibling["rfilename"]
    url = f"{client.endpoint}/{repo}/resolve/{commit}/{urllib.parse.quote(name)}"
    remote = RemoteFile(client, url)
    try:
        index = gguf.read_index(remote, metadata_only=True)
    except ValueError as exc:
        raise WatchError(f"unreadable GGUF header: {exc}") from None
    fields = index.fields
    is_lora = fields.get("general.type") == "adapter" or fields.get("adapter.type") == "lora"
    findings: list[dict[str, Any]] = []
    template_keys = scan._scan_gguf_metadata(index, is_lora=is_lora, findings=findings)
    severities = {f["severity"] for f in findings}
    flagged = bool(severities & {"CRITICAL", "HIGH"})
    return {
        "repo": repo,
        "commit": commit,
        "file": name,
        "url": url,
        "sha256": (sibling.get("lfs") or {}).get("sha256"),
        "size": remote.size,
        "header_bytes_fetched": remote.fetched,
        "chat_template_keys": template_keys,
        "status": "FLAGGED" if flagged else ("WARN" if findings else "CLEAN"),
        "severity": next((s for s in SEVERITY_ORDER if s in severities), None),
        "rule_ids": sorted({f["code"] for f in findings}),
        "findings": [
            {"rule_id": f["code"], "severity": f["severity"], "location": scan._sanitize_terminal(f["location"]),
             "snippet": redact(f.get("excerpt") or f["detail"])}
            for f in findings
        ],
        "scanned_at": _now(),
    }


def run_pass(client: HubClient, bases: list[str], state_path: Path, *, limit: int = 50,
             log: Callable[[str], None] = lambda _m: None) -> dict[str, Any]:
    state = load_state(state_path)
    seen: dict[str, str] = state["repos"]
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    repos_checked: list[str] = []
    started = _now()
    for base in bases:
        try:
            listing = client.get_json("/api/models", [
                ("filter", "gguf"), ("filter", f"base_model:{base}"), ("sort", "lastModified"),
                ("direction", "-1"), ("limit", str(limit)), ("expand[]", "sha"),
            ])
        except WatchError as exc:
            errors.append({"base_model": base, "error": str(exc)})
            log(f"ERROR {base}: {exc}")
            continue
        for item in listing if isinstance(listing, list) else []:
            repo, commit = item.get("id"), item.get("sha")
            if not isinstance(repo, str) or not REPO_RE.fullmatch(repo) or repo in repos_checked:
                continue
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                continue
            if seen.get(repo) == commit:
                continue
            repos_checked.append(repo)
            try:
                info = client.get_json(f"/api/models/{repo}/revision/{commit}", [("blobs", "true")])
                files = gguf_files(info.get("siblings") or [])
            except (WatchError, AttributeError) as exc:
                errors.append({"repo": repo, "commit": commit, "error": str(exc)})
                log(f"ERROR {repo}@{commit[:12]}: {exc}")
                continue
            ok = True
            for sibling in files:
                try:
                    res = scan_remote_file(client, repo, commit, sibling)
                except WatchError as exc:
                    ok = False
                    errors.append({"repo": repo, "commit": commit, "file": sibling["rfilename"], "error": str(exc)})
                    log(f"ERROR {repo}/{sibling['rfilename']}: {exc}")
                    continue
                results.append(res)
                log(f"{res['status']:7} {repo}/{res['file']}@{commit[:12]}"
                    + (f" [{', '.join(res['rule_ids'])}]" if res["rule_ids"] else ""))
            if ok:
                seen[repo] = commit
                save_state(state_path, state)
    statuses = [r["status"] for r in results]
    return {
        "schema": RECEIPT_SCHEMA,
        "scanner": f"cold-loader {__version__}",
        "started_at": started,
        "finished_at": _now(),
        "watchlist": bases,
        "summary": {
            "repos_checked": len(repos_checked),
            "files_scanned": len(results),
            "flagged": statuses.count("FLAGGED"),
            "warn": statuses.count("WARN"),
            "clean": statuses.count("CLEAN"),
            "errors": len(errors),
            "http_requests": client.requests,
        },
        "results": results,
        "errors": errors,
    }


def _cell(text: Any) -> str:
    return html.escape(str(text)).replace("|", "&#124;")


def receipt_markdown(receipt: dict[str, Any]) -> str:
    s = receipt["summary"]
    lines = [
        "# GGUF watchlist scan receipt",
        "",
        f"- Scanner: {receipt['scanner']} (schema `{receipt['schema']}`)",
        f"- Window: {receipt['started_at']} to {receipt['finished_at']}",
        f"- Watched base models: {', '.join(f'`{b}`' for b in receipt['watchlist'])}",
        f"- Result: {s['files_scanned']} files in {s['repos_checked']} repos; "
        f"{s['flagged']} flagged, {s['warn']} warn, {s['clean']} clean, {s['errors']} errors",
        "",
        "Only GGUF headers were read (HTTP byte ranges); no weights were downloaded. Each entry is pinned to a "
        "commit; download that exact file and run `cold-cartridge scan <file>` to reproduce it. "
        "Snippets are redacted: URLs are defanged and long tokens masked.",
    ]
    flagged = [r for r in receipt["results"] if r["status"] != "CLEAN"]
    if flagged:
        lines += ["", "## Findings"]
        for r in flagged:
            lines += [
                "",
                f"### {r['status']} ({r['severity']}): <code>{_cell(r['repo'])}/{_cell(r['file'])}</code>",
                "",
                f"- Commit: `{r['commit']}`",
                f"- File SHA-256: `{r['sha256'] or 'unknown'}`",
                f"- Pinned URL: <code>{_cell(r['url'])}</code>",
                f"- Rules: {', '.join(f'`{x}`' for x in r['rule_ids'])}",
                f"- Scanned at: {r['scanned_at']}",
                "",
                "| Severity | Rule | Location | Redacted snippet |",
                "| --- | --- | --- | --- |",
            ]
            lines += [f"| {f['severity']} | `{f['rule_id']}` | <code>{_cell(f['location'])}</code> | "
                      f"<code>{_cell(f['snippet'])}</code> |" for f in r["findings"]]
    clean = [r for r in receipt["results"] if r["status"] == "CLEAN"]
    if clean:
        lines += ["", "## Clean", "", "| Repo | File | Commit | File SHA-256 |", "| --- | --- | --- | --- |"]
        lines += [f"| <code>{_cell(r['repo'])}</code> | <code>{_cell(r['file'])}</code> | `{r['commit'][:12]}` | "
                  f"`{r['sha256'] or 'unknown'}` |" for r in clean]
    if receipt["errors"]:
        lines += ["", "## Errors (retried next pass)", ""]
        lines += [f"- <code>{_cell(e.get('repo') or e.get('base_model'))}"
                  f"{_cell('/' + e['file']) if e.get('file') else ''}</code>: {_cell(e['error'])}"
                  for e in receipt["errors"]]
    return "\n".join(lines) + "\n"


def write_receipt(receipt: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = "watch-" + receipt["finished_at"].replace(":", "").replace("-", "")
    json_path, md_path = out_dir / f"{stem}.json", out_dir / f"{stem}.md"
    json_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(receipt_markdown(receipt), encoding="utf-8")
    return json_path, md_path


def default_state_path() -> Path:
    root = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(root) / "cold-cartridge" / "watch-state.json"


def run(args: Any, *, client: HubClient | None = None, sleep: Callable[[float], None] = time.sleep) -> int:
    """Run `cold-cartridge scan --watchlist`; loops every --interval seconds unless --once."""
    def log(msg: str) -> None:
        print(scan._sanitize_terminal(msg), flush=True)

    try:
        bases = load_watchlist(args.watchlist)
        load_state(args.state)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {scan._sanitize_terminal(exc)}", file=sys.stderr)
        return 1
    client = client or HubClient(min_interval=args.rate_limit)
    while True:
        receipt = run_pass(client, bases, args.state, limit=args.limit, log=log)
        s = receipt["summary"]
        log(f"PASS {receipt['finished_at']}: {s['files_scanned']} files in {s['repos_checked']} new repo commits; "
            f"{s['flagged']} flagged, {s['warn']} warn, {s['errors']} errors")
        if args.receipt_out and (receipt["results"] or receipt["errors"] or args.once):
            json_path, md_path = write_receipt(receipt, args.receipt_out)
            log(f"Receipt: {json_path} {md_path}")
        if args.once:
            return 2 if s["flagged"] else (1 if s["errors"] else 0)
        sleep(args.interval)
