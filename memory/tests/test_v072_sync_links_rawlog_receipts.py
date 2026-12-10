"""v0.7.2: sync-links, the raw-log fallback, and per-write receipts."""

import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from coldmemory import ledger, live_cards, raw_log_fallback, sync_links_cmd, write_receipts
from coldmemory.event_log import EventStore

ROOT = Path(__file__).resolve().parent.parent
SECRET = "ghp_" + "aB01" * 9
KEY = "ctxt_ak_" + "test" * 4
PAGES = {
    "https://example.com/blog/harbor-launch":
        "# Harbor launch notes\n\nThe Harbor relay ships to customers on March 14 with a 99.95 percent uptime target.\n",
    "https://example.org/guides/kiln-setup":
        "# Kiln setup\n\nThe kiln controller needs firmware build 7731 before the first firing.\n",
}


class _ContextDev(http.server.BaseHTTPRequestHandler):
    calls = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).calls.append((self.path, body["url"], self.headers.get("Authorization")))
        page = PAGES.get(body["url"])
        data = json.dumps({"markdown": page} if page else {"error": "not found"}).encode()
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@pytest.fixture
def context_dev():
    _ContextDev.calls = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ContextDev)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", _ContextDev.calls
    server.shutdown()
    server.server_close()


@pytest.fixture
def stranger(tmp_path):
    home = tmp_path / "home"
    work = tmp_path / "work"
    for folder in (home, work, tmp_path / "tmp"):
        folder.mkdir()
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("COLDMEMORY", "XDG_", "CONTEXT_DEV"))}
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_CACHE_HOME=str(home / ".cache"), XDG_STATE_HOME=str(home / ".local/state"),
               TMPDIR=str(tmp_path / "tmp"), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    store = home / ".local/share/coldmemory"
    store.mkdir(mode=0o700, parents=True)

    def run(*argv, code=0, extra=None):
        done = subprocess.run([sys.executable, "-m", "coldmemory", *argv], capture_output=True, text=True,
                              env={**env, **(extra or {})}, cwd=work, timeout=120)
        assert done.returncode == code, done.stdout + done.stderr
        return done.stdout + done.stderr

    return dict(home=home, store=store, run=run)


def _save_links(store, urls):
    """Share each URL in an owner message, then build the live views the way `coldmemory watch` does."""
    events = EventStore(store)
    try:
        for n, url in enumerate(urls):
            text, eid = f"Read {url}", f"{n:064x}"
            path = store / f"chat-{n}.md"
            path.write_text(text)
            span = dict(sid=eid, eid=eid, source_path=str(path), byte_lo=0, byte_hi=len(text), line_lo=1, line_hi=1,
                        sha256=hashlib.sha256(text.encode()).hexdigest())
            events.checkpoint(dict(fid="links"), [dict(eid=eid, fid="links", native_id=eid, revision="1", tier=0,
                                                        text=text, event_time=f"2026-12-0{n + 1}T10:00:00+00:00",
                                                        ref=dict(local_owner_file=True))],
                              [span], [("owner", "shared", url, eid)])
        live_cards.materialize_views(events, store / "_ledger/private/views")
    finally:
        events.close()


def test_article_urls_canonicalize_dedupe_and_skip_media_and_social():
    urls = sync_links_cmd.article_urls([
        "see https://Example.com/blog/harbor-launch/?utm_source=x).", "https://example.com/blog/harbor-launch",
        "https://example.com/pic.PNG", "https://www.youtube.com/watch?v=1", "https://x.com/a/status/1",
        "http://127.0.0.1/admin", "https://example.org/guides/kiln-setup"])
    assert urls == ["https://example.com/blog/harbor-launch", "https://example.org/guides/kiln-setup"]


def test_sync_never_overwrites_a_file_it_did_not_write(tmp_path):
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    out = tmp_path / "out"
    out.mkdir()
    url = "https://example.com/blog/harbor-launch"
    mine = sync_links_cmd.note_path(out, url)
    mine.write_text("my own words\n")

    class Client:
        def scrape(self, url, note=""):
            return {"markdown": PAGES[url]}

    done = sync_links_cmd.sync(store, [url], out, Client(), force=True)
    assert mine.read_text() == "my own words\n"
    assert done["written"] == [] and "not written by sync-links" in done["failed"][0]["reason"]
    mine.unlink()
    assert sync_links_cmd.sync(store, [url], out, Client())["written"] == [str(mine)]
    assert sync_links_cmd.sync(store, [url], out, Client(), force=True)["written"] == [str(mine)]
    assert oct(mine.stat().st_mode & 0o777) == "0o600"


def test_receipts_mark_applied_and_failed_redact_and_respect_the_off_switch(tmp_path, monkeypatch):
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    folder = ledger.book(tmp_path / "store", "private")
    ledger.decide(folder, "deploy-day", "Deploy on Tuesdays.")
    ledger.decide(folder, "deploy-day", "Deploy on Tuesdays.")
    ledger.decide(ledger.book(tmp_path / "store") / "rules", "plain-english", "Use plain English.")
    with pytest.raises(ValueError):
        ledger.decide(folder, "Bad Key!", "x")
    with pytest.raises(FileNotFoundError):
        ledger.forget(folder, "missing-key")
    write_receipts.record(folder, "sync_link", "https://example.com", "failed", f"token {SECRET} rejected")
    rows = write_receipts.read(tmp_path / "store")
    assert [(r["op"], r["target"], r["status"]) for r in rows] == [
        ("decide", "deploy-day", "applied"), ("decide", "plain-english", "applied"), ("decide", "Bad Key!", "failed"),
        ("forget", "missing-key", "failed"), ("sync_link", "https://example.com", "failed")]
    assert "lowercase letters" in rows[2]["reason"] and SECRET not in rows[4]["reason"]
    path = folder / write_receipts.FILE
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", "1")
    ledger.decide(folder, "quiet", "No receipt for this one.")
    assert len(write_receipts.read(tmp_path / "store", limit=100)) == 5


def test_receipt_errors_never_break_the_write(tmp_path, monkeypatch):
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    folder = ledger.book(tmp_path / "store", "private")
    folder.mkdir(mode=0o700, parents=True)
    (folder / write_receipts.FILE).mkdir()
    assert ledger.decide(folder, "deploy-day", "Deploy on Tuesdays.").key == "deploy-day"


def test_raw_fallback_quotes_file_line_redacts_and_stays_bounded(tmp_path):
    events = tmp_path / "_events"
    events.mkdir()
    (events / "old.jsonl").write_text('{"text": "lunch order"}\n'
                                      f'{{"text": "the walrus gateway port is 8443, auth {SECRET}"}}\n')
    hits = raw_log_fallback.search(tmp_path, "What port does the walrus gateway use?")
    assert hits == [{"ref": "_events/old.jsonl:2", "quote": hits[0]["quote"]}]
    assert "8443" in hits[0]["quote"] and SECRET not in hits[0]["quote"] and "[REDACTED]" in hits[0]["quote"]
    assert raw_log_fallback.search(tmp_path, "What port does the walrus gateway use?", budget_ms=0) == []
    assert raw_log_fallback.search(tmp_path, "What port does the walrus gateway use?", max_bytes=10) == []
    assert raw_log_fallback.search(tmp_path, "unrelated zebra question") == []
    assert raw_log_fallback.search(tmp_path / "nowhere", "walrus gateway port") == []


def test_raw_fallback_file_walk_stops_at_the_deadline(tmp_path, monkeypatch):
    for n in range(20):
        (tmp_path / f"{n}.log").write_text("x\n")
    assert len(raw_log_fallback._files(tmp_path, float("inf"))) == 20
    assert raw_log_fallback._files(tmp_path, -1.0) == []
    ticks = iter(range(10**6))
    monkeypatch.setattr(raw_log_fallback.time, "perf_counter", lambda: next(ticks))
    assert 0 < len(raw_log_fallback._files(tmp_path, 5)) < 20


def test_sync_links_indexes_notes_left_by_a_no_reindex_run_without_refetching(stranger, context_dev):
    base, calls = context_dev
    run, key = stranger["run"], {"CONTEXT_DEV_API_KEY": KEY}
    urls = [arg for url in PAGES for arg in ("--url", url)]
    assert "2 written" in run("sync-links", "--api-base", base, "--no-reindex", *urls, extra=key)
    assert "no memory bundle" in run("ask", "--local-unsigned", "When does the Harbor relay ship to customers?", code=1)
    assert "0 written, 2 already synced, 0 failed, 2 notes indexed" in run("sync-links", "--api-base", base, *urls,
                                                                         extra=key)
    assert len(calls) == 2
    assert "March 14" in run("ask", "--local-unsigned", "When does the Harbor relay ship to customers?")


def test_raw_fallback_skips_oversized_lines_and_keeps_line_numbers(tmp_path):
    events = tmp_path / "_events"
    events.mkdir()
    huge = "walrus gateway port " * 2000
    (events / "big.log").write_text(f"{huge}\nthe walrus gateway port is 9000\n{huge}")
    hits = raw_log_fallback.search(tmp_path, "What port does the walrus gateway use?")
    assert [hit["ref"] for hit in hits] == ["_events/big.log:2"] and "9000" in hits[0]["quote"]


def test_stranger_sync_links_raw_fallback_and_receipts_out_of_the_box(stranger, context_dev):
    base, calls = context_dev
    store, run = stranger["store"], stranger["run"]
    _save_links(store, [*PAGES, "https://example.com/banner.png", "https://youtu.be/abc"])
    key = {"CONTEXT_DEV_API_KEY": KEY}

    out = run("sync-links", "--api-base", base, extra=key)
    assert "2 written, 0 already synced, 0 failed, 2 notes indexed" in out, out
    assert sorted(url for _, url, _ in calls) == sorted(PAGES)
    assert all(path == "/v1/web/scrape" and auth == "Bearer " + KEY for path, _, auth in calls)
    note = next((store / "synced-links").glob("example-com-blog-harbor-launch-*.md"))
    head = note.read_text()
    assert 'source_url: "https://example.com/blog/harbor-launch"\n' in head and "source_tool: context.dev\n" in head
    assert "fetched_at: " in head

    answer = run("ask", "--local-unsigned", "When does the Harbor relay ship to customers?")
    assert "March 14" in answer and f"synced-links/{note.name}:" in answer, answer
    assert "0 written, 2 already synced" in run("sync-links", "--api-base", base, extra=key)
    assert len(calls) == 2

    events = store / "_events/sessions"
    events.mkdir(parents=True)
    (events / "2026-12-01.jsonl").write_text(
        '{"role": "user", "text": "hi"}\n'
        f'{{"role": "assistant", "text": "The walrus gateway listens on port 8443 behind token {SECRET}"}}\n')
    question = "Which port does the walrus gateway listen on?"
    plain = run("ask", "--local-unsigned", question)
    assert "No verified match" in plain and "8443" not in plain
    fallback = run("ask", "--local-unsigned", "--raw-fallback", question)
    assert fallback.startswith("No verified match") and "_events/sessions/2026-12-01.jsonl:2" in fallback
    assert "8443" in fallback and SECRET not in fallback and "[REDACTED]" in fallback
    recalled = json.loads(run("recall", "--local-unsigned", "--raw-fallback", "--json", question))
    assert recalled["matched"] is False and recalled["raw_log"][0]["ref"] == "_events/sessions/2026-12-01.jsonl:2"

    run("decide", "deploy-day", "Deploy on Tuesdays.")
    run("forget", "--store", str(store), "no-such-key", code=1)
    receipts = run("receipts")
    assert " applied sync_link https://example.com/blog/harbor-launch" in receipts
    assert " applied decide deploy-day" in receipts
    assert " failed forget no-such-key (FileNotFoundError: " in receipts
    rows = json.loads(run("receipts", "--json", "--limit", "2"))
    assert [(r["op"], r["status"]) for r in rows] == [("decide", "applied"), ("forget", "failed")]
