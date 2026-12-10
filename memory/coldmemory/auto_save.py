"""`coldmemory mcp --auto-save`: memory_remember writes a live Markdown note and recompiles at once, so the next
memory_ask cites it by file:line and deleting the file forgets it."""

import hashlib
import os
import re
import time

from .cartridge_spec import _compile_bundle_locked, _home, _locked, _pointer, load
from .ingest import Source
from .redact import scrub

BUNDLE = "agent-notes"
PRESETS = {"openbot": ["memory_ask", "memory_remember"]}


def check(scopes, *, require_signed=False, role=None, trust_keys=()):
    """Raise unless auto-save may run: one read-write private scope, unsigned, with no role or trust key."""
    from .mcp_server import parse_stack

    if require_signed or role is not None or trust_keys:
        raise ValueError("--auto-save works only on a local unsigned store: drop --require-signed, --role and "
                         "--trust-key")
    stack = parse_stack(scopes or ["private"])
    if [(s.name, s.writable, s.mode) for s in stack] != [("private", True, "auto")]:
        raise ValueError("--auto-save works only with the lone read-write private scope")


def _write(folder, title, text):
    stamp = time.strftime("%Y%m%d", time.gmtime())
    words = re.sub(r"[^a-z0-9]+", "-", (title or text).lower()).strip("-")[:40].strip("-") or "note"
    body = (f"---\nsource: agent-remember\ncreated_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n---\n"
            + (f"# {title}\n\n" if title else "") + text + "\n").encode()
    for attempt in range(100):
        digest = hashlib.sha256(body + str(attempt).encode()).hexdigest()[:8]
        path = folder / f"{stamp}-{words}-{digest}.md"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
        return path
    raise ValueError("could not pick a free note name")


def remember(store, text, title=""):
    """Save one redacted note and make it searchable now. Returns a confirmation naming the file."""
    text = scrub(" ".join(text.split()) if "\n" not in text else text.strip())
    title = scrub(" ".join(title.split()))
    if not text.strip():
        raise ValueError("nothing to remember: text is empty")
    home = _home(store, BUNDLE, create=True)
    folder = home / "notes"
    source = Source("obsidian", folder.name, str(folder))
    with _locked(home):
        if _pointer(home)["active"] is not None and [(s.kind, s.root) for s in load(store, BUNDLE).sources] != [
                (source.kind, source.root)]:
            raise ValueError(f"bundle '{BUNDLE}' already holds other notes; memory_remember will not replace it")
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("agent notes folder must be a real folder")
        path = _write(folder, title, text)
        try:
            _compile_bundle_locked(store, BUNDLE, [source])
        except Exception:
            path.unlink(missing_ok=True)
            raise
    return f"Saved to {path}. memory_ask finds it now; delete that file to forget it."
