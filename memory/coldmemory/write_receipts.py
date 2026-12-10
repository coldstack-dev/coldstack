"""Per-write receipts: one redacted JSONL line per memory write, marked applied or failed.

Receipts live in <store>/_ledger/<scope>/write-receipts.jsonl (mode 0600). Logging never breaks the write it
describes, and nothing is logged while COLDMEMORY_NO_USAGE_LOG is set (the demo sets it)."""

import contextlib
import json
import os
from pathlib import Path

FILE = "write-receipts.jsonl"


def _off():
    return os.environ.get("COLDMEMORY_NO_USAGE_LOG", "").strip().lower() in ("1", "true", "yes", "on")


def _scope_folder(folder):
    folder = Path(folder).expanduser().absolute()
    return next((p for p in (folder, *folder.parents) if p.parent.name == "_ledger"), folder)


def record(folder, op, target, status, reason=""):
    """Append one receipt for a write under folder (any folder inside a scope's ledger). Never raises."""
    if _off():
        return
    try:
        from .ledger import _mkdir, now_iso
        from .redact import scrub

        row = {"ts": now_iso(), "op": op, "target": scrub(str(target))[:300], "status": status}
        if reason:
            row["reason"] = scrub(str(reason))[:500]
        path = _scope_folder(folder) / FILE
        _mkdir(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as out:
            out.write(json.dumps(row, sort_keys=True) + "\n")
    except Exception:
        pass


@contextlib.contextmanager
def receipt(folder, op, target, applied=True):
    """Record failed with the scrubbed error when the block raises (then re-raise), else applied unless told not
    to (for a caller that records applied itself only when something changed)."""
    try:
        yield
    except BaseException as error:
        record(folder, op, target, "failed", f"{type(error).__name__}: {error}")
        raise
    if applied:
        record(folder, op, target, "applied")


def read(store, scope="private", limit=20):
    from .ledger import book

    try:
        lines = (book(store, scope) / FILE).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines[-limit:] if limit > 0 else []:
        with contextlib.suppress(ValueError):
            rows.append(json.loads(line))
    return rows


def run(args):
    rows = read(args.store, args.scope, args.limit)
    if args.json:
        print(json.dumps(rows))
    elif not rows:
        print(f"no write receipts yet in {args.store} ({args.scope})")
    for row in [] if args.json else rows:
        reason = f" ({row['reason']})" if row.get("reason") else ""
        print(f"{row.get('ts', '?')} {row.get('status', '?')} {row.get('op', '?')} {row.get('target', '?')}{reason}")


def register(commands):
    from .hook_cmd import default_store

    sub = commands.add_parser("receipts", help="show recent applied and failed memory writes")
    sub.set_defaults(run=run)
    sub.add_argument("--store", default=str(default_store()), help=f"default: {default_store()}")
    sub.add_argument("--scope", default="private")
    sub.add_argument("--limit", type=int, default=20)
    sub.add_argument("--json", action="store_true")
