"""Zero-daemon CLI inbox for reviewing agent-recorded learnings (`coldmemory review`).

Inspect, approve, or reject notes queued by `memory_record_note` directly from
local `queue.jsonl` files with zero background daemon or database.
"""

import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import cartridge_spec as spec
from . import hook_cmd


def _discover_cartridges(store, ident=None):
    store_path = Path(store).expanduser().absolute()
    if not store_path.exists():
        raise ValueError(f"store folder does not exist: {store}")
    if ident is not None:
        return [spec.slug(ident)]
    spec._check_private(store_path, directory=True)
    found = []
    for child in sorted(store_path.iterdir()):
        if not spec.SLUG.fullmatch(child.name):
            continue
        try:
            st = os.lstat(child)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.getuid():
            continue
        if (child / "queue.jsonl").exists() or (child / "current.json").exists():
            found.append(child.name)
    return found


def _format_ts(ts):
    if type(ts) is not int:
        return "-"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%MZ")


def collect_items(store, *, ident=None, include_all=False):
    """Collect queue entries across one or all cartridges in `store`."""
    cartridges = _discover_cartridges(store, ident=ident)
    all_items = []
    counts = {"waiting": 0, "approved": 0, "rejected": 0}
    for cid in cartridges:
        for entry in spec.read_queue(store, cid):
            status = entry.get("status") or (
                "approved" if entry.get("approved") else ("rejected" if entry.get("rejected") else "waiting")
            )
            counts[status] = counts.get(status, 0) + 1
            item = {
                "cartridge": cid,
                "id": entry["id"],
                "status": status,
                "approved": bool(entry.get("approved")),
                "rejected": bool(entry.get("rejected")),
                "title": entry["title"],
                "decision": entry["decision"],
                "sources": list(entry.get("sources", ())),
                "recorded_at": entry.get("recorded_at"),
                "recorded_at_iso": _format_ts(entry.get("recorded_at")),
            }
            if entry.get("rejected_reason"):
                item["rejected_reason"] = entry["rejected_reason"]
            if include_all or status == "waiting":
                all_items.append(item)
    all_items.sort(key=lambda x: (-(x["recorded_at"] or 0), x["cartridge"], x["id"]))
    return {
        "store": str(Path(store).expanduser().absolute()),
        "cartridges": cartridges,
        "counts": counts,
        "items": all_items,
    }


def _resolve_entry(store, entry_query, *, ident=None):
    query = str(entry_query or "").strip()
    if not query:
        raise ValueError("entry ID is required")
    data = collect_items(store, ident=ident, include_all=True)
    exact = [item for item in data["items"] if item["id"] == query]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        ids = ", ".join(f"{x['cartridge']}:{x['id']}" for x in exact)
        raise ValueError(f"entry ID '{query}' exists in multiple cartridges ({ids}); pass --id")
    if len(query) >= 4:
        prefixed = [item for item in data["items"] if item["id"].startswith(query)]
        if len(prefixed) == 1:
            return prefixed[0]
        if len(prefixed) > 1:
            ids = ", ".join(f"{x['cartridge']}:{x['id']}" for x in prefixed[:5])
            raise ValueError(f"ambiguous entry ID prefix '{query}' matches multiple items ({ids})")
    raise ValueError(f"no recorded note matches id '{query}'")


def format_list(data, *, include_all=False):
    c = data["counts"]
    header = (
        f"ColdMemory Review Inbox ({c['waiting']} waiting, {c['approved']} approved, "
        f"{c['rejected']} rejected across {len(data['cartridges'])} cartridge(s))"
    )
    if not data["items"]:
        if include_all:
            return f"{header}\nNo recorded notes found."
        return f"{header}\nInbox zero: no proposals waiting for review."
    lines = [header, "-" * 78]
    for item in data["items"]:
        srcs = ", ".join(s.get("key", "") for s in item["sources"])
        lines.append(
            f"[{item['status'].upper():<8}] {item['id']}  ({item['cartridge']}, {item['recorded_at_iso']})"
        )
        lines.append(f"  title:    {item['title']}")
        lines.append(f"  decision: {item['decision']}")
        if srcs:
            lines.append(f"  sources:  {srcs}")
        if item.get("rejected_reason"):
            lines.append(f"  reason:   {item['rejected_reason']}")
    lines.append("-" * 78)
    lines.append("Actions: coldmemory review approve <id> | coldmemory review reject <id> [--reason ...] | coldmemory review approve-all")
    return "\n".join(lines)


def format_show(item):
    lines = [
        f"Entry:     {item['id']} ({item['status'].upper()})",
        f"Cartridge: {item['cartridge']}",
        f"Recorded:  {item['recorded_at_iso']}",
        f"Title:     {item['title']}",
        f"Decision:  {item['decision']}",
    ]
    if item.get("rejected_reason"):
        lines.append(f"Reason:    {item['rejected_reason']}")
    lines.append("Sources:")
    for src in item["sources"]:
        sha = str(src.get("sha256", ""))[:12]
        lines.append(f"  - {src.get('key', '')} (sha256:{sha}...)")
    return "\n".join(lines)


def run(args, *, out=None):
    out = out or sys.stdout
    store = args.store or str(hook_cmd.default_store())
    action = args.action or "list"
    if args.dry_run and action != "approve-all":
        raise ValueError("--dry-run is only valid with 'review approve-all'")
    if args.reason and action != "reject":
        raise ValueError("--reason is only valid with 'review reject'")
    if args.all and action != "list":
        raise ValueError("--all is only valid with 'review list'")

    if action == "list":
        if args.entry:
            raise ValueError("unexpected positional argument for 'review list'")
        data = collect_items(store, ident=args.id, include_all=args.all)
        if args.json:
            print(json.dumps(data, indent=2), file=out)
        else:
            print(format_list(data, include_all=args.all), file=out)
        return 0

    if action == "show":
        item = _resolve_entry(store, args.entry, ident=args.id)
        if args.json:
            print(json.dumps(item, indent=2), file=out)
        else:
            print(format_show(item), file=out)
        return 0

    if action == "approve":
        item = _resolve_entry(store, args.entry, ident=args.id)
        updated = spec.approve(store, item["cartridge"], item["id"])
        payload = {"action": "approve", "cartridge": item["cartridge"], "entry": updated}
        if args.json:
            print(json.dumps(payload, indent=2), file=out)
        else:
            print(f"approved [{item['cartridge']}] {updated['id']}: {updated['title']}", file=out)
        return 0

    if action == "reject":
        item = _resolve_entry(store, args.entry, ident=args.id)
        updated = spec.reject(store, item["cartridge"], item["id"], reason=args.reason or "")
        payload = {"action": "reject", "cartridge": item["cartridge"], "entry": updated}
        if args.json:
            print(json.dumps(payload, indent=2), file=out)
        else:
            suffix = f" ({updated['rejected_reason']})" if updated.get("rejected_reason") else ""
            print(f"rejected [{item['cartridge']}] {updated['id']}: {updated['title']}{suffix}", file=out)
        return 0

    if action == "approve-all":
        if args.entry:
            raise ValueError("unexpected positional argument for 'review approve-all'")
        cartridges = _discover_cartridges(store, ident=args.id)
        approved_rows = []
        for cid in cartridges:
            if args.dry_run:
                entries = [e for e in spec.read_queue(store, cid) if not e["approved"] and not e.get("rejected")]
            else:
                entries = spec.approve_all(store, cid)
            for entry in entries:
                approved_rows.append({"cartridge": cid, "id": entry["id"], "title": entry["title"]})
        payload = {
            "action": "approve-all",
            "dry_run": bool(args.dry_run),
            "count": len(approved_rows),
            "approved": approved_rows,
        }
        if args.json:
            print(json.dumps(payload, indent=2), file=out)
        else:
            verb = "Would approve" if args.dry_run else "Approved"
            print(f"{verb} {len(approved_rows)} waiting note(s).", file=out)
            for row in approved_rows:
                print(f"  - [{row['cartridge']}] {row['id']}: {row['title']}", file=out)
        return 0

    raise ValueError(f"unknown review action: {action!r}")


def register(subparsers):
    sub = subparsers.add_parser(
        "review",
        help="review, approve, or reject agent-recorded notes queued by memory_record_note",
    )
    sub.add_argument(
        "action",
        nargs="?",
        default="list",
        choices=("list", "show", "approve", "reject", "approve-all"),
        help="review action (default: list)",
    )
    sub.add_argument("entry", nargs="?", help="entry ID (or unambiguous >=4-char prefix) for show/approve/reject")
    sub.add_argument("--store", help="ColdMemory store folder (default: ~/.local/share/coldmemory)")
    sub.add_argument("--id", help="filter to one cartridge ID (default: scan all cartridges in --store)")
    sub.add_argument("--all", action="store_true", help="include already approved and rejected entries in list")
    sub.add_argument("--reason", default="", help="optional reason when rejecting an entry")
    sub.add_argument("--dry-run", action="store_true", help="preview approve-all without modifying queue.jsonl")
    sub.add_argument("--json", action="store_true", help="print machine-readable JSON")
    sub.set_defaults(run=run)
    return sub
