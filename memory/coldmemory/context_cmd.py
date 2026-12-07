"""`coldmemory context`: Context.dev login, Find Me harvest, and Living ColdMemory web monitors.

Auth order: CONTEXT_DEV_API_KEY (or --key-file), then the shared PKCE OAuth token at
${XDG_CONFIG_HOME:-~/.config}/coldstack/context-oauth.json, then keyless single-URL reads.
"""

import json
import sys

SCHEDULES = ("hourly", "every_6_hours", "daily", "weekly", "monthly")


def register(subparsers):
    sub = subparsers.add_parser(
        "context",
        help="Context.dev connector: login, find-me harvest, and live web monitors",
    )
    sub.set_defaults(run=run)
    actions = sub.add_subparsers(dest="context_action", required=True)

    def action(name, text):
        parser = actions.add_parser(name, help=text)
        parser.add_argument("--token-path", help="OAuth token file (default: XDG coldstack/context-oauth.json)")
        parser.add_argument("--key-file", help="0600 file holding a Context.dev API key (or set CONTEXT_DEV_API_KEY)")
        parser.add_argument("--client-id", help="Context.dev OAuth client_id (or set CONTEXT_DEV_OAUTH_CLIENT_ID)")
        parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
        return parser

    login = action("login", "connect Context.dev with native PKCE OAuth on a 127.0.0.1 callback")
    login.add_argument("--scope", nargs="+", help="OAuth scopes (default: data:execute monitors:write)")
    login.add_argument("--no-browser", action="store_true", help="print the sign-in link instead of opening a browser")
    action("status", "show the active auth mode: api_key, oauth, or keyless")
    action("logout", "revoke the stored OAuth connection and delete the local token file")

    find_me = action("find-me", "harvest your talks, essays, Reddit replies and documents into <vault>/raw/find-me")
    find_me.add_argument("--vault", required=True, help="vault folder to write Markdown notes into")
    find_me.add_argument("--youtube", action="append", default=[], help="solo YouTube talk URL (repeatable)")
    find_me.add_argument("--solo-speaker-confirmed", action="store_true",
                         help="confirm the YouTube videos contain only your voice")
    find_me.add_argument("--blog", action="append", default=[], help="blog or Substack URL to archive (repeatable)")
    find_me.add_argument("--max-pages", type=int, default=50, help="max blog pages per site (default: 50)")
    find_me.add_argument("--reddit", action="append", default=[], help="Reddit username, u/handle (repeatable)")
    find_me.add_argument("--pdf", action="append", default=[], help="local PDF or DOCX path (repeatable)")
    find_me.add_argument("--author-verified", action="store_true", help="attest that you wrote the harvested sources")
    find_me.add_argument("--allow-non-zdr-ocr", action="store_true",
                         help="turn off zero data retention so scanned PDFs can use remote OCR")

    subscribe = action("subscribe", "watch a public URL with a Context.dev monitor and save a baseline note")
    subscribe.add_argument("url", help="public URL to watch")
    subscribe.add_argument("--vault", required=True, help="vault folder for <vault>/raw/web notes")
    subscribe.add_argument("--kind", choices=("page", "sitemap"), default="page")
    subscribe.add_argument("--schedule", choices=SCHEDULES, default="daily")
    subscribe.add_argument("--watch", help="optional instructions describing which changes matter")
    subscribe.add_argument("--dry-run", action="store_true", help="show the monthly credit estimate only")

    poll = action("poll", "check monitor changes (0-credit changes GET) and refetch changed pages via scrape")
    poll.add_argument("--vault", required=True, help="vault folder holding <vault>/raw/web")
    poll.add_argument("--since", help="ISO-8601 UTC start time (default: last poll)")
    poll.add_argument("--store", help="also run 'coldmemory sync' on this store after polling")

    unsubscribe = action("unsubscribe", "stop a monitor and withdraw its note from the vault")
    unsubscribe.add_argument("target", help="monitor ID or tracked URL")
    unsubscribe.add_argument("--vault", required=True, help="vault folder holding <vault>/raw/web")
    unsubscribe.add_argument("--keep-remote-monitor", action="store_true", help="keep the Context.dev monitor running")
    return sub


def _client(args):
    from .context_dev import ContextApiClient, ContextAuthManager

    auth = ContextAuthManager(client_id=args.client_id, token_path=args.token_path, key_file=args.key_file)
    return ContextApiClient(auth=auth)


def _login(args, client):
    import webbrowser

    def open_link(url):
        print(f"Open this link to connect Context.dev:\n{url}", file=sys.stderr)
        if not args.no_browser:
            webbrowser.open(url)

    record = client.auth.login_pkce(scopes=tuple(args.scope) if args.scope else None, open_browser=open_link)
    return {"connected": True, "organization_id": record.organization_id, "scope": record.scope}


def _status(args, client):
    return client.auth.status_summary()


def _logout(args, client):
    return {
        "disconnected": client.auth.revoke(),
        "note": "Monitors keep running until removed with 'coldmemory context unsubscribe'.",
    }


def _find_me(args, client):
    from .context_dev import FindMeHarvester

    harvester = FindMeHarvester(client, args.vault)
    items, errors = [], []
    for url in args.youtube:
        items.append(harvester.harvest_youtube_talk(
            url, solo_speaker_confirmed=args.solo_speaker_confirmed, author_verified=args.author_verified))
    for url in args.blog:
        found, failed = harvester.harvest_blog_or_substack(
            url, max_pages=args.max_pages, author_verified=args.author_verified)
        items.extend(found)
        errors.extend(failed)
    for handle in args.reddit:
        items.extend(harvester.harvest_reddit_user(handle, author_verified=args.author_verified))
    for path in args.pdf:
        items.append(harvester.harvest_document(
            path,
            ocr=args.allow_non_zdr_ocr,
            zdr=not args.allow_non_zdr_ocr,
            allow_non_zdr_ocr=args.allow_non_zdr_ocr,
            author_verified=args.author_verified,
        ))
    if not items and not errors:
        raise ValueError("find-me needs at least one --youtube, --blog, --reddit or --pdf")
    summary = harvester.summarize_and_save_manifest(items, errors=errors).to_dict()
    if not items and errors:
        summary["exit_code"] = 1
    return summary


def _subscribe(args, client):
    from .context_dev import LivingMemoryPoller
    from .context_dev.living_memory import estimate_monthly_monitor_credits

    if args.dry_run:
        return {
            "dry_run": True,
            "url": args.url,
            "monitor_type": args.kind,
            "schedule": args.schedule,
            "estimated_monthly_credits": estimate_monthly_monitor_credits(args.kind, args.schedule),
        }
    poller = LivingMemoryPoller(client, args.vault)
    return poller.subscribe(args.url, monitor_type=args.kind, schedule=args.schedule, instructions=args.watch)


def _poll(args, client):
    from .context_dev import LivingMemoryPoller

    revisions = LivingMemoryPoller(client, args.vault).poll_changes(since=args.since)
    payload = {"changes_processed": len(revisions), "revisions": [r.to_dict() for r in revisions]}
    if args.store:
        import argparse

        from . import sync_cmd

        payload["sync"], payload["sync_exit_code"] = sync_cmd.sync_store(argparse.Namespace(store=args.store))
    return payload


def _unsubscribe(args, client):
    from .context_dev import LivingMemoryPoller

    poller = LivingMemoryPoller(client, args.vault)
    url = args.target if "://" in args.target else poller.url_for_monitor(args.target)
    if url is None:
        raise ValueError(f"no tracked source uses monitor {args.target!r} in {args.vault}")
    result = poller.remove_source(url, delete_remote_monitor=not args.keep_remote_monitor)
    if result["status"] == "not_tracked":
        raise ValueError(f"{url} is not tracked in {args.vault}")
    return result


ACTIONS = {
    "login": _login,
    "status": _status,
    "logout": _logout,
    "find-me": _find_me,
    "subscribe": _subscribe,
    "poll": _poll,
    "unsubscribe": _unsubscribe,
}


def run(args):
    from .context_dev import ContextApiError, ContextAuthError

    try:
        payload = ACTIONS[args.context_action](args, _client(args))
    except (ContextApiError, ContextAuthError) as error:
        raise ValueError(str(error)) from None
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for key, value in payload.items():
            shown = json.dumps(value) if isinstance(value, (dict, list)) else value
            print(f"{key}: {shown}")
    return payload.get("exit_code", payload.get("sync_exit_code", 0))
