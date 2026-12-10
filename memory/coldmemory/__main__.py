"""Build and manage ColdMemory bundles."""

import os
import sys

REMOTE = ("model-dir", "base-gguf", "llama-source", "llama-server")


def __getattr__(name):
    if name == "subprocess":
        import subprocess
        return subprocess
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def compile_(args):
    import json
    from . import cartridge_spec as spec
    from .ingest import parse_source

    policy = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else None
    bundle = spec.compile_bundle(args.store, args.id, [parse_source(s) for s in args.source], args.scope,
                                 sign_key=args.sign_key, policy=policy)
    try:
        if spec._pointer(spec._home(args.store, args.id))["active"] == bundle.revision:
            spec.warm_index(bundle)
    except (OSError, ValueError):
        pass
    counts = bundle.manifest["counts"]
    print(f"{args.id} {bundle.revision}: {counts['notes']} notes, {counts['train']} train rows, "
          f"{counts['val']} validation rows")
    for reason, count in sorted(bundle.manifest["skipped"].items()):
        print(f"skipped {count}: {reason}")
    if counts["outdated_approved_notes"]:
        print(f"left out {counts['outdated_approved_notes']} approved notes because their sources changed")
    return bundle


def train(args):
    """Compile, train over ssh, then sign the result. The new revision is not activated."""
    import shlex
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path
    from . import cartridge_spec as spec

    bundle = compile_(args)
    remote = f"coldmemory-{bundle.revision}"
    command = [args.python, f"{remote}/train_cartridge.py", "--data", remote, "--out", f"{remote}/out"]
    for name in REMOTE:
        command += [f"--{name}", getattr(args, name.replace("-", "_"))]
    with tempfile.TemporaryDirectory(prefix=".train-", dir=Path(args.store).expanduser() / args.id) as work:
        upload, result = Path(work) / remote, Path(work) / "out"
        steps = [["scp", "-q", "-r", str(upload), f"{args.host}:{remote}"],
                 ["ssh", args.host, subprocess.list2cmdline(command)],
                 ["scp", "-q", "-r", f"{args.host}:{remote}/out", str(result)]]
        if args.dry_run:
            for step in steps:
                print("would run:", shlex.join(step))
            return
        upload.mkdir(mode=0o700)
        for name in ("memory.json", "train.jsonl", "val.jsonl"):
            shutil.copy(bundle.path / name, upload)
        shutil.copy(Path(__file__).with_name("train_cartridge.py"), upload)
        for step in steps:
            subprocess.run(step, check=True)
        trained = spec.attach(args.store, args.id, bundle.revision, result, args.key, args.creator, args.release,
                              args.license, scope_key=args.sign_key)
    print(f"trained revision {trained.revision} is ready but not live")
    print(f"training data is still in {remote} on {args.host}; delete it once you have checked the result")


def _unsigned(args, scopes):
    from .mcp_server import resolve_unsigned

    return resolve_unsigned(args.store, scopes, args.trust_key, args.local_unsigned, args.require_signed)


def ask(args):
    from .mcp_server import Server

    from .verifier import NO_MATCH

    unsigned = _unsigned(args, [args.scope])
    answer = Server(args.store, [args.scope], args.backend, args.url, trust_keys=args.trust_key,
                    local_unsigned=unsigned).memory_ask(args.query, args.id or "auto")
    if args.raw_fallback and answer.startswith(NO_MATCH) and unsigned and args.scope == "private":
        from . import raw_log_fallback

        if hits := raw_log_fallback.search(args.store, args.query):
            answer += "\n" + raw_log_fallback.render(hits)
    print(answer)


def brief(args):
    """Check a signed scope against COLD_ALLOWED_SCOPES (default public) before any store is opened.

    A local unsigned store is the owner's own single scope, so it needs no allowlist."""
    import os
    import re
    from .mcp_server import Server, parse_stack

    configured = os.environ.get("COLD_ALLOWED_SCOPES", "public")
    try:
        names = [spec.name for spec in parse_stack([args.scope])]
    except ValueError:
        names = [args.scope]
    local_unsigned = _unsigned(args, [args.scope])
    if not local_unsigned and any(name not in configured.split(",") or not re.fullmatch("[a-z0-9][a-z0-9-]*", name)
                                       for name in names):
        raise ValueError(f"scope denied: {args.scope!r} is not a valid scope listed in COLD_ALLOWED_SCOPES={configured!r}")
    print(Server(args.store, [args.scope], trust_keys=args.trust_key, local_unsigned=local_unsigned).memory_brief())


def status(args):
    from .mcp_server import Server

    print(Server(args.store, [args.scope], trust_keys=args.trust_key,
                 local_unsigned=_unsigned(args, [args.scope])).memory_status())


def activate(args):
    from . import cartridge_spec as spec

    print(f"live: {spec.activate(args.store, args.id, args.revision).revision}")


def queue(args):
    from . import cartridge_spec as spec

    for entry in spec.read_queue(args.store, args.id):
        state = "approved" if entry["approved"] else ("rejected" if entry.get("rejected") else "waiting")
        print(f"{entry['id']} {state}: {entry['title']}: {entry['decision']}")
        print("  sources: " + ", ".join(s["key"] for s in entry["sources"]))


def approve(args):
    from . import cartridge_spec as spec

    print(f"approved: {spec.approve(args.store, args.id, args.entry)['title']}")


def _rule_store(args):
    from pathlib import Path
    from .event_log import EventStore
    if not (Path(args.store) / '_ledger/private/events.sqlite').is_file():
        raise ValueError(f'no event log in {args.store}')
    return EventStore(args.store)


def _print_receipt(args, receipt, text):
    import json
    print(json.dumps(receipt, sort_keys=True) if args.json else text)
    return 1 if receipt.get('error') else 0


def retire(args):
    from . import rule_ops
    store = _rule_store(args)
    try:
        text = rule_ops._stored_text(store, args.eid)
        receipt = rule_ops.retire_rule_plain_english(store, args.eid, text, dry_run=args.dry_run)
    finally:
        store.close()
    if receipt.get('error'):
        return _print_receipt(args, receipt, f"coldmemory retire: {receipt['error']}")
    verb = 'would retire' if args.dry_run else 'retired'
    return _print_receipt(args, receipt, f"{verb} {receipt['rule_key']}: \"{receipt['retired_quote']}\"")


def undo_rule(args):
    from . import rule_ops
    store = _rule_store(args)
    try:
        rule = rule_ops.undo_rule_retirement(store, args.rule_key, args.eid, dry_run=args.dry_run)
    finally:
        store.close()
    receipt = dict(rule_key=args.rule_key, restored_quote=rule['quote'], witness_eid=args.eid, dry_run=args.dry_run)
    verb = 'would restore' if args.dry_run else 'restored'
    return _print_receipt(args, receipt, f"{verb} {args.rule_key}: \"{rule['quote']}\"")


def learn_miss(args):
    from . import missed_hunt
    learned = missed_hunt.learn_line(args.store, args.prompt, args.path, args.line)
    receipt = dict(learned, store=str(args.store))
    return _print_receipt(args, receipt, f"learned: questions about {' '.join(learned['topic_terms'])} "
                                         f"will point to {learned['path']}:{learned['line_lo']}")


def sessions(args):
    import json
    from . import sessions as sessions_

    print(json.dumps(sessions_.ingest(args.root or None, args.out)))


def main(argv=None):
    if os.name == "nt":
        sys.exit("coldmemory runs on Linux, macOS and WSL. On Windows, install it inside WSL.")
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["mcp"]:
        from . import mcp_server
        return mcp_server.main(argv[1:])
    if argv[:1] == ["hook"]:
        from . import hook_cmd
        code = hook_cmd.main(argv[1:])
        if isinstance(code, int) and code:
            sys.exit(code)
        return
    if argv[:1] == ["recall"]:
        from . import recall_cmd
        return recall_cmd.main(argv[1:])
    if argv[:1] == ["grep"]:
        from . import grep_cmd
        sys.exit(grep_cmd.main(argv[1:]))
    if argv[:1] == ["rbac"]:
        from . import rbac_cmd
        sys.exit(rbac_cmd.main(argv[1:]))
    if argv[:1] == ["guard"]:
        from . import guard_cmd
        code = guard_cmd.main(argv[1:])
        if code:
            sys.exit(code)
        return
    if argv[:1] == ["migrate"]:
        from . import migrate_cmd
        code = migrate_cmd.main(argv[1:])
        if code:
            sys.exit(code)
        return
    if argv[:1] == ["exam"]:
        from . import gauntlet
        sys.exit(gauntlet.main(argv[1:]))
    if argv[:1] == ["snippet"]:
        from . import hooks_snippet
        return hooks_snippet.main(argv[1:])
    if argv[:1] and argv[0] in ("decide", "decisions", "forget"):
        from . import ledger
        return ledger.main(["list" if argv[0] == "decisions" else argv[0], *argv[1:]])

    import argparse
    import subprocess
    from pathlib import Path
    from . import cartridge_spec as spec
    from . import init_cmd

    from . import __version__
    from .hook_cmd import default_store

    parser = argparse.ArgumentParser(prog="coldmemory", description=__doc__)
    parser.add_argument("--version", action="version", version=f"coldmemory {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, run, text, ident=True, store_default=None):
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(run=run)
        if store_default is None:
            sub.add_argument("--store", required=True)
        else:
            sub.add_argument("--store", default=store_default, help=f"default: {store_default}")
        if ident is not None:
            sub.add_argument("--id", required=ident)
        return sub

    def compile_flags(sub):
        sub.add_argument("--source", action="append", required=True, help="obsidian:/path, notion:/path or repo:/path")
        sub.add_argument("--scope", default="private")
        sub.add_argument("--sign-key", type=Path)
        sub.add_argument("--policy", type=Path, help="release policy JSON for non-private scopes")
        return sub

    compile_flags(command("compile", compile_, "build a bundle from notes and repos (CPU)"))
    if Path(__file__).with_name("train_cartridge.py").is_file():
        sub = compile_flags(command("train", train, "compile, train on an ssh GPU host, then sign"))
        for name in ("host", "python", *REMOTE, "key", "creator"):
            sub.add_argument(f"--{name}", required=True)
        sub.add_argument("--release", default="1.0.0")
        sub.add_argument("--license", choices=(spec.PRIVATE, *spec.OPEN_LICENSES), default=spec.PRIVATE,
                         help="private-local (default) keeps the cartridge on your machines; an open license marks it "
                              "shareable for v2 hosts")
        sub.add_argument("--dry-run", action="store_true",
                         help="compile, then print the remote steps without running them")

    sub = command("activate", activate, "make a revision live; with no --revision, go back one")
    sub.add_argument("--revision")
    command("queue", queue, "list notes that agents recorded")
    command("approve", approve, "approve one recorded note").add_argument("entry")
    sub = command("status", status, "show what changed since compile", ident=None)
    sub.add_argument("--scope", default="private")
    sub = command("ask", ask, "ask one question", ident=False, store_default=str(default_store()))
    sub.add_argument("--scope", default="private")
    sub.add_argument("--backend", choices=("disk", "mock", "llama-server"), default="disk")
    sub.add_argument("--url")
    sub.add_argument("--raw-fallback", action="store_true",
                     help="on no verified match, grep raw logs under STORE/_events (50 ms budget)")
    sub.add_argument("query")

    sub = command("brief", brief, "print the L0 brief: newest rules and decisions with file:line, for a session hook",
                  ident=None)
    sub.add_argument("--scope", required=True, help="a scope, or an ordered stack such as orch:rw,auto,public:ro,auto")

    for name in ("ask", "status", "brief"):
        commands.choices[name].add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY")
        commands.choices[name].add_argument("--local-unsigned", action="store_true",
                                            help="default for a lone private scope with no trust key and no signed "
                                                 "bundle in the store")
        commands.choices[name].add_argument("--require-signed", "--signed", action="store_true",
                                            help="never fall back to the unsigned private default")
    sub = commands.add_parser("sessions", help="copy new Claude Code and Codex transcript lines into Markdown notes")
    sub.set_defaults(run=sessions)
    sub.add_argument("--out", type=Path, help="default: $XDG_DATA_HOME/coldmemory-sessions")
    sub.add_argument("root", nargs="*", type=Path, help="default: ~/.claude/projects and ~/.codex/sessions")
    sub = command("retire", retire, "retire the owner rule a plain-English owner message asks to drop", ident=None)
    sub.add_argument("--eid", required=True, help="event ID of the owner message, for example 'drop the rule about X'")
    sub = command("undo-rule", undo_rule, "restore a retired owner rule when an owner message asks for it", ident=None)
    sub.add_argument("--rule-key", required=True)
    sub.add_argument("--eid", required=True, help="event ID of the owner message asking to bring the rule back")
    sub = command("learn-miss", learn_miss, "remember which file line answered a question the memory missed",
                  ident=None)
    sub.add_argument("--prompt", required=True, help="the question the memory missed")
    sub.add_argument("--path", required=True, help="the file that answered it")
    sub.add_argument("--line", type=int, required=True, help="the line number that answered it")
    sub.add_argument("--json", action="store_true")
    for name in ("retire", "undo-rule"):
        commands.choices[name].add_argument("--dry-run", action="store_true", help="show the change without writing it")
        commands.choices[name].add_argument("--json", action="store_true")
    init_cmd.register(commands)
    from . import audit_mcp_cmd, cartridge_bridge, demo_cmd, garden_cmd, handoff_cmd, hub_cmd, notion_sync, review_cmd, sync_cmd, usage, watch_cmd
    from . import doctor as doctor_cmd
    doctor_cmd.register(commands)
    demo_cmd.register(commands)
    sync_cmd.register(commands)
    notion_sync.register(commands)
    handoff_cmd.register(commands)
    watch_cmd.register(commands)
    audit_mcp_cmd.register(commands)
    garden_cmd.register(commands)
    hub_cmd.register(commands)
    usage.register(commands)
    review_cmd.register(commands)
    cartridge_bridge.register(commands)
    from . import context_cmd, promote_cmd, scorecard_cmd, seen_links, slim_cmd, sync_links_cmd, wip_state, write_receipts
    context_cmd.register(commands)
    promote_cmd.register(commands)
    slim_cmd.register(commands)
    scorecard_cmd.register(commands)
    wip_state.register(commands)
    seen_links.register(commands)
    sync_links_cmd.register(commands)
    write_receipts.register(commands)
    for name in ("decide", "decisions", "forget"):
        commands.add_parser(name, add_help=False, help=f"decision ledger: python -m coldmemory.ledger {name} --help")
    commands.add_parser("recall", add_help=False,
                        help="one-call recall of decisions and live file:line quotes (--json): coldmemory recall --help")
    commands.add_parser("grep", add_help=False,
                        help="exact literal or bounded regex search of live notes (--json): coldmemory grep --help")
    commands.add_parser("migrate", add_help=False,
                        help="move memories from claude-mem, server-memory, mem0, Letta, Basic Memory or Hindsight, "
                             "with a backup and --undo: coldmemory migrate --help")
    commands.add_parser("snippet", add_help=False, help="print MCP config snippet for a client: coldmemory snippet --help")
    commands.add_parser("hook", add_help=False, help="zero-forget auto-recall hook (UserPromptSubmit/SessionStart/PostCompact): coldmemory hook --help")
    commands.add_parser("guard", add_help=False,
                        help="context-file firewall: scan CLAUDE.md/AGENTS.md or run as a PreToolUse hook: "
                             "coldmemory guard --help")
    commands.add_parser("exam", add_help=False,
                        help="grade the Daily Five and measure delivery coverage (--json): coldmemory exam --help")
    commands.add_parser("mcp", add_help=False, help="run the stdio MCP server: coldmemory mcp --help")
    commands.add_parser("rbac", add_help=False,
                        help="show the access policy or check one role and scope: coldmemory rbac --help")
    args = parser.parse_args(argv)
    try:
        code = args.run(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"coldmemory: {error}")
    if isinstance(code, int) and code:
        sys.exit(code)


if __name__ == "__main__":
    main()
