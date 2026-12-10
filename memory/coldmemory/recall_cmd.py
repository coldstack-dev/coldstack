"""One-call recall: the owner's decisions in force and live file:line quotes for a query, as text, JSON or a dict.

`coldmemory recall "<query>" --json` and `coldmemory.recall("<query>")` return the same dict. Quotes are current
only unless include_superseded is set. The owner's lone private store needs no flags: it runs unsigned unless a
trust key, a signed-mode flag or a signed bundle in the store says otherwise."""

import json
import sys
import time
from pathlib import Path

NO_BUNDLE = "no memory bundle is available"


def _store(store):
    from .hook_cmd import default_store

    return str(Path(store).expanduser().absolute()) if store else str(default_store())


def _bounded(text, max_words):
    kept, used = [], 0
    for line in text.splitlines():
        count = len(line.split())
        if used + count > max_words:
            if not kept:
                kept.append(" ".join(line.split()[:max_words]))
            break
        kept.append(line)
        used += count
    return "\n".join(kept)


def _filter_current_text(answer, no_match):
    """Strip non-current citation entries and the trailing Stale notes section from answer text."""
    from .citations import parse_citations

    stale_pos = answer.find("\nStale notes\n")
    head = answer[:stale_pos] if stale_pos != -1 else answer
    cites = parse_citations(head)
    if not cites and stale_pos == -1:
        return answer
    drop_refs = {(c.ref, c.state, c.quote) for c in cites if not c.is_current}
    if not drop_refs and stale_pos == -1:
        return answer

    lines = head.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if i + 1 < len(lines) and line.startswith("- ") and lines[i + 1].startswith('  "'):
            block = line + "\n" + lines[i + 1]
            parsed = parse_citations(block)
            if parsed and (parsed[0].ref, parsed[0].state, parsed[0].quote) in drop_refs:
                i += 2
                if i < len(lines) and lines[i].startswith("  context: "):
                    i += 1
                continue
        out.append(line)
        i += 1
    filtered = "\n".join(out).strip()
    if not any(ln.startswith("- ") for ln in out):
        return no_match
    return filtered


def _cartridge_evidence(decisions, quotes, max_words):
    """Build complete verified evidence entries for cartridge synthesis without truncating mid-decision quote."""
    entries = []
    seen_refs = set()
    for d in decisions:
        cite = d.get("cite") or ""
        if cite:
            seen_refs.add(cite)
        entries.append(f'- {d["key"]} ({d["decided"]}, {cite}): "{d["quote"]}"')
    for q in quotes:
        ref = q.get("ref") or ""
        if ref in seen_refs:
            continue
        entries.append(f'- {ref}: "{q["quote"]}"')
    if not entries:
        return ""
    kept, used = [], 0
    for entry in entries:
        words = len(entry.split())
        if kept and used + words > max_words:
            break
        kept.append(entry)
        used += words
    return "\n".join(kept)


def recall(query, *, store=None, scope=None, max_words=180, include_superseded=False, trust_key=(),
           local_unsigned=False, require_signed=False, cartridge=None, url=None, cartridge_dir=None, role=None,
           rbac_policy=None, raw_fallback=False):
    """Decisions in force and file:line quotes for query, read from disk now.

    With cartridge set, the installed ColdCartridge served by a loopback cold-serve also answers from those quotes.
    With role set, only the scopes that role may read are searched (all of them when scope is None), and asking for
    any other scope raises rbac.AccessDeniedError. With raw_fallback set and no verified match, the raw logs under
    STORE/_events are grepped within a 50 ms budget and listed apart from the verified quotes. Raw logs carry no scope,
    so this runs only for the owner's own unsigned private store, never with a role or a signed or other scope."""
    from . import ledger, rbac
    from .citations import parse_citations
    from .mcp_server import Server, ledger_answer, resolve_unsigned
    from .verifier import NO_MATCH

    started = time.perf_counter()
    if not isinstance(query, str) or not query.strip():
        raise ValueError("recall needs a non-empty query")
    if isinstance(max_words, bool) or not isinstance(max_words, int) or not 40 <= max_words <= 1000:
        raise ValueError("max_words must be an integer between 40 and 1000")
    store = _store(store)
    if not Path(store).is_dir():
        raise ValueError(f"store folder not found: {store}")
    stack = rbac.role_stack(store, role, rbac_policy, scope) or [scope or "private"]
    names = [spec.partition(":")[0] for spec in stack]
    trust_key = [trust_key] if isinstance(trust_key, str) else list(trust_key)
    if role is not None:
        trust_key = rbac.keys_for(stack, trust_key)
    unsigned = resolve_unsigned(store, stack, trust_key, local_unsigned, require_signed)
    try:
        answer = Server(store, stack, trust_keys=trust_key, local_unsigned=unsigned,
                        allowed_scopes=None if role is None else names).memory_ask(query, max_words=max_words)
    except ValueError as error:
        if str(error) != NO_BUNDLE or not unsigned:
            raise
        answer = ledger_answer(store, names, query, NO_MATCH)
    all_cites = parse_citations(answer)
    decisions = []
    for scope_name in (name for name in names if name != "public"):
        folder = ledger.book(store, scope_name)
        loaded = ledger.load(folder)
        by_key = {d.key: d for d in loaded}
        selected = []
        seen_keys = set()
        prefix = f"_ledger/{scope_name}/"
        for c in all_cites:
            if c.ref.startswith(prefix):
                fname = c.ref[len(prefix):].split(":", 1)[0]
                if fname.endswith(".md"):
                    k = fname[:-3]
                    if k in by_key and k not in seen_keys:
                        seen_keys.add(k)
                        selected.append(by_key[k])
        for d in ledger.match(folder, loaded, query):
            if d.key not in seen_keys:
                seen_keys.add(d.key)
                selected.append(d)
        decisions += [{name: row[name] for name in ("key", "decided", "cite", "quote", "why_not")}
                      for row in (ledger.as_dict(d, folder) for d in selected)]
    quotes = [{"ref": c.ref, "state": c.state, "quote": c.quote, "is_current": c.is_current}
              for c in all_cites if include_superseded or c.is_current]
    raw_answer = answer if include_superseded else _filter_current_text(answer, NO_MATCH)
    result = {
        "query": query,
        "matched": bool(decisions or quotes),
        "scope": ",".join(names),
        "store": store,
        "decisions": decisions,
        "quotes": quotes,
        "raw_text": _bounded(raw_answer, max_words),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    if raw_fallback and not result["matched"] and role is None and unsigned and names == ["private"]:
        from . import raw_log_fallback

        result["raw_log"] = raw_log_fallback.search(store, query)
        if result["raw_log"]:
            result["raw_text"] += "\n" + raw_log_fallback.render(result["raw_log"])
    if cartridge is not None:
        import os

        from .cartridge_bridge import DEFAULT_URL, query_local_cartridge

        evidence = _cartridge_evidence(decisions, quotes, max_words) if result["matched"] else ""
        reply = query_local_cartridge(cartridge, query, context_text=evidence,
                                      url=url or os.environ.get("COLDMEMORY_CARTRIDGE_URL") or DEFAULT_URL,
                                      cartridge_dir=cartridge_dir)
        result["cartridge"] = {"id": reply["cartridge"], **{k: reply[k] for k in ("answer", "model", "url", "elapsed_ms")}}
    return result


def decide(key, text, *, store=None, scope="private", why_not=(), locked=None, source="", role=None,
           rbac_policy=None, valid_from=None, valid_until=None):
    """Record or replace the owner's decision for key; returns the same dict as `coldmemory decide --json`.

    With role set, the role must be allowed to write scope, checked before any ledger file is touched."""
    from . import ledger, rbac

    rbac.role_stack(_store(store), role, rbac_policy, [scope], access="write")
    folder = ledger.book(_store(store), scope)
    why_not = [why_not] if isinstance(why_not, str) else list(why_not)
    return ledger.as_dict(ledger.decide(folder, key, text, source=source, why_not=why_not, locked=locked,
                                        valid_from=valid_from, valid_until=valid_until), folder)


def main(argv=None):
    import argparse

    from .rbac import AccessDeniedError
    from .redact import scrub

    parser = argparse.ArgumentParser(prog="coldmemory recall", description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--store", help="store folder (default: ~/.local/share/coldmemory)")
    parser.add_argument("--scope", help="scope to search (default: private, or every scope --role may read)")
    parser.add_argument("--role", help="search only the scopes this role may read in the access policy")
    parser.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
    parser.add_argument("--max-words", type=int, default=180)
    parser.add_argument("--include-superseded", action="store_true", help="also list archive and stale quotes")
    parser.add_argument("--trust-key", action="append", default=[], metavar="SCOPE=PUBKEY")
    parser.add_argument("--local-unsigned", action="store_true",
                        help="default for a lone private scope with no trust key and no signed bundle in the store")
    parser.add_argument("--require-signed", "--signed", action="store_true",
                        help="never fall back to the unsigned private default")
    parser.add_argument("--cartridge", metavar="ID",
                        help="also ask this installed ColdCartridge (served by cold-serve) to answer from the quotes")
    parser.add_argument("--url", help="cold-serve URL on loopback (default: $COLDMEMORY_CARTRIDGE_URL or "
                                      "http://127.0.0.1:8740)")
    parser.add_argument("--cartridge-dir", help="default: ${XDG_DATA_HOME:-~/.local/share}/coldstack/cartridges")
    parser.add_argument("--raw-fallback", action="store_true",
                        help="on no verified match, grep raw logs under STORE/_events (50 ms budget)")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)
    try:
        result = recall(args.query, store=args.store, scope=args.scope, max_words=args.max_words,
                        include_superseded=args.include_superseded, trust_key=args.trust_key,
                        local_unsigned=args.local_unsigned, require_signed=args.require_signed,
                        cartridge=args.cartridge, url=args.url, cartridge_dir=args.cartridge_dir,
                        role=args.role, rbac_policy=args.rbac, raw_fallback=args.raw_fallback)
    except AccessDeniedError as error:
        sys.stderr.write(f"coldmemory: {scrub(str(error))}\n")
        sys.exit(2)
    except (OSError, ValueError) as error:
        sys.exit(f"coldmemory: {scrub(str(error))}")
    if args.json:
        print(json.dumps(result))
    elif "cartridge" in result:
        print(f"{result['cartridge']['answer']}\n\n{result['raw_text']}")
    else:
        print(result["raw_text"])


if __name__ == "__main__":
    main()
