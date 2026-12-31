"""Owner-only controls for explicit private ledger keys and their witnessed copies."""
import copy
import hashlib
import json
from pathlib import Path

from . import ledger

STATE = "memory-controls.json"


def policy(folder):
    """The controls of one ledger folder. Callers must not change them."""
    try:
        return ledger._kept(Path(folder) / STATE, _load)
    except FileNotFoundError:
        return {}


def _load(_, text):
    rules = json.loads(text)
    if not isinstance(rules, dict) or any(not ledger.KEY.fullmatch(k) or not isinstance(v, dict)
                                          or v.get("mode") not in ("incognito", "forget", "withhold")
                                          for k, v in rules.items()):
        raise ValueError("invalid memory controls")
    return rules


def _digest(text):
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()


def _digests(text):
    visible = ledger._visible(text)
    return {_digest(text), _digest(visible)} if visible != text else {_digest(text)}


def skip_capture(blocks, text):
    from .directives import incognito
    return incognito(text) or blocks(text)


def blocker(folder):
    """A test for text a control hides: it names the key, is a known copy, or repeats the hidden words anywhere.
    Two tests with an equal basis() answer alike."""
    rules, repeats = policy(folder), ledger.out_of_force(folder, controlled=True)
    hashes = _hashes(rules)

    def test(text):
        return bool(rules and isinstance(text, str) and text) and (blocked(rules, text, hashes) or repeats(text))
    test.basis = lambda: (rules, repeats.basis()) if rules else ()
    return test


def _hashes(rules):
    return {digest for rule in rules.values() for digest in rule["hashes"]}


def blocked(rules, text, hashes=None):
    if not rules or not isinstance(text, str) or not text:
        return False
    if any(item.partition(":")[0].strip().lower() in rules for item, _ in ledger.marked(text)):
        return True
    return not _digests(text).isdisjoint(_hashes(rules) if hashes is None else hashes)


def hides(folder):
    """A test for the (key, source) of a decision in this folder that a control hides, from one read of the controls."""
    folder = Path(folder)
    if folder.name == "history":
        folder = folder.parent
    if folder.name == "rules" and folder.parent.name == "private":
        rules = policy(folder.parent)
        keys = {*rules, *(key for rule in rules.values() for key in rule["rules"])}
        sources = {source for rule in rules.values() for source in rule["sources"]}
        return lambda key, source="": key in keys or source in sources
    rules = policy(folder) if folder.name == "private" else {}
    return lambda key, source="": key in rules


def hidden(folder, key, source=""):
    return hides(folder)(key, source)


def hidden_event(rules, event, blocks):
    if not rules:
        return False
    if event.get("provider") == "ledger":
        path = Path(event.get("native_id") or "")
        key = path.stem.partition("@")[0]
        if path.parent.name == "rules" or path.parent.parent.name == "rules":
            return key in rules or any(key in rule["rules"] for rule in rules.values())
        return key in rules
    return blocks(event.get("text"))


def _scope(folder, key, mode):
    from . import owner_memory

    decisions = []
    for root in (folder, owner_memory.rules_folder(folder)):
        decisions.extend(ledger.history(root, key))
        current = ledger._read(root / (key + ".md"))
        if current:
            decisions.append(current)
    references = {}
    for decision in decisions:
        if decision.quote.strip() and decision.source.startswith("turns.jsonl:"):
            references.setdefault(decision.source, []).append(" ".join(decision.quote.split()))
    sources = set()
    hashes = {_digest(d.quote) for d in decisions}
    match = {key: {"hashes": hashes}}
    phrases = {p for d in decisions if ledger.telling(p := ledger._phrase(d.quote))}
    for row in ledger._turns(folder):
        source = f"turns.jsonl:{row['line']}"
        witnessed = any(quote in " ".join(ledger._visible(row["quote"]).split()) for quote in references.get(source, ()))
        for text in filter(None, (row["quote"], row.get("context"))):
            said = ledger._phrase(text)
            if witnessed and text == row["quote"] or any(p in said for p in phrases) or blocked(match, text):
                sources.add(source)
                hashes.update(_digests(text))
    learned = [r.key for r in owner_memory.rules(folder) if r.source in sources or r.key == key]
    if mode == "incognito" and (decisions or sources or learned):
        raise ValueError("incognito must precede capture")
    if mode != "incognito" and not (decisions or sources or learned):
        raise ValueError("no such memory key")
    return dict(mode=mode, sources=sorted(sources), hashes=sorted(hashes), rules=learned)


def _erase_turns(folder, rule):
    path = folder / "turns.jsonl"
    if not rule["sources"] or not path.exists():
        return
    ledger._check_private(path)
    lines = path.read_bytes().splitlines(keepends=True)
    for source in rule["sources"]:
        index = int(source.split(":")[1]) - 1
        if 0 <= index < len(lines):
            # Preserve byte offsets and line citations of every other turn.
            row = lines[index]
            said = json.loads(row)
            if (_digests(said.get("quote", "")) | _digests(said.get("context", ""))).isdisjoint(rule["hashes"]):
                continue
            lines[index] = b'{"quote":""}'.ljust(len(row.rstrip(b"\n"))) + (b"\n" if row.endswith(b"\n") else b"")
    ledger._write(path, b"".join(lines).decode())


def _publish(folder, rules):
    from . import cold_archive, event_log, live_cards, owner_memory, t3_ingest, watch_cmd

    owner_memory.write_card(folder)
    if not any((folder / name).exists() for name in ("events.sqlite", "views", "archive.sqlite")):
        return
    store = event_log.EventStore(ledger.store_of(folder))
    try:
        with store.db:
            store.db.execute("BEGIN IMMEDIATE")
            blocks = blocker(folder)
            # 1 belongs to source deletion. Only restore rows hidden by control (2).
            for row in store.db.execute("SELECT eid,provider,native_id,text,deleted FROM event WHERE deleted IN (0,2)"):
                state = 2 if hidden_event(rules, dict(row), blocks) else 0
                if state != row["deleted"]:
                    store.db.execute("UPDATE event SET deleted=? WHERE eid=?", (state, row["eid"]))
        watch_cmd._sync_ledger_decisions(store, folder)
        watch_cmd._sync_owner_rules(store, folder)
        roots = watch_cmd._project_roots(t3_ingest.default_t3_db_path())
        views = live_cards.resolve_streams(store, project_roots=roots)
        if (folder / "archive.sqlite").exists():
            cold_archive.build_cold_archive(store, folder / "archive.sqlite", precomputed_views=views)
        live_cards.materialize_views(store, folder / "views", views=views, project_roots=roots)
        # Only control publications must invalidate even a snapshot held during a background reload.
        live_cards._atomic(folder / "views" / ".control-generation", "", durable=True)
    finally:
        store.close()


def apply(folder, action, key):
    folder = Path(folder)
    if folder.name != "private" or folder.parent.name != "_ledger" or not ledger.KEY.fullmatch(key):
        raise ValueError("control requires a private decision key")
    if action not in ("incognito", "forget", "withhold", "release"):
        raise ValueError("unknown memory control")
    ledger._mkdir(folder)
    with ledger._locked(folder / ".publication"), ledger._locked(folder):
        rules = copy.deepcopy(policy(folder))
        old = rules.get(key)
        if action == "release":
            if not old or old["mode"] != "withhold":
                raise ValueError("only withheld facts may be released")
            del rules[key]
        elif not old:
            rules[key] = _scope(folder, key, action)
        elif action == "forget" or action == old["mode"]:
            old["mode"] = action
        else:
            raise ValueError("memory key already controlled")
        ledger._write(folder / STATE, json.dumps(rules, sort_keys=True))
        if action == "forget":
            _erase_turns(folder, rules[key])
        _publish(folder, rules)
