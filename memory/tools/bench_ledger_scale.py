"""Time recall over a large ledger full of replaced, withdrawn and forgotten decisions.

    python tools/bench_ledger_scale.py --baseline ../../before --out results.json

One synthetic store is built once and each checkout measures its own copy of it, at the same path, on the same bytes.
Each copy is indexed by its own checkout first, because an index belongs to the code that built it. The answers of the
operations that only read are hashed, so a faster checkout that answers differently is reported as DIFFERENT. An
operation that writes is only timed: its same_answers is "unverified". Cold is the first call in a new process, imports
excluded; warm is the repeated calls after it."""

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from argparse import Namespace
from pathlib import Path

from bench_incremental_index import WORDS, name, write_note

SUBJECTS = "billing search invoice payroll catalog checkout support reporting identity gateway".split()
PLACES = "Frankfurt Osaka Longview Bayswater Portland Tallinn Bergen Valletta Quito Hobart".split()
DAYS = "Monday Tuesday Wednesday Thursday Friday".split()
STAMP = "2026-0{}-1{}T09:00:00+00:00"


def fact(number, version=0):
    rng = random.Random(f"fact-{number}-{version}")
    team = name(random.Random(number)).title()
    return (f"The {team} {SUBJECTS[number % len(SUBJECTS)]} service deploys to {rng.choice(PLACES)} on "
            f"{rng.choice(DAYS)} with {rng.randint(2, 90)} workers.")


def build(root, args):
    from coldmemory import cartridge_spec as spec, ledger, owner_memory
    from coldmemory.ingest import parse_source

    rng, store, vault = random.Random(11), root / "store", root / "vault"
    folder = ledger.book(store)
    rules = owner_memory.rules_folder(folder)
    old = []
    for number in range(args.live + args.retired):
        where = rules if number % 10 == 9 else folder
        ledger.decide(where, f"fact-{number}", fact(number), source="owner", decided=STAMP.format(number % 6 + 1, number % 9))
        if number >= args.retired:
            continue
        old.append(fact(number))
        if number % 10 == 8:
            ledger.control(folder, "withhold" if number % 20 == 8 else "forget", f"fact-{number}")
        elif number % 10 in (6, 7):
            ledger.forget(where, f"fact-{number}", when=STAMP.format(7, number % 9))
        else:
            ledger.decide(where, f"fact-{number}", fact(number, 1), source="owner", decided=STAMP.format(8, number % 9))

    def said(number):
        roll, about = rng.random(), rng.randrange(args.live + args.retired)
        filler = " ".join(rng.choice(WORDS) for _ in range(rng.randint(12, 45))).capitalize() + "."
        if roll < 0.1:
            return f"{filler} {rng.choice(old)}"
        return f"{filler} {fact(about, about < args.retired)}" if roll < 0.4 else filler

    rows = [json.dumps({"when": f"2026-09-{number % 28 + 1:02d}T10:{number % 60:02d}:00+00:00", "quote": said(number),
                        "source": f"session-{number % 200}"}) for number in range(args.turns)]
    ledger._write(folder / "turns.jsonl", "\n".join(rows) + "\n")
    events = store / "_events"
    events.mkdir()
    for part in range(args.logs):
        (events / f"log-{part:03d}.jsonl").write_text("".join(
            json.dumps({"type": "message", "n": number, "text": said(number)}) + "\n" for number in range(1000)))
    for number in range(args.notes):
        path = write_note(vault, number)
        if number % 5 == 0:
            path.write_text(path.read_text() + f"\n{said(number)}\n{rng.choice(old)}\n")
    spec.warm_index(spec.compile_bundle(store, "notes", [parse_source(f"obsidian:{vault}")], "private"))


def operations(root, args):
    """{name: (call, answers are comparable)}; each call takes the round number."""
    from coldmemory import ledger, mcp_server, raw_log_fallback, sync_cmd, watch_cmd

    store, vault = root / "store", root / "vault"
    folder, server, watcher = ledger.book(store), mcp_server.Server(store, local_unsigned=True), {}
    total = args.live + args.retired
    texts = [json.loads(line)["quote"] for line in (folder / "turns.jsonl").read_text().splitlines()[:1000]]

    def ask(turn):
        number = turn * 37 % total
        return f"Where does the {name(random.Random(number)).title()} {SUBJECTS[number % len(SUBJECTS)]} service deploy?"

    def archive(turn):
        return f'- {vault}/a.md:3 [current]\n  "{fact(turn * 37 % total)}"'

    def checks(_):
        test = ledger.out_of_force(folder)
        return [test(text) for text in texts]

    def edit_and_sync(turn):
        write_note(vault, turn + 1, version=os.getpid())
        begin = time.perf_counter()
        sync_cmd.sync_store(Namespace(store=str(store), id="notes"), home=root, env={})
        return time.perf_counter() - begin

    def watch(turn):
        om = watcher or watcher.update(folder=folder, db=root / "absent.sqlite", roots=()) or watcher
        watch_cmd._live_views_pass(om, turn)

    def decided(turn):
        ledger.decide(folder, "fact-1", fact(1, turn + 2), source="owner")

    def watch_changed(turn):
        decided(turn)
        begin = time.perf_counter()
        watch(turn)
        return time.perf_counter() - begin

    def ask_after(change):
        def call(turn):
            change(turn)
            begin = time.perf_counter()
            mcp_server.ledger_answer(store, ["private"], ask(turn), archive(turn))
            return time.perf_counter() - begin
        return call

    def remember(turn):
        return ledger.remember_turn(folder, f"Turn {turn} of {os.getpid()}: " + texts[turn], source="bench")

    return {
        "memory_ask": (lambda turn: server.memory_ask(ask(turn)), True),
        "ledger_answer": (lambda turn: mcp_server.ledger_answer(store, ["private"], ask(turn), archive(turn)), True),
        "out_of_force x1000": (checks, True),
        "search_turns": (lambda turn: ledger.search_turns(folder, ask(turn)), True),
        "raw_log_fallback": (lambda turn: raw_log_fallback.search(store, ask(turn), budget_ms=60000), True),
        "remember_turn": (remember, False),
        "ledger_answer after a turn": (ask_after(remember), False),
        "ledger_answer after a decision": (ask_after(decided), False),
        "watch pass, nothing new": (watch, False),
        "watch pass, one decision": (watch_changed, False),
        "sync after one edit": (edit_and_sync, False),
    }


def measure(root, args):
    call, comparable = operations(root, args)[args.operation]
    times, digest = [], hashlib.sha256()
    for turn in range(args.rounds + 1 if args.warm else 1):
        begin = time.perf_counter()
        answer = call(turn)
        spent = time.perf_counter() - begin
        times.append(1000 * (answer if isinstance(answer, float) else spent))
        if comparable:
            digest.update(json.dumps(answer, sort_keys=True).encode())
    print(json.dumps({"ms": times, "answers": digest.hexdigest() if comparable else None}))


def summary(times):
    ordered = sorted(times)
    return {"p50": round(ordered[len(ordered) // 2], 2), "p95": round(ordered[min(len(ordered) - 1, int(.95 * len(ordered)))], 2),
            "max": round(ordered[-1], 2), "n": len(ordered)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for option, default in (("notes", 3000), ("turns", 8000), ("live", 300), ("retired", 400), ("logs", 30), ("rounds", 20),
                            ("cold", 5)):
        parser.add_argument(f"--{option}", type=int, default=default)
    parser.add_argument("--code", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--baseline", type=Path, help="another checkout's memory folder to compare with")
    parser.add_argument("--only", action="append", help="measure only this operation; repeat for more")
    parser.add_argument("--out", type=Path)
    for internal in ("--root", "--operation"):
        parser.add_argument(internal, help=argparse.SUPPRESS)
    parser.add_argument("--warm", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    sys.path.insert(0, str(args.code.resolve()))
    os.environ["COLDMEMORY_NO_USAGE_LOG"] = "1"
    if args.operation:
        return measure(Path(args.root), args)

    root = Path(tempfile.mkdtemp(prefix="coldmemory-scale-"))
    checkouts = {"before": args.baseline, "after": args.code} if args.baseline else {"now": args.code}
    results = {}
    try:
        build(root, args)
        shutil.copytree(root / "store", root / "pristine")
        names = args.only or list(operations(root, args))

        def run(label, operation, *extra):
            own = root / f"store-{label}"
            shutil.rmtree(root / "store", ignore_errors=True)
            shutil.copytree(own if own.exists() else root / "pristine", root / "store")
            time.sleep(2.1)  # a store in use is older than the two seconds in which no file is kept
            done = subprocess.run(
                [sys.executable, __file__, "--root", str(root), "--operation", operation, "--code", str(checkouts[label]),
                 "--rounds", str(args.rounds), "--live", str(args.live), "--retired", str(args.retired), *extra],
                capture_output=True, text=True)
            if done.returncode:
                sys.exit(done.stderr)
            if not own.exists():
                shutil.copytree(root / "store", own)
            return json.loads(done.stdout)

        for label in checkouts:
            run(label, "memory_ask")
        for operation in names:
            for label in checkouts:
                warm, cold = run(label, operation, "--warm"), [run(label, operation) for _ in range(args.cold)]
                results.setdefault(operation, {})[label] = {
                    "cold": summary([once["ms"][0] for once in cold]), "warm": summary(warm["ms"][1:]),
                    "answers": warm["answers"] and [warm["answers"], *(once["answers"] for once in cold)]}
            row = results[operation]
            if args.baseline:
                answers = row["before"]["answers"], row["after"]["answers"]
                row["same_answers"] = answers[0] == answers[1] if all(answers) else "unverified"
                row["speedup"] = {kind: round(row["before"][kind]["p50"] / max(row["after"][kind]["p50"], .001), 1)
                                  for kind in ("cold", "warm")}
            print(operation, json.dumps({k: v for k, v in row.items()}), flush=True)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if args.out:
        args.out.write_text(json.dumps({"size": {k: getattr(args, k) for k in ("notes", "turns", "live", "retired", "logs")},
                                        "load": os.getloadavg()[0], "results": results}, indent=1) + "\n")
    if any(row.get("same_answers") is False for row in results.values()):
        sys.exit("DIFFERENT answers between the two checkouts")


if __name__ == "__main__":
    main()
