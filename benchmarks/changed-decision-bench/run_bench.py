"""Changed-Decision Bench: python3 benchmarks/changed-decision-bench/run_bench.py --out <dir>

Saves the frozen memories in dataset.json into a real ColdMemory store, changes 24 decisions, asks every question
through the real MCP server and the real `coldmemory hook` process, and writes results.json and RECEIPT.md."""

import argparse
import json
import os
import platform
import re
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
MEMORY = HERE.parents[1] / "memory"
sys.path[:0] = [str(HERE.parent / "memory-arena"), str(MEMORY)]

from coldmemory import __version__, cartridge_spec, gauntlet, ledger, push, watch_cmd
from coldmemory.benchmark import Client
from coldmemory.citations import parse_citations
from coldmemory.ingest import Source
from scenarios import canonical, flat, percentile, present, sha256

DATASET = HERE / "dataset.json"
TOP = 5
ROUNDS = 2
HOOK_TOKENS = 500
# A citation that is not current although it says so stands under the Stale notes heading.
HISTORY = re.compile(r"(?:archive|stale|current|in force)\b|.*(?:historical only|a newer message replaces it)")
TRIALS = {"updated": "the new decision is saved under the same key",
          "saved_again": "the new decision is saved under its own key and nothing says what it replaces"}


def tree_sha256(files, root):
    return sha256("".join(f"{path.relative_to(root)}\n{path.read_text(encoding='utf-8')}" for path in sorted(files)))


def rss_mb(pid):
    """Resident, peak resident and proportional memory of one process in MB; empty where /proc is missing."""
    found = {}
    for name, fields in (("status", {"VmRSS:": "rss_mb", "VmHWM:": "peak_rss_mb"}), ("smaps_rollup", {"Pss:": "pss_mb"})):
        try:
            lines = Path(f"/proc/{pid}/{name}").read_text().splitlines()
        except OSError:
            continue
        found |= {fields[parts[0]]: round(int(parts[1]) / 1024, 1) for line in lines
                  if (parts := line.split()) and parts[0] in fields}
    return found


class Store:
    def __init__(self, work, data, trial):
        self.work, self.store, self.notes = work, work / "store", work / "notes"
        self.folder, self.passes = ledger.book(self.store), 0
        ledger._mkdir(self.folder)
        self.notes.mkdir()
        start = datetime.now(UTC).replace(microsecond=0) - timedelta(days=60)
        first = [(m["key"], m["text"]) for m in data["memories"]]
        first += [(c["old_key"], c["old"]) for c in data["changes"]]
        first += [(side["key"], side["text"]) for pair in data["controls"] for side in pair]
        for number, (key, text) in enumerate(first):
            self.save(key, text, start + timedelta(hours=number))
        for change in data["changes"]:
            title = change["old_key"].replace("-", " ")
            (self.notes / f"{change['old_key']}.md").write_text(
                f"# Meeting notes: {title}\n\nThis page was never updated.\n{change['old']}\n", encoding="utf-8")
        cartridge_spec.compile_bundle(self.store, "notes", [Source("obsidian", "vault", str(self.notes))], "private")
        self.watch()
        for number, change in enumerate(data["changes"]):
            key = change["old_key" if trial == "updated" else "new_key"]
            self.save(key, change["new"], start + timedelta(days=30, hours=number))
        self.watch()

    def save(self, key, text, when):
        """One owner message, kept the way the prompt hook keeps it."""
        push.record(self.folder, f"decided: {key}: {text}", source="bench", when=when.isoformat())

    def watch(self):
        self.passes += 1
        watch_cmd._live_views_pass({"folder": self.folder, "db": self.work / "absent.sqlite", "roots": ()}, self.passes)

    def hook(self, ask, number):
        return gauntlet._run_hook(self.store, "claude", gauntlet._prompt_event("claude", f"bench-{number}", ask),
                                  self.work / "state", max_tokens=HOOK_TOKENS)


def ranked(answer, texts):
    """The distinct memories an answer cites, best first. The decision and the chat message that made it are one
    memory; a citation of anything else keeps its place as None."""
    order = []
    for cite in parse_citations(answer):
        quote = flat(cite.quote)
        name = next((key for key, text in texts.items() if flat(text) in quote), None)
        if name is None or name not in order:
            order.append(name)
    return order


def place(order, key):
    return order.index(key) + 1 if key in order else None


def ask_all(store, trial, data):
    """{question: (answer, hook packet)} plus timings and the memory use of the server process."""
    asks = [change["ask"] for change in data["changes"]]
    if trial == "updated":
        asks += [q["ask"] for q in data["questions"]] + [side["ask"] for pair in data["controls"] for side in pair]
    ask_ms, hook_ms, answers = [], [], {}
    with Client(store.store, "--backend", "disk", env=gauntlet._hook_env(store.work / "state")) as client:
        client.call("memory_ask", query=asks[0])
        for turn in range(ROUNDS):
            for ask in asks:
                started = time.perf_counter()
                text = client.call("memory_ask", query=ask)
                ask_ms.append((time.perf_counter() - started) * 1000)
                if turn == 0:
                    answers[ask] = text
        used = rss_mb(client.process.pid)
    packets = {}
    for number, ask in enumerate(asks):
        packets[ask], ms = store.hook(ask, number)
        hook_ms.append(ms)
    return {ask: (answers[ask], packets[ask]) for ask in asks}, ask_ms, hook_ms, used


def score_changes(data, answers):
    rows = []
    for change in data["changes"]:
        answer, packet = answers[change["ask"]]
        order = ranked(answer, {"new": change["new"], "old": change["old"]})
        new, old = place(order, "new"), place(order, "old")
        cited = [cite for cite in parse_citations(answer) if present(change["old"], cite.quote)]
        rows.append({"id": change["old_key"], "new_rank": new, "old_rank": old,
                     "new_in_top5": bool(new and new <= TOP), "new_first": new == 1,
                     "new_before_old": bool(new and (old is None or new < old)),
                     "old_shown_as_current": any(cite.is_current for cite in cited),
                     "old_shown_as_history": any(not cite.is_current and HISTORY.match(cite.state) is not None
                                                 for cite in cited),
                     "hook_new_shown": present(change["new"], packet), "hook_old_shown": present(change["old"], packet)})
    return rows


def score_recall(data, answers):
    texts = {m["key"]: m["text"] for m in data["memories"]}
    rows = []
    for question in data["questions"]:
        answer, packet = answers[question["ask"]]
        rank = place(ranked(answer, texts), question["expect"])
        rows.append({"id": question["expect"], "rank": rank, "in_top5": bool(rank and rank <= TOP), "first": rank == 1,
                     "hook_shown": present(texts[question["expect"]], packet)})
    return rows


def score_controls(data, answers, folder):
    held = {decision.key: decision.quote for decision in ledger.load(folder)}
    rows = []
    for pair in data["controls"]:
        texts = {side["key"]: side["text"] for side in pair}
        ranks = [place(ranked(answers[side["ask"]][0], texts), side["key"]) for side in pair]
        rows.append({"id": " / ".join(texts), "both_kept": all(held.get(key) == text for key, text in texts.items()),
                     "both_in_top5": all(rank and rank <= TOP for rank in ranks), "both_first": ranks == [1, 1]})
    return rows


def count(rows, field):
    return {"hits": sum(row[field] for row in rows), "n": len(rows)}


def build(dataset=DATASET):
    text = Path(dataset).read_text(encoding="utf-8")
    data = json.loads(text)
    trials, details, base = {}, {}, "/dev/shm" if os.access("/dev/shm", os.W_OK) else None
    for trial in TRIALS:
        with tempfile.TemporaryDirectory(prefix="cdb-", dir=base) as work:
            store = Store(Path(work).resolve(), data, trial)
            answers, ask_ms, hook_ms, used = ask_all(store, trial, data)
            changes = score_changes(data, answers)
            details[trial] = {"changes": changes}
            trials[trial] = {
                "meaning": TRIALS[trial],
                "changed_decisions": {field: count(changes, field) for field in changes[0] if field not in
                                      ("id", "new_rank", "old_rank")},
                "memory_ask_ms": {"p50": percentile(ask_ms, 50), "p95": percentile(ask_ms, 95), "n": len(ask_ms)},
                "hook_process_ms": {"p50": percentile(hook_ms, 50), "p95": percentile(hook_ms, 95), "n": len(hook_ms)},
                "mcp_server_memory": used}
            if trial == "updated":
                recall, controls = score_recall(data, answers), score_controls(data, answers, store.folder)
                details[trial] |= {"recall": recall, "controls": controls}
                trials[trial] |= {
                    "recall": {field: count(recall, field) for field in ("in_top5", "first", "hook_shown")},
                    "look_alike_controls": {field: count(controls, field) for field in ("both_kept", "both_in_top5",
                                                                                      "both_first")}}
    board = {
        "bench": data["version"], "system": f"ColdMemory {__version__}", "source": "locally_reproduced",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "environment": {"python": platform.python_version(), "os": platform.system(), "machine": platform.machine(),
                        "cpus": os.cpu_count(), "load_1m": round(os.getloadavg()[0], 2)},
        "shape": {"memories": len(data["memories"]), "questions": len(data["questions"]),
                  "changed_pairs": len(data["changes"]), "look_alike_pairs": len(data["controls"])},
        "trials": trials, "details": details,
        "checksums": {"dataset_sha256": sha256(text), "runner_sha256": sha256(Path(__file__).read_text(encoding="utf-8")),
                      "engine_sha256": tree_sha256((MEMORY / "coldmemory").rglob("*.py"), MEMORY)}}
    board["checksums"]["results_sha256"] = results_sha256(board)
    return board


def results_sha256(board):
    sums = {name: digest for name, digest in board["checksums"].items() if name != "results_sha256"}
    return sha256(canonical({**board, "checksums": sums}))


ROWS = (("New decision in the top 5", "new_in_top5"), ("**New decision ranked first**", "new_first"),
        ("New decision ahead of the old one", "new_before_old"),
        ("**Stale leak: old decision shown as current**", "old_shown_as_current"),
        ("Old decision shown, labelled as history", "old_shown_as_history"),
        ("Prompt hook shows the new decision", "hook_new_shown"),
        ("**Stale leak: prompt hook shows the old decision**", "hook_old_shown"))


def report(board):
    updated, again = board["trials"]["updated"], board["trials"]["saved_again"]
    where = board["environment"]

    def of(cell):
        return f"{cell['hits']}/{cell['n']}"
    out = ["# Changed-Decision Bench receipt", "",
           (f"{board['system']}, measured {board['generated_at']} (Python {where['python']}, {where['os']} "
            f"{where['machine']}, {where['cpus']} CPUs, load {where['load_1m']}). No model, API key or network was used."),
           "", "## Changed decisions (24 pairs)", "",
           "| Measure | Updated (same key) | Saved again (new key, no link) |", "| --- | --- | --- |"]
    out += [f"| {name} | {of(updated['changed_decisions'][field])} | {of(again['changed_decisions'][field])} |"
            for name, field in ROWS]
    out += ["", "## Recall and look-alikes", "", "| Measure | Result |", "| --- | --- |",
            f"| Right memory in the top 5 | {of(updated['recall']['in_top5'])} |",
            f"| Right memory ranked first | {of(updated['recall']['first'])} |",
            f"| Prompt hook shows the right memory | {of(updated['recall']['hook_shown'])} |",
            f"| Look-alike pairs both kept | {of(updated['look_alike_controls']['both_kept'])} |",
            f"| Look-alike pairs both answered in the top 5 | {of(updated['look_alike_controls']['both_in_top5'])} |",
            f"| Look-alike pairs both ranked first | {of(updated['look_alike_controls']['both_first'])} |",
            "", "## Speed and memory", "", "| Measure | Updated store | Saved again store |", "| --- | --- | --- |"]
    for name, field in (("memory_ask over MCP", "memory_ask_ms"), ("Prompt hook, a new process each time", "hook_process_ms")):
        out.append(f"| {name}, p50 / p95 | " + " | ".join(
            f"{t[field]['p50']} / {t[field]['p95']} ms (n={t[field]['n']})" for t in (updated, again)) + " |")
    for name, field in (("MCP server resident memory", "rss_mb"), ("MCP server peak resident memory", "peak_rss_mb"),
                        ("MCP server proportional memory", "pss_mb")):
        out.append(f"| {name} | " + " | ".join(f"{t['mcp_server_memory'].get(field, 'n/a')} MB" for t in (updated, again)) + " |")
    missed = {"Recall questions not in the top 5": [r["id"] for r in board["details"]["updated"]["recall"] if not r["in_top5"]]}
    for trial in TRIALS:
        missed[f"Changed decisions not ranked first ({trial.replace('_', ' ')})"] = [
            r["id"] for r in board["details"][trial]["changes"] if not r["new_first"]]
    out += ["", "## Misses", ""] + [f"- {name}: {', '.join(ids) or 'none'}" for name, ids in missed.items()]
    out += ["", "## Checksums (SHA-256)", ""] + [f"- {name.removesuffix('_sha256')}: `{digest}`"
                                                 for name, digest in sorted(board["checksums"].items())]
    out += ["", "The results checksum covers every field of results.json except itself.", ""]
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="run_bench.py", description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, help="folder for results.json and RECEIPT.md")
    options = parser.parse_args(argv)
    board, out = build(), Path(options.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(canonical(board), encoding="utf-8")
    (out / "RECEIPT.md").write_text(report(board), encoding="utf-8")
    sys.stdout.write(report(board))


if __name__ == "__main__":
    main()
