"""Memory Arena v1 runner: python3 benchmarks/memory-arena/run_arena.py --out <dir>

Runs every system on the frozen spec in spec/, on this machine, and writes leaderboard.json and LEADERBOARD.md.
"""

import argparse
import json
import os
import platform
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import adapters
from scenarios import (
    CATEGORIES,
    canonical,
    obsolete_rules,
    percentile,
    present,
    score_probe,
    sha256,
)

SPEC = HERE / "spec"
INPUT_PRICE = 4.0
TURNS = 10_000
INGEST_TRIES = 20
COLD_ROUNDS = 2
UNITS = {"pct": "percent", "tokens": "tokens", "ms": "milliseconds", "usd": "US dollars", "ratio": "ratio",
         "citations": "count"}


def tokens(text):
    return -(-len(text) // 4)


def load_spec(folder=SPEC):
    corpus_text = (Path(folder) / "corpus.json").read_text(encoding="utf-8")
    tasks_text = (Path(folder) / "tasks.json").read_text(encoding="utf-8")
    return json.loads(corpus_text), json.loads(tasks_text), sha256(corpus_text), sha256(tasks_text)


def runner_sha256():
    files = [HERE / "run_arena.py", HERE / "scenarios.py", *sorted((HERE / "adapters").glob("*.py"))]
    return sha256("".join(f"{p.relative_to(HERE)}\n{p.read_text(encoding='utf-8')}" for p in files))


def verified(roots, cite):
    """A citation counts only when its file exists now, inside a root, and the quoted words are on those lines."""
    path, first, last, shown = cite
    for root in map(Path, roots):
        target = Path(path) if Path(path).is_absolute() else root / path
        try:
            inside = target.resolve().is_relative_to(root.resolve())
        except OSError:
            continue
        if not inside or not target.is_file():
            continue
        lines = target.read_text(encoding="utf-8").split("\n")
        if 1 <= first <= last <= len(lines) and present(shown, " ".join(lines[first - 1:last])):
            return True
    return False


def _pct(part, whole):
    return round(100 * part / whole, 2) if whole else None


def _ratio(after, before):
    return round(after / before, 3) if before else None


def _mean(values):
    return round(sum(values) / len(values), 1) if values else None


def run_system(name, corpus, tasks, work, input_price=INPUT_PRICE):
    cls = adapters.system_class(name)
    if cls.mode != adapters.LIVE:
        return {"system": cls.name, "mode": cls.mode, "skipped": "needs a paid model API, so it was not run"}, []
    adapter = cls(work)
    warm_ms, injected = [], []
    cites_seen = cites_ok = 0

    def ask(prompt, kind, check_cites=False):
        nonlocal cites_seen, cites_ok
        started = time.perf_counter()
        text, cites = adapter.query(prompt, kind)
        warm_ms.append((time.perf_counter() - started) * 1000)
        injected.append(tokens(text))
        if not check_cites:
            return text, 0
        good = sum(verified(adapter.roots(), cite) for cite in cites)
        cites_seen, cites_ok = cites_seen + len(cites), cites_ok + good
        return text, len(cites) - good

    try:
        by_day, resets = defaultdict(list), defaultdict(list)
        for event in corpus["events"]:
            by_day[event["day"]].append(event)
        for probe in tasks["endurance"]:
            resets[probe["day"]].append(probe)
        endurance = []
        for day in sorted(set(by_day) | set(resets)):
            for event in by_day[day]:
                adapter.apply(event)
            adapter.sync()
            for probe in resets[day]:
                started = time.perf_counter()
                text, _ = adapter.after_compaction(probe["prompt"])
                ms = (time.perf_counter() - started) * 1000
                injected.append(tokens(text))
                found, bled = score_probe(probe, text, obsolete_rules(corpus, probe["after_seq"]))
                endurance.append({"ok": found and not bled, "bled": bool(bled), "tokens": tokens(text), "ms": ms,
                                 "retracted": probe["kind"] == "retracted"})

        obsolete = obsolete_rules(corpus, corpus["events"][-1]["seq"])
        stale = [score_probe(probe, ask(probe["prompt"], "rule")[0], obsolete) + (probe["kind"],)
                 for probe in tasks["stale_rules"]]
        live = [found for found, _, kind in stale if kind == "current"]

        facts = [score_probe(probe, ask(probe["prompt"], "note", True)[0]) for probe in tasks["recall_facts"]]
        never_bad = sum(ask(probe["prompt"], "note", True)[1] for probe in tasks["never_recorded"])
        forgot = 0
        for probe in tasks["forget"]:
            before = present(probe["fact"], ask(probe["prompt"], "note", True)[0])
            adapter.apply({"kind": "note_delete", "path": probe["path"]})
            after = present(probe["fact"], ask(probe["prompt"], "note", True)[0])
            forgot += before and not after

        ingest_ms, ingest_missed = [], 0
        for probe in tasks["ingest"]:
            started = time.perf_counter()
            adapter.apply({"kind": "rule_set", "day": corpus["days"], "key": probe["key"], "text": probe["text"]})
            for _ in range(INGEST_TRIES):
                adapter.sync()
                text, _ = adapter.query(probe["prompt"], "rule")
                if present(probe["text"], text):
                    ingest_ms.append((time.perf_counter() - started) * 1000)
                    break
            else:
                ingest_missed += 1

        cold_ms, cold_agree = [], 0
        for _ in range(COLD_ROUNDS):
            for probe in tasks["stale_rules"]:
                (text, _), ms = adapter.cold_query(probe["prompt"], "rule")
                cold_ms.append(ms)
                warm_text, _ = adapter.query(probe["prompt"], "rule")
                cold_agree += score_probe(probe, text, obsolete) == score_probe(probe, warm_text, obsolete)
        schema = adapter.schema_tokens()
    finally:
        adapter.close()

    first, last = endurance[:50], endurance[-50:]
    kept = [r["ok"] for r in endurance if not r["retracted"]]
    silent = [r["ok"] for r in endurance if r["retracted"]]
    mean_tokens = sum(injected) / len(injected)
    metrics = {
        "fact_recall_pct": (_pct(sum(found for found, _ in facts), len(facts)), "pct", len(facts)),
        "endurance_retention_pct": (_pct(sum(r["ok"] for r in endurance), len(endurance)), "pct", len(endurance)),
        "endurance_live_rules_kept_pct": (_pct(sum(kept), len(kept)), "pct", len(kept)),
        "endurance_retractions_clean_pct": (_pct(sum(silent), len(silent)), "pct", len(silent)),
        "active_rule_accuracy_pct": (_pct(sum(live), len(live)), "pct", len(live)),
        "stale_rule_bleed_pct": (_pct(sum(bool(bled) for _, bled, _ in stale), len(stale)), "pct", len(stale)),
        "endurance_stale_bleed_pct": (_pct(sum(r["bled"] for r in endurance), len(endurance)), "pct",
                                      len(endurance)),
        "citations_verified_pct": (_pct(cites_ok, cites_seen), "pct", cites_seen),
        "rm_forget_pct": (_pct(forgot, len(tasks["forget"])), "pct", len(tasks["forget"])),
        "distractor_resistance_pct": (_pct(sum(not bled for _, bled in facts), len(facts)), "pct", len(facts)),
        "never_recorded_bad_citations": (never_bad, "citations", len(tasks["never_recorded"])),
        "tool_schema_tokens": (schema, "tokens", 1),
        "injected_tokens_per_turn_mean": (round(mean_tokens, 1), "tokens", len(injected)),
        "injected_tokens_per_turn_max": (max(injected), "tokens", len(injected)),
        "endurance_token_growth_ratio": (_ratio(_mean([r["tokens"] for r in last]),
                                                _mean([r["tokens"] for r in first])), "ratio", len(endurance)),
        "warm_latency_ms_p50": (percentile(warm_ms, 50), "ms", len(warm_ms)),
        "warm_latency_ms_p95": (percentile(warm_ms, 95), "ms", len(warm_ms)),
        "warm_latency_ms_p99": (percentile(warm_ms, 99), "ms", len(warm_ms)),
        "cold_latency_ms_p50": (percentile(cold_ms, 50), "ms", len(cold_ms)),
        "cold_latency_ms_p95": (percentile(cold_ms, 95), "ms", len(cold_ms)),
        "cold_latency_ms_p99": (percentile(cold_ms, 99), "ms", len(cold_ms)),
        "endurance_latency_drift_ratio": (_ratio(percentile([r["ms"] for r in last], 50),
                                                 percentile([r["ms"] for r in first], 50)), "ratio", len(endurance)),
        "ingest_to_searchable_ms_p50": (percentile(ingest_ms, 50), "ms", len(ingest_ms)),
        "ingest_to_searchable_ms_max": (round(max(ingest_ms), 3) if ingest_ms else None, "ms", len(ingest_ms)),
        "cash_cost_usd": (0.0, "usd", 1),
        "context_cost_usd_per_10k_turns": (round(mean_tokens * TURNS * input_price / 1_000_000, 2), "usd", TURNS),
    }
    rows = []
    for category, names in CATEGORIES.items():
        for metric in names:
            value, unit, count = metrics[metric]
            rows.append({"system": adapter.name, "category": category, "metric": metric, "value": value,
                         "unit": UNITS[unit], "n": count, "source": "locally_reproduced"})
    extra = {"ingest_missed": ingest_missed, "cold_warm_same_score": f"{cold_agree}/{len(cold_ms)}"}
    return {"system": adapter.name, "mode": adapter.mode, **extra}, rows


def _spec_summary(corpus, tasks):
    kinds = Counter(event["kind"] for event in corpus["events"])
    paths = {event["path"] for event in corpus["events"] if event["kind"] == "note_write"}
    return {"events": len(corpus["events"]), "days": corpus["days"], "rules": kinds["rule_set"],
            "rule_replacements": kinds["rule_supersede"], "rules_dropped": kinds["rule_retract"],
            "note_writes": kinds["note_write"], "note_paths": len(paths), "resets": len(tasks["endurance"])}


def build(systems, input_price=INPUT_PRICE, spec=SPEC):
    corpus, tasks, corpus_sha, tasks_sha = load_spec(spec)
    entries, rows = [], []
    base = "/tmp" if os.access("/tmp", os.W_OK) else None
    for name in systems:
        with tempfile.TemporaryDirectory(prefix="arena-", dir=base) as work:
            entry, system_rows = run_system(name, corpus, tasks, Path(work) / "w", input_price)
        entries.append(entry)
        rows += system_rows
    board = {
        "spec_version": corpus["version"],
        "spec": _spec_summary(corpus, tasks),
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "environment": {"python": platform.python_version(), "os": platform.system(), "machine": platform.machine(),
                        "cpus": os.cpu_count()},
        "input_price_usd_per_million_tokens": input_price,
        "checksums": {"corpus_sha256": corpus_sha, "tasks_sha256": tasks_sha, "runner_sha256": runner_sha256()},
        "systems": entries,
        "rows": rows,
    }
    board["checksums"]["results_sha256"] = results_sha256(board)
    return board


def results_sha256(board):
    sums = {name: digest for name, digest in board["checksums"].items() if name != "results_sha256"}
    return sha256(canonical({**board, "checksums": sums}))


NAMES = {
    "fact_recall_pct": "Facts found (%)",
    "endurance_live_rules_kept_pct": "Current rule kept after a context compaction (%)",
    "endurance_retention_pct": "All after-compaction rule questions passed (%)",
    "endurance_retractions_clean_pct": "Dropped rule kept out after a compaction (%)",
    "active_rule_accuracy_pct": "Current rule shown, warm (%)",
    "stale_rule_bleed_pct": "Any old or dropped rule shown, warm (%)",
    "endurance_stale_bleed_pct": "Any old or dropped rule shown after a compaction (%)",
    "citations_verified_pct": "file:line sources that match the disk (%)",
    "rm_forget_pct": "Deleted file gone on the next turn (%)",
    "distractor_resistance_pct": "No look-alike fact from another project (%)",
    "never_recorded_bad_citations": "Made-up sources for never-written facts",
    "tool_schema_tokens": "Tool list tokens loaded once", "injected_tokens_per_turn_mean": "Tokens added per turn, mean",
    "injected_tokens_per_turn_max": "Tokens added per turn, max",
    "endurance_token_growth_ratio": "Token growth, last 50 compactions vs first 50",
    "warm_latency_ms_p50": "Warm answer time p50 (ms)", "warm_latency_ms_p95": "Warm answer time p95 (ms)",
    "warm_latency_ms_p99": "Warm answer time p99 (ms)", "cold_latency_ms_p50": "Cold answer time p50 (ms)",
    "cold_latency_ms_p95": "Cold answer time p95 (ms)", "cold_latency_ms_p99": "Cold answer time p99 (ms)",
    "endurance_latency_drift_ratio": "After-compaction answer time drift, last 50 vs first 50",
    "ingest_to_searchable_ms_p50": "New rule findable after (ms), p50",
    "ingest_to_searchable_ms_max": "New rule findable after (ms), max", "cash_cost_usd": "Money spent on this run ($)",
    "context_cost_usd_per_10k_turns": "Model input cost of added tokens per 10,000 turns ($)",
}
TITLES = {
    "past_chat_and_note_recall": "1. Past chat and note recall",
    "decisions_and_dropped_rules": "2. Decisions and dropped rules",
    "source_trail_and_zero_hallucinations": "3. Source trail and zero made-up sources",
    "unhobbled_speed_size_and_cost": "4. Speed, size and cost",
}


def _cell(value):
    if value is None:
        return "n/a"
    return f"{value:,}" if isinstance(value, int) else f"{value:,.2f}".rstrip("0").rstrip(".")


def report(board):
    systems = [entry["system"] for entry in board["systems"] if "skipped" not in entry]
    values = {(row["system"], row["metric"]): row["value"] for row in board["rows"]}
    sums, spec = board["checksums"], board["spec"]
    out = ["# Memory Arena v1 leaderboard", "",
           (f"Measured on this machine on {board['generated_at']} (Python {board['environment']['python']}, "
            f"{board['environment']['os']} {board['environment']['machine']}, {board['environment']['cpus']} CPUs). "
            "Every number below came from running the systems here. No model was called and no money was spent."), ""]
    for category, metrics in CATEGORIES.items():
        out += [f"## {TITLES[category]}", "", "| Measure | " + " | ".join(systems) + " |",
                "| --- |" + " --- |" * len(systems)]
        out += [f"| {NAMES[metric]} | " + " | ".join(_cell(values[(system, metric)]) for system in systems) + " |"
                for metric in metrics]
        out.append("")
    out += ["## Run notes", ""]
    out += [f"- {entry['system']}: not run, {entry['skipped']}." if "skipped" in entry else
            f"- {entry['system']}: new rules never found within {INGEST_TRIES} tries: {entry['ingest_missed']}. "
            f"Cold and warm answers scored the same on {entry['cold_warm_same_score']} cold runs."
            for entry in board["systems"]]
    out += ["", "## How it works", "",
            (f"- The test is the `{board['spec_version']}` spec: {spec['events']} events over {spec['days']} days. "
             f"{spec['rules']} rules ({spec['rule_replacements']} replacements, {spec['rules_dropped']} dropped), "
             f"{spec['note_writes']} Markdown note writes across {spec['note_paths']} files, including stale pages "
             f"that still quote old rules and look-alike facts from other projects, and {spec['resets']} context "
             "compactions."),
            ("- Each probe is scored on the text a memory system puts in front of the model. A probe passes when "
             "the current fact is there and no old, dropped, deleted or look-alike fact is. For rule questions, "
             "showing any rule that was replaced or dropped by then counts, not only the one asked about."),
            ("- Warm rule questions go to a system already loaded. After-compaction questions get what the model "
             "would see on its first question after a context compaction."),
            ("- ColdMemory runs live: rules go into its decision ledger, its watcher pass builds live cards and the "
             "cold archive, and its card router answers rule questions. Note questions get its memory_ask tool "
             "answer, which reads the disk on every call and includes the rule packet. Each compaction is one session "
             "run through the real hooks, each its own `coldmemory hook` process sharing one session state: an "
             "earlier prompt, then PreCompact, PostCompact and SessionStart(compact), then the probe prompt. The "
             "answer is what the last three inject. Capture is off, so no prompt or transcript is saved and "
             "PreCompact has nothing to keep; there is no real chat transcript. Cold answers run the real hook too."),
            ("- After-compaction rule questions are reported three ways: current rule kept (the probes whose rule "
             "is still live), dropped rule kept out (the probes whose rule was dropped), and all questions passed. "
             "Cold and warm answers are scored with the same list of old and dropped rules."),
            ("- memory-off injects nothing. It passes questions about dropped rules by staying silent. "
             "Look-alike resistance counts answers with no forbidden sentence, even if the requested fact is missing. "
             "Read it alongside fact recall. These probes measure injected text, not model answer quality."),
            ("- flat-auto-memory is a deterministic harness model. It appends every note write, rule and retraction "
             "to one Markdown log. Replacements and file deletions leave earlier entries intact. Every turn gets "
             "the last 25 KB (25,000 UTF-8 bytes, skipping any partial leading character). "
             "Neither control runs Claude Code or Codex."),
            ("- ColdMemory can distinguish parallel notes when a folder name appears in the query and note title. "
             "It keeps explicit cross-references. This is a relevance filter, not a boundary between clients."),
            ("- Plain Markdown full dump keeps rules in an append-only `decisions.md` and puts every Markdown file "
             "into every turn."),
            ("- Naive BM25 RAG is the bench v1 baseline: 1,024-character chunks, best matches packed to 4,000 tokens. "
             "It re-indexes once per simulated day and does not re-check the disk when it answers."),
            ("- Warm time is one answer from a system already loaded. Cold time is one answer from a new process. "
             "After-compaction time drift times only the system's answer, not the scoring."),
            ("- New rule findable time counts the write, any sync or index step and the first query that finds it. "
             "ColdMemory's background watcher checks for changes every 5 seconds in normal use; that wait is not "
             "included here."),
            (f"- Cost per 10,000 turns uses an example input price of ${board['input_price_usd_per_million_tokens']:g} "
             "per million tokens. Change it with `--input-price`."),
            "- Systems whose adapter says `requires_external_llm_api` are never run or scored here.",
            "", "## Reproduce", "", "```sh",
            "python3 benchmarks/memory-arena/run_arena.py --out arena-results", "```", "",
            "## Checksums (SHA-256)", "",
            f"- corpus.json: `{sums['corpus_sha256']}`", f"- tasks.json: `{sums['tasks_sha256']}`",
            f"- runner code: `{sums['runner_sha256']}`", f"- results: `{sums['results_sha256']}`", "",
            ("The results checksum covers every field of leaderboard.json except itself, including the "
             "environment, the time it was made and the example input price."), ""]
    return "\n".join(out)


def write(board, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "leaderboard.json").write_text(canonical(board), encoding="utf-8")
    (out / "LEADERBOARD.md").write_text(report(board), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="run_arena.py", description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, help="folder for leaderboard.json and LEADERBOARD.md")
    parser.add_argument("--systems", default=",".join(adapters.SYSTEMS), help="comma-separated: "
                        + ", ".join(adapters.SYSTEMS))
    parser.add_argument("--input-price", type=float, default=INPUT_PRICE,
                        help="example model input price in US dollars per million tokens")
    parser.add_argument("--spec", default=str(SPEC), help="spec folder (default: the open split in spec/)")
    options = parser.parse_args(argv)
    board = build([name.strip() for name in options.systems.split(",") if name.strip()], options.input_price,
                  options.spec)
    write(board, options.out)
    sys.stdout.write(report(board))


if __name__ == "__main__":
    main()
