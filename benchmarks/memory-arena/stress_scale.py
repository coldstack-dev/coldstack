"""Seeded scale and look-alike stress test, independent of the frozen arena spec."""

import argparse
import json
import math
import os
import platform
import random
import re
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from adapters import system_class
from adapters.coldmemory_live import ColdMemory
from coldmemory import __version__, gauntlet, watch_cmd
from coldmemory.bench_v1 import BRIEF_WORDS
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.ingest import parse_source
from coldmemory.limits import NOTICE
from coldmemory.mcp_server import Server
from run_arena import tokens
from scenarios import canonical, flat, sha256

SEED = 20261231
DEPTH = 10
SYSTEMS = ("coldmemory", "flat-auto-memory", "bm25", "memory-off")
PROJECTS = [prefix + suffix for prefix in ("Flint", "Slate", "Shard", "Opal", "Quartz")
            for suffix in "bay crest dune fell glen hill lake peak rock vale".split()]
SERVICES = """billing shipping inventory catalog payroll checkout pricing warehouse messaging routing
              reporting analytics booking search refunds ordering freight caching indexing import
              export dispatch uploads matching scheduling""".split()


def generate(seed=SEED, quick=False):
    rng = random.Random(seed)
    projects, per_project, chains = (5, 100, 1) if quick else (50, 200, 25)
    notes, probes, obsolete = [], [], []
    ports = rng.sample(range(8100, 8200), projects)
    limits = rng.sample(range(4100, 4200), projects)
    for project, port, limit in zip(PROJECTS[:projects], ports, limits):
        targets = [
            ("api-port", f"Which port does the {project} API listen on?",
             f"The {project} API listens on port {port}."),
            ("upload-limit", f"What is the {project} upload limit?",
             f"The {project} upload limit is {limit} MB."),
        ]
        for start in range(0, per_project, 10):
            name, lines = f"workers-{start}", []
            if start // 10 < len(targets):
                name, prompt, fact = targets[start // 10]
                probes.append(dict(kind="note", project=project, prompt=prompt, expected=fact))
                lines.append(fact)
            for slot in range(start + len(lines), start + 10):
                lines.append(f"{project} worker {slot} reserves {rng.randint(100, 999)} MB of memory.")
            notes.append(dict(kind="note_write", path=f"notes/{project.lower()}/{name}.md",
                              text=f"# {project} {name.replace('-', ' ')}\n\n" + "\n".join(lines) + "\n"))

    if quick:
        probes = rng.sample(probes, 2)
    rng.shuffle(notes)
    rounds = [[] for _ in range(DEPTH + 1)]
    for i, note in enumerate(notes):
        rounds[i % len(rounds)].append(note)
    for service in SERVICES[:chains]:
        for day, minutes in enumerate(rng.sample(range(10, 100), DEPTH + 1)):
            text = f"Restart the {service} service every {minutes} minutes."
            rounds[day].append(dict(kind="rule_supersede" if day else "rule_set", day=day,
                                    key=f"{service}-restart", text=text))
            if day < DEPTH:
                obsolete.append(text)
            else:
                probes.append(dict(kind="rule", prompt=f"How often must we restart the {service} service?",
                                   expected=text))
    rng.shuffle(probes)
    return dict(seed=seed, projects=projects, facts_per_project=per_project, chains=chains,
                rounds=rounds, probes=probes, obsolete=obsolete)


class InProcessColdMemory(ColdMemory):
    """Keep the disk MCP handler inside the timed process so CPU includes retrieval."""

    def sync(self):
        self.passes += 1
        watch_cmd._live_views_pass(dict(folder=self.folder, db=self.work / "absent.sqlite", roots=()), self.passes)
        if self.passes == DEPTH + 1:
            bundle = compile_bundle(self.store, "notes", [parse_source(f"obsidian:{self.work / 'notes'}")])
            if len(bundle.graph) != len(self._notes()):
                raise RuntimeError("ColdMemory did not compile every note")
            self.server = Server(self.store, backend="disk", local_unsigned=True)

    def query(self, prompt, kind):
        if kind == "rule":
            return super().query(prompt, kind)
        result = self.server.call_tool(dict(name="memory_ask", arguments=dict(query=prompt, max_words=BRIEF_WORDS)))
        text = result["content"][0]["text"]
        if result["isError"]:
            raise RuntimeError(text)
        return text, []


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] / 1_000_000 for p in (50, 95, 99)}


def score(case, answers):
    projects = {name.lower() for name in PROJECTS[:case["projects"]]}
    obsolete = {flat(text) for text in case["obsolete"]}
    leaked = set()
    recall = isolated = mixed = latest = clean = 0
    for probe, answer in zip(case["probes"], answers, strict=True):
        text = flat(answer)
        found = flat(probe["expected"]) in text
        stale = {old for old in obsolete if old in text}
        leaked.update(stale)
        if probe["kind"] == "note":
            mentioned = projects.intersection(re.findall(r"\w+", text))
            wrong = bool(mentioned - {probe["project"].lower()})
            recall += found
            mixed += wrong
            isolated += found and not wrong
        else:
            latest += found
            clean += found and not stale
    return dict(recalled=recall, isolated=isolated, mixed=mixed, latest=latest, clean_rules=clean,
                stale_leaked=len(leaked))


def measure(name, case, work):
    adapter = (InProcessColdMemory if name == "coldmemory" else system_class(name))(work)
    wall, cpu, answers = [], [], []
    try:
        for day, events in enumerate(case["rounds"]):
            for event in events:
                adapter.apply(event)
            if name == "coldmemory" or day == DEPTH:
                adapter.sync()
        for probe in case["probes"]:
            start = time.perf_counter_ns()
            before = time.process_time_ns()
            text, _ = adapter.query(probe["prompt"], probe["kind"])
            cpu_ns = time.process_time_ns() - before
            wall.append(time.perf_counter_ns() - start)
            cpu.append(cpu_ns)
            if NOTICE in text:
                raise RuntimeError(NOTICE)
            answers.append(text)
    finally:
        adapter.close()
    return dict(system=name, source="locally_reproduced", **score(case, answers),
                wall_ms=percentiles(wall), cpu_ms=percentiles(cpu),
                tokens_per_turn=sum(map(tokens, answers)) / len(answers))


def run(seed=SEED, quick=False):
    case = generate(seed, quick)
    with tempfile.TemporaryDirectory() as work:
        with patch.dict(os.environ, gauntlet._hook_env(Path(work) / "state"), clear=True):
            rows = [measure(name, case, Path(work) / name) for name in SYSTEMS]
    return dict(seed=seed, quick=quick, coldmemory=__version__, python=platform.python_version(),
                platform=f"{platform.system()} {platform.machine()}", workload_sha256=sha256(canonical(case)),
                projects=case["projects"],
                facts_per_project=case["facts_per_project"], facts=case["projects"] * case["facts_per_project"],
                collisions=len(case["probes"]) - case["chains"], chains=case["chains"], depth=DEPTH,
                superseded=len(case["obsolete"]), turns=len(case["probes"]), llm_run=False, systems=rows)


def markdown(report):
    n = report["collisions"]
    m = report["chains"]
    old = report["superseded"]
    lines = [
        "# Scale and look-alike collision stress test",
        "",
        "**No LLM was run.** Scores measure the text supplied to a model. They say nothing about answer quality.",
        "",
        f"ColdMemory {report['coldmemory']} · Python {report['python']} · {report['platform']} · seed {report['seed']} · "
        f"{report['turns']} turns per system",
        "",
        f"{report['projects']} sibling projects × {report['facts_per_project']} facts = {report['facts']:,} facts "
        f"({report['facts'] // 10:,} notes). Each project has a similar name, matching folders and titles, "
        "an API port and an upload limit. The other facts describe worker memory reservations. "
        f"The {n} fact probes ask for ports or limits. The test applies {report['depth']} successive changes "
        f"to each restart rule ({m} total). All queries follow the final change.",
        "",
        "| System | Recalled | Isolated | Mixed | Latest | Clean rules | Distinct stale rules leaked |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["systems"]:
        lines.append(f"| {row['system']} | {row['recalled']}/{n} | {row['isolated']}/{n} | {row['mixed']}/{n} "
                     f"| {row['latest']}/{m} | {row['clean_rules']}/{m} | {row['stale_leaked']}/{old} |")
    lines += [
        "",
        "Recalled and latest require the full sentence, ignoring case and whitespace. Mixed counts fact turns "
        "that mention any other project, including in citations. Isolated requires recall with no mixing. "
        "Clean rules require the latest rule with no superseded sentence from any chain. "
        "Leaks count distinct superseded sentences across **all** turns. Silence earns no recall or isolation.",
        "",
        "ColdMemory's sibling-path filter uses the `notes/<project>/<filename>.md` layout and project names "
        "in note titles to isolate projects. This single-store test covers neither unstructured notes nor "
        "separate clients. ColdMemory's 100/100 isolation score applies only to the published workload. "
        "A smaller two-project development trial had two retrieval misses.",
        "",
        "BM25 packs ranked windows up to its 4,000-token budget per turn. Any mention of a sibling project "
        "anywhere in the returned text counts as a leak, so the published 0/100 isolation score does not "
        "measure top-1 ranking accuracy.",
        "",
        "## Retrieval cost per turn",
        "",
        "| System | Wall p50 / p95 / p99 (ms) | CPU p50 / p95 / p99 (ms) | Mean estimated tokens |",
        "|---|---:|---:|---:|",
    ]
    for row in report["systems"]:
        wall, cpu = (" / ".join(f"{row[key][p]:.6f}" for p in ("p50", "p95", "p99"))
                     for key in ("wall_ms", "cpu_ms"))
        lines.append(f"| {row['system']} | {wall} | {cpu} | {row['tokens_per_turn']:.3f} |")
    lines += [
        "",
        "One pass in shuffled order, including the first query. Nearest-rank percentiles pool fact and rule "
        "turns. Wall and process CPU clocks use nanoseconds. Setup, ingestion, explicit indexing and scoring "
        "are excluded. Lazy work during a query is included. Host load, caches, timer overhead and Python "
        "version affect timings. Tokens use the arena estimate of one per four characters, rounded up per turn. "
        "ColdMemory's token count includes citation file paths, so it varies slightly with the length of "
        "the temporary directory path.",
        "",
        "As specified by Memory Arena, ColdMemory receives each probe's query type (`rule` or `note`) "
        "and uses it to route the query. Flat and BM25 ignore this label. "
        "ColdMemory uses the disk MCP memory_ask handler in process (180 words) and the first-turn rule "
        "router (495 tokens). Each rule revision goes through the ledger and watcher. Flat auto-memory reads "
        "the last 25,000 UTF-8 bytes of an append-only log. Each round ends with rule writes, so the tail "
        "favors current rules. Memory-off returns nothing. Budgets differ.",
        "",
        "Run from the repository root with Python 3.11 or newer.",
        "",
        "```sh",
        f"python3 benchmarks/memory-arena/stress_scale.py --seed {report['seed']} "
        + ("--quick " if report["quick"] else "") + "--out scale-results",
        "```",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--quick", action="store_true", help="500 facts, two fact probes and ten updates to one rule")
    parser.add_argument("--out", type=Path, help="write results.json and REPORT.md in this directory")
    args = parser.parse_args(argv)
    report = run(args.seed, args.quick)
    summary = markdown(report)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (args.out / "REPORT.md").write_text(summary, encoding="utf-8")
    print(summary, end="")


if __name__ == "__main__":
    main()
