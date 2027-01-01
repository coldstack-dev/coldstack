import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ARENA = Path(__file__).resolve().parents[1] / "benchmarks" / "memory-arena"
sys.path.insert(0, str(ARENA))

import stress_scale as stress


def test_full_workload_has_distinct_facts_and_ten_replacements_per_key():
    case = stress.generate()
    assert case == stress.generate()
    assert case != stress.generate(seed=1)
    facts, rules = defaultdict(list), defaultdict(list)
    for day, events in enumerate(case["rounds"]):
        for event in events:
            if event["kind"] == "note_write":
                project = event["path"].split("/")[1]
                facts[project].extend(event["text"].splitlines()[2:])
            else:
                assert event["day"] == day
                assert event["kind"] == ("rule_supersede" if day else "rule_set")
                rules[event["key"]].append(event["text"])
    assert len(facts) == 50
    assert all(len(values) == len(set(values)) == 200 for values in facts.values())
    assert len(rules) == 25
    assert all(len(values) == len(set(values)) == 11 for values in rules.values())
    assert len(set(case["obsolete"])) == 250
    assert set(case["obsolete"]) == {old for chain in rules.values() for old in chain[:-1]}
    notes = [p for p in case["probes"] if p["kind"] == "note"]
    assert Counter(p["project"].lower() for p in notes) == {project: 2 for project in facts}
    assert len({p["expected"] for p in notes}) == 100
    assert all(p["expected"] in facts[p["project"].lower()] for p in notes)
    assert {p["expected"] for p in case["probes"] if p["kind"] == "rule"} == {r[-1] for r in rules.values()}


def test_scoring_counts_mixed_correct_answers_and_distinct_stale_rules_across_turns():
    case = stress.generate()
    answers = [p["expected"] for p in case["probes"]]
    note = next(i for i, p in enumerate(case["probes"]) if p["kind"] == "note")
    rule = next(i for i, p in enumerate(case["probes"]) if p["kind"] == "rule")
    other = next(name for name in stress.PROJECTS if name != case["probes"][note]["project"])
    answers[note] += f" notes/{other.lower()}/api-port.md " + " ".join(case["obsolete"][:2])
    answers[rule] += " " + case["obsolete"][0].upper()
    assert stress.score(case, answers) == dict(recalled=100, isolated=99, mixed=1, latest=25,
                                              clean_rules=24, stale_leaked=2)


def test_nearest_rank_preserves_nanoseconds():
    assert stress.percentiles(range(125, 0, -1)) == {"p50": 0.000063, "p95": 0.000119, "p99": 0.000124}


def test_quick_replays_real_adapters_and_writes_both_reports(tmp_path):
    stress.main(["--quick", "--out", str(tmp_path)])
    result = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert (tmp_path / "REPORT.md").read_text(encoding="utf-8") == stress.markdown(result)
    assert result["llm_run"] is False
    assert (result["facts"], result["collisions"], result["chains"], result["superseded"]) == (500, 2, 1, 10)
    cold, tail, bm25, off = result["systems"]
    assert [row["system"] for row in result["systems"]] == list(stress.SYSTEMS)
    assert cold["recalled"] == cold["isolated"] == 2
    assert cold["latest"] == cold["clean_rules"] == 1
    assert cold["mixed"] == cold["stale_leaked"] == 0
    assert tail["tokens_per_turn"] == 6250
    assert bm25["mixed"] and bm25["stale_leaked"]
    assert off["recalled"] == off["isolated"] == off["clean_rules"] == off["tokens_per_turn"] == 0
    for row in result["systems"]:
        for clock in ("wall_ms", "cpu_ms"):
            times = row[clock]
            assert 0 <= times["p50"] <= times["p95"] <= times["p99"]


def test_published_report_matches_seeded_workload_and_json():
    folder = ARENA / "results" / "scale-stress-2026-12-31"
    result = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    assert result["workload_sha256"] == stress.sha256(stress.canonical(stress.generate(result["seed"])))
    report = stress.markdown(result)
    assert (folder / "REPORT.md").read_text(encoding="utf-8") == report
    assert "notes/<project>/<filename>.md" in report and "two retrieval misses" in report
    assert "`rule` or `note`" in report and "Flat and BM25 ignore" in report
    assert "citation file paths" in report and "temporary directory" in report
    assert "4,000-token budget" in report and "top-1 ranking accuracy" in report
