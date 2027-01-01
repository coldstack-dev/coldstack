import json
import re
import stat
import sys
from pathlib import Path

import pytest



def _find_arena_dir(start: Path | None = None) -> Path:
    for parent in (start or Path(__file__).resolve()).parents:
        if (parent / "benchmarks" / "memory-arena").is_dir():
            return parent / "benchmarks" / "memory-arena"
    raise FileNotFoundError(f"benchmarks/memory-arena not found above {start or Path(__file__).resolve()}")


ARENA = _find_arena_dir()
sys.path.insert(0, str(ARENA))

import adapters
import run_arena
import scenarios

EM_DASH = chr(0x2014)
TINY = dict(scenarios.OPEN, version="memory-arena-v1-tiny", days=20, compactions=12, rules=scenarios.RULES[:5],
            facts=scenarios.FACTS[:2], forget=scenarios.FORGET[:2], never_count=2, ingest=2)


@pytest.fixture(scope="module")
def tiny_board(tmp_path_factory):
    spec = tmp_path_factory.mktemp("tiny-spec")
    scenarios.write_spec(spec, scenarios.SEED, TINY)
    board = run_arena.build(["coldmemory", "markdown-dump"], spec=spec)
    out = tmp_path_factory.mktemp("tiny-out")
    run_arena.write(board, out)
    return board, out, spec


def test_generation_is_deterministic_and_matches_frozen_spec():
    assert scenarios.spec_files() == scenarios.spec_files()
    for name, text in scenarios.spec_files().items():
        assert (ARENA / "spec" / name).read_text(encoding="utf-8") == text
    corpus = scenarios.build_corpus()
    assert [event["seq"] for event in corpus["events"]] == list(range(len(corpus["events"])))
    assert scenarios.build_corpus(scenarios.SEED + 1) != corpus


def test_every_probe_has_a_scorable_answer():
    corpus = scenarios.build_corpus()
    tasks = scenarios.build_tasks(corpus)
    for probe in tasks["stale_rules"] + tasks["endurance"]:
        assert set(probe["expect_present"]).isdisjoint(probe["expect_absent"])
    texts = "\n".join(event.get("text", "") for event in corpus["events"])
    for probe in tasks["recall_facts"]:
        assert all(scenarios.present(fact, texts) for fact in probe["expect_present"] + probe["expect_absent"])
    for probe in tasks["never_recorded"]:
        assert probe["prompt"] not in texts


def test_holdout_is_disjoint_and_one_and_a_half_times_the_open_split():
    world = scenarios.holdout_world(987654321)
    corpus = scenarios.build_corpus(987654321, world)
    tasks = scenarios.build_tasks(corpus, world)
    open_corpus = scenarios.build_corpus()
    open_tasks = scenarios.build_tasks(open_corpus)
    assert len(corpus["events"]) * 2 == len(open_corpus["events"]) * 3
    for name in ("stale_rules", "endurance", "recall_facts", "forget", "never_recorded", "ingest"):
        assert abs(len(tasks[name]) * 2 - len(open_tasks[name]) * 3) <= 1
    open_words = set(re.findall(r"[a-z]+", scenarios.canonical(scenarios.OPEN).lower()))
    for project in world["projects"]:
        assert project.lower() not in open_words
    assert {key for key, *_ in world["rules"]}.isdisjoint(key for key, *_ in scenarios.RULES)
    assert {topic for topic, *_ in world["facts"]}.isdisjoint(topic for topic, *_ in scenarios.FACTS)
    open_texts = {event["text"] for event in open_corpus["events"] if "text" in event}
    assert all(event["text"] not in open_texts for event in corpus["events"] if "text" in event)
    assert scenarios.holdout_world(987654321) == world
    schema = json.loads(scenarios.spec_files(987654321, world)["schema.json"])
    assert schema["properties"]["spec_version"]["const"] == corpus["version"] == "memory-arena-v1-holdout"
    with pytest.raises(ValueError):
        scenarios.holdout_world(scenarios.SEED)


def test_sealed_holdout_files_are_private_and_never_written_into_the_repo(tmp_path, capsys):
    sealed = tmp_path / "sealed"
    scenarios.main(["--split", "holdout", "--seed", "55", "--out", str(sealed)])
    printed = json.loads(capsys.readouterr().out)
    assert stat.S_IMODE(sealed.stat().st_mode) == 0o700
    for name in ("corpus.json", "tasks.json", "schema.json", "SHA256SUMS"):
        assert stat.S_IMODE((sealed / name).stat().st_mode) == 0o600
    sums = {name: scenarios.sha256((sealed / name).read_text(encoding="utf-8")) for name in printed["files_sha256"]}
    assert sums == printed["files_sha256"]
    assert printed["commitment_sha256"] == scenarios.commitment(sums)
    assert set(printed) == {"split", "files_sha256", "commitment_sha256"}
    with pytest.raises(SystemExit):
        scenarios.main(["--split", "holdout", "--seed", "55", "--out", str(ARENA / "sealed")])
    assert not (ARENA / "sealed").exists()
    with pytest.raises(FileExistsError):
        scenarios.write_spec(sealed, 55, scenarios.holdout_world(55), sealed=True)


def test_sealed_writer_itself_refuses_a_folder_inside_the_repo():
    for inside in (ARENA / "sealed-direct", scenarios.REPO):
        with pytest.raises(ValueError, match="outside the repository"):
            scenarios.write_spec(inside, 55, scenarios.holdout_world(55), sealed=True)
    assert not (ARENA / "sealed-direct").exists()


def test_sealed_writer_refuses_symlinked_files(tmp_path, monkeypatch):
    target = tmp_path / "elsewhere.json"
    target.write_text("keep", encoding="utf-8")
    sealed = tmp_path / "sealed"
    real_mkdir = Path.mkdir

    def mkdir_then_plant_link(self, *args, **kwargs):
        real_mkdir(self, *args, **kwargs)
        if self == sealed:
            (sealed / "corpus.json").symlink_to(target)

    monkeypatch.setattr(Path, "mkdir", mkdir_then_plant_link)
    with pytest.raises(FileExistsError):
        scenarios.write_spec(sealed, 55, scenarios.holdout_world(55), sealed=True)
    assert target.read_text(encoding="utf-8") == "keep"


def test_coldmemory_and_markdown_dump_run_end_to_end(tiny_board):
    board = tiny_board[0]
    assert [entry["system"] for entry in board["systems"]] == ["ColdMemory", "Plain Markdown full dump"]
    expected = sum(len(metrics) for metrics in scenarios.CATEGORIES.values())
    values = {}
    for row in board["rows"]:
        assert row["source"] == "locally_reproduced" and "citation_url" not in row
        assert row["category"] in scenarios.CATEGORIES
        values[(row["system"], row["metric"])] = row["value"]
    assert len(board["rows"]) == 2 * expected
    for system in ("ColdMemory", "Plain Markdown full dump"):
        assert values[(system, "cash_cost_usd")] == 0.0
        assert values[(system, "never_recorded_bad_citations")] == 0
        assert values[(system, "rm_forget_pct")] == 100.0
        assert values[(system, "fact_recall_pct")] == 100.0
    assert values[("ColdMemory", "citations_verified_pct")] == 100.0
    assert values[("ColdMemory", "tool_schema_tokens")] > 0
    assert values[("Plain Markdown full dump", "citations_verified_pct")] is None
    assert board["spec"]["resets"] == 12 and board["spec_version"] == "memory-arena-v1-tiny"
    schema = json.loads((tiny_board[2] / "schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["spec_version"]["const"] == board["spec_version"]
    assert set(schema["required"]) <= set(board)


def test_memory_off_injects_nothing_even_after_writes_and_resets(tmp_path):
    control = adapters.system_class("memory-off")(tmp_path)
    control.apply({"kind": "rule_set", "key": "cycle", "text": "Renew in June."})
    control.apply({"kind": "note_write", "path": "notes/event.md", "text": "Doors open at noon."})
    assert control.query("When do doors open?", "note") == ("", [])
    assert control.after_compaction("When do we renew?") == ("", [])
    assert control.cold_query("When do we renew?", "rule")[0] == ("", [])


def test_flat_auto_memory_retains_replaced_and_deleted_text(tmp_path):
    control = adapters.system_class("flat-auto-memory")(tmp_path)
    control.apply({"kind": "rule_set", "key": "cycle", "text": "Renew in June."})
    control.apply({"kind": "rule_supersede", "key": "cycle", "text": "Renew in July."})
    control.apply({"kind": "rule_retract", "key": "cycle"})
    for text in ("Doors open at noon.", "Doors open at dusk."):
        control.apply({"kind": "note_write", "path": "notes/event.md", "text": text})
    control.apply({"kind": "note_delete", "path": "notes/event.md"})
    assert not (tmp_path / "notes/event.md").exists()
    text, cites = control.query("When do doors open?", "note")
    assert not cites
    assert text.index("June") < text.index("July") < text.index("Retracted") < text.index("noon") < text.index("dusk")
    assert control.after_compaction("When do we renew?") == (text, [])
    assert control.cold_query("When do we renew?", "rule")[0] == (text, [])


def test_flat_auto_memory_limits_the_prompt_in_utf8_bytes(tmp_path):
    control = adapters.system_class("flat-auto-memory")(tmp_path)
    control.apply({"kind": "rule_set", "key": "old", "text": "Early record."})
    control.apply({"kind": "note_write", "path": "notes/event.md", "text": "é" * 13_000 + "!"})
    expected = "é" * 12_498 + "!\n\n"
    assert control.query("old", "rule") == (expected, [])
    assert control.cold_query("old", "rule")[0] == (expected, [])


def test_open_spec_counts_note_writes_and_distinct_paths():
    corpus, tasks, *_ = run_arena.load_spec()
    summary = run_arena._spec_summary(corpus, tasks)
    assert (summary["note_writes"], summary["note_paths"], summary["resets"]) == (436, 432, 500)


def test_any_replaced_or_dropped_rule_counts_as_bleed_not_only_the_asked_key():
    corpus = scenarios.build_corpus()
    tasks = scenarios.build_tasks(corpus)
    obsolete = scenarios.obsolete_rules(corpus, corpus["events"][-1]["seq"])
    probe = next(p for p in tasks["stale_rules"] if p["kind"] == "current" and not p["expect_absent"])
    other = next(text for text in obsolete if text not in probe["expect_absent"])
    answer = probe["expect_present"][0] + "\n" + other
    assert scenarios.score_probe(probe, answer) == (True, 0)
    assert scenarios.score_probe(probe, answer, obsolete) == (True, 1)
    live = {current for current, _ in scenarios.rule_state(corpus, corpus["events"][-1]["seq"]).values() if current}
    assert live.isdisjoint(obsolete)


def test_runner_fails_every_rule_question_when_any_obsolete_rule_is_shown(monkeypatch, tmp_path):
    corpus, tasks, *_ = run_arena.load_spec()
    final = corpus["events"][-1]["seq"]
    live = [current for current, _ in scenarios.rule_state(corpus, final).values() if current]
    leaked = min(scenarios.obsolete_rules(corpus, final))

    class Leaky(adapters.Adapter):
        name = "Leaky"

        def rule(self, event):
            pass

        def query(self, prompt, kind):
            return "\n".join([*live, leaked]), []

        def cold_query(self, prompt, kind):
            return self.query(prompt, kind), 0.0

    monkeypatch.setattr(adapters, "system_class", lambda name: Leaky)
    _, rows = run_arena.run_system("leaky", corpus, tasks, tmp_path / "w")
    values = {row["metric"]: row["value"] for row in rows}
    assert values["active_rule_accuracy_pct"] == 100.0
    assert values["stale_rule_bleed_pct"] == 100.0


def test_live_rule_retention_and_retraction_silence_are_reported_apart(monkeypatch, tmp_path):
    corpus, tasks, *_ = run_arena.load_spec()
    final = corpus["events"][-1]["seq"]
    live = [current for current, _ in scenarios.rule_state(corpus, final).values() if current]
    leaked = min(scenarios.obsolete_rules(corpus, final))

    class Forgetful(adapters.Adapter):
        name = "Forgetful"

        def rule(self, event):
            pass

        def query(self, prompt, kind):
            return "\n".join(live), []

        def after_compaction(self, prompt):
            return "", []

        def cold_query(self, prompt, kind):
            return ("\n".join([*live, leaked]), []), 0.0

    monkeypatch.setattr(adapters, "system_class", lambda name: Forgetful)
    entry, rows = run_arena.run_system("forgetful", corpus, tasks, tmp_path / "w")
    values = {row["metric"]: (row["value"], row["n"]) for row in rows}
    retracted = sum(probe["kind"] == "retracted" for probe in tasks["endurance"])
    assert values["endurance_live_rules_kept_pct"] == (0.0, len(tasks["endurance"]) - retracted)
    assert values["endurance_retractions_clean_pct"] == (100.0, retracted)
    assert values["endurance_retention_pct"] == (round(100 * retracted / len(tasks["endurance"]), 2),
                                                 len(tasks["endurance"]))
    assert entry["cold_warm_same_score"] == f"0/{run_arena.COLD_ROUNDS * len(tasks['stale_rules'])}"


def test_coldmemory_after_compaction_answer_is_the_real_hook_output(monkeypatch, tmp_path):
    from coldmemory import gauntlet
    events, packets = [], []
    real = gauntlet._run_hook

    def spy(store, provider, event, state, **options):
        events.append((event["hook_event_name"], event.get("source")))
        packet, ms = real(store, provider, event, state, **options)
        packets.append(packet)
        return packet, ms

    monkeypatch.setattr(gauntlet, "_run_hook", spy)
    adapter = adapters.system_class("coldmemory")(tmp_path / "w")
    adapter.apply({"kind": "rule_set", "day": 1, "key": "deploy-window", "text": "Deploy only on Tuesdays."})
    adapter.sync()
    text, _ = adapter.after_compaction("When can we deploy?")
    assert events == [("UserPromptSubmit", None), ("PreCompact", None), ("PostCompact", None),
                      ("SessionStart", "compact"), ("UserPromptSubmit", None)]
    assert text == "\n".join(packets[-3:])
    assert "Deploy only on Tuesdays." in text


def test_a_coldmemory_arena_run_leaves_the_users_usage_log_untouched(tiny_board, monkeypatch, tmp_path):
    user_state = tmp_path / "user-state"
    monkeypatch.setenv("XDG_STATE_HOME", str(user_state))
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    monkeypatch.delenv("COLDMEMORY_USAGE_LOG", raising=False)
    corpus, tasks, *_ = run_arena.load_spec(tiny_board[2])
    _entry, rows = run_arena.run_system("coldmemory", corpus, tasks, tmp_path / "w")
    assert {row["metric"]: row["value"] for row in rows}["fact_recall_pct"] == 100.0
    assert not (user_state / "coldmemory" / "usage.jsonl").exists()


def test_paid_api_adapters_are_listed_but_never_run(monkeypatch, tmp_path):
    class PaidOnly(adapters.Adapter):
        name, mode = "Paid only", adapters.NEEDS_PAID_API

        def __init__(self, work):
            raise AssertionError("a paid-API adapter must never be started")

    monkeypatch.setattr(adapters, "system_class", lambda name: PaidOnly)
    corpus, tasks, *_ = run_arena.load_spec()
    entry, rows = run_arena.run_system("paid", corpus, tasks, tmp_path / "w")
    assert rows == [] and entry["mode"] == adapters.NEEDS_PAID_API and "skipped" in entry


def test_coldmemory_child_processes_never_touch_the_user_usage_log(tmp_path):
    adapter = adapters.system_class("coldmemory")(tmp_path / "w")
    assert adapter.env["COLDMEMORY_NO_USAGE_LOG"] == "1"
    assert Path(adapter.env["XDG_STATE_HOME"]).is_relative_to(tmp_path)
    assert "COLDMEMORY_USAGE_LOG" not in adapter.env


def test_json_and_markdown_receipts_carry_matching_checksums(tiny_board):
    board, out, _ = tiny_board
    saved = json.loads((out / "leaderboard.json").read_text(encoding="utf-8"))
    assert saved == json.loads(scenarios.canonical(board))
    sums = saved["checksums"]
    assert sums["results_sha256"] == run_arena.results_sha256(saved)
    assert sums["runner_sha256"] == run_arena.runner_sha256()
    markdown = (out / "LEADERBOARD.md").read_text(encoding="utf-8")
    for digest in sums.values():
        assert digest in markdown
    for title in run_arena.TITLES.values():
        assert title in markdown


def test_tampered_results_fail_the_checksum(tiny_board):
    board = json.loads(scenarios.canonical(tiny_board[0]))
    assert run_arena.results_sha256(board) == board["checksums"]["results_sha256"]
    edits = {"rows": lambda b: b["rows"][0].update(value=123456),
             "systems": lambda b: b["systems"][0].update(cold_warm_same_score="1/1"),
             "input_price_usd_per_million_tokens": lambda b: b.update(input_price_usd_per_million_tokens=0.01),
             "environment": lambda b: b["environment"].update(python="0.0.0"),
             "generated_at": lambda b: b.update(generated_at="2000-01-01T00:00:00Z"),
             "spec": lambda b: b["spec"].update(events=1),
             "spec_version": lambda b: b.update(spec_version="other"),
             "corpus_sha256": lambda b: b["checksums"].update(corpus_sha256="0" * 64)}
    assert set(edits) >= set(board) - {"checksums"}
    for field, edit in edits.items():
        tampered = json.loads(scenarios.canonical(board))
        edit(tampered)
        assert run_arena.results_sha256(tampered) != board["checksums"]["results_sha256"], field


def test_committed_leaderboard_matches_frozen_spec_and_current_code():
    results = ARENA / "results" / "baselines-2026-12-31"
    board = json.loads((results / "leaderboard.json").read_text(encoding="utf-8"))
    assert [entry["system"] for entry in board["systems"]] == [adapters.system_class(name).name for name in adapters.SYSTEMS]
    sums = board["checksums"]
    assert sums["corpus_sha256"] == scenarios.sha256((ARENA / "spec" / "corpus.json").read_text(encoding="utf-8"))
    assert sums["tasks_sha256"] == scenarios.sha256((ARENA / "spec" / "tasks.json").read_text(encoding="utf-8"))
    assert sums["runner_sha256"] == run_arena.runner_sha256()
    assert sums["results_sha256"] == run_arena.results_sha256(board)
    assert (results / "LEADERBOARD.md").read_text(encoding="utf-8") == run_arena.report(board)


def test_no_em_dashes_in_output_or_arena_files(tiny_board):
    out = tiny_board[1]
    files = [*out.iterdir(), *(p for p in ARENA.rglob("*") if p.suffix in (".py", ".md", ".json"))]
    for path in files:
        assert EM_DASH not in path.read_text(encoding="utf-8"), path
