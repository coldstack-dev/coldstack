import json
import sys
from pathlib import Path

import pytest

BENCH = next((parent / "benchmarks/changed-decision-bench" for parent in Path(__file__).resolve().parents
              if (parent / "benchmarks/changed-decision-bench").is_dir()), None)
if BENCH is None:
    pytest.skip("benchmarks/changed-decision-bench is not in this checkout", allow_module_level=True)
sys.path.insert(0, str(BENCH))

import run_bench

DATA = json.loads(run_bench.DATASET.read_text(encoding="utf-8"))


def test_dataset_has_the_published_shape_and_no_repeated_key_or_text():
    assert [len(DATA[name]) for name in ("memories", "questions", "changes", "controls")] == [42, 36, 24, 8]
    sides = [side for pair in DATA["controls"] for side in pair]
    keys = [m["key"] for m in DATA["memories"] + sides] + [c[k] for c in DATA["changes"] for k in ("old_key", "new_key")]
    texts = [m["text"] for m in DATA["memories"] + sides] + [c[k] for c in DATA["changes"] for k in ("old", "new")]
    assert len(set(keys)) == len(keys) and len({run_bench.flat(text) for text in texts}) == len(texts)
    assert {q["expect"] for q in DATA["questions"]} <= {m["key"] for m in DATA["memories"]}
    assert not any(run_bench.present(c["old"], c["new"]) or run_bench.present(c["new"], c["old"]) for c in DATA["changes"])


def test_ranking_counts_a_decision_and_its_chat_message_once_and_keeps_strangers():
    answer = ('- _ledger/private/a.md:7 [in force since 2026-12-01]\n  "Use tabs."\n'
              '- _ledger/private/turns.jsonl:1 [2026-12-01 09:00]\n  "decided: a: Use tabs."\n'
              '- notes/x.md:3 [current]\n  "Something else."\n- notes/b.md:3 [current]\n  "Use spaces."')
    assert run_bench.ranked(answer, {"a": "Use tabs.", "b": "Use spaces."}) == ["a", None, "b"]


def test_scores_count_a_stale_leak_and_a_labelled_old_decision_apart():
    data = {"changes": [{"old_key": "k", "old": "Use tabs.", "new": "Use spaces.", "ask": "q"}]}
    new, old = '- a.md:7 [in force since 2026-12-01]\n  "Use spaces."\n', '- n.md:3 [{}]\n  "Use tabs."'
    leak = run_bench.score_changes(data, {"q": (old.format("current") + "\n" + new, "Use tabs.")})[0]
    assert leak["old_shown_as_current"] and leak["hook_old_shown"] and leak["new_rank"] == 2 and not leak["new_first"]
    history = run_bench.score_changes(data, {"q": (new + old.format("archive"), "Use spaces.")})[0]
    assert history["new_first"] and history["old_shown_as_history"] and not history["old_shown_as_current"]


def test_history_is_read_from_labels_so_a_mixed_answer_counts_twice_and_unlabelled_text_never():
    data = {"changes": [{"old_key": "k", "old": "Use tabs.", "new": "Use spaces.", "ask": "q"}]}

    def shown(answer):
        row = run_bench.score_changes(data, {"q": (answer, "")})[0]
        return row["old_shown_as_current"], row["old_shown_as_history"]

    current, archive = '- a.md:7 [in force since 2026-12-01]\n  "Use tabs."\n', '- n.md:3 [archive; replaced]\n  "Use tabs."\n'
    message = '- turns.jsonl:1 [2026-12-01 09:00{}]\n  "Use tabs."\n'
    assert shown(current + archive) == shown(archive + current) == (True, True)
    assert shown(message.format("; a newer message replaces it")) == (False, True)
    assert shown(message.format("; historical only, repeats a decision no longer in force")) == (False, True)
    assert shown(message.format("")) == (True, False)
    assert shown("Use tabs.") == shown('- n.md:3\n  "Use tabs."\n') == (False, False)
    assert shown("Stale notes\n" + '- n.md:3 [current]\n  "Use tabs."\n') == (False, True)


def test_a_small_run_measures_every_part_and_seals_its_receipt(tmp_path):
    small = {**DATA, "memories": DATA["memories"][:2], "questions": DATA["questions"][:2],
             "changes": DATA["changes"][:2], "controls": DATA["controls"][:1]}
    (tmp_path / "small.json").write_text(json.dumps(small), encoding="utf-8")
    board = run_bench.build(tmp_path / "small.json")
    assert board["checksums"]["results_sha256"] == run_bench.results_sha256(board)
    updated = board["trials"]["updated"]
    assert updated["changed_decisions"]["new_first"] == {"hits": 2, "n": 2}
    assert updated["changed_decisions"]["old_shown_as_current"]["hits"] == 0
    assert updated["changed_decisions"]["hook_old_shown"]["hits"] == 0
    assert board["trials"]["saved_again"]["changed_decisions"]["new_first"]["n"] == 2
    assert updated["memory_ask_ms"]["n"] == run_bench.ROUNDS * 6 and updated["hook_process_ms"]["n"] == 6
    assert "Stale leak" in run_bench.report(board)


def test_published_receipt_matches_its_checksums_and_the_code_that_made_it():
    board = json.loads((BENCH / "results/results.json").read_text(encoding="utf-8"))
    sums = board["checksums"]
    assert sums["results_sha256"] == run_bench.results_sha256(board)
    assert sums["dataset_sha256"] == run_bench.sha256(run_bench.DATASET.read_text(encoding="utf-8"))
    assert sums["runner_sha256"] == run_bench.sha256((BENCH / "run_bench.py").read_text(encoding="utf-8"))
    assert (BENCH / "results/RECEIPT.md").read_text(encoding="utf-8") == run_bench.report(board)
