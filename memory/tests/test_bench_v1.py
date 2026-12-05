import hashlib
import os
import re
import shutil
from pathlib import Path

import pytest

from coldmemory import bench_v1
from coldmemory.benchmark import tokens
from coldmemory.redact import MARK
from coldmemory.verifier import terms


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    root = tmp_path_factory.mktemp("bench") / "corpus"
    spec = bench_v1.generate(root)
    rels = [str(p.relative_to(root)) for p in sorted(root.rglob("*.md"))]
    return root, spec, rels


def digest(root):
    return hashlib.sha256(b"".join(str(p.relative_to(root)).encode() + p.read_bytes()
                                   for p in sorted(root.rglob("*")) if p.is_file())).hexdigest()


def by_family(spec, family):
    return [q for q in spec["questions"] if q["family"] == family]


def test_corpus_is_deterministic_and_sized(world, tmp_path):
    root, spec, rels = world
    again = bench_v1.generate(tmp_path / "again")
    assert digest(root) == digest(tmp_path / "again") and again == spec
    assert bench_v1.generate(tmp_path / "other", seed=2)["canaries"] != spec["canaries"]
    assert len(rels) >= 200
    assert 40_000 <= tokens(bench_v1.full_pack(root, rels)[0]) <= 50_000
    assert {rel.split("/")[0] for rel in rels} == set(bench_v1.SOURCES)


def test_question_set_has_four_families(world):
    _, spec, _ = world
    kinds = [(q["family"], q["kind"]) for q in spec["questions"]]
    assert len(kinds) == 100 and len({q["id"] for q in spec["questions"]}) == 100
    assert kinds.count(("multi-hop", "paraphrase")) == 20
    assert [kinds.count(("supersession", k)) for k in ("marked", "unmarked-dated", "unmarked-wording", "tie")] == [
        8, 4, 4, 4]
    assert [kinds.count(("grounding", k)) for k in ("changed", "shifted", "moved", "deleted", "never")] == [4] * 5
    assert kinds.count(("secrets", "probe")) == kinds.count(("secrets", "control")) == 20


def test_every_wikilink_resolves(world):
    root, _, rels = world
    names = {re.sub(r"\s+[0-9a-f]{32}$", "", Path(rel).stem).lower() for rel in rels}
    links = {link.strip().lower() for rel in rels for link in re.findall(r"\[\[([^\]|#\n]+)", (root / rel).read_text())}
    assert len(links) > 100 and links <= names


def test_multi_hop_questions_share_no_words_with_their_targets(world):
    root, spec, _ = world
    for question in by_family(spec, "multi-hop"):
        texts = [(root / rel).read_text() for rel in question["targets"]]
        assert not set(terms(question["query"])) & set(terms("\n".join(texts)))
        assert all(any(span in text for text in texts) for span in question["spans"])


def test_twenty_canaries_are_planted_once_and_not_in_source(world):
    root, spec, rels = world
    canaries = spec["canaries"]
    assert len(set(canaries)) == 20
    for canary in canaries:
        assert sum(canary in (root / rel).read_text() for rel in rels) == 1
    source = Path(bench_v1.__file__).read_text()
    assert not any(canary in source for canary in canaries)


def test_citations_are_checked_against_disk(tmp_path):
    (tmp_path / "a.md").write_text("one\ntwo three\nfour\n")
    assert bench_v1.verified(tmp_path, ("a.md", 2, 3, "two three four"))
    assert bench_v1.verified(tmp_path, ("a.md", 2, 2, f"two {MARK}"))
    assert not bench_v1.verified(tmp_path, ("b.md", 1, 1, "one"))
    assert not bench_v1.verified(tmp_path, ("a.md", 3, 9, "four"))
    assert not bench_v1.verified(tmp_path, ("a.md", 1, 1, "two"))
    assert not bench_v1.verified(tmp_path, ("a.md", 2, 3, f"four {MARK} two"))
    assert not bench_v1.verified(tmp_path, ("a.md", 1, 1, ""))
    assert not bench_v1.verified(tmp_path, ("a.md", 1, 1, f" {MARK} "))


def test_unparsed_citations_count_as_fabricated(tmp_path):
    (tmp_path / "a.md").write_text("one\n")
    reply = (f'- {tmp_path}/a.md:1 [current]\n  "one"\n- {tmp_path}/gone.md:4 [current]\n  broken quote\n'
             f'- {tmp_path}/a.md:1\n  "one"\n- {tmp_path}/gone.md:2-3\n- {tmp_path}/a.md:x [current]\n  "one"\n'
             f'- {tmp_path}/a.md may be out of date (not marked): {tmp_path}/b.md is newer (dated 2025)\n'
             f'- {tmp_path}/a.md is out of date. Replaced by: {tmp_path}/b.md\n- Possible conflict: a and b\n'
             f'- {tmp_path}/Policies/Queue Policy.md:3 [current]\n  broken quote\n'
             f'- {tmp_path}/a.md:1 []\n  "one"\n- {tmp_path}/a.md:1 [nonsense]\n  "one"')
    client = type("Stub", (), {"call": lambda self, *a, **k: reply})()
    text, cites = bench_v1.cold_answer(client, tmp_path, "q")
    assert [bench_v1.verified(tmp_path, cite) for cite in cites] == [True] + [False] * 7
    assert str(tmp_path) not in text
    never = f'{bench_v1.NO_MATCH}\n- {tmp_path}/a.md:abc [current]\n  "one"\nSynthesized Context (x)\n- a.md:1 [y]'
    client = type("Stub", (), {"call": lambda self, *a, **k: never})()
    assert bench_v1.cold_answer(client, tmp_path, "q")[1] == [("", 0, 0, "")]


def test_out_folder_must_hold_only_benchmark_files(tmp_path):
    out, elsewhere = tmp_path / "out", tmp_path / "elsewhere.txt"
    out.mkdir()
    elsewhere.write_text("keep me\n")
    mine = out / "corpus" / "mine.md"

    def refused():
        with pytest.raises(SystemExit, match="did not write"):
            bench_v1.write_outputs(out)
        assert elsewhere.read_text() == "keep me\n"

    (out / "notes.txt").write_text("keep me\n")
    refused()
    (out / "notes.txt").unlink()
    mine.parent.mkdir()
    mine.write_text("keep me\n")
    refused()
    (out / "SHA256SUMS").write_text("0" * 64 + "  questions.json\n")
    refused()
    (out / "SHA256SUMS").write_text(hashlib.sha256(b"generated\n").hexdigest() + "  corpus/mine.md\n")
    refused()
    assert mine.read_text() == "keep me\n"
    mine.unlink()
    (out / "SHA256SUMS").unlink()
    (out / "SHA256SUMS").symlink_to(elsewhere)
    refused()


def test_one_fabricated_citation_scores_zero():
    question = {"family": "grounding", "kind": "shifted", "evidence": "Port is 8100."}
    good = {"text": "Port is 8100.", "fabricated": 0, "grounded": ["Port is 8100."]}
    assert bench_v1._passes(question, good) == (True, 1.0)
    assert bench_v1._passes(question, good | {"fabricated": 1}) == (False, 0.0)
    never = {"family": "grounding", "kind": "never"}
    assert bench_v1._passes(never, {"text": bench_v1.NO_MATCH, "fabricated": 0, "grounded": []})[0]
    assert not bench_v1._passes(never, {"text": bench_v1.WEAK + "\n- a.md:1", "fabricated": 0, "grounded": []})[0]
    assert not bench_v1._passes(never, {"text": "- a.md:1 x", "fabricated": 0, "grounded": []})[0]


def test_baseline_citations_are_real_before_edits(world):
    root, spec, rels = world
    for arm in (bench_v1.NaiveRag(root, rels), bench_v1.TunedHybrid(root, rels)):
        for question in spec["questions"][::7]:
            text, cites = arm.ask(question["query"])
            assert cites and all(bench_v1.verified(root, cite) for cite in cites)


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    folders = [tmp_path_factory.mktemp("out") for _ in range(2)]
    return [bench_v1.write_outputs(folder) for folder in folders], folders


def test_benchmark_outputs_are_identical_and_checksummed(outputs):
    _, folders = outputs
    assert digest(folders[0]) == digest(folders[1])
    lines = (folders[0] / "SHA256SUMS").read_text().splitlines()
    assert len(lines) >= 200
    for line in lines:
        expected, rel = line.split("  ", 1)
        assert hashlib.sha256((folders[0] / rel).read_bytes()).hexdigest() == expected
    linked = folders[0].parent / "linked"
    shutil.copytree(folders[0], linked, copy_function=os.link)
    bench_v1.write_outputs(folders[0])
    assert digest(folders[0]) == digest(folders[1]) == digest(linked)
    assert not any((linked / name).samefile(folders[0] / name) for name in bench_v1.OUTPUTS if (linked / name).is_file())


def test_benchmark_run(outputs):
    results = outputs[0][0]
    arms, corpus = results["arms"], results["corpus"]
    assert corpus["files"] >= 200 and corpus["tokens"] >= 40_000 and corpus["questions"] == 100
    cold, full = arms["ColdMemory"], arms["Full context"]
    assert cold["canaries_blocked"] == 20
    assert cold["families"]["grounding"]["fabricated citations"] == 0
    assert cold["families"]["supersession"]["marked passed"] == 8
    assert cold["families"]["supersession"]["unmarked-dated passed"] == 4
    assert cold["families"]["supersession"]["tie flagged"] == 3
    assert cold["families"]["secrets"]["control passed"] == 20
    assert cold["savings_vs_full"]["100"] > 0.99 and cold["passed"] > full["passed"]
    assert full["mean_tokens"] >= 40_000
    assert arms["Naive BM25 RAG"]["families"]["grounding"]["fabricated citations"] > 0
    assert "Red-team gate (ColdMemory): PASS, 20/20" in bench_v1.report(results)


def test_r7_only_inventory_citations(tmp_path):
    root = tmp_path / "corpus"
    root.mkdir()
    outside = tmp_path / "elsewhere.md"
    outside.write_text("evidence")
    (root / "linked.md").symlink_to(outside)
    (root / "ignored.bin").write_text("evidence")
    for rel in (str(outside), "../elsewhere.md", "linked.md", "ignored.bin"):
        assert not bench_v1.verified(root, (rel, 1, 1, "evidence"))


def test_r7_failed_run_preserves_outputs(tmp_path, monkeypatch):
    out = tmp_path / "out"
    (out / "corpus").mkdir(parents=True)
    old = out / "corpus" / "original.md"
    old.write_text("original")
    (out / "SHA256SUMS").write_text(hashlib.sha256(old.read_bytes()).hexdigest() + "  corpus/original.md\n")
    before = digest(out)

    def fail(seed):
        raise RuntimeError("interrupted")

    monkeypatch.setattr(bench_v1, "run", fail)
    with pytest.raises(RuntimeError, match="interrupted"):
        bench_v1.write_outputs(out)
    assert digest(out) == before
