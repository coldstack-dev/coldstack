"""Tests for hybrid CPU retrieval, temporal date boosting, multi-section search, and security/suppression invariants."""

import math
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from coldmemory import cartridge_spec as spec
from coldmemory.hybrid import VectorCache, maybe_load_encoder
from coldmemory.ingest import Source
from coldmemory.mcp_server import Server
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import NO_MATCH, _stem, parse_temporal_hint


def _make_vault(tmp_path, files, name="vault"):
    root = tmp_path / name
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return Source("obsidian", name, str(root))


class SemanticStubEncoder:
    """Deterministic unit-test bi-encoder modeling semantic hypernym/synonym axes (no external deps)."""

    model_id = "stub-semantic-v1"
    dim = 4

    AXES = (
        ("instrument", "guitar", "piano", "clarinet", "violin", "fender"),
        ("furniture", "bookshelf", "sofa", "chair", "desk", "table"),
        ("doctor", "dermatologist", "optometrist", "cardiologist", "dentist"),
        ("relationship", "single", "partner", "breakup", "married", "dating"),
    )

    def _vec(self, text):
        low = text.lower()
        v = [0.05] * self.dim
        for i, words in enumerate(self.AXES):
            for w in words:
                if w in low:
                    v[i] += 1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def encode_query(self, query):
        return self._vec(query)

    def encode_passages(self, texts):
        return [self._vec(t) for t in texts]


def test_prefix_preserving_stemmer_and_morphology():
    for word in (
        "babies", "baby", "activities", "activity", "policies", "policy",
        "studied", "study", "baked", "baking", "bake", "hiked", "hiking", "hike",
        "moved", "moving", "move", "watches", "boxes", "classes", "status", "tree",
    ):
        s = _stem(word)
        assert word.startswith(s), f"_stem({word!r}) = {s!r} is not a prefix"
    assert _stem("babies") == _stem("baby")
    assert _stem("activities") == _stem("activity")
    assert _stem("policies") == _stem("policy")
    assert _stem("studied") == _stem("study")
    assert _stem("bake") == _stem("baked") == _stem("baking")
    assert _stem("hike") == _stem("hiked") == _stem("hiking")
    assert _stem("move") == _stem("moved") == _stem("moving")


def test_oov_typo_fallback_recovers_typo_without_hallucinating(tmp_path):
    source = _make_vault(tmp_path, {
        "Events.md": "# Pride Festival\n\nCaroline attended the community pride festival in June.\n",
        "Other.md": "# Garnet Ledger\n\nGarnet Ledger tracks quarterly revenue.\n",
    })
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "typo", [source])
    eng = DiskEngine(bundle)
    eng.refresh()
    # Real 1-edit typo on >=6 char word recovers the right note
    hits, _ = eng.search("pride fesetival", 5)
    assert hits and hits[0].key == "vault/Events.md"
    # Nonexistent entity must NOT become a strong match via fuzzy hallucination
    ans = eng.ask("Granite Ferry status")
    assert NO_MATCH in ans


def test_temporal_date_window_boosting_without_llm(tmp_path):
    source = _make_vault(tmp_path, {
        "old.md": "---\ntitle: Baking Log Old\ndate: 2023-01-10\n---\n# Baking Log Old\n\nI baked sourdough bread.\n",
        "recent.md": "---\ntitle: Baking Log Recent\ndate: 2023-05-22\n---\n# Baking Log Recent\n\nI baked sourdough bread.\n",
    })
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "temporal", [source])
    eng = DiskEngine(bundle)
    eng.refresh()

    # Relative window boosts the in-window note
    hits, _ = eng.search("What did I bake in the past two weeks?", 5, reference_date="2023-05-30")
    assert [h.key for h in hits[:2]] == ["vault/recent.md", "vault/old.md"]

    # Explicit month/year boosts the January note
    hits_jan, _ = eng.search("What did I bake in January 2023?", 5)
    assert [h.key for h in hits_jan[:2]] == ["vault/old.md", "vault/recent.md"]

    # Modal verb "may" must NOT trigger a May month hint
    assert parse_temporal_hint("What may happen next?") is None
    assert parse_temporal_hint("What happened in May 2023?")["month_years"] == {(2023, 5)}


def test_multi_section_per_note_and_adaptive_top_k(tmp_path):
    files = {
        "multi.md": (
            "# Session 1\n\n"
            "## Turn 1\nAlice bought a telescope for stargazing.\n\n"
            "## Turn 2\nUnrelated chatter about weather.\n\n"
            "## Turn 3\nAlice mounted the telescope on her roof.\n"
        ),
    }
    for i in range(6):
        files[f"item_{i}.md"] = f"# Hobby {i}\n\nI collected rare stamp edition {i}.\n"
    source = _make_vault(tmp_path, files)
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "multisec", [source])
    eng = DiskEngine(bundle)
    eng.refresh()

    # per_note=1 emits 1 section for multi.md; per_note=3 emits both matching sections
    h1, _ = eng.search("Alice telescope", 5, per_note=1)
    h3, _ = eng.search("Alice telescope", 5, per_note=3)
    assert len([h for h in h1 if h.key == "vault/multi.md"]) == 1
    assert len([h for h in h3 if h.key == "vault/multi.md"]) == 2

    brief_default = eng.ask("How many rare stamp editions did I collect?", max_words=180)
    brief_multi = eng.ask("How many rare stamp editions did I collect?", max_words=600)
    cited_default = sum(1 for i in range(6) if f"item_{i}.md" in brief_default)
    cited_multi = sum(1 for i in range(6) if f"item_{i}.md" in brief_multi)
    assert cited_default >= 5
    assert cited_multi == 6


def test_stdlib_fallback_when_hybrid_disabled(monkeypatch, tmp_path):
    monkeypatch.setenv("COLDMEMORY_HYBRID", "0")
    monkeypatch.setenv("COLDMEMORY_HYBRID_MODEL", str(tmp_path / "nonexistent"))
    assert maybe_load_encoder() is None
    source = _make_vault(tmp_path, {"Note.md": "# Note\n\nStdlib mode still works.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "std", [source])
    eng = DiskEngine(bundle)
    eng.refresh()
    assert eng.dense is None
    assert "Stdlib mode still works." in eng.ask("Does stdlib mode work?")


def test_hybrid_closes_hypernym_gap_and_enforces_full_suppression(tmp_path, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    source = _make_vault(tmp_path, {
        "Music.md": "# Weekend Purchase\n\nI picked up a Fender guitar on Saturday.\n",
        "Furniture.md": "# Living Room\n\nAssembled an oak bookshelf yesterday.\n",
        "OldDoctor.md": "---\nsuperseded_by: '[[NewDoctor]]'\n---\n# Clinic Visit\n\nSaw the old dermatologist Dr. Alpha.\n",
        "NewDoctor.md": "# Clinic Visit Current\n\nSwitched to dermatologist Dr. Beta.\n",
    })
    store = tmp_path / "store"
    cache_dir = tmp_path / "vec_cache"
    bundle = spec.compile_bundle(store, "hyb", [source])
    eng = DiskEngine(bundle, encoder=SemanticStubEncoder(), vector_cache=str(cache_dir))
    eng.refresh()

    # 1. Semantic hypernym match succeeds even with 0 lexical overlap ("musical instruments" vs "Fender guitar")
    hits, _ = eng.search("What musical instruments do I own?", 5)
    assert hits and hits[0].key == "vault/Music.md"
    assert "Fender guitar" in eng.ask("What musical instruments do I own?")

    # 2. Vector cache stores zero raw note text
    cache_files = list(cache_dir.glob("vectors-*.bin"))
    assert len(cache_files) == 1
    cache_raw = cache_files[0].read_bytes()
    assert b"Fender guitar" not in cache_raw and b"bookshelf" not in cache_raw
    assert (cache_files[0].stat().st_mode & 0o777) == 0o600

    # 3. Superseded note is NEVER returned as current in hybrid mode; replacement is served + stale warned
    doc_hits, stale = eng.search("Which doctor did I visit?", 5)
    assert all(h.key != "vault/OldDoctor.md" for h in doc_hits)
    assert any(h.key == "vault/NewDoctor.md" for h in doc_hits)
    assert "vault/OldDoctor.md" in stale
    doc_ans = eng.ask("Which doctor did I visit?")
    assert "Dr. Beta" in doc_ans and "Dr. Alpha" not in doc_ans

    # 4. Same-size mtime-preserved edit suppresses old cached vector/content on live disk check
    furn_path = Path(source.root) / "Furniture.md"
    orig_stat = furn_path.stat()
    orig_text = furn_path.read_text(encoding="utf-8")
    new_text = orig_text.replace("oak bookshelf", "elm cupboards")
    assert len(new_text.encode()) == len(orig_text.encode())
    furn_path.write_text(new_text, encoding="utf-8")
    os.utime(furn_path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
    furn_ans = eng.ask("What furniture did I assemble?")
    assert "oak bookshelf" not in furn_ans
    assert "elm cupboards" in furn_ans

    # 5. Deleted note is 100% suppressed even with warm walk throttle + cached vectors
    music_path = Path(source.root) / "Music.md"
    music_path.unlink()
    eng.memo = None
    eng.dense.clear_memo()
    after_del = eng.ask("What musical instruments do I own?")
    assert "Fender guitar" not in after_del
    assert "Music.md" not in after_del


def test_dense_search_never_returns_cached_vectors_of_edited_or_deleted_notes(tmp_path):
    source = _make_vault(tmp_path, {
        "Music.md": "# Weekend Purchase\n\nI picked up a Fender guitar on Saturday.\n",
        "Furniture.md": "# Living Room\n\nAssembled an oak bookshelf yesterday.\n",
    })
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "stale", [source]), encoder=SemanticStubEncoder())
    eng.refresh()
    question = "What musical instruments or furniture do I own?"
    assert {key for _, key, _ in eng.dense.search(question, eng.corpus, 5)} == {"vault/Music.md", "vault/Furniture.md"}

    class LiveSince:
        def __init__(self, notes):
            self.notes = notes

        def has(self, key):
            return key in self.notes

    edited = SimpleNamespace(sha256="edited since the vector was cached")
    assert eng.dense.search(question, LiveSince({"vault/Music.md": edited}), 5) == []


def test_hybrid_scope_denial_and_key_revocation(tmp_path, monkeypatch):
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700)
    priv = key_dir / "priv.pem"
    pub = key_dir / "pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    os.chmod(priv, 0o600)
    os.chmod(pub, 0o600)

    source = _make_vault(tmp_path, {"Secret.md": "# Private Plan\n\nAcquired Fender guitar privately.\n"})
    store = tmp_path / "store"
    spec.compile_bundle(store, "priv-bundle", [source], scope="private", sign_key=priv)

    # Unauthorized scope refused BEFORE opening any private store or vectors
    with pytest.raises(ValueError):
        Server(store, scopes=("public",), trust_keys=[f"public={pub}"])

    # Valid scope serves normally, then replacing/revoking trust key refuses immediately
    srv = Server(store, scopes=("private",), trust_keys=[f"private={pub}"])
    assert "Fender guitar" in srv.memory_ask("Fender guitar")

    # Revoke key by generating a different keypair in place of pub
    other_priv = key_dir / "other.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(other_priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(other_priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    with pytest.raises(ValueError):
        srv.memory_ask("Fender guitar")


def test_vector_cache_refuses_insecure_permissions_and_symlinks(tmp_path):
    bad_dir = tmp_path / "bad_cache"
    bad_dir.mkdir(mode=0o700)
    cache_file = bad_dir / "vectors-m1-f16.bin"
    cache_file.write_bytes(b"")
    os.chmod(cache_file, 0o644)
    with pytest.raises(ValueError, match="owner-only"):
        VectorCache(bad_dir, "m1", 4)

    link_dir = tmp_path / "link_cache"
    link_dir.mkdir(mode=0o700)
    target = tmp_path / "real.pickle"
    target.write_bytes(b"")
    os.chmod(target, 0o600)
    (link_dir / "vectors-m1-f16.bin").symlink_to(target)
    with pytest.raises(ValueError, match="owner-only"):
        VectorCache(link_dir, "m1", 4)


def test_two_stage_reranker_preserves_suppression_invariants(tmp_path, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    source = _make_vault(tmp_path, {
        "Guitar.md": "# Music Hobby\n\nI bought a Fender guitar last weekend.\n",
        "Noise.md": "# Weather\n\nRainy forecast all week in Seattle.\n",
        "OldChair.md": "---\nsuperseded_by: '[[NewChair]]'\n---\n# Seating\n\nOld wooden chair in study.\n",
        "NewChair.md": "# Seating Current\n\nReplaced with ergonomic oak sofa.\n",
    })
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "twostage", [source])
    stub = SemanticStubEncoder()
    eng = DiskEngine(bundle, encoder=stub, reranker=stub)
    eng.refresh()

    hits, _ = eng.search("musical instruments", 5)
    assert hits and hits[0].key == "vault/Guitar.md"

    # Superseded note is still replaced in 2-stage mode
    chair_hits, stale = eng.search("furniture seating", 5)
    assert all(h.key != "vault/OldChair.md" for h in chair_hits)
    assert any(h.key == "vault/NewChair.md" for h in chair_hits)
    assert "vault/OldChair.md" in stale

    # Deleted note is suppressed in 2-stage mode
    (Path(source.root) / "Guitar.md").unlink()
    eng.memo = None
    eng.dense.clear_memo()
    ans = eng.ask("musical instruments")
    assert "Fender guitar" not in ans
    assert "Guitar.md" not in ans



def test_dense_passage_cites_the_section_it_matched(tmp_path):
    source = _make_vault(tmp_path, {
        "Journal.md": "# Journal\n\n## Weather\nRainy forecast all week in Seattle.\n\n"
                      "## Shopping\nPicked up a Fender guitar on Saturday.\n",
        "Other.md": "# Ledger\n\nQuarterly revenue notes.\n",
    })
    bundle = spec.compile_bundle(tmp_path / "store", "sections", [source])
    eng = DiskEngine(bundle, encoder=SemanticStubEncoder())
    eng.refresh()
    ans = eng.ask("What musical instruments do I own?")
    assert "Fender guitar" in ans
    assert "Rainy forecast" not in ans


class FailOnceEncoder(SemanticStubEncoder):
    failed = False

    def encode_passages(self, texts):
        if not self.failed:
            self.failed = True
            raise RuntimeError("encoder unavailable")
        return super().encode_passages(texts)


def test_dense_index_recovers_after_encoder_failure(tmp_path):
    source = _make_vault(tmp_path, {
        "Music.md": "# Weekend Purchase\n\nI picked up a Fender guitar on Saturday.\n",
        "Furniture.md": "# Living Room\n\nAssembled an oak bookshelf yesterday.\n",
    })
    bundle = spec.compile_bundle(tmp_path / "store", "flaky", [source])
    eng = DiskEngine(bundle, encoder=FailOnceEncoder())
    with pytest.raises(RuntimeError):
        eng.refresh()
    eng.refresh()
    hits, _ = eng.search("What musical instruments do I own?", 5)
    assert hits and hits[0].key == "vault/Music.md"
    assert "Fender guitar" in eng.ask("What musical instruments do I own?")


def test_typo_only_question_gets_a_verified_answer(tmp_path):
    source = _make_vault(tmp_path, {
        "Events.md": "# Pride Festival\n\nCaroline attended the community pride festival in June.\n",
        "Other.md": "# Garnet Ledger\n\nGarnet Ledger tracks quarterly revenue.\n",
    })
    bundle = spec.compile_bundle(tmp_path / "store", "typoonly", [source])
    eng = DiskEngine(bundle)
    eng.refresh()
    ans = eng.ask("festval")
    assert NO_MATCH not in ans
    assert "pride festival" in ans
    assert NO_MATCH in eng.ask("Granite Ferry status")


def test_reranker_needs_stage_one(tmp_path, monkeypatch):
    monkeypatch.delenv("COLDMEMORY_HYBRID_MODEL", raising=False)
    monkeypatch.setenv("COLDMEMORY_RERANK_MODEL", str(tmp_path / "missing-model"))
    source = _make_vault(tmp_path, {"Note.md": "# Note\n\nStdlib mode still works.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "rerank", [source])
    eng = DiskEngine(bundle, reranker=SemanticStubEncoder())
    eng.refresh()
    assert eng.dense is None and eng.reranker is None
    assert "Stdlib mode still works." in eng.ask("Does stdlib mode work?")


def test_model_fingerprint_changes_with_tokenizer(tmp_path):
    from coldmemory.hybrid import model_fingerprint

    onnx, tok = tmp_path / "model.onnx", tmp_path / "tokenizer.json"
    onnx.write_bytes(b"\0" * 64)
    tok.write_text('{"vocab": "aaaa"}')
    before = model_fingerprint(onnx, tok, 256)
    tok.write_text('{"vocab": "bbbb"}')
    assert model_fingerprint(onnx, tok, 256) != before


def test_leap_day_dates_parse_exactly():
    import datetime

    from coldmemory.verifier import _parse_iso_date

    assert _parse_iso_date("2024-02-29") == datetime.date(2024, 2, 29)
    assert _parse_iso_date("2023-02-29") == datetime.date(2023, 2, 28)
    assert _parse_iso_date("2024-04-31") == datetime.date(2024, 4, 30)


def test_vector_cache_round_trips_without_pickle_and_checks_its_folder(tmp_path):
    folder = tmp_path / "cache"
    cache = VectorCache(folder, "m1", 4)
    cache.put(b"a" * 16, b"\x01" * 8)
    cache.put(b"b" * 16, b"\x02" * 8)
    cache.save()
    saved = folder / "vectors-m1-f16.bin"
    assert saved.read_bytes() == b"a" * 16 + b"\x01" * 8 + b"b" * 16 + b"\x02" * 8
    assert saved.stat().st_mode & 0o777 == 0o600 and [p.name for p in folder.iterdir()] == [saved.name]
    assert VectorCache(folder, "m1", 4).get(b"b" * 16) == b"\x02" * 8
    saved.write_bytes(saved.read_bytes()[:-1])
    with pytest.raises(ValueError, match="damaged"):
        VectorCache(folder, "m1", 4)
    open_folder = tmp_path / "open"
    open_folder.mkdir(mode=0o755)
    open_folder.chmod(0o755)
    with pytest.raises(ValueError, match="owner-only directory"):
        VectorCache(open_folder, "m1", 4)


def test_model_fingerprint_changes_with_model_contents(tmp_path):
    from coldmemory.hybrid import model_fingerprint

    onnx, tok = tmp_path / "model.onnx", tmp_path / "tokenizer.json"
    onnx.write_bytes(b"\0" * 64)
    tok.write_text("{}")
    before = model_fingerprint(onnx, tok, 256)
    onnx.write_bytes(b"\1" * 64)
    assert model_fingerprint(onnx, tok, 256) != before
    middle = model_fingerprint(onnx, tok, 256)
    (tmp_path / "model.onnx_data").write_bytes(b"weights")
    assert model_fingerprint(onnx, tok, 256) != middle


def test_huge_relative_dates_do_not_break_search(tmp_path):
    assert parse_temporal_hint("What happened 5000 years ago?", "2024-01-01") is None
    assert parse_temporal_hint("What did I do in the past " + "9" * 400 + " days?", "2024-01-01") is None
    source = _make_vault(tmp_path, {"old.md": "---\ndate: 2023-01-10\n---\n# Baking Log\n\nI baked sourdough bread.\n"})
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "overflow", [source]))
    eng.refresh()
    hits, _ = eng.search("What did I bake 5000 years ago?", 5)
    assert hits and hits[0].key == "vault/old.md"


def test_dense_search_caps_notes_before_cutting_the_pool(tmp_path):
    pytest.importorskip("numpy")
    long_note = "# Gear\n\n" + "".join(f"## Rack {i}\nFender guitar number {i}.\n\n" for i in range(300))
    source = _make_vault(tmp_path, {"Gear.md": long_note, "Keys.md": "# Keys\n\nI play piano at my desk.\n"})
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "pool", [source]), encoder=SemanticStubEncoder())
    eng.refresh()
    found = [key for _, key, _ in eng.dense.search("musical instruments", eng.corpus, 5)]
    assert found[:2] == ["vault/Gear.md", "vault/Keys.md"]


class OppositeQueryEncoder(SemanticStubEncoder):
    def encode_query(self, query):
        return [-1.0, 0.0, 0.0, 0.0]


def test_locate_ignores_dense_hits_without_relevance(tmp_path):
    source = _make_vault(tmp_path, {"Music.md": "# Weekend Purchase\n\nI picked up a Fender guitar on Saturday.\n"})
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "unrelated", [source]), encoder=OppositeQueryEncoder())
    eng.refresh()
    assert eng.locate("tax filing deadline") == NO_MATCH
    assert "Music.md" in eng.locate("Fender guitar")


def test_semantic_evidence_picks_the_cited_section(tmp_path):
    source = _make_vault(tmp_path, {
        "Journal.md": "# Journal\n\n## Weather\nRainy forecast all week in Seattle.\n\n"
                      "## Shopping\nPicked up a Fender guitar on Saturday.\n",
        "Other.md": "# Ledger\n\nQuarterly revenue notes.\n",
    })
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "mixed", [source]), encoder=SemanticStubEncoder())
    eng.refresh()
    ans = eng.ask("Which musical instruments this week?")
    assert "Fender guitar" in ans
    assert "Rainy forecast" not in ans


def test_brief_does_not_start_models(tmp_path, monkeypatch):
    import coldmemory.verifier as verifier

    def missing_model(*args, **kwargs):
        raise FileNotFoundError("no ONNX model file found")

    monkeypatch.setattr(verifier, "maybe_load_encoder", missing_model)
    source = _make_vault(tmp_path, {"Rules.md": "# Rules\n\n## Decision\nShip on Fridays.\n"})
    store = tmp_path / "store"
    spec.compile_bundle(store, "lazy", [source])
    server = Server(store, local_unsigned=True)
    assert server.memory_brief().startswith("ColdMemory L0 brief")
    with pytest.raises(FileNotFoundError):
        server.engines["lazy"].ask("When do we ship?")
