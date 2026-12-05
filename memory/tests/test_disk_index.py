"""Property and regression tests for the disk-backed SQLite + mmap index (Issue #15)."""

import os
import random
import shutil
import sqlite3
import stat
from collections import defaultdict
from pathlib import Path

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import disk_index, scope_keys
from coldmemory.disk_index import (
    LINES_LRU_SIZE,
    NOTE_LRU_SIZE,
    DiskIndex,
    IndexInvalid,
    LazyNote,
    build_disk_index_in_memory,
    build_disk_index_streaming,
    index_paths,
)
from coldmemory.ingest import Corpus, Refused, parse_source
from coldmemory.mcp_server import Server
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import NOTE_BLEND, Engine, _parse_iso_date, _temporal_multiplier, parse_temporal_hint, terms


def _make_vault(tmp_path, files, name="vault"):
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return parse_source(f"obsidian:{root}"), root


def _same_size_same_mtime(path, old, new):
    assert len(old) == len(new)
    before = path.stat()
    path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)


def _reference_scan(engine, query, limit, reference_date=None):
    """Brute-force full posting scan reference oracle matching verifier BM25 + NOTE_BLEND + temporal."""
    scores = defaultdict(float)
    note_bonus = defaultdict(float)
    hint = parse_temporal_hint(query, reference_date or engine._max_date_str)
    present, weights, _ = engine._expand_query(set(terms(query)))
    for term, weight in zip(present, weights):
        for doc, count in zip(*engine.postings[term]):
            size = engine.docs[doc][2] / engine.average
            scores[doc] += weight * count * 2.2 / (count + 1.2 * (0.25 + 0.75 * size))
        if NOTE_BLEND > 0 and term in engine.note_postings:
            ratio = engine._note_idf(term) / (engine._idf(term) or 1.0)
            for num, count in zip(*engine.note_postings[term]):
                note_bonus[engine.keys[num]] += (
                    NOTE_BLEND * weight * ratio * count * 2.2 / (count + engine.note_norm[num])
                )

    def total_score(doc, score):
        key = engine.docs[doc][0]
        mult = (
            _temporal_multiplier(engine.corpus.notes[key].date, hint, engine._min_date_ord, engine._max_date_ord)
            if hint
            else 1.0
        )
        return (score + note_bonus[key]) * mult

    live_scores = [(doc, score) for doc, score in scores.items() if engine.corpus.has(engine.docs[doc][0])]
    best = {}
    for doc, score in sorted(live_scores, key=lambda item: (-total_score(item[0], item[1]), item[0])):
        key = engine.docs[doc][0]
        best.setdefault(key, (total_score(doc, score), engine.docs[doc][1]))
    return [(key, score, section) for key, (score, section) in best.items()][:limit]


def test_block_max_wand_matches_full_posting_scan_exactly(tmp_path, monkeypatch):
    """Property test: Block-Max WAND (single-term and multi-term, with/without temporal hints and deletions)
    produces bit-for-bit identical top-K rankings and scores as scanning every posting."""
    rng = random.Random(42)
    common_vocab = [f"topic{i}" for i in range(12)]
    rare_vocab = [f"signal{i}" for i in range(40)]
    files = {}
    # 600 notes so common terms have 300-600 ceiling entries -> total_entries > 2048 triggers Block-Max WAND!
    for idx in range(600):
        year = 2023 + (idx % 3)
        month = 1 + (idx % 12)
        c_words = rng.sample(common_vocab, rng.randint(4, 9))
        r_words = rng.sample(rare_vocab, rng.randint(0, 2))
        sec2 = rng.sample(common_vocab, rng.randint(2, 5))
        body = (
            f"---\ndate: {year}-{month:02d}-15\n---\n"
            f"# Note {idx} {c_words[0]}\n\n"
            f"Summary mentions {' '.join(c_words)} and {' '.join(r_words)}.\n\n"
            f"## Details\n\n"
            f"Details discuss {' '.join(sec2)} with quota {100 + idx}.\n"
        )
        files[f"Note_{idx:04d}.md"] = body

    source, root = _make_vault(tmp_path, files)
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    bundle = spec.compile_bundle(tmp_path / "store", "bmw", [source])
    engine = Engine(bundle)
    engine.refresh()

    # Delete a handful of notes to verify BMW handles live deletions seamlessly
    for dead in (17, 142, 399, 512):
        (root / f"Note_{dead:04d}.md").unlink()
    engine.refresh()

    # Queries covering single-term (triggers single-term BMW fast path), multi-term common (triggers multi-term BMW),
    # mixed common+rare, and temporal queries!
    queries = []
    for t in common_vocab[:6]:
        queries.append(t)  # single-term
    for _ in range(40):
        q = rng.sample(common_vocab, rng.randint(4, 6)) + rng.sample(rare_vocab, rng.randint(0, 1))
        queries.append(" ".join(q))
    queries += [
        "topic0 topic1 topic2 topic3 topic4 in 2025",
        "most recent topic0 topic1 topic2 topic3 topic4",
        "topic2 topic3 topic4 topic5 topic6 in March 2024",
    ]

    bmw_single = 0
    bmw_multi = 0
    for query in queries:
        present, _, _ = engine._expand_query(set(terms(query)))
        total_entries = sum(len(engine.ceilings[t][0]) for t in present if t in engine.ceilings)
        if len(present) == 1 and total_entries > 256:
            bmw_single += 1
        elif len(present) > 1 and total_entries > 2048:
            bmw_multi += 1
        for limit in (1, 3, 5, 10):
            expected = _reference_scan(engine, query, limit)
            hits, _ = engine.search(query, limit)
            actual = [(h.key, h.score, h.section) for h in hits]
            assert len(actual) == len(expected), f"length mismatch for {query!r} limit={limit}"
            for (ak, ascore, asec), (ek, escore, esec) in zip(actual, expected):
                assert ak == ek and asec == esec, f"rank mismatch for {query!r}: {actual} != {expected}"
                assert ascore == pytest.approx(escore, rel=1e-12, abs=1e-12)
    assert bmw_single >= 4 and bmw_multi >= 15
    engine.close()


def test_streaming_builder_matches_in_memory_builder_exactly(tmp_path, monkeypatch):
    """Streaming external-merge builder (multi-run K-way merge) matches in-memory builder identically."""
    files = {}
    for i in range(60):
        link = f" [[Item {(i + 1) % 60}]]" if i % 3 == 0 else ""
        entity = f"group-{i % 5}"
        files[f"Item_{i:02d}.md"] = (
            f"---\nentities: [{entity}]\ntags: [tag{i % 4}]\ndate: 2025-0{(i % 9) + 1}-10\n---\n"
            f"# Item {i}\n\n"
            f"Policy {i}: retain cache batch {i * 7} for verification.{link}\n\n"
            f"## Decision\n\n"
            f"Use parameter alpha{i} and protocol_{i % 6}.\n"
        )
    files["Old_Policy.md"] = '---\nsuperseded_by: "[[Item 5]]"\n---\n# Old Policy\nRetain cache batch 999.\n'

    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "parity", [source])
    corpus = Corpus(bundle.sources)
    corpus.refresh()

    dir_mem = tmp_path / "idx_mem"
    dir_str = tmp_path / "idx_str"
    dir_mem.mkdir(mode=0o700)
    dir_str.mkdir(mode=0o700)
    mem_sql, mem_bin = index_paths(dir_mem, bundle)
    str_sql, str_bin = index_paths(dir_str, bundle)

    build_disk_index_in_memory(mem_sql, mem_bin, bundle, corpus, terms, _parse_iso_date, NOTE_BLEND)
    build_disk_index_streaming(str_sql, str_bin, bundle, run_flush_notes=15)  # force 4+ external sorted runs

    idx_mem = DiskIndex.open(mem_sql, mem_bin, bundle)
    idx_str = DiskIndex.open(str_sql, str_bin, bundle)
    try:
        assert idx_mem.n_notes == idx_str.n_notes == 61
        assert idx_mem.n_docs == idx_str.n_docs
        assert idx_mem.n_terms == idx_str.n_terms
        assert idx_mem.average == pytest.approx(idx_str.average)
        assert idx_mem.lg_max_name == idx_str.lg_max_name
        assert list(idx_mem.keys) == list(idx_str.keys)
        for term in terms("policy protocol batch verification alpha5"):
            assert list(idx_mem.postings[term][0]) == list(idx_str.postings[term][0])
            assert list(idx_mem.postings[term][1]) == list(idx_str.postings[term][1])
            assert list(idx_mem.note_postings[term][0]) == list(idx_str.note_postings[term][0])
        assert idx_mem.lg_shared_neighbors("vault/Item_00.md") == idx_str.lg_shared_neighbors("vault/Item_00.md")
        assert idx_mem.get_note("vault/Old_Policy.md").superseded_by == idx_str.get_note("vault/Old_Policy.md").superseded_by
    finally:
        idx_mem.close()
        idx_str.close()

    # Verify identical DiskEngine.ask() output from both indexes
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(dir_mem))
    e_mem = DiskEngine(bundle)
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(dir_str))
    e_str = DiskEngine(bundle)
    try:
        for q in ("What is Policy 12?", "Item 5", "Old Policy", "protocol_3"):
            assert e_mem.ask(q) == e_str.ask(q)
    finally:
        e_mem.close()
        e_str.close()


@pytest.mark.parametrize("walk_seconds", ["", "3600"])
def test_disk_index_suppression_invariants_rm_same_size_edit_supersession_and_revoked_key(
    tmp_path, monkeypatch, walk_seconds
):
    """Verify all 4 P1.2 suppression classes hold on warm DiskIndex with zero stale leaks."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", walk_seconds)

    files = {
        "DeleteMe.md": "# DeleteMe\n\nKeep aurora tokens for 41 minutes.\n",
        "EditMe.md": "# EditMe\n\nKeep boreal tokens for 22 minutes.\n",
        "Legacy.md": '---\nsuperseded_by: "[[Current]]"\n---\n# Legacy\n\nKeep cobalt tokens for 99 minutes.\n',
        "Current.md": "# Current\n\nKeep cobalt tokens for 15 minutes.\n",
    }
    source, root = _make_vault(tmp_path, files)
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    key_pair = scope_keys.generate(keys_dir, "private")
    store = tmp_path / "store"
    spec.compile_bundle(store, "sec", [source], "private", sign_key=key_pair / "sign.pem", policy={"mosaics": []})

    server = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={key_pair / 'trust.pem'}"])
    assert "41 minutes" in server.memory_ask("Keep aurora tokens minutes")
    assert "22 minutes" in server.memory_ask("Keep boreal tokens minutes")
    # Supersession: Legacy is replaced by Current
    cobalt = server.memory_ask("Keep cobalt tokens minutes")
    assert "15 minutes" in cobalt and "99 minutes" not in cobalt

    # 1) rm instant forget
    (root / "DeleteMe.md").unlink()
    assert "41 minutes" not in server.memory_ask("Keep aurora tokens minutes")

    # 2) Same-size mtime-preserved edit on signed pinned bundle -> suppressed immediately!
    _same_size_same_mtime(root / "EditMe.md", "22", "77")
    boreal = server.memory_ask("Keep boreal tokens minutes")
    assert "22 minutes" not in boreal and "77 minutes" not in boreal

    # 3) Revoked trust key -> fails closed immediately!
    trust_pem = key_pair / "trust.pem"
    saved_pem = trust_pem.read_bytes()
    trust_pem.unlink()
    with pytest.raises((OSError, ValueError)):
        server.memory_ask("Keep cobalt tokens minutes")

    # 4) Restored key serves Current again cleanly
    trust_pem.write_bytes(saved_pem)
    assert "15 minutes" in server.memory_ask("Keep cobalt tokens minutes")
    for eng in server.engines.values():
        eng.close()


def test_corrupt_truncated_wrong_schema_and_tampered_index_graceful_degradation(tmp_path, monkeypatch):
    """Direct DiskIndex.open rejects every tamper/corruption; Engine degrades gracefully and serves live disk truth."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, root = _make_vault(
        tmp_path,
        {
            "Cache.md": "# Cache\n\nKeep entries for 25 minutes.\n",
            "Queue.md": "# Queue\n\nUse the amber queue.\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "deg", [source])
    first = DiskEngine(bundle)
    assert "25 minutes" in first.ask("How long does the cache keep entries?")
    sql_path, bin_path = index_paths(idx_dir, bundle)
    assert stat.S_IMODE(sql_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(bin_path.stat().st_mode) == 0o600
    first.close()

    # Case 1: Truncated .bin file
    orig_bin = bin_path.read_bytes()
    bin_path.write_bytes(orig_bin[:40])
    with pytest.raises(IndexInvalid):
        DiskIndex.open(sql_path, bin_path, bundle)
    e1 = DiskEngine(bundle)
    assert "25 minutes" in e1.ask("How long does the cache keep entries?")
    e1.close()

    # Case 2: Corrupt SQLite file
    sql_path.write_bytes(b"not a sqlite database at all")
    with pytest.raises(IndexInvalid):
        DiskIndex.open(sql_path, bin_path, bundle)
    e2 = DiskEngine(bundle)
    assert "25 minutes" in e2.ask("How long does the cache keep entries?")
    e2.close()

    # Case 3: Wrong schema_version in SQLite meta
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE meta SET v = '999' WHERE k = 'schema_version'")
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="schema"):
        DiskIndex.open(sql_path, bin_path, bundle)
    e3 = DiskEngine(bundle)
    assert "25 minutes" in e3.ask("How long does the cache keep entries?")
    e3.close()

    # Case 4: Mismatched pair_id between .sqlite and .bin
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE meta SET v = ? WHERE k = 'pair_id'", ("00" * 16,))
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="pair_id"):
        DiskIndex.open(sql_path, bin_path, bundle)
    e4 = DiskEngine(bundle)
    assert "25 minutes" in e4.ask("How long does the cache keep entries?")
    e4.close()

    # Case 5: Group/world-readable index file (0o644) refused by open, rebuilt cleanly with 0o600
    sql_path.chmod(0o644)
    with pytest.raises(Refused, match="owner-only"):
        DiskIndex.open(sql_path, bin_path, bundle)
    e5 = DiskEngine(bundle)
    assert "25 minutes" in e5.ask("How long does the cache keep entries?")
    assert stat.S_IMODE(sql_path.stat().st_mode) == 0o600
    e5.close()

    # Case 6: Symlinked .bin file refused by O_NOFOLLOW; Engine recovers without following symlink
    real_bin = idx_dir / "real.bin"
    bin_path.rename(real_bin)
    bin_path.symlink_to(real_bin)
    with pytest.raises(Refused, match="owner-only"):
        DiskIndex.open(sql_path, bin_path, bundle)
    e6 = DiskEngine(bundle)
    assert "25 minutes" in e6.ask("How long does the cache keep entries?")
    assert not bin_path.is_symlink()
    assert stat.S_IMODE(bin_path.stat().st_mode) == 0o600
    e6.close()

    # Case 7: Tampered index directory (0o755) -> falls back safely to private temp dir
    idx_dir.chmod(0o755)
    e7 = DiskEngine(bundle)
    try:
        assert "25 minutes" in e7.ask("How long does the cache keep entries?")
        assert e7._disk_index._temp_dir is not None
    finally:
        e7.close()
        idx_dir.chmod(0o700)


def test_bounded_lru_memory_and_cold_reopen_no_reindex(tmp_path, monkeypatch):
    """Repeated queries over 400 notes keep lines_cache <= LINES_LRU_SIZE, _note_lru <= NOTE_LRU_SIZE,
    never store lines on cached LazyNotes, and reopen an existing index without calling _index()."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    files = {
        f"Doc_{i:03d}.md": f"# Doc {i}\n\nUnique marker omega{i:03d} sets timeout to {i + 10} seconds.\n"
        for i in range(400)
    }
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "mem", [source])

    builder = DiskEngine(bundle)
    assert "timeout to 10 seconds" in builder.ask("What timeout does omega000 set?")
    builder.close()

    # Cold reopen in a fresh DiskEngine with COLDMEMORY_WALK_SECONDS=3600 -> zero reindex!
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    reopened = DiskEngine(bundle)
    rebuilds = []
    orig_index = DiskEngine._index
    monkeypatch.setattr(DiskEngine, "_index", lambda self, **kw: rebuilds.append(1) or orig_index(self, **kw))
    try:
        for i in range(220):
            ans = reopened.ask(f"What timeout does omega{i:03d} set?")
            assert f"timeout to {i + 10} seconds" in ans
        assert rebuilds == []
        assert len(reopened._disk_index.lines_cache) <= LINES_LRU_SIZE
        assert len(reopened._disk_index._note_lru) <= NOTE_LRU_SIZE
        # Verify cached notes are LazyNote and never retain lines directly on the Note instance
        for note in reopened._disk_index._note_lru.values():
            assert isinstance(note, LazyNote)
            assert note._cached_lines is None
    finally:
        reopened.close()


def test_oov_trigram_fuzzy_match_on_disk_index(tmp_path, monkeypatch):
    """OOV 1-edit typo on length >= 6 word resolves via SQLite trigrams table."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, _ = _make_vault(
        tmp_path,
        {
            "Telemetry.md": "# Telemetry\n\nConfigure kubernetes deployment replicas to seven.\n",
            "Other.md": "# Other\n\nGeneral operational notes.\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "oov", [source])
    eng = DiskEngine(bundle)
    try:
        # "kuberntes" is edit-distance 1 from "kubernetes", length 9 >= 6, same first char 'k'
        ans = eng.ask("How many kuberntes replicas are configured?")
        assert "seven" in ans
    finally:
        eng.close()


def test_lazy_graph_delegates_to_disk_index_without_holding_json_in_ram(tmp_path, monkeypatch):
    """Large graph.json (> _LAZY_GRAPH_BYTES) uses LazyGraph backed by DiskIndex.bundle_graph."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    monkeypatch.setattr(spec, "_LAZY_GRAPH_BYTES", 10)  # trigger LazyGraph even on small test bundle
    source, _ = _make_vault(
        tmp_path,
        {
            "Alpha.md": "# Alpha\n\nUse red cables for rack A.\n",
            "Beta.md": "# Beta\n\nUse blue cables for rack B.\n",
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "lazy", [source])
    loaded = spec.load(store, "lazy")
    assert isinstance(loaded.graph, spec.LazyGraph)
    assert loaded.graph._data is None

    eng = DiskEngine(loaded)
    try:
        assert "red cables" in eng.ask("What cables for rack A?")
        assert loaded.graph._disk_index is eng._disk_index
        assert loaded.graph._data is None
        assert "vault/Alpha.md" in loaded.graph
        assert loaded.graph["vault/Alpha.md"]["title"] == "Alpha"
        assert loaded.graph._data is None  # Still never parsed graph.json into Python dict!
    finally:
        eng.close()


def test_large_note_over_32kib_redacts_credentials_in_lines_and_brief(tmp_path, monkeypatch):
    """Regression (review #1): notes > 32 KiB must always scrub credentials before exposing lines or L0 brief."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    secret = "ghp_" + "Ab12" * 9
    filler = ("Operational log line without secrets for padding size.\n") * 700  # > 38 KiB
    body = f"# Release Rule\n\n## Decision\n\nRotate token {secret} every week.\n\n{filler}"
    assert len(body.encode("utf-8")) > 35_000
    source, _ = _make_vault(tmp_path, {"Release Rule.md": body})
    store = tmp_path / "store"
    spec.compile_bundle(store, "big", [source])
    server = Server(store, local_unsigned=True)
    try:
        ans = server.memory_ask("Rotate token")
        assert secret not in ans
        eng = server.engines["big"]
        eng._disk_index.lines_cache.clear()
        lazy_note = eng.corpus.notes["vault/Release Rule.md"]
        assert secret not in "\n".join(lazy_note.lines)
        brief = server.memory_brief()
        assert secret not in brief and "Rotate token" in brief
    finally:
        for eng in server.engines.values():
            eng.close()


def test_lazy_lines_cache_verifies_sha256_on_same_line_count_edit(tmp_path, monkeypatch):
    """Regression (review #2): NoteLinesCache verifies exact SHA-256 before caching or returning lines."""
    from coldmemory.ingest import StaleNoteRead

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(tmp_path, {"Cache.md": "# Cache\n\nKeep entries for 20 minutes.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "sha", [source])
    eng = DiskEngine(bundle)
    try:
        assert "20 minutes" in eng.ask("Keep entries minutes")
        eng._disk_index.lines_cache.clear()
        # Same line count, different bytes
        _same_size_same_mtime(root / "Cache.md", "20", "99")
        note = eng.corpus.notes["vault/Cache.md"]
        with pytest.raises(StaleNoteRead):
            _ = note.lines
        assert len(eng._disk_index.lines_cache) == 0
    finally:
        eng.close()


def test_brief_refresh_does_not_leave_search_index_stale_on_edit_or_delete(tmp_path, monkeypatch):
    """Regression (review #3): L0 brief refresh must not consume change notifications and leave search stale."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    source, root = _make_vault(
        tmp_path,
        {
            "Rule.md": "# Release Rule\n\n## Decision\n\nUse blue deploy slot.\n",
            "Drop.md": "# Drop Rule\n\n## Decision\n\nKeep zircon token for 11 minutes.\n",
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "briefsync", [source])
    server = Server(store, local_unsigned=True)
    try:
        assert "blue deploy" in server.memory_ask("Which deploy slot?")
        assert "11 minutes" in server.memory_ask("Keep zircon token")

        # Edit existing note & add brand-new note, then force walk via brief()
        (root / "Rule.md").write_text("# Release Rule\n\n## Decision\n\nUse emerald deploy slot.\n")
        (root / "Added.md").write_text("# Added Rule\n\n## Decision\n\nUse the quartz pipeline.\n")
        (root / "Drop.md").unlink()
        server.engines["briefsync"].corpus.walked = None
        brief = server.memory_brief()
        assert "emerald deploy" in brief and "quartz pipeline" in brief

        # Even inside the 3600s walk throttle window, search MUST reindex overrides and drop deleted memo!
        assert "emerald deploy" in server.memory_ask("Which deploy slot?")
        assert "quartz pipeline" in server.memory_ask("Which pipeline?")
        assert "11 minutes" not in server.memory_ask("Keep zircon token")
    finally:
        for eng in server.engines.values():
            eng.close()


def test_tampered_graph_json_rejected_by_index_builders(tmp_path):
    """Regression (review #4): both builders verify graph.json SHA-256 before importing or pinning."""
    source, _ = _make_vault(tmp_path, {"A.md": "# A\n\nAlpha fact.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "tg", [source])
    corpus = Corpus(bundle.sources)
    corpus.refresh()
    (bundle.path / "graph.json").write_text("{}", encoding="utf-8")

    idx_dir = tmp_path / "idx"
    idx_dir.mkdir(mode=0o700)
    sql_p, bin_p = index_paths(idx_dir, bundle)
    with pytest.raises(ValueError, match="graph.json digest mismatch"):
        build_disk_index_in_memory(sql_p, bin_p, bundle, corpus, terms, _parse_iso_date, NOTE_BLEND)
    with pytest.raises(RuntimeError, match="graph.json digest mismatch"):
        build_disk_index_streaming(sql_p, bin_p, bundle)


def test_exact_0600_mode_and_missing_meta_key_rejected_and_rebuilt(tmp_path, monkeypatch):
    """Regression (review #6): exact 0600 mode enforced (0400/0700 refused) and missing meta key triggers rebuild."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Cache.md": "# Cache\n\nKeep entries for 25 minutes.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "modes", [source])
    eng = DiskEngine(bundle)
    assert "25 minutes" in eng.ask("Keep entries minutes")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    for bad_mode in (0o400, 0o700):
        sql_path.chmod(bad_mode)
        with pytest.raises(Refused, match="0600"):
            DiskIndex.open(sql_path, bin_path, bundle)
        rebuilt = DiskEngine(bundle)
        assert "25 minutes" in rebuilt.ask("Keep entries minutes")
        assert stat.S_IMODE(sql_path.stat().st_mode) == 0o600
        rebuilt.close()

    # Delete a required meta key -> IndexInvalid (not raw KeyError), and Engine rebuilds cleanly
    con = sqlite3.connect(str(sql_path))
    con.execute("DELETE FROM meta WHERE k = 'average'")
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="missing required metadata"):
        DiskIndex.open(sql_path, bin_path, bundle)
    rebuilt2 = DiskEngine(bundle)
    assert "25 minutes" in rebuilt2.ask("Keep entries minutes")
    rebuilt2.close()


def test_lines_cache_eviction_cleans_key_map_and_enforces_byte_budget(tmp_path):
    """Regression (review #7): eviction removes stale entries from _key_map and never exceeds max_bytes."""
    from coldmemory.disk_index import NoteLinesCache

    source, _ = _make_vault(
        tmp_path,
        {
            "N1.md": "# N1\n\nShort one.\n",
            "N2.md": "# N2\n\nShort two.\n",
            "N3.md": "# N3\n\nShort three.\n",
            "Big.md": "# Big\n\n" + ("x" * 200 + "\n") * 20,
        },
    )
    c = Corpus([source])
    c.refresh()

    cache = NoteLinesCache(maxsize=1, max_bytes=2048)
    for name in ("N1.md", "N2.md", "N3.md"):
        cache.get(c.notes[f"vault/{name}"])
    assert len(cache) == 1
    assert len(cache._key_map) == 1
    assert "vault/N3.md" in cache._key_map

    # Single oversized entry is returned without caching or exceeding max_bytes
    big_lines = cache.get(c.notes["vault/Big.md"])
    assert big_lines and big_lines[0] == "# Big"
    assert cache._total_bytes <= cache.max_bytes
    assert "vault/Big.md" not in cache._key_map


def test_streaming_builder_preserves_gone_records(tmp_path):
    """Regression (review #8): streaming rebuild retains gone entries so returned() still triggers."""
    source, root = _make_vault(tmp_path, {"Keep.md": "# Keep\n\nAlive note.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "gone", [source])
    idx_dir = tmp_path / "idx"
    idx_dir.mkdir(mode=0o700)
    sql_p, bin_p = index_paths(idx_dir, bundle)
    gone_in = {"vault/Vanished.md": (str(root / "Vanished.md"), None)}
    build_disk_index_streaming(sql_p, bin_p, bundle, gone=gone_in)
    idx = DiskIndex.open(sql_p, bin_p, bundle)
    try:
        assert idx.load_gone() == gone_in
    finally:
        idx.close()


def test_explicit_links_never_truncated_above_128_notes(tmp_path, monkeypatch):
    """Regression (review #9 / round-9 P2 #3): explicit outgoing links beyond 32 are never dropped on > 128-note vaults."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nUnrelated padding note {i}.\n" for i in range(135)}
    links = " ".join(f"[[Target_{i:02d}]]" for i in range(40))
    files["Anchor.md"] = f"# Velvet Beacon\n\n{links}\n"
    for i in range(40):
        if i == 35:
            files[f"Target_{i:02d}.md"] = f"# Target {i:02d}\n\nThe maximum checksum is 42 bits.\n"
        else:
            files[f"Target_{i:02d}.md"] = f"# Target {i:02d}\n\nGeneral status note {i}.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "links", [source])
    # Disk backend (prioritized mmap postings)
    eng = DiskEngine(bundle)
    try:
        ans = eng.ask("What checksum applies to Velvet Beacon?")
        assert "42 bits" in ans
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        cands, _ = lg.candidates("vault/Anchor.md", "What checksum applies to Velvet Beacon?")
        assert any(k == "vault/Target_35.md" for k, _ in cands)
    finally:
        eng.close()
    # Real in-memory Corpus (no DiskIndex attached) preserves full explicit link traversal
    mem_corpus = Corpus(bundle.sources)
    mem_corpus.refresh()
    assert mem_corpus._disk_index is None
    mem_lg = LinkGraph(mem_corpus, terms)
    mem_cands, _ = mem_lg.candidates("vault/Anchor.md", "What checksum applies to Velvet Beacon?")
    assert any(k == "vault/Target_35.md" for k, _ in mem_cands)


def test_signed_streaming_build_fails_closed_when_graph_json_missing(tmp_path):
    """Regression (round-2 #1): signed streaming build must fail closed if graph.json disappears."""
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nKeep backup copies for 7 days.\n"})
    store = tmp_path / "store"
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    key_pair = scope_keys.generate(keys_dir, "private")
    loaded = spec.compile_bundle(
        store, "signed", [source], "private", sign_key=key_pair / "sign.pem", policy={"mosaics": []}
    )
    (loaded.path / "graph.json").unlink()

    idx_dir = tmp_path / "idx"
    idx_dir.mkdir(mode=0o700)
    sql_p, bin_p = index_paths(idx_dir, loaded)
    with pytest.raises(RuntimeError, match="missing verified graph.json"):
        build_disk_index_streaming(sql_p, bin_p, loaded)


def test_live_supersedes_in_brief_before_search_rebuild(tmp_path, monkeypatch):
    """Regression (round-2 #2): adding/removing a superseding note on a warm index updates memory_brief() immediately."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "Old Rule.md": "# Old Rule\n\n## Decision\n\nDeploy only on Tuesday.\n",
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "supbrief", [source])
    server = Server(store, local_unsigned=True)
    try:
        # Warm the disk index
        assert "Tuesday" in server.memory_ask("When to deploy?")
        assert "Tuesday" in server.memory_brief()

        # Add a superseding note and call memory_brief() WITHOUT calling memory_ask() first
        (root / "New Rule.md").write_text(
            "---\nsupersedes: \"[[Old Rule]]\"\n---\n# New Rule\n\n## Decision\n\nDeploy only on Friday.\n"
        )
        brief = server.memory_brief()
        assert "Friday" in brief
        assert "Tuesday" not in brief

        # Editing New Rule to remove supersedes restores Old Rule immediately in memory_brief()
        (root / "New Rule.md").write_text("# New Rule\n\n## Decision\n\nDeploy only on Friday.\n")
        brief2 = server.memory_brief()
        assert "Friday" in brief2
        assert "Tuesday" in brief2
    finally:
        for eng in server.engines.values():
            eng.close()


def test_dropped_required_table_rejected_at_open_and_rebuilt(tmp_path, monkeypatch):
    """Regression (round-2 #3): missing required table (e.g. terms) with intact meta raises IndexInvalid & rebuilds."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse cobalt theme.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "drop", [source])
    eng = DiskEngine(bundle)
    assert "cobalt" in eng.ask("Which theme?")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("DROP TABLE terms")
    con.commit()
    con.close()

    with pytest.raises(IndexInvalid, match="missing required tables"):
        DiskIndex.open(sql_path, bin_path, bundle)

    rebuilt = DiskEngine(bundle)
    try:
        assert "cobalt" in rebuilt.ask("Which theme?")
    finally:
        rebuilt.close()


def test_stale_note_read_during_index_rebuild_retries_and_preserves_corpus(tmp_path, monkeypatch):
    """Regression (round-2 #4 / round-3 #6): StaleNoteRead inside NoteLinesCache.get() during rebuild via Server.memory_ask() (rank + ask) retries cleanly."""
    from coldmemory.ingest import StaleNoteRead

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "Alpha.md": "# Alpha\n\nAlpha runs on port 4001.\n",
            "Beta.md": "# Beta\n\nBeta runs on port 4002.\n",
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "retry", [source])
    server = Server(store, local_unsigned=True)
    try:
        assert "4001" in server.memory_ask("Alpha port")
        eng = server.engines["retry"]
        assert eng._disk_index is not None
        eng._disk_index.lines_cache.clear()

        # Add Gamma.md (triggers warm rebuild during rank()), and inject a real StaleNoteRead
        # on the first lazy read of Alpha.md while mutating Alpha.md on disk.
        (root / "Gamma.md").write_text("# Gamma\n\nGamma runs on port 4003.\n")
        eng._disk_index._note_lru.clear()
        orig_get = eng._disk_index.lines_cache.get
        injected = {"count": 0}

        def flaky_get(note):
            if note.key == "vault/Alpha.md" and injected["count"] == 0:
                injected["count"] += 1
                (root / "Alpha.md").write_text("# Alpha\n\nAlpha runs on port 5001.\n")
                raise StaleNoteRead(note.key)
            return orig_get(note)

        monkeypatch.setattr(eng._disk_index.lines_cache, "get", flaky_get)

        ans = server.memory_ask("What port does Alpha run on?")
        assert injected["count"] == 1
        assert "5001" in ans and "4001" not in ans
        assert eng._disk_index is not None
        assert eng.corpus._disk_index is eng._disk_index
    finally:
        for e in server.engines.values():
            e.close()


def test_warm_rebuild_preserves_canonical_note_order(tmp_path, monkeypatch):
    """Regression (round-2 #5): adding A.md after B.md preserves canonical (source_idx, rel) note_id ordering."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(tmp_path, {"B.md": "# B\n\nShared quartz token.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "order", [source])
    eng = DiskEngine(bundle)
    try:
        assert "quartz" in eng.ask("quartz token")
        assert list(eng._disk_index.iter_keys()) == ["vault/B.md"]

        (root / "A.md").write_text("# A\n\nShared quartz token.\n")
        assert "quartz" in eng.ask("quartz token")
        assert list(eng._disk_index.iter_keys()) == ["vault/A.md", "vault/B.md"]
        assert eng._disk_index.get_note_id("vault/A.md") == 0
        assert eng._disk_index.get_note_id("vault/B.md") == 1
    finally:
        eng.close()


def test_engine_close_detaches_lazy_graph_fallback(tmp_path, monkeypatch):
    """Regression (round-2 #7): closing Engine detaches LazyGraph so bundle.graph falls back cleanly."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    monkeypatch.setattr(spec, "_LAZY_GRAPH_BYTES", 10)
    source, _ = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nUse green switches.\n"})
    store = tmp_path / "store"
    spec.compile_bundle(store, "detach", [source])
    loaded = spec.load(store, "detach")
    eng = DiskEngine(loaded)
    assert "green switches" in eng.ask("switches")
    assert loaded.graph._disk_index is eng._disk_index
    eng.close()
    assert loaded.graph._disk_index is None
    assert loaded.graph["vault/Alpha.md"]["title"] == "Alpha"


def test_shared_label_cap_uses_live_note_count(tmp_path, monkeypatch):
    """Regression (round-2 #8): deleting notes from 129 -> 128 re-enables shared-label bridging."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Shared_{i:03d}.md": f"---\ntags: [cobalt-group]\n---\n# Shared {i}\n\nFiller {i}.\n" for i in range(127)}
    files["Anchor.md"] = "---\ntags: [cobalt-group]\n---\n# Cobalt Beacon\n\nOverview note.\n"
    files["Target.md"] = "---\ntags: [cobalt-group]\n---\n# Cobalt Target\n\nThe maximum voltage is 93 volts.\n"
    assert len(files) == 129
    source, root = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "livecap", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        # At 129 live notes (> 128), cobalt-group has 129 members (> max_group=64) -> capped
        assert eng._disk_index.n_notes == 129
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        assert "vault/Target.md" not in lg.neighbors("vault/Anchor.md")

        # Delete 1 filler note -> 128 live notes (<= 128) without rebuilding index -> shared label uncapped
        (root / "Shared_000.md").unlink()
        eng.refresh()
        assert len(eng.corpus.notes) == 128
        assert "vault/Target.md" in lg.neighbors("vault/Anchor.md")
    finally:
        eng.close()


def test_hub_note_with_many_backlinks_stays_bounded_above_128_notes(tmp_path, monkeypatch):
    """Hub notes with hundreds of backlinks on > 128-note vaults stay bounded while preserving explicit outgoing links."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {
        f"Backlink_{i:03d}.md": f"# Backlink {i}\n\nReferences [[Obsidian Hub]] for context {i}.\n"
        for i in range(140)
    }
    links = " ".join(f"[[Out_{i:02d}]]" for i in range(12))
    files["Hub.md"] = f"# Obsidian Hub\n\n{links}\n"
    for i in range(11):
        files[f"Out_{i:02d}.md"] = f"# Out {i:02d}\n\nGeneral note {i}.\n"
    files["Out_11.md"] = "# Out 11\n\nThe maximum throughput is 8800 ops.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "hub", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        linked, checked = lg.candidates("vault/Hub.md", "What throughput applies to Obsidian Hub?")
        assert any(k == "vault/Out_11.md" for k, _ in linked)
        assert len(checked) <= 48
        assert "8800 ops" in eng.ask("What throughput applies to Obsidian Hub?")
    finally:
        eng.close()


def test_unchanged_superseding_note_suppresses_newly_added_old_note_in_brief(tmp_path, monkeypatch):
    """Regression (round-3 #1): unchanged disk note declaring supersedes suppresses newly added target in brief before rebuild."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "New Rule.md": '---\nsupersedes: "[[Old Rule]]"\n---\n# New Rule\n\n## Decision\n\nDeploy only on Friday.\n',
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "unchsup", [source])
    server = Server(store, local_unsigned=True)
    try:
        assert "Friday" in server.memory_ask("When to deploy?")
        # Add previously absent Old Rule.md (has NO supersession header of its own)
        (root / "Old Rule.md").write_text("# Old Rule\n\n## Decision\n\nDeploy only on Tuesday.\n")
        brief = server.memory_brief()
        assert "Friday" in brief
        assert "Tuesday" not in brief
    finally:
        for e in server.engines.values():
            e.close()


def test_stale_neighbor_supersession_fanout_respects_visited_cap_above_128_notes(tmp_path, monkeypatch):
    """Regression (round-3 #2): stale neighbor with many replacement targets cannot bypass the 48-note BFS cap."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nUnrelated padding {i}.\n" for i in range(80)}
    repls = [f'"[[Repl_{i:02d}]]"' for i in range(60)]
    files["Anchor.md"] = "# Amber Lighthouse\n\nSee [[Legacy Rule]].\n"
    files["Legacy Rule.md"] = f"---\nsuperseded_by: [{', '.join(repls)}]\n---\n# Legacy Rule\n\nOld text.\n"
    for i in range(60):
        files[f"Repl_{i:02d}.md"] = f"# Repl {i:02d}\n\nReplacement detail {i}.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "supcap", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        linked, checked = lg.candidates("vault/Anchor.md", "What detail applies to Amber Lighthouse?")
        assert len(checked) <= 48
        assert linked and any(k.startswith("vault/Repl_") for k, _ in linked)
    finally:
        eng.close()


def test_streaming_and_in_memory_builders_agree_on_nested_directory_order(tmp_path):
    """Regression (round-3 #3 / round-4 P2): Obsidian walk order places root Z.md before nested A/Note.md in BOTH builders, matching pre-PR Corpus.refresh()."""
    source, _ = _make_vault(
        tmp_path,
        {
            "Z.md": "# Z\n\nIdentical titanium quota token.\n",
            "A/Note.md": "# A Note\n\nIdentical titanium quota token.\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "nested", [source])
    c = Corpus(bundle.sources)
    c.refresh()
    expected_order = list(c.notes.keys())
    assert expected_order == ["vault/Z.md", "vault/A/Note.md"]
    d_mem = tmp_path / "mem"
    d_str = tmp_path / "str"
    d_mem.mkdir(mode=0o700)
    d_str.mkdir(mode=0o700)
    sm, bm = index_paths(d_mem, bundle)
    ss, bs = index_paths(d_str, bundle)
    build_disk_index_in_memory(sm, bm, bundle, c, terms, _parse_iso_date, NOTE_BLEND)
    build_disk_index_streaming(ss, bs, bundle)
    im = DiskIndex.open(sm, bm, bundle)
    is_ = DiskIndex.open(ss, bs, bundle)
    try:
        assert list(im.iter_keys()) == expected_order
        assert list(is_.iter_keys()) == expected_order
    finally:
        im.close()
        is_.close()


def test_corrupt_posting_offset_rejected_at_open_and_auto_rebuilt_at_query_time(tmp_path, monkeypatch):
    """Regression (round-3 #4): out-of-bounds posting offsets are rejected at open and auto-rebuilt on query."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse titanium bolts.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "corruptoff", [source])
    eng = DiskEngine(bundle)
    assert "titanium" in eng.ask("bolts")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE terms SET sec_off = 999999999 WHERE term = 'titanium'")
    con.commit()
    con.close()

    # 1) Rejected directly at DiskIndex.open() for <= 50k-term indexes
    with pytest.raises(IndexInvalid, match="corrupt posting offset"):
        DiskIndex.open(sql_path, bin_path, bundle)

    # 2) Even if a huge index (> 50k terms) skips the full open scan, query-time bounds check triggers auto-rebuild!
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE meta SET v = '60000' WHERE k = 'n_terms'")
    con.commit()
    con.close()

    eng2 = DiskEngine(bundle)
    try:
        assert "titanium" in eng2.ask("titanium bolts")
    finally:
        eng2.close()


def test_reopened_signed_index_respects_walked_at_age_for_status(tmp_path, monkeypatch):
    """Regression (round-3 #5): reopened signed v2 index honors recorded walked_at age instead of resetting walk window."""
    import time

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "60")
    source, root = _make_vault(
        tmp_path,
        {
            "Keep.md": "# Keep\n\nAlive fact.\n",
            "Gone.md": "# Gone\n\nVanishing fact.\n",
        },
    )
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    kp = scope_keys.generate(keys_dir, "private")
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "sigage", [source], "private", sign_key=kp / "sign.pem", policy={"mosaics": []})
    srv1 = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    assert "Vanishing" in srv1.memory_ask("Vanishing fact")
    for e in srv1.engines.values():
        e.close()

    # Age walked_at past the 60s window and delete Gone.md
    sql_path, _ = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE meta SET v = ? WHERE k = 'walked_at'", (repr(time.time() - 300.0),))
    con.commit()
    con.close()
    (root / "Gone.md").unlink()

    srv2 = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    try:
        status = srv2.memory_status()
        assert "1 deleted" in status or "Gone.md" in status or "missing" in status.lower()
    finally:
        for e in srv2.engines.values():
            e.close()


def test_brief_only_caller_without_disk_index_preserves_note_cache(tmp_path, monkeypatch):
    """Regression (round-3 #7): brief-only callers with no disk index still reuse COLDMEMORY_NOTE_CACHE."""
    from coldmemory import ingest

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    monkeypatch.setenv("COLDMEMORY_NOTE_CACHE", str(tmp_path / "note_cache"))
    monkeypatch.setattr(ingest, "PARALLEL_READS", 1)
    source, _ = _make_vault(
        tmp_path,
        {
            "Rule.md": "# Rule\n\n## Decision\n\nUse amber staging lights.\n",
            "Rule2.md": "# Rule2\n\n## Decision\n\nKeep logs for 14 days.\n",
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "briefcache", [source])

    srv1 = Server(store, local_unsigned=True)
    assert "amber staging" in srv1.memory_brief()
    assert srv1.engines["briefcache"].postings is None
    assert list((tmp_path / "note_cache").iterdir())

    reads = []
    real_read = Corpus.read
    monkeypatch.setattr(Corpus, "read", staticmethod(lambda s, r: reads.append(r) or real_read(s, r)))
    srv2 = Server(store, local_unsigned=True)
    assert "amber staging" in srv2.memory_brief()
    assert reads == []


def test_deletion_moves_title_supersedes_to_remaining_same_title_note(tmp_path, monkeypatch):
    """Regression (round-4 P1 #1): deleting preferred target moves supersedes: [[Old Rule]] to remaining unchanged same-title note."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "Old Rule.md": "# Old Rule\n\n## Decision\n\nDeploy only on Monday.\n",
            "Sub/Old Rule.md": "# Old Rule\n\n## Decision\n\nDeploy only on Wednesday.\n",
            "Successor Rule.md": '---\nsupersedes: "[[Old Rule]]"\n---\n# Successor Rule\n\n## Decision\n\nDeploy only on Friday.\n',
        },
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "delsup", [source])
    server = Server(store, local_unsigned=True)
    try:
        assert "Friday" in server.memory_ask("When to deploy?")
        # Before deletion, root Old Rule.md was superseded and Sub/Old Rule.md was active
        assert "Wednesday" in server.memory_brief()
        # Delete root Old Rule.md (deletion-only refresh, zero overrides!)
        (root / "Old Rule.md").unlink()
        brief = server.memory_brief()
        assert "Friday" in brief
        assert "Wednesday" not in brief
        ans = server.memory_ask("When to deploy?")
        assert "Friday" in ans and "Wednesday" not in ans
    finally:
        for e in server.engines.values():
            e.close()


def test_corrupt_zlib_meta_blob_converts_to_index_invalid_and_auto_rebuilds(tmp_path, monkeypatch):
    """Regression (round-4 P1 #2): damaged zlib blob raises IndexInvalid and triggers automatic rebuild."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse ceramic bearings.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badzlib", [source])
    eng = DiskEngine(bundle)
    assert "ceramic" in eng.ask("bearings")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE notes SET meta_blob = ?", (b"\x01not-valid-zlib-bytes",))
    con.commit()
    con.close()

    # Direct open succeeds (doesn't decode every blob), reading note raises IndexInvalid, and Engine auto-rebuilds!
    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt compressed blob"):
            idx.get_note("vault/Rule.md")
    finally:
        idx.close()

    eng2 = DiskEngine(bundle)
    try:
        assert "ceramic" in eng2.ask("ceramic bearings")
    finally:
        eng2.close()


def test_streaming_preserves_blank_note_filename_note_postings_across_runs(tmp_path):
    """Regression (round-4 P2 #3 / round-7 P3): whitespace-only note preserves note_df in BOTH builders, including blank-only filename terms."""
    source, _ = _make_vault(
        tmp_path,
        {
            "Zircon.md": "   \n\n  ",
            "ObsidianBlankOnly.md": "   \n\n  ",
            "Guide.md": "# Guide\n\nUse zircon bearings for high temperature.\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "blank", [source])
    c = Corpus(bundle.sources)
    c.refresh()
    d_mem = tmp_path / "mem"
    d_str = tmp_path / "str"
    d_mem.mkdir(mode=0o700)
    d_str.mkdir(mode=0o700)
    sm, bm = index_paths(d_mem, bundle)
    ss, bs = index_paths(d_str, bundle)
    build_disk_index_in_memory(sm, bm, bundle, c, terms, _parse_iso_date, NOTE_BLEND)
    build_disk_index_streaming(ss, bs, bundle, run_flush_notes=1)
    im = DiskIndex.open(sm, bm, bundle)
    is_ = DiskIndex.open(ss, bs, bundle)
    try:
        assert im.term_note_df("zircon") == is_.term_note_df("zircon") == 2
        assert list(im.note_postings["zircon"][0]) == list(is_.note_postings["zircon"][0])
        # Term appearing ONLY in a blank note's filename is preserved in note_postings (df==0, note_df==1) in BOTH builders
        blank_term = terms("ObsidianBlankOnly")[0]
        assert im.term_note_df(blank_term) == is_.term_note_df(blank_term) == 1
        assert im.term_df(blank_term) == is_.term_df(blank_term) == 0
        assert blank_term in im.note_postings and blank_term in is_.note_postings
        assert blank_term not in im.postings and blank_term not in is_.postings
    finally:
        im.close()
        is_.close()


def test_multihop_checked_and_seen_stay_within_48_across_stale_sibling_branches(tmp_path, monkeypatch):
    """Regression (round-4 P2 #5): archived replacement traversal + sibling branches never exceed 48-note budget."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nPadding {i}.\n" for i in range(60)}
    # Anchor links to 4 stale siblings, each with a chain of 20 replacements (145 notes total)
    files["Anchor.md"] = "# Quartz Hub\n\n[[Sib_0]] [[Sib_1]] [[Sib_2]] [[Sib_3]]\n"
    for s in range(4):
        files[f"Sib_{s}.md"] = f'---\nsuperseded_by: "[[Chain_{s}_00]]"\n---\n# Sib {s}\n\nOld.\n'
        for k in range(20):
            nxt = f'---\nsuperseded_by: "[[Chain_{s}_{k + 1:02d}]]"\n---\n' if k < 19 else ""
            files[f"Chain_{s}_{k:02d}.md"] = f"{nxt}# Chain {s} {k:02d}\n\nDetail {s} {k}.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "sibcap", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        linked, checked = lg.candidates("vault/Anchor.md", "What detail applies to Quartz Hub?")
        assert len(checked) <= 48
        assert linked and any(k.startswith("vault/Chain_") for k, _ in linked)
    finally:
        eng.close()


def test_pruning_old_bundle_revisions_removes_obsolete_disk_indexes(tmp_path, monkeypatch):
    """Regression (round-4 P2 #7): pruning older bundle revisions cleans up obsolete sqlite/bin index pairs."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, root = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nRevision 1.\n"})
    store = tmp_path / "store"

    b1 = spec.compile_bundle(store, "pruneidx", [source])
    e1 = DiskEngine(b1)
    assert "Revision 1" in e1.ask("Revision")
    e1.close()
    s1, bin1 = index_paths(idx_dir, b1)
    assert s1.exists() and bin1.exists()

    (root / "Rule.md").write_text("# Rule\n\nRevision 2.\n")
    b2 = spec.compile_bundle(store, "pruneidx", [source])
    e2 = DiskEngine(b2)
    assert "Revision 2" in e2.ask("Revision")
    e2.close()
    s2, bin2 = index_paths(idx_dir, b2)
    # Both active (b2) and rollback/previous (b1) index pairs must be preserved via current.json
    assert s1.exists() and bin1.exists()
    assert s2.exists() and bin2.exists()

    # Third compile prunes b1 from the store -> b1's index pair is removed, while b2 (previous) & b3 (active) remain!
    (root / "Rule.md").write_text("# Rule\n\nRevision 3.\n")
    b3 = spec.compile_bundle(store, "pruneidx", [source])
    e3 = DiskEngine(b3)
    assert "Revision 3" in e3.ask("Revision")
    e3.close()
    s3, bin3 = index_paths(idx_dir, b3)
    assert s3.exists() and bin3.exists()
    assert s2.exists() and bin2.exists()
    assert not s1.exists() and not bin1.exists()


def test_deletion_moves_ordinary_wikilink_and_caches_resolved_edges(tmp_path, monkeypatch):
    """Regression (round-5 P1 #2 & P2 #5): deletion moves by-title wikilinks to fallback note and caches edge resolution when unchanged."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "Target.md": "# Target\n\nPreferred target timeout is 12 seconds.\n",
            "Sub/Target.md": "# Target\n\nFallback target timeout is 99 seconds.\n",
            "Anchor.md": "# Indigo Gateway\n\nSee [[Target]].\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "delwiki", [source])
    eng = DiskEngine(bundle)
    try:
        assert "12 seconds" in eng.ask("What timeout applies to Indigo Gateway?")
        assert eng.corpus.notes["vault/Anchor.md"].links == ["vault/Target.md"]

        # Delete preferred Target.md (deletion-only refresh) -> wikilink + backlink move immediately to Sub/Target.md!
        (root / "Target.md").unlink()
        assert "99 seconds" in eng.ask("What timeout applies to Indigo Gateway?")
        assert eng.corpus.notes["vault/Anchor.md"].links == ["vault/Sub/Target.md"]
        assert "vault/Anchor.md" in eng.corpus.notes["vault/Sub/Target.md"].backlinks

        # Subsequent unchanged walk must NOT rescan all notes in resolve_live_edges()!
        calls = {"n": 0}
        orig_resolve = eng._disk_index.resolve_live_edges

        def counted(*a, **kw):
            calls["n"] += 1
            return orig_resolve(*a, **kw)

        monkeypatch.setattr(eng._disk_index, "resolve_live_edges", counted)
        assert eng.corpus.refresh() is False
        assert calls["n"] == 0
    finally:
        eng.close()


def test_corrupt_source_idx_raises_index_invalid_and_auto_rebuilds(tmp_path, monkeypatch):
    """Regression (round-5 P2 #7): out-of-range source_idx raises IndexInvalid (not IndexError) and auto-rebuilds."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse titanium springs.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badsrc", [source])
    eng = DiskEngine(bundle)
    assert "titanium" in eng.ask("springs")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE notes SET source_idx = 999")
    con.commit()
    con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt source_idx"):
            idx.get_note("vault/Rule.md")
    finally:
        idx.close()

    eng2 = DiskEngine(bundle)
    try:
        assert "titanium" in eng2.ask("titanium springs")
    finally:
        eng2.close()


def test_in_memory_index_preserves_original_walked_at_timestamp(tmp_path, monkeypatch):
    """Regression (round-5 P2 #6): in-memory builder records corpus.walked_wall instead of build-end time."""
    import time

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nKeep audit logs 30 days.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "walkts", [source])
    eng = DiskEngine(bundle)
    try:
        eng.corpus.refresh()
        old_ts = time.time() - 500.0
        eng.corpus.walked_wall = old_ts
        eng._index()
        assert abs(eng._disk_index.walked_at - old_ts) < 1e-3
    finally:
        eng.close()


def test_signed_bundle_rejects_tampered_sqlite_bundle_graph_and_notes_sha(tmp_path, monkeypatch):
    """Regression (round-6 P1 #1): SQLite bundle_graph and signed v2 notes.sha256 are authenticated against manifest graph.json."""
    import hashlib
    import json

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, root = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nKeep session cookies 15 minutes.\n"})
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    kp = scope_keys.generate(keys_dir, "private")
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "sigauth", [source], "private", sign_key=kp / "sign.pem", policy={"mosaics": []})
    srv = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    assert "15 minutes" in srv.memory_ask("session cookies")
    for e in srv.engines.values():
        e.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)

    # 1) Tamper ONLY notes.sha256 (leaving bundle_graph untouched) -> independently caught!
    (root / "Rule.md").write_text("# Rule\n\nKeep session cookies 99 minutes.\n")
    tampered_sha = hashlib.sha256((root / "Rule.md").read_bytes()).hexdigest()
    con = sqlite3.connect(str(sql_path))
    orig_sha = con.execute("SELECT sha256 FROM notes WHERE key = 'vault/Rule.md'").fetchone()[0]
    con.execute("UPDATE notes SET sha256 = ? WHERE key = 'vault/Rule.md'", (tampered_sha,))
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="cached note sha256 disagrees with signed graph"):
        DiskIndex.open(sql_path, bin_path, bundle)

    # 2) Restore notes.sha256, insert an extra unsigned row into notes -> caught by actual row count check!
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE notes SET sha256 = ? WHERE key = 'vault/Rule.md'", (orig_sha,))
    row = con.execute("SELECT * FROM notes WHERE key = 'vault/Rule.md'").fetchone()
    extra_row = (999, "vault/Injected.md", *row[2:])
    con.execute("INSERT INTO notes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", extra_row)
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="notes table row count mismatch"):
        DiskIndex.open(sql_path, bin_path, bundle)

    # 2b) Count-preserving replacement of the signed row with an unsigned key -> caught by signed membership check!
    con = sqlite3.connect(str(sql_path))
    con.execute("DELETE FROM notes WHERE key = 'vault/Rule.md'")
    con.commit()
    con.close()
    with pytest.raises(IndexInvalid, match="unsigned entries"):
        DiskIndex.open(sql_path, bin_path, bundle)

    # 3) Restore original signed row, tamper bundle_graph + notes.sha256 together -> caught by graph digest check!
    con = sqlite3.connect(str(sql_path))
    con.execute("DELETE FROM notes WHERE key = 'vault/Injected.md'")
    con.execute("INSERT INTO notes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
    row_bg = con.execute("SELECT entry_blob FROM bundle_graph WHERE key = 'vault/Rule.md'").fetchone()
    entry = json.loads(row_bg[0])
    entry["sha256"] = tampered_sha
    con.execute(
        "UPDATE bundle_graph SET entry_blob = ? WHERE key = 'vault/Rule.md'",
        (json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8"),),
    )
    con.execute("UPDATE notes SET sha256 = ? WHERE key = 'vault/Rule.md'", (tampered_sha,))
    con.commit()
    con.close()

    with pytest.raises(IndexInvalid, match="bundle_graph digest does not match"):
        DiskIndex.open(sql_path, bin_path, bundle)

    # Server MUST refuse the tampered cache, rebuild from verified signed graph, and suppress the altered file!
    srv2 = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    try:
        ans = srv2.memory_ask("session cookies")
        assert "99 minutes" not in ans and "15 minutes" not in ans
    finally:
        for e in srv2.engines.values():
            e.close()


def test_deleting_ambiguous_cross_source_target_resolves_survivor_wikilink(tmp_path, monkeypatch):
    """Regression (round-6 P2 #4): deleting one of two ambiguous cross-source targets resolves the wikilink to the survivor."""
    from coldmemory.ingest import Source

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    s1_dir = tmp_path / "src1"
    s2_dir = tmp_path / "src2"
    s3_dir = tmp_path / "src3"
    s1_dir.mkdir()
    s2_dir.mkdir()
    s3_dir.mkdir()
    (s1_dir / "Anchor.md").write_text("# Cobalt Portal\n\nSee [[Shared Target]].\n")
    (s2_dir / "Shared Target.md").write_text("# Shared Target\n\nAlpha value is 11.\n")
    (s3_dir / "Shared Target.md").write_text("# Shared Target\n\nSurvivor value is 77.\n")
    sources = [
        Source("obsidian", "src1", str(s1_dir)),
        Source("obsidian", "src2", str(s2_dir)),
        Source("obsidian", "src3", str(s3_dir)),
    ]
    bundle = spec.compile_bundle(tmp_path / "store", "ambig", sources)
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        assert eng.corpus.notes["src1/Anchor.md"].links == []
        assert eng.corpus.notes["src1/Anchor.md"].dangling == 1

        # Delete src2/Shared Target.md (deletion-only refresh) -> link resolves to src3/Shared Target.md!
        (s2_dir / "Shared Target.md").unlink()
        eng.refresh()
        assert eng.corpus.notes["src1/Anchor.md"].links == ["src3/Shared Target.md"]
        assert "src1/Anchor.md" in eng.corpus.notes["src3/Shared Target.md"].backlinks
        assert "77" in eng.ask("What value applies to Cobalt Portal?")
    finally:
        eng.close()


def test_sqlite_uri_escaping_with_question_and_hash_in_cache_path(tmp_path, monkeypatch):
    """Regression (round-6 P2 #7): cache paths containing '?' and '#' open and reopen cleanly via escaped SQLite URI."""
    idx_dir = tmp_path / "idx?q=1#frag"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse quartz oscillators.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "uripath", [source])
    e1 = DiskEngine(bundle)
    assert "quartz" in e1.ask("oscillators")
    e1.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    assert sql_path.exists() and bin_path.exists()
    e2 = DiskEngine(bundle)
    try:
        assert e2._disk_index is not None
        assert "quartz" in e2.ask("oscillators")
    finally:
        e2.close()


def test_hub_backlink_cap_stops_corpus_has_lookups_after_16(tmp_path, monkeypatch):
    """Regression (round-6 P1 #3): hub backlink cap breaks immediately without calling corpus.has() on remaining backlinks."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {
        f"Backlink_{i:03d}.md": f"# Backlink {i}\n\nPoints to [[Mega Hub]] item {i}.\n"
        for i in range(140)
    }
    files["Hub.md"] = "# Mega Hub\n\nSee [[Detail]].\n"
    files["Detail.md"] = "# Detail\n\nThe port number is 9091.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "hubcap", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        has_calls = {"n": 0}
        orig_has = eng.corpus.has

        def counted_has(k):
            has_calls["n"] += 1
            return orig_has(k)

        monkeypatch.setattr(eng.corpus, "has", counted_has)
        linked, checked = lg.candidates("vault/Hub.md", "What port number applies to Mega Hub?")
        assert any(k == "vault/Detail.md" for k, _ in linked)
        assert len(checked) <= 48
        # Should NOT issue 140+ corpus.has lookups on Hub's 140 backlinks!
        assert has_calls["n"] < 60
    finally:
        eng.close()


def test_missing_keys_rejects_corrupt_source_idx_with_index_invalid(tmp_path, monkeypatch):
    """Regression (round-6 P1 #2): DiskIndex.missing_keys validates source_idx and raises IndexInvalid."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse brass valves.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "missrc", [source])
    eng = DiskEngine(bundle)
    assert "brass" in eng.ask("valves")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE notes SET source_idx = 999")
    con.commit()
    con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt source_idx"):
            idx.missing_keys(set())
    finally:
        idx.close()


def test_corrupt_linkgraph_blob_and_missing_note_id_trigger_index_invalid_and_rebuild(tmp_path, monkeypatch):
    """Regression (round-7 P1 #1): malformed LinkGraph uint32 blobs and missing note IDs raise IndexInvalid and auto-rebuild."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Cobalt Beacon\n\nUse titanium bolts.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badlg", [source])
    eng = DiskEngine(bundle)
    assert "titanium" in eng.ask("Cobalt Beacon")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)

    # 1) Malformed 3-byte blob in lg_names -> IndexInvalid (not ValueError) + auto-rebuild!
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE lg_names SET note_ids = ?", (b"\x01\x02\x03",))
    con.commit()
    con.close()
    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt LinkGraph uint32 blob length"):
            idx.lg_lookup_phrases(["cobalt beacon"])
    finally:
        idx.close()
    eng2 = DiskEngine(bundle)
    assert "titanium" in eng2.ask("Cobalt Beacon")
    eng2.close()

    # 2) Valid 4-byte blob pointing to non-existent note_id 9999 -> IndexInvalid (not KeyError) + auto-rebuild!
    import struct

    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE lg_names SET note_ids = ?", (struct.pack("<I", 9999),))
    con.commit()
    con.close()
    idx2 = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="missing note_id referenced by LinkGraph"):
            idx2.lg_lookup_phrases(["cobalt beacon"])
    finally:
        idx2.close()
    eng3 = DiskEngine(bundle)
    try:
        assert "titanium" in eng3.ask("Cobalt Beacon")
    finally:
        eng3.close()


def test_two_stores_sharing_index_cache_and_bundle_id_do_not_evict_each_other(tmp_path, monkeypatch):
    """Regression (round-7 P1 #2): two stores sharing COLDMEMORY_INDEX_CACHE with same bundle id never evict each other."""
    idx_dir = tmp_path / "shared_idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))

    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    v1.mkdir()
    v2.mkdir()
    (v1 / "Note.md").write_text("# Store One\n\nFirst store fact alpha.\n")
    (v2 / "Note.md").write_text("# Store Two\n\nSecond store fact beta.\n")
    from coldmemory.ingest import Source

    b1 = spec.compile_bundle(tmp_path / "store1", "notes", [Source("obsidian", "v1", str(v1))])
    b2 = spec.compile_bundle(tmp_path / "store2", "notes", [Source("obsidian", "v2", str(v2))])

    e1 = DiskEngine(b1)
    assert "alpha" in e1.ask("alpha")
    e1.close()
    s1, bin1 = index_paths(idx_dir, b1)
    assert s1.exists() and bin1.exists()

    e2 = DiskEngine(b2)
    assert "beta" in e2.ask("beta")
    e2.close()
    s2, bin2 = index_paths(idx_dir, b2)
    assert s2.exists() and bin2.exists()
    # Building store2's 'notes' index MUST NOT evict store1's 'notes' index!
    assert s1.exists() and bin1.exists()


def test_editing_both_ends_of_wikilink_preserves_backlink_before_rebuild(tmp_path, monkeypatch):
    """Regression (round-7 P2 #3): editing both A and B while A still links to B preserves B.backlinks before rebuild."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, root = _make_vault(
        tmp_path,
        {
            "A.md": "# Note A\n\nLinks to [[Note B]] v1.\n",
            "B.md": "# Note B\n\nTarget content v1.\n",
        },
    )
    bundle = spec.compile_bundle(tmp_path / "store", "bothends", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        assert eng.corpus.notes["vault/A.md"].links == ["vault/B.md"]
        assert eng.corpus.notes["vault/B.md"].backlinks == ["vault/A.md"]

        # Edit BOTH A.md and B.md while keeping [[Note B]] in A.md, then refresh corpus only (no rebuild!)
        (root / "A.md").write_text("# Note A\n\nLinks to [[Note B]] v2.\n")
        (root / "B.md").write_text("# Note B\n\nTarget content v2.\n")
        eng.corpus.refresh()
        assert eng.corpus.notes["vault/A.md"].links == ["vault/B.md"]
        assert eng.corpus.notes["vault/B.md"].backlinks == ["vault/A.md"]
    finally:
        eng.close()


def test_signed_note_tampered_meta_blob_stripped_superseded_by_rejected_and_rebuilt(tmp_path, monkeypatch):
    """Regression (round-8 P1 #1): stripping superseded_by from cached meta_blob on signed v2 bundle raises IndexInvalid & rebuilds."""
    import json
    from coldmemory.disk_index import _compress_blob, _decompress_blob

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(
        tmp_path,
        {
            "Old.md": '---\nsuperseded_by: "[[New]]"\n---\n# Old\n\nKeep cobalt caches 99 minutes.\n',
            "New.md": "# New\n\nKeep cobalt caches 15 minutes.\n",
        },
    )
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    kp = scope_keys.generate(keys_dir, "private")
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "sigsup", [source], "private", sign_key=kp / "sign.pem", policy={"mosaics": []})
    srv = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    ans1 = srv.memory_ask("cobalt caches minutes")
    assert "15 minutes" in ans1 and "99 minutes" not in ans1
    for e in srv.engines.values():
        e.close()

    # Tamper ONLY Old.md's meta_blob in SQLite to strip superseded_by (leaving bundle_graph and sha256 intact!)
    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    blob = con.execute("SELECT meta_blob FROM notes WHERE key = 'vault/Old.md'").fetchone()[0]
    parsed = json.loads(_decompress_blob(blob).decode("utf-8"))
    parsed[4] = []  # strip superseded_by
    con.execute(
        "UPDATE notes SET meta_blob = ? WHERE key = 'vault/Old.md'",
        (_compress_blob(json.dumps(parsed, separators=(",", ":")).encode("utf-8")),),
    )
    con.commit()
    con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="missing signed superseded_by"):
            idx.get_note("vault/Old.md")
    finally:
        idx.close()

    srv2 = Server(store, scopes=("private",), backend="disk", trust_keys=[f"private={kp / 'trust.pem'}"])
    try:
        ans2 = srv2.memory_ask("cobalt caches minutes")
        assert "15 minutes" in ans2 and "99 minutes" not in ans2
    finally:
        for e in srv2.engines.values():
            e.close()


def test_corrupt_section_coordinates_in_bin_raise_index_invalid_and_auto_rebuild(tmp_path, monkeypatch):
    """Regression (round-8 P1 #2): out-of-range section begin/end coordinates raise IndexInvalid and auto-rebuild."""
    import struct
    from coldmemory.disk_index import BIN_HEADER_FMT, BIN_HEADER_SIZE

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nUse titanium gaskets.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badsec", [source])
    eng = DiskEngine(bundle)
    assert "titanium" in eng.ask("gaskets")
    eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    data = bytearray(bin_path.read_bytes())
    header = struct.unpack(BIN_HEADER_FMT, data[:BIN_HEADER_SIZE])
    doc_meta_off = header[7]
    # Overwrite begin=9999, end=10005 for doc 0 (stride 6 uint32: note_id, begin, end, ...)
    struct.pack_into("<II", data, doc_meta_off + 4, 9999, 10005)
    bin_path.write_bytes(bytes(data))
    bin_path.chmod(0o600)

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt section line bounds"):
            idx.get_note("vault/Rule.md")
    finally:
        idx.close()

    eng2 = DiskEngine(bundle)
    try:
        assert "titanium" in eng2.ask("titanium gaskets")
    finally:
        eng2.close()


def test_root_with_prose_and_explicit_link_skips_shared_neighbor_scan(tmp_path, monkeypatch):
    """Regression (round-8 P2 #4 / round-9 P2 #3): root note with non-matching prose and explicit links exercises the explicit-link root check without scanning shared neighbors."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nBackground padding {i}.\n" for i in range(130)}
    files["Root.md"] = (
        "---\ntags: [shared-group]\n---\n# Garnet Console\n\nPrimary console overview.\n"
        + " ".join(f"[[Linked_{i:02d}]]" for i in range(48))
        + "\n"
    )
    for i in range(48):
        if i == 35:
            files[f"Linked_{i:02d}.md"] = f"# Linked {i:02d}\n\nThe retry timeout is 44 seconds.\n"
        else:
            files[f"Linked_{i:02d}.md"] = f"# Linked {i:02d}\n\nStandard console module {i}.\n"
    files["Sibling.md"] = "---\ntags: [shared-group]\n---\n# Sibling\n\nUnrelated sibling note.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "rootcheck", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        shared_keys = []
        orig_shared = eng._disk_index.lg_shared_neighbors

        def counted(*a, **kw):
            shared_keys.append(a[0])
            return orig_shared(*a, **kw)

        monkeypatch.setattr(eng._disk_index, "lg_shared_neighbors", counted)
        # Query does NOT match root's direct prose ("Primary console overview."), so execution enters
        # the `if direct: has_nbr = ...` branch, satisfies it via explicit anchor.links, and fills the
        # depth-0 budget from explicit links (finding Linked_35 via relevance priority) with ZERO shared scans on Root.md.
        linked, _ = lg.candidates("vault/Root.md", "What is the retry timeout for Garnet Console?")
        assert any(k == "vault/Linked_35.md" for k, _ in linked)
        assert "vault/Root.md" not in shared_keys
    finally:
        eng.close()


def test_oversized_note_choose_quote_and_best_line_read_file_once(tmp_path, monkeypatch):
    """Regression (round-9 P1 #1): a note exceeding NoteLinesCache.max_bytes is read once per quote/context/best_line operation, not once per line."""
    import coldmemory.disk_index as di
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    body = "\n".join(f"- item {i}: telemetry sensor {i}" for i in range(250))
    source, _ = _make_vault(
        tmp_path,
        {"Big.md": f"# Big Telemetry\n\n{body}\n- final rule: cobalt threshold is 99 ms.\n"},
    )
    bundle = spec.compile_bundle(tmp_path / "store", "oversized", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        # Force NoteLinesCache byte budget smaller than the note so every note.lines access misses cache
        eng._disk_index.lines_cache.max_bytes = 1024
        eng._disk_index.lines_cache.clear()

        reads = {"n": 0}
        orig_read = di.read_bytes

        def counted_read(root, rel):
            reads["n"] += 1
            return orig_read(root, rel)

        monkeypatch.setattr(di, "read_bytes", counted_read)
        note = eng.corpus.notes["vault/Big.md"]
        sec = note.sections[0]

        reads["n"] = 0
        first, last, quote = eng._choose_quote("vault/Big.md", sec, "cobalt threshold", 40)
        assert "99 ms" in quote
        assert reads["n"] == 1

        reads["n"] = 0
        ctx = eng._context("vault/Big.md", sec, first)
        assert ctx
        assert reads["n"] == 1

        reads["n"] = 0
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        match = lg.best_line(note, set(terms("cobalt threshold")), set(terms("cobalt threshold")))
        assert match is not None
        assert reads["n"] == 1
    finally:
        eng.close()


def test_signed_v2_extra_superseded_by_and_live_overlay_tampering_blocked(tmp_path, monkeypatch):
    """Regression (round-9 P1 #2): signed v2 rejects extra cached superseded_by edges, preserves signed edges across live deletions, and rejects forged live-overlay raw_older."""
    import json
    import zlib

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, vault = _make_vault(
        tmp_path,
        {
            "OldPolicy.md": "---\nsuperseded_by: '[[NewPolicy]]'\n---\n# Old Policy\n\nLegacy retry limit is 2.\n",
            "NewPolicy.md": "---\nsupersedes: '[[OldPolicy]]'\n---\n# New Policy\n\nCurrent retry limit is 9.\n",
            "CurrentNote.md": "# Current Note\n\nActive quartz limit is 77.\n",
            "ExtraNote.md": "# Extra Note\n\nSide note that will be deleted.\n",
        },
    )
    store = tmp_path / "store"
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    key_pair = scope_keys.generate(keys_dir, "private")
    bundle = spec.compile_bundle(
        store, "v2sup", [source], "private", sign_key=key_pair / "sign.pem", policy={"mosaics": []}
    )
    eng = DiskEngine(bundle)
    try:
        assert "77" in eng.ask("quartz limit")
    finally:
        eng.close()

    sql_path, _ = index_paths(idx_dir, bundle)

    def _tamper_meta(key, mutator):
        con = sqlite3.connect(sql_path)
        try:
            blob = con.execute("SELECT meta_blob FROM notes WHERE key = ?", (key,)).fetchone()[0]
            raw = zlib.decompress(blob[1:]) if blob[0] == 1 else blob[1:]
            arr = json.loads(raw.decode("utf-8"))
            mutator(arr)
            new_blob = b"\x00" + json.dumps(arr, separators=(",", ":")).encode("utf-8")
            con.execute("UPDATE notes SET meta_blob = ? WHERE key = ?", (new_blob, key))
            con.commit()
        finally:
            con.close()

    # Subcase A: Inject extra superseded_by edge into CurrentNote -> detected & recovered
    _tamper_meta("vault/CurrentNote.md", lambda arr: arr[4].append("vault/NewPolicy.md"))
    eng2 = DiskEngine(bundle)
    try:
        ans = eng2.ask("quartz limit")
        assert "77" in ans
        assert not eng2.corpus.notes["vault/CurrentNote.md"].stale
    finally:
        eng2.close()

    # Subcase B: Strip raw_newer on OldPolicy and raw_older on NewPolicy in SQLite, then delete ExtraNote
    # to force resolve_live_edges() -> signed OldPolicy->NewPolicy edge MUST NOT be dropped!
    _tamper_meta("vault/OldPolicy.md", lambda arr: arr[6].clear())
    _tamper_meta("vault/NewPolicy.md", lambda arr: arr[7].clear())
    (vault / "ExtraNote.md").unlink()
    eng3 = DiskEngine(bundle)
    try:
        ans = eng3.ask("retry limit")
        assert "9" in ans
        assert "Legacy retry limit is 2" not in ans
        assert eng3.corpus.notes["vault/OldPolicy.md"].stale
    finally:
        eng3.close()

    # Subcase C: Inject fake raw_older on NewPolicy pointing at CurrentNote while ExtraNote is still deleted ->
    # resolve_live_edges verifies against signed disk file, raises IndexInvalid, and rebuilds cleanly!
    _tamper_meta("vault/NewPolicy.md", lambda arr: arr[7].append(["wikilink", "CurrentNote"]))
    eng4 = DiskEngine(bundle)
    try:
        ans = eng4.ask("quartz limit")
        assert "77" in ans
        assert not eng4.corpus.notes["vault/CurrentNote.md"].stale
    finally:
        eng4.close()


def test_non_integer_term_offset_and_get_doc_line_bounds_recover(tmp_path, monkeypatch):
    """Regression (round-9 P2 #5): non-integer SQLite posting offsets and out-of-range get_doc/get_doc_section bounds raise IndexInvalid (never TypeError) and recover."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nZirconium quota is 12.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "types", [source])
    eng = DiskEngine(bundle)
    try:
        assert "12" in eng.ask("zirconium quota")
        idx = eng._disk_index
        # Direct runtime checks on non-integer offset/count
        with pytest.raises(IndexInvalid, match="non-integer"):
            idx._uint32_pair(0.0, 1)
        with pytest.raises(IndexInvalid, match="non-integer"):
            idx._uint32_float64_pair("0", 1)
    finally:
        eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    # Tamper terms.sec_off to REAL 0.5 -> DiskIndex.open() must reject via typeof() check and Engine recovers
    con = sqlite3.connect(sql_path)
    try:
        con.execute("UPDATE terms SET sec_off = 0.5 WHERE term = 'zirconium'")
        con.commit()
    finally:
        con.close()
    with pytest.raises(IndexInvalid, match="corrupt posting offset"):
        DiskIndex.open(sql_path, bin_path, bundle)

    eng2 = DiskEngine(bundle)
    try:
        assert "12" in eng2.ask("zirconium quota")
    finally:
        eng2.close()

    # Tamper notes.line_count below doc_meta end -> get_doc() and get_doc_section() must raise IndexInvalid
    con = sqlite3.connect(sql_path)
    try:
        con.execute("UPDATE notes SET line_count = 1 WHERE key = 'vault/Alpha.md'")
        con.commit()
    finally:
        con.close()
    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt section"):
            idx.get_doc(0)
        with pytest.raises(IndexInvalid, match="corrupt section"):
            idx.get_doc_section(0)
    finally:
        idx.close()


def test_index_fingerprint_tracks_verifier_and_prunes_stale_code_pairs(tmp_path, monkeypatch):
    """Regression (round-9 P2 #6): INDEX_CODE_HASH includes verifier.py/multihop_retriever.py and publish prunes stale-code-tag pairs even for active/previous revisions."""
    import hashlib
    from coldmemory.disk_index import INDEX_CODE_HASH, _bundle_home_tag, _rev_tag
    from coldmemory.ingest import PARSER

    idx_dir = tmp_path / "idx"
    idx_dir.mkdir(mode=0o700)
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))

    # Verify INDEX_CODE_HASH changes if verifier.py changes (by recomputing directly)
    pkg_dir = Path(spec.__file__).parent
    expected = hashlib.sha256(
        b"".join((pkg_dir / n).read_bytes() for n in ("disk_index.py", "verifier.py", "multihop_retriever.py"))
        + PARSER.encode()
    ).hexdigest()[:32]
    assert INDEX_CODE_HASH == expected

    source, vault = _make_vault(tmp_path, {"Note.md": "# Note\n\nPlatinum rate is 5.\n"})
    b1 = spec.compile_bundle(tmp_path / "store", "same-bundle", [source])
    (vault / "Note.md").write_text("# Note\n\nPlatinum rate is 6.\n", encoding="utf-8")
    b2 = spec.compile_bundle(tmp_path / "store", "same-bundle", [source])
    assert b1.path.parent == b2.path.parent
    assert b1.revision != b2.revision
    home_tag = _bundle_home_tag(b2.path.parent)
    other_home_tag = "ffffffffffff"
    # Plant stale-code-tag files for BOTH active (b2) and previous (b1) revisions under the same home + another store
    stale_active = idx_dir / f"idx-{home_tag}-{_rev_tag(b2.revision)}-00000000-aaaaaaaaaaaaaaaaaaaa.bin"
    stale_prev = idx_dir / f"idx-{home_tag}-{_rev_tag(b1.revision)}-00000000-bbbbbbbbbbbbbbbbbbbb.sqlite"
    stale_legacy = idx_dir / f"idx-{home_tag}-{_rev_tag(b2.revision)}-cccccccccccccccccccc.bin"
    other_store = idx_dir / f"idx-{other_home_tag}-rev1-00000000-dddddddddddddddddddd.bin"
    for p in (stale_active, stale_prev, stale_legacy, other_store):
        p.write_bytes(b"stale")
        os.chmod(p, 0o600)

    eng = DiskEngine(b2)
    try:
        assert "6" in eng.ask("platinum rate")
    finally:
        eng.close()

    assert not stale_active.exists()
    assert not stale_prev.exists()
    assert not stale_legacy.exists()
    assert other_store.exists()


def test_signed_v2_body_supersession_and_partial_vault_forged_edge(tmp_path, monkeypatch):
    """Regression (round-10 P1 #1 & #2): body-level Superseded by: works on signed v2, and partial-vault extra edges require an exact source->target match."""
    import json
    import zlib

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, vault = _make_vault(
        tmp_path,
        {
            "BodyOld.md": "# Body Old\n\nSuperseded by: [[BodyNew]]\n\nLegacy cobalt timeout is 3 seconds.\n",
            "BodyNew.md": "# Body New\n\nCurrent cobalt timeout is 19 seconds.\n",
            "DanglingOld.md": "# Dangling Old\n\nSuperseded by: [[NonExistentTarget]]\n\nRetired garnet port is 7001.\n",
            "Victim.md": "# Victim\n\nActive sapphire limit is 88.\n",
            "MissingLater.md": "# Missing Later\n\nTemporary filler note.\n",
        },
    )
    store = tmp_path / "store"
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    key_pair = scope_keys.generate(keys_dir, "private")
    bundle = spec.compile_bundle(
        store, "v2body", [source], "private", sign_key=key_pair / "sign.pem", policy={"mosaics": []}
    )
    # Body-level Superseded by: must NOT trigger false IndexInvalid in _reread()!
    eng = DiskEngine(bundle)
    try:
        ans = eng.ask("cobalt timeout")
        assert "19 seconds" in ans
        assert "Legacy cobalt timeout is 3 seconds" not in ans
        # Dangling body-level Superseded by: must also pass _reread() cleanly
        ans2 = eng.ask("garnet port")
        assert "7001" in ans2 or "STALE" in ans2 or "Out-of-date" in ans2 or "retired" in ans2.lower() or "No verified" in ans2
    finally:
        eng.close()

    # Partial vault (n_notes < n_bundle_graph): remove MissingLater.md and rebuild index,
    # then forge extra superseded_by edge DanglingOld -> Victim (DanglingOld has a REAL raw_newer
    # pointing to NonExistentTarget, NOT Victim!). Must be rejected with IndexInvalid!
    (vault / "MissingLater.md").unlink()
    for p in idx_dir.iterdir():
        if p.name.startswith("idx-"):
            p.unlink()
    eng_partial = DiskEngine(bundle)
    try:
        assert "88" in eng_partial.ask("sapphire limit")
        assert eng_partial._disk_index.n_notes < eng_partial._disk_index.n_bundle_graph
    finally:
        eng_partial.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(sql_path)
    try:
        blob = con.execute("SELECT meta_blob FROM notes WHERE key = 'vault/DanglingOld.md'").fetchone()[0]
        raw = zlib.decompress(blob[1:]) if blob[0] == 1 else blob[1:]
        arr = json.loads(raw.decode("utf-8"))
        arr[4].append("vault/Victim.md")
        new_blob = b"\x00" + json.dumps(arr, separators=(",", ":")).encode("utf-8")
        con.execute("UPDATE notes SET meta_blob = ? WHERE key = 'vault/DanglingOld.md'", (new_blob,))
        con.commit()
    finally:
        con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="not declared in signed files"):
            idx.get_note("vault/DanglingOld.md")
    finally:
        idx.close()


def test_two_hop_preserved_with_47_intermediary_links_above_128_notes(tmp_path, monkeypatch):
    """Regression (round-10 P2 #3): a hub with 47 intermediary outgoing links reserves 2nd-hop budget and finds the 2-hop answer."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nBackground padding {i}.\n" for i in range(135)}
    files["Anchor.md"] = "# Amber Hub\n\n" + " ".join(f"[[Mid_{i:02d}]]" for i in range(47)) + "\n"
    for i in range(47):
        if i == 35:
            files[f"Mid_{i:02d}.md"] = f"# Mid {i:02d}\n\nSee [[FinalLeaf]].\n"
        else:
            files[f"Mid_{i:02d}.md"] = f"# Mid {i:02d}\n\nIntermediary stub {i}.\n"
    files["FinalLeaf.md"] = "# Final Leaf\n\nThe emergency failover window is 63 seconds.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "twohop", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        cands, checked = lg.candidates("vault/Anchor.md", "What failover window applies to Amber Hub?")
        assert any(k == "vault/FinalLeaf.md" for k, _ in cands)
        assert len(checked) <= 48
        assert "63 seconds" in eng.ask("What failover window applies to Amber Hub?")
    finally:
        eng.close()


def test_metadata_only_change_retains_verified_sig_and_malformed_blob_recovers(tmp_path, monkeypatch):
    """Regression (round-10 P2 #4 & #5): mtime-only change reads once and subsequent walks do 0 reads; integer meta_blob and +Inf ceil_max raise IndexInvalid and recover."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, vault = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nPalladium quota is 31.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "meta-inf", [source])
    eng = DiskEngine(bundle)
    try:
        assert "31" in eng.ask("palladium quota")
        # Touch mtime without changing content bytes
        alpha = vault / "Alpha.md"
        st = alpha.stat()
        os.utime(alpha, ns=(st.st_atime_ns + 5_000_000_000, st.st_mtime_ns + 5_000_000_000))
        reads = {"n": 0}
        orig_read_all = eng.corpus._read_all

        def counted_read_all(todo):
            reads["n"] += len(todo)
            return orig_read_all(todo)

        monkeypatch.setattr(eng.corpus, "_read_all", counted_read_all)
        eng.corpus.walked = None
        eng.corpus.refresh()
        assert reads["n"] == 1
        # Second walk with same new mtime must NOT reread the file!
        reads["n"] = 0
        eng.corpus.walked = None
        eng.corpus.refresh()
        assert reads["n"] == 0
    finally:
        eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    # Integer in notes.meta_blob -> must raise IndexInvalid (never TypeError) and recover
    con = sqlite3.connect(sql_path)
    try:
        con.execute("UPDATE notes SET meta_blob = 12345 WHERE key = 'vault/Alpha.md'")
        con.commit()
    finally:
        con.close()
    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="storage type"):
            idx.get_note("vault/Alpha.md")
    finally:
        idx.close()

    eng2 = DiskEngine(bundle)
    try:
        assert "31" in eng2.ask("palladium quota")
    finally:
        eng2.close()

    # +Inf (9e999) in terms.ceil_max -> DiskIndex.open() must reject via finiteness check
    con = sqlite3.connect(sql_path)
    try:
        con.execute("UPDATE terms SET ceil_max = 9e999 WHERE term = 'palladium'")
        con.commit()
    finally:
        con.close()
    with pytest.raises(IndexInvalid, match="corrupt posting offset"):
        DiskIndex.open(sql_path, bin_path, bundle)



def test_explicit_root_links_past_32_equally_ranked_are_not_skipped(tmp_path, monkeypatch):
    """Regression: 40 equally ranked explicit links at depth 0 on >128-note vault must not skip link #36."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nBackground padding {i}.\n" for i in range(131)}
    files["Anchor.md"] = "# Cobalt Hub\n\n" + " ".join(f"[[Peer_{i:02d}]]" for i in range(40)) + "\n"
    for i in range(40):
        if i == 35:
            files[f"Peer_{i:02d}.md"] = f"# Peer {i:02d}\n\nThe rotation interval is 19 days.\n"
        else:
            files[f"Peer_{i:02d}.md"] = f"# Peer {i:02d}\n\nRoutine status entry {i}.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "exp40", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        linked, _ = lg.candidates("vault/Anchor.md", "What is the cadence for Cobalt Hub?")
        assert any(k == "vault/Peer_35.md" for k, _ in linked)
        assert "19 days" in eng.ask("What is the cadence for Cobalt Hub?")
    finally:
        eng.close()


def test_brief_rule_lines_loads_uncached_note_lines_once(tmp_path, monkeypatch):
    """Regression: _brief_lines/_rule_lines must dereference note.lines once per note, not once per line."""
    from coldmemory.mcp_server import Server

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    body_lines = "\n".join(f"Rule statement number {i:03d} keeps deployments safe." for i in range(80))
    files = {"Rules.md": f"# Deploy Rules\n\n## Decision\n\n{body_lines}\n"}
    source, _ = _make_vault(tmp_path, files)
    spec.compile_bundle(tmp_path / "store", "briefonce", [source])
    server = Server(tmp_path / "store", local_unsigned=True)
    eng = server.engines["briefonce"]
    try:
        eng.refresh()
        eng._disk_index.lines_cache.max_bytes = 1
        eng._disk_index.lines_cache.clear()
        calls = {"n": 0}
        reads = {"n": 0}
        orig_get = eng._disk_index.lines_cache.get
        orig_read_bytes = disk_index.read_bytes

        def counted(*args, **kwargs):
            calls["n"] += 1
            return orig_get(*args, **kwargs)

        def counted_read_bytes(*args, **kwargs):
            reads["n"] += 1
            return orig_read_bytes(*args, **kwargs)

        monkeypatch.setattr(eng._disk_index.lines_cache, "get", counted)
        monkeypatch.setattr(disk_index, "read_bytes", counted_read_bytes)
        items, read = server._brief_lines([eng], 1000)
        assert len(items) == 3 and read == [{"vault/Rules.md"}]
        assert calls["n"] == 1
        assert reads["n"] == 1
        assert not eng._disk_index.lines_cache._cache
    finally:
        eng.close()


def test_missing_keys_corrupt_float_source_idx_raises_index_invalid(tmp_path, monkeypatch):
    """Regression: REAL storage (e.g. 0.5) in notes.source_idx must raise IndexInvalid, not TypeError."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, _ = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nPolicy text.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "floatidx", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        sql_path, bin_path = index_paths(tmp_path / "idx", bundle)
    finally:
        eng.close()

    con = sqlite3.connect(sql_path)
    try:
        con.execute("UPDATE notes SET source_idx = 0.5 WHERE key = 'vault/Alpha.md'")
        con.commit()
    finally:
        con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt source_idx"):
            idx.missing_keys(set())
    finally:
        idx.close()



def test_partial_signed_vault_deleted_fallback_successor_recovers_cleanly(tmp_path, monkeypatch):
    """Regression: deleting a fallback supersession target after index build must not cause Changing loop."""
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {
        "Old.md": '---\nsuperseded_by: "[[Dup]]"\n---\n# Old Rule\n\nLegacy schedule is 01:00 UTC.\n',
        "a/Dup.md": "# Dup\n\nPrimary replacement schedule is 02:00 UTC.\n",
        "b/Dup.md": "# Dup\n\nFallback replacement schedule is 03:00 UTC.\n",
    }
    source, root = _make_vault(tmp_path, files)
    (tmp_path / "keys").mkdir()
    keys = scope_keys.generate(tmp_path / "keys", "private")
    bundle = spec.compile_bundle(tmp_path / "store", "partdel", [source], "private", sign_key=keys / "sign.pem")
    # Delete primary before initial DiskIndex build -> partial vault resolves Old -> b/Dup.md as fallback
    (root / "a/Dup.md").unlink()
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        assert "03:00 UTC" in eng.ask("Legacy schedule")
        # Now delete fallback too; after corpus refresh, ask must settle cleanly without raising Changing
        (root / "b/Dup.md").unlink()
        eng.corpus.walked = None
        ans = eng.ask("Legacy schedule")
        assert isinstance(ans, str)
    finally:
        eng.close()


def test_partial_signed_vault_rejects_wrong_ambiguous_title_target(tmp_path, monkeypatch):
    """Regression: cached extra superseded_by pointing to lower-precedence duplicate title must raise IndexInvalid."""
    import json
    import zlib

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {
        "Other.md": "# Other\n\nExtra note.\n",
        "sub/Old.md": '---\nsuperseded_by: "[[SameTitle]]"\n---\n# Old\n\nOld body.\n',
        "sub/SameTitle.md": "# SameTitle\n\nCloser same-dir target.\n",
        "far/SameTitle.md": "# SameTitle\n\nFarther duplicate title.\n",
    }
    source, root = _make_vault(tmp_path, files)
    (tmp_path / "keys").mkdir()
    keys = scope_keys.generate(tmp_path / "keys", "private")
    bundle = spec.compile_bundle(tmp_path / "store", "ambig", [source], "private", sign_key=keys / "sign.pem")
    (root / "Other.md").unlink()
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        sql_path, bin_path = index_paths(tmp_path / "idx", bundle)
    finally:
        eng.close()

    # Tamper sub/Old.md cached superseded_by to add far/SameTitle.md alongside sub/SameTitle.md
    con = sqlite3.connect(sql_path)
    try:
        mblob = con.execute("SELECT meta_blob FROM notes WHERE key = 'vault/sub/Old.md'").fetchone()[0]
        arr = json.loads(zlib.decompress(mblob[1:]).decode("utf-8")) if mblob[0] == 1 else json.loads(mblob[1:].decode("utf-8"))
        arr[4] = sorted(set(arr[4]) | {"vault/far/SameTitle.md"})
        new_blob = b"\x00" + json.dumps(arr, separators=(",", ":")).encode("utf-8")
        con.execute("UPDATE notes SET meta_blob = ? WHERE key = 'vault/sub/Old.md'", (new_blob,))
        con.commit()
    finally:
        con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="not declared in signed files"):
            idx.get_note("vault/sub/Old.md")
    finally:
        idx.close()


def test_explicit_root_link_past_32_follows_supersession_replacement(tmp_path, monkeypatch):
    """Regression: 35 ordinary links followed by a superseded explicit link must still find its current replacement."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nBackground padding {i}.\n" for i in range(131)}
    links_text = " ".join(f"[[Ord_{i:02d}]]" for i in range(35)) + " [[StaleTarget]]"
    files["Anchor.md"] = f"# Zircon Hub\n\n{links_text}\n"
    for i in range(35):
        files[f"Ord_{i:02d}.md"] = f"# Ord {i:02d}\n\nOrdinary entry {i}.\n"
    files["StaleTarget.md"] = '---\nsuperseded_by: "[[CurrentTarget]]"\n---\n# Stale Target\n\nOld text.\n'
    files["CurrentTarget.md"] = "# Current Target\n\nThe rotation interval is 27 days.\n"
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "exp35sup", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        linked, checked = lg.candidates("vault/Anchor.md", "What is the cadence for Zircon Hub?")
        assert any(k == "vault/CurrentTarget.md" for k, _ in linked)
        assert len(checked) <= 48
        assert "27 days" in eng.ask("What is the cadence for Zircon Hub?")
    finally:
        eng.close()


def test_malformed_nested_meta_blob_raises_index_invalid(tmp_path, monkeypatch):
    """Regression: malformed nested metadata entries must raise IndexInvalid, not TypeError."""
    import json

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, _ = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nPolicy text.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badmeta", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        sql_path, bin_path = index_paths(tmp_path / "idx", bundle)
    finally:
        eng.close()

    con = sqlite3.connect(sql_path)
    try:
        bad = [[], [], [], [], [], [["wiki", 123]], [], []]
        con.execute("UPDATE notes SET meta_blob = ? WHERE key = 'vault/Alpha.md'",
                    (b"\x00" + json.dumps(bad).encode("utf-8"),))
        con.commit()
    finally:
        con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt note metadata"):
            idx.get_note("vault/Alpha.md")
    finally:
        idx.close()


def test_stale_explicit_root_link_on_last_depth0_slot_keeps_its_replacement(tmp_path, monkeypatch):
    """Regression (#23 round-11 P2): root + 30 ordinary links fill 31 of 32 depth-0 slots; a stale link on slot 32
    must still reach its current replacement through the direct-link budget."""
    from coldmemory.multihop_retriever import LinkGraph

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    files = {f"Filler_{i:03d}.md": f"# Filler {i}\n\nUnrelated padding note {i}.\n" for i in range(135)}
    links = " ".join([*(f"[[Target_{i:02d}]]" for i in range(30)), "[[Zulu Spec]]"])
    files["Anchor.md"] = f"# Velvet Beacon\n\n{links}\n"
    for i in range(30):
        files[f"Target_{i:02d}.md"] = f"# Target {i:02d}\n\nGeneral status note {i}.\n"
    files["Zulu Spec.md"] = "# Zulu Spec\n\nGeneral status note retired.\n"
    files["Zulu Spec v2.md"] = '---\nsupersedes: "[[Zulu Spec]]"\n---\n# Zulu Spec v2\n\nThe maximum checksum is 42 bits.\n'
    source, _ = _make_vault(tmp_path, files)
    bundle = spec.compile_bundle(tmp_path / "store", "slot32", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        assert eng.corpus.notes["vault/Zulu Spec.md"].stale
        assert eng.corpus.notes["vault/Anchor.md"].links[-1] == "vault/Zulu Spec.md"
        lg = LinkGraph(eng.corpus, terms, disk_index=eng._disk_index)
        cands, _ = lg.candidates("vault/Anchor.md", "What checksum applies to Velvet Beacon?")
        assert "vault/Zulu Spec v2.md" in [k for k, _ in cands]
    finally:
        eng.close()


def test_non_blob_bundle_graph_entry_raises_index_invalid_and_rebuilds(tmp_path, monkeypatch):
    """Regression (#23 round-11 P3): a TEXT bundle_graph.entry_blob must raise IndexInvalid at open, not TypeError."""
    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\nKeep session cookies 15 minutes.\n"})
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    kp = scope_keys.generate(keys_dir, "private")
    bundle = spec.compile_bundle(tmp_path / "store", "textblob", [source], "private",
                                 sign_key=kp / "sign.pem", policy={"mosaics": []})
    eng = DiskEngine(bundle)
    try:
        assert "15 minutes" in eng.ask("session cookies")
    finally:
        eng.close()

    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    try:
        con.execute("UPDATE bundle_graph SET entry_blob = CAST(entry_blob AS TEXT)")
        con.commit()
        assert con.execute("SELECT typeof(entry_blob) FROM bundle_graph").fetchone()[0] == "text"
    finally:
        con.close()
    with pytest.raises(IndexInvalid, match="bundle_graph"):
        DiskIndex.open(sql_path, bin_path, bundle)

    eng2 = DiskEngine(bundle)
    try:
        assert "15 minutes" in eng2.ask("session cookies")
    finally:
        eng2.close()


def test_live_overlay_rejects_malformed_nested_aliases(tmp_path, monkeypatch):
    """Regression (#23 round-11 P3): the live overlay read path validates nested metadata like get_note does."""
    import json

    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "idx"))
    source, _ = _make_vault(tmp_path, {"Alpha.md": "# Alpha\n\nPolicy text.\n", "Beta.md": "# Beta\n\nOther.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "overlaymeta", [source])
    eng = DiskEngine(bundle)
    try:
        eng.refresh()
        sql_path, bin_path = index_paths(tmp_path / "idx", bundle)
    finally:
        eng.close()

    con = sqlite3.connect(sql_path)
    try:
        bad = [[], [123], [], [], [], [], [], []]
        con.execute("UPDATE notes SET meta_blob = ? WHERE key = 'vault/Alpha.md'",
                    (b"\x00" + json.dumps(bad).encode("utf-8"),))
        con.commit()
    finally:
        con.close()

    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt note metadata"):
            idx.resolve_live_edges({"vault/Alpha.md"}, {}, {"vault/Beta.md"})
    finally:
        idx.close()


def test_brief_candidates_report_a_corrupt_source_idx_as_index_invalid(tmp_path, monkeypatch):
    from coldmemory.mcp_server import _index_rules

    idx_dir = tmp_path / "idx"
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(idx_dir))
    source, _ = _make_vault(tmp_path, {"Rule.md": "# Rule\n\n## Decision\n\nUse titanium springs on every axle.\n"})
    bundle = spec.compile_bundle(tmp_path / "store", "badsrc", [source])
    eng = DiskEngine(bundle)
    eng.refresh()
    eng.close()
    sql_path, bin_path = index_paths(idx_dir, bundle)
    con = sqlite3.connect(str(sql_path))
    con.execute("UPDATE notes SET source_idx = 999")
    con.commit()
    con.close()
    idx = DiskIndex.open(sql_path, bin_path, bundle)
    try:
        with pytest.raises(IndexInvalid, match="corrupt source_idx"):
            _index_rules(idx)
    finally:
        idx.close()
