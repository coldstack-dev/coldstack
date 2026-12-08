"""Approved notes and untracked repo notes are served at once; long hook quotes are clipped, never dropped;
the first hook after compile or activate does not time out."""

import json
import os
import subprocess
import sys

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import hook_cmd, ledger, push
from coldmemory.ingest import Corpus, Source
from coldmemory.mcp_server import Server

ENV_KEYS = ("COLD_ALLOWED_SCOPES", "COLDMEMORY_WALK_SECONDS", "COLDMEMORY_INDEX_CACHE", "COLDMEMORY_NOTE_CACHE")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", "1")


def _run_cli(args, *, stdin_text=""):
    env = {k: v for k, v in os.environ.items() if k not in ENV_KEYS} | {"PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-m", "coldmemory", *map(str, args)], input=stdin_text,
                          capture_output=True, text=True, env=env, timeout=60)


def _vault_store(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "arch.md").write_text("# Architecture\n\nPrimary database is PostgreSQL 16 on port 5432.\n")
    (vault / "queue.md").write_text("# Message Queue\n\nProduction queue runs on NATS JetStream with 3 replicas.\n")
    store = tmp_path / "store"
    bundle = spec.compile_bundle(store, "notes", [Source("obsidian", "vault", str(vault))], "private")
    return store, bundle


def _index_files(store):
    folder = store / ".coldmemory-index"
    return sorted(p.name for p in folder.glob("idx-*.sqlite")) if folder.is_dir() else []


def _hook_prompt(store, prompt):
    done = _run_cli(["hook", "--store", store, "--local-unsigned", "--prompt", prompt, "--deadline", "10"])
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_approved_note_is_served_at_once_and_reject_retracts_it(tmp_path):
    store, bundle = _vault_store(tmp_path)
    sources = [{"key": "vault/arch.md", "sha256": bundle.graph["vault/arch.md"]["sha256"]}]
    note = spec.record_note(store, "notes", "Indigo backups", "Run indigo WAL snapshots every hour.", sources)
    server = Server(str(store), ("private",), local_unsigned=True)
    question = "When do the indigo WAL snapshots run?"
    assert "every hour" not in server.memory_ask(question)
    assert "every hour" not in _hook_prompt(store, question)

    spec.approve(store, "notes", note)

    answer = server.memory_ask(question)
    expected_key = spec._note_key("notes", note)
    assert "Indigo backups: Run indigo WAL snapshots every hour." in answer
    assert f"_ledger/private/{expected_key}.md" in answer
    assert "Run indigo WAL snapshots every hour." in _hook_prompt(store, question)
    [decision] = ledger.load(ledger.book(store, "private"))
    assert decision.key == expected_key and decision.source == f"approved:notes:{note}"
    assert spec.load(store, "notes").revision == bundle.revision

    spec.reject(store, "notes", note, reason="wrong window")

    assert "every hour" not in server.memory_ask(question)
    assert "every hour" not in _hook_prompt(store, question)
    assert ledger.load(ledger.book(store, "private")) == []
    spec.reject(store, "notes", note, reason="still wrong")


def test_approve_all_serves_every_note_and_running_sessions_get_a_retraction(tmp_path):
    store, bundle = _vault_store(tmp_path)
    sources = [{"key": "vault/queue.md", "sha256": bundle.graph["vault/queue.md"]["sha256"]}]
    first = spec.record_note(store, "notes", "Amber queue", "Cap the amber queue at 400 messages.", sources)
    second = spec.record_note(store, "notes", "Teal retries", "Retry teal jobs five times.", sources)
    folder = ledger.book(store, "private")
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}
    push.start(folder, state, compacted=False)

    k_first, k_second = spec._note_key("notes", first), spec._note_key("notes", second)
    assert {e["id"] for e in spec.approve_all(store, "notes")} == {first, second}
    assert {d.key for d in ledger.load(folder)} == {k_first, k_second}
    server = Server(str(store), ("private",), local_unsigned=True)
    assert "Cap the amber queue at 400 messages." in server.memory_ask("amber queue cap messages")
    delta = push.turn(folder, state, "what next", capture=False)
    assert "NEW:" in delta and "amber queue" in delta

    spec.reject(store, "notes", first)

    assert f"RETRACTED: decision {k_first}" in push.turn(folder, state, "what next", capture=False)
    assert "Cap the amber queue" not in server.memory_ask("amber queue cap messages")


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.mark.parametrize("streaming", [False, True])
def test_untracked_repo_note_is_searchable_at_once_without_git_add(tmp_path, monkeypatch, streaming):
    if streaming:
        from coldmemory import verifier
        monkeypatch.setattr(verifier, "STREAM_THRESHOLD", 1)
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "tracked.md").write_text("# Tracked\n\nThe build uses the walnut toolchain.\n")
    (repo / ".gitignore").write_text("ignored.md\n")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-q", "-m", "init")
    source = Source("repo", "repo", str(repo))
    store = tmp_path / "store"
    spec.compile_bundle(store, "repo", [source])
    server = Server(str(store), ("private",), local_unsigned=True)
    assert "walnut toolchain" in server.memory_ask("which toolchain does the build use")

    (repo / "notes").mkdir()
    (repo / "notes" / "new-paper.md").write_text("# New Paper\n\nThe zephyr cipher uses quokka rounds.\n")
    (repo / "ignored.md").write_text("# Ignored\n\nThe zephyr cipher hides quokka rounds.\n")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "dep.md").write_text("# Dep\n\nThe zephyr cipher vendors quokka rounds.\n")
    (repo / ".hidden").mkdir()
    (repo / ".hidden" / "draft.md").write_text("# Draft\n\nThe zephyr cipher drafts quokka rounds.\n")

    answer = server.memory_ask("zephyr cipher quokka rounds")
    assert "notes/new-paper.md" in answer and "uses quokka rounds" in answer
    for excluded in ("ignored.md", "node_modules", ".hidden", "hides", "vendors", "drafts"):
        assert excluded not in answer
    if not streaming:
        assert "uses quokka rounds" in _hook_prompt(store, "zephyr cipher quokka rounds")
    _git(repo, "add", "notes/new-paper.md")
    _git(repo, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-q", "-m", "paper")
    spec.compile_bundle(store, "repo", [source])
    _git(repo, "rm", "-q", "--cached", "notes/new-paper.md")
    assert "uses quokka rounds" not in Server(str(store), ("private",), local_unsigned=True).memory_ask(
        "zephyr cipher quokka rounds")

    assert "repo/notes/new-paper.md" not in spec.compile_bundle(store, "repo", [source]).graph
    assert "repo/ignored.md" not in spec.compile_bundle(store, "repo", [source]).graph
    tracked = Corpus([source])
    tracked.refresh()
    assert set(tracked.notes) == {"repo/docs/tracked.md"}
    pinned = Corpus([source], {"repo/docs/tracked.md": {"sha256": tracked.notes["repo/docs/tracked.md"].sha256}},
                    untracked={})
    pinned.refresh()
    assert set(pinned.notes) == {"repo/docs/tracked.md"}


def test_long_quote_is_clipped_to_the_budget_not_dropped(tmp_path):
    quote = ("Decision (2026-12-01): the *primary* DB \u2014 PostgreSQL 16.4, port 5432 \u2014 keeps `wal_level=replica`; "
             "nightly `pg_basebackup` (02:00 UTC), [drills](ops/drills.md) on Fri; never: drop `archive_mode`, "
             "skip checksums, or (worst!) set `fsync=off`... ok? see #4412, #4413 & #4419 (A/B/C).")
    quote = (quote * 2)[:320]
    cite = "/notes/db.md:3"

    class Archive:
        def archive_ask(self, query):
            return f'- {cite} [current]\n  "{quote}"\n'

    full = f'- {cite}: "{push._clip(quote)}"'
    assert push.tokens(push.TURN_HEADER) + push.tokens(full) + 2 > 150
    folder = ledger.book(tmp_path / "store", "private")
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}

    text = push.turn(folder, state, "primary database backup rule", Archive(), capture=False, budget=150)

    assert text.startswith(push.TURN_HEADER)
    assert cite in text and text.endswith(' [...]"') and full not in text
    assert push.tokens(text) <= 150
    assert state["seen"] == [cite]
    for budget in range(40, 200, 7):
        fresh = {"epoch": 0, "now": {}, "seen": [], "ever": []}
        assert push.tokens(push.turn(folder, fresh, "primary database", Archive(), capture=False,
                                     budget=budget)) <= budget


def test_long_quote_reaches_the_hook_cli_at_150_tokens(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    line = ("Decision: the *primary* database \u2014 PostgreSQL 16, port 5432 \u2014 keeps `wal_level=replica`; nightly "
            "`pg_basebackup` runs at 02:00 UTC, [restore drills](ops/drills.md) run every Friday, and nobody "
            "disables fsync, checksums or archive_mode (ever!) without a signed change ticket #4412.")
    (vault / "db.md").write_text(f"# Database\n\n{line}\n")
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [Source("obsidian", "vault", str(vault))], "private")

    done = _run_cli(["hook", "--store", store, "--local-unsigned", "--prompt", "primary database pg_basebackup",
                     "--max-tokens", "150", "--deadline", "10"])

    assert done.returncode == 0, done.stderr
    assert "db.md:3" in done.stdout and push.tokens(done.stdout) <= 150


def test_first_hook_after_compile_builds_the_index_within_the_default_deadline(tmp_path):
    assert hook_cmd.DEFAULT_DEADLINE == 1.5
    store, _ = _vault_store(tmp_path)
    assert _index_files(store) == []
    event = {"hook_event_name": "UserPromptSubmit", "session_id": "cold", "prompt": "Which queue runs in production?"}

    first = _run_cli(["hook", "--store", store, "--local-unsigned"], stdin_text=json.dumps(event))

    assert first.returncode == 0, first.stderr
    assert "NATS JetStream" in json.loads(first.stdout)["hookSpecificOutput"]["additionalContext"]
    assert len(_index_files(store)) == 1


def test_activate_and_compile_command_warm_the_index(tmp_path):
    store, bundle = _vault_store(tmp_path)
    assert _index_files(store) == []

    spec.activate(store, "notes", bundle.revision)

    assert len(_index_files(store)) == 1
    from coldmemory.verifier import Engine
    engine = Engine(bundle)
    assert engine._disk_index is not None
    engine.close()

    vault2 = tmp_path / "vault2"
    vault2.mkdir()
    (vault2 / "a.md").write_text("# A\n\nAlpha note.\n")
    store2 = tmp_path / "store2"
    done = _run_cli(["compile", "--store", store2, "--id", "two", "--source", f"obsidian:{vault2}"])
    assert done.returncode == 0, done.stderr
    assert len(_index_files(store2)) == 1


def test_warm_index_never_fails_activation(tmp_path, monkeypatch):
    store, bundle = _vault_store(tmp_path)
    from coldmemory import verifier

    def boom(self):
        raise OSError("read-only")

    monkeypatch.setattr(verifier.Engine, "refresh", boom)
    assert spec.activate(store, "notes", bundle.revision).revision == bundle.revision


def test_round1_review_fixes_namespace_atomicity_long_decision_and_md_only(tmp_path, monkeypatch):
    # 1. Two cartridges in the same scope approving identical notes get distinct ledger keys.
    vault = tmp_path / "shared-vault"
    vault.mkdir()
    (vault / "ops.md").write_text("# Ops\n\nDeploy window is Tuesday.\n", encoding="utf-8")
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    b1 = spec.compile_bundle(store, "alpha", [Source("obsidian", "vault", str(vault))], "private")
    b2 = spec.compile_bundle(store, "beta", [Source("obsidian", "vault", str(vault))], "private")
    sources = [{"key": "vault/ops.md", "sha256": b1.graph["vault/ops.md"]["sha256"]}]
    id_a = spec.record_note(store, "alpha", "Window", "Keep deploys on Tuesdays.", sources)
    id_b = spec.record_note(store, "beta", "Window", "Keep deploys on Tuesdays.", sources)
    assert id_a == id_b
    spec.approve(store, "alpha", id_a)
    spec.approve(store, "beta", id_b)
    assert len(ledger.load(ledger.book(store, "private"))) == 2
    spec.reject(store, "alpha", id_a)
    remaining = ledger.load(ledger.book(store, "private"))
    assert len(remaining) == 1 and remaining[0].key == spec._note_key("beta", id_b)
    assert b2.revision  # keep lint clean

    # 2. If ledger promotion fails during approve/approve_all, queue stays waiting so retry succeeds.
    id_c = spec.record_note(store, "alpha", "Retryable", "Must stay waiting if ledger fails.", sources)
    def _boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(ledger, "decide", _boom)
    with pytest.raises(OSError, match="disk full"):
        spec.approve_all(store, "alpha")
    assert any(e["id"] == id_c and not e["approved"] for e in spec.read_queue(store, "alpha"))
    monkeypatch.undo()
    assert [e["id"] for e in spec.approve_all(store, "alpha")] == [id_c]

    # 3. Long newly-approved decision is clipped to fit --max-tokens 150 instead of producing empty hook output.
    long_text = " ".join(f"rule-{i}(foo/bar_baz:{i})" for i in range(60))
    id_long = spec.record_note(store, "beta", "Long Rule", long_text, sources)
    folder = ledger.book(store, "private")
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}
    push.start(folder, state, compacted=False)
    spec.approve(store, "beta", id_long)
    delta = push.turn(folder, state, "what next", capture=False, budget=150)
    assert "NEW:" in delta and "[...]" in delta
    assert push.tokens(delta) <= 150

    # 4. Untracked repo discovery admits only Markdown files (never untracked .txt).
    repo = tmp_path / "md-only-repo"
    repo.mkdir()
    (repo / "keep.md").write_text("# Keep\n\nTracked note.\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "add", "keep.md")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / "scratch.txt").write_text("Untracked text file with zephyr keyword.\n", encoding="utf-8")
    (repo / "fresh.md").write_text("# Fresh\n\nUntracked markdown with cobalt keyword.\n", encoding="utf-8")
    from coldmemory import ingest

    untracked = ingest._untracked(Source("repo", "repo", str(repo)))
    assert "fresh.md" in untracked and "scratch.txt" not in untracked


def test_round2_review_fixes_signed_policy_rollback_and_pending_retry(tmp_path, monkeypatch):
    from coldmemory import scope_keys

    # 1. Signed / non-private bundle approval does NOT bypass release policy via direct ledger promotion.
    vault = tmp_path / "signed-vault"
    vault.mkdir()
    (vault / "doc.md").write_text("# Doc\n\nPublic spec.\n", encoding="utf-8")
    store = tmp_path / "signed-store"
    store.mkdir(mode=0o700)
    kdir = tmp_path / "keys"
    kdir.mkdir()
    key = scope_keys.generate(kdir, "orch")
    b = spec.compile_bundle(store, "orch-notes", [Source("obsidian", "vault", str(vault))], "orch",
                            sign_key=key / "sign.pem", policy={"mosaics": []})
    srcs = [{"key": "vault/doc.md", "sha256": b.graph["vault/doc.md"]["sha256"]}]
    eid = spec.record_note(store, "orch-notes", "Restricted Draft", "#restricted secret text", srcs)
    spec.approve(store, "orch-notes", eid)
    assert ledger.load(ledger.book(store, "orch")) == []

    # 2. Failed queue append rolls back the just-promoted ledger entry so no orphan note becomes searchable.
    pstore, pbundle = _vault_store(tmp_path / "rb" if (tmp_path / "rb").mkdir() is None else tmp_path)
    psrcs = [{"key": "vault/queue.md", "sha256": pbundle.graph["vault/queue.md"]["sha256"]}]
    rb_id = spec.record_note(pstore, "notes", "Rollback Test", "Must not linger if append fails.", psrcs)
    def _fail_append(*a, **k):
        raise OSError("queue write failed")
    monkeypatch.setattr(spec, "_append", _fail_append)
    with pytest.raises(OSError, match="queue write failed"):
        spec.approve(pstore, "notes", rb_id)
    assert ledger.load(ledger.book(pstore, "private")) == []
    monkeypatch.undo()

    # 3. Unfitted NEW/CHANGED decision stays pending in state["now"] and is delivered on the next turn.
    folder = ledger.book(pstore, "private")
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}
    push.start(folder, state, compacted=False)
    ledger.decide(folder, "rule-alpha", "Alpha " + "word " * 30)
    ledger.decide(folder, "rule-beta", "Beta " + "word " * 30)
    turn1 = push.turn(folder, state, "next", capture=False, budget=85)
    assert "NEW:" in turn1
    turn2 = push.turn(folder, state, "next", capture=False, budget=85)
    assert "NEW:" in turn2
    assert ("rule-alpha" in turn1 and "rule-beta" in turn2) or ("rule-beta" in turn1 and "rule-alpha" in turn2)
