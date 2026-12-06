"""Tests for coldmemory watch and coldmemory sync --watch."""

import io
import json
import os
import subprocess
import sys
import time
from argparse import Namespace

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import ingest, init_cmd, sync_cmd, watch_cmd


def _watch_args(**overrides):
    defaults = dict(
        store=None,
        id=None,
        sessions=False,
        sessions_out=None,
        interval=0.5,
        once=False,
        max_cycles=None,
        quiet=False,
        json=False,
        watch=False,
    )
    defaults.update(overrides)
    return Namespace(**defaults)


def _init_args(**overrides):
    defaults = dict(
        vault=[],
        store=None,
        id="notes",
        clients="none",
        apply=False,
        dry_run=False,
        force=False,
        sessions=False,
        sessions_out=None,
        preset=None,
        query=None,
    )
    defaults.update(overrides)
    return Namespace(**defaults)


def _init_vault(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "alpha.md").write_text("# Alpha\nDeploy window is Friday 15:00 UTC.\n", encoding="utf-8")
    store = tmp_path / "store"
    init_cmd.run(_init_args(vault=[str(vault)], store=str(store)), home=tmp_path, env={}, stdout=io.StringIO())
    return vault, store


def test_watch_once_and_idle_cycles_no_spurious_resync(tmp_path):
    _vault, store = _init_vault(tmp_path)
    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), once=True, json=True),
        home=tmp_path,
        env={},
        stdout=buf,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert len(events) == 1
    assert events[0]["event"] == "sync"
    assert events[0]["reason"] == "startup"
    assert events[0]["bundles"][0]["status"] == "unchanged"

    # Run 3 cycles with zero file modifications: only startup cycle emits a sync event.
    slept = []
    buf2 = io.StringIO()
    code2 = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=3, json=True),
        home=tmp_path,
        env={},
        stdout=buf2,
        sleep_fn=lambda s: slept.append(s),
    )
    assert code2 == 0
    assert slept == [0.2, 0.2]
    events2 = [json.loads(line) for line in buf2.getvalue().strip().splitlines()]
    assert len(events2) == 1
    assert events2[0]["cycle"] == 1


def test_watch_detects_new_edit_delete_and_concurrent_changes(tmp_path):
    vault, store = _init_vault(tmp_path)
    rev0 = spec.load(store, "notes").revision
    buf = io.StringIO()
    step = {"n": 0}

    def sleeper(_interval):
        step["n"] += 1
        if step["n"] == 1:
            # Create a brand new note between cycle 1 and cycle 2.
            (vault / "beta.md").write_text("# Beta\nCache uses SQLite WAL.\n", encoding="utf-8")
        elif step["n"] == 2:
            # No change on cycle 3: should be an idle no-op.
            pass
        elif step["n"] == 3:
            # Delete beta.md between cycle 3 and cycle 4.
            (vault / "beta.md").unlink()

    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=4, json=True),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert [e["cycle"] for e in events] == [1, 2, 4]
    assert events[1]["reason"] == "change"
    assert events[1]["changed_count"] == 1
    assert any(p.endswith("/beta.md") for p in events[1]["changed_paths"])
    assert events[1]["bundles"][0]["status"] == "updated"
    assert events[1]["bundles"][0]["notes"] == 2
    assert events[1]["bundles"][0]["revision"] != rev0

    assert events[2]["reason"] == "change"
    assert events[2]["bundles"][0]["status"] == "updated"
    assert events[2]["bundles"][0]["notes"] == 1


def test_watch_llm_wiki_alerts_on_stale_raw_edit(tmp_path):
    vault = tmp_path / "wiki-vault"
    (vault / "raw").mkdir(parents=True)
    (vault / "wiki").mkdir(parents=True)
    raw_paper = vault / "raw" / "paper.md"
    wiki_summary = vault / "wiki" / "summary.md"
    raw_paper.write_text("# Paper\nLatency is 12ms.\n", encoding="utf-8")
    wiki_summary.write_text("# Summary\nSee [paper](../raw/paper.md): latency is 12ms.\n", encoding="utf-8")
    old_ts = time.time() - 60
    os.utime(raw_paper, (old_ts, old_ts))
    os.utime(wiki_summary, (old_ts + 10, old_ts + 10))

    store = tmp_path / "store"
    init_cmd.run(
        _init_args(vault=[str(vault)], store=str(store), preset="llm-wiki"),
        home=tmp_path,
        env={},
        stdout=io.StringIO(),
    )

    buf = io.StringIO()

    def sleeper(_interval):
        raw_paper.write_text("# Paper\nLatency dropped to 8ms.\n", encoding="utf-8")
        new_ts = time.time() + 30
        os.utime(raw_paper, (new_ts, new_ts))

    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=2, json=False),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    text = buf.getvalue()
    assert "ColdMemory watch started" in text
    assert "WARN" in text
    assert "[STALE] wiki/summary.md is older than raw/paper.md" in text


def test_watch_sessions_ingest_has_no_spurious_follow_up_loop(tmp_path):
    claude_dir = tmp_path / ".claude" / "projects" / "demo-proj"
    claude_dir.mkdir(parents=True)
    transcript = claude_dir / "session1.jsonl"
    transcript.write_text(
        json.dumps(
            {
                "type": "user",
                "timestamp": "2026-12-06T12:00:00Z",
                "message": {"role": "user", "content": "Ship SQLite cache"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    store = tmp_path / "store"
    sessions_out = tmp_path / "sessions-out"
    env = {"CODEX_HOME": str(tmp_path / ".codex")}
    init_cmd.run(
        _init_args(vault=[], store=str(store), id=None, sessions=True, sessions_out=str(sessions_out)),
        home=tmp_path,
        env=env,
        stdout=io.StringIO(),
    )

    step = {"n": 0}

    def sleeper(_interval):
        step["n"] += 1
        if step["n"] == 1:
            with transcript.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2026-12-06T12:05:00Z",
                            "message": {"role": "assistant", "content": "WAL mode enabled on local SQLite cache."},
                        }
                    )
                    + "\n"
                )
        # Cycles 3 and 4 make no changes; writing into sessions_out during cycle 2 must NOT trigger cycle 3!

    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=4, json=True),
        home=tmp_path,
        env=env,
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert [e["cycle"] for e in events] == [1, 2]
    assert events[1]["session_runs"][0]["messages"] == 1
    assert events[1]["bundles"][0]["status"] == "updated"


def test_watch_keyboard_interrupt_and_validation_and_sync_flag(tmp_path):
    _vault, store = _init_vault(tmp_path)

    # Clean Ctrl-C stops with exit code 0.
    buf = io.StringIO()

    def interrupt(_interval):
        raise KeyboardInterrupt

    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, json=False),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=interrupt,
    )
    assert code == 0
    assert "ColdMemory watch stopped" in buf.getvalue()

    # sync --watch delegates to watch_cmd cleanly.
    sbuf = io.StringIO()
    code2 = sync_cmd.run(
        _watch_args(store=str(store), watch=True, once=True, json=True),
        home=tmp_path,
        env={},
        stdout=sbuf,
    )
    assert code2 == 0
    assert json.loads(sbuf.getvalue().strip())["event"] == "sync"

    # Watch-only flags without --watch fail fast on sync.
    with pytest.raises(ValueError, match="require --watch"):
        sync_cmd.run(_watch_args(store=str(store), watch=False, once=True), home=tmp_path, env={}, stdout=io.StringIO())
    with pytest.raises(ValueError, match="require --watch"):
        sync_cmd.run(_watch_args(store=str(store), watch=False, interval=1.0), home=tmp_path, env={}, stdout=io.StringIO())

    # Invalid interval / max_cycles / once / sessions_out / missing store / bad perms.
    for bad in [
        _watch_args(store=str(store), interval=0.0),
        _watch_args(store=str(store), interval=-1.0),
        _watch_args(store=str(store), interval=float("nan")),
        _watch_args(store=str(store), interval=float("inf")),
        _watch_args(store=str(store), max_cycles=0),
        _watch_args(store=str(store), once=True, max_cycles=2),
        _watch_args(store=str(store), sessions=False, sessions_out=str(tmp_path / "x")),
        _watch_args(store=str(tmp_path / "missing-store"), once=True),
    ]:
        with pytest.raises(ValueError):
            watch_cmd.run(bad, home=tmp_path, env={}, stdout=io.StringIO())


def test_watch_skips_symlinks_and_protects_signed_bundles(tmp_path):
    vault, store = _init_vault(tmp_path)
    secret = tmp_path / "outside.md"
    secret.write_text("# Outside\nDo not follow me.\n", encoding="utf-8")
    (vault / "link.md").symlink_to(secret)

    # Touching the symlink target outside the vault must NOT trigger a sync.
    def sleeper(_interval):
        secret.write_text("# Outside\nModified target.\n", encoding="utf-8")

    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=2, json=True),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert len(events) == 1

    # Unreadable bundle propagates exit code 1 on --once.
    (store / "notes" / "current.json").write_text("{corrupt", encoding="utf-8")
    err_buf = io.StringIO()
    code_err = watch_cmd.run(
        _watch_args(store=str(store), once=True, json=True),
        home=tmp_path,
        env={},
        stdout=err_buf,
    )
    assert code_err == 1
    assert json.loads(err_buf.getvalue().strip())["exit_code"] == 1


def test_watch_cli_subprocess_smoke(tmp_path):
    _vault, store = _init_vault(tmp_path)
    res = subprocess.run(
        [sys.executable, "-m", "coldmemory", "watch", "--store", str(store), "--once", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(res.stdout.strip())
    assert payload["event"] == "sync"
    assert payload["exit_code"] == 0
    assert payload["bundles"][0]["id"] == "notes"

    res2 = subprocess.run(
        [sys.executable, "-m", "coldmemory", "sync", "--store", str(store), "--watch", "--once", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload2 = json.loads(res2.stdout.strip())
    assert payload2["event"] == "sync"
    assert payload2["exit_code"] == 0


def test_watch_changed_paths_bounded(tmp_path):
    vault, store = _init_vault(tmp_path)

    def sleeper(_interval):
        for i in range(25):
            (vault / f"note-{i:02d}.md").write_text(f"# Note {i}\nBody {i}.\n", encoding="utf-8")

    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=2, json=True),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert len(events) == 2
    assert events[1]["changed_count"] == 25
    assert len(events[1]["changed_paths"]) == watch_cmd.MAX_REPORTED_CHANGES


def test_watch_nested_sessions_out_and_build_subdir_transcripts(tmp_path):
    vault, store = _init_vault(tmp_path)
    nested_out = vault / "sessions-nested"
    claude_build = tmp_path / ".claude" / "projects" / "build" / "proj"
    claude_build.mkdir(parents=True)
    transcript = claude_build / "session1.jsonl"
    transcript.write_text(
        json.dumps(
            {
                "type": "user",
                "timestamp": "2026-12-06T12:00:00Z",
                "message": {"role": "user", "content": "Initial build session note"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    env = {"CODEX_HOME": str(tmp_path / ".codex")}
    step = {"n": 0}

    def sleeper(_interval):
        step["n"] += 1
        if step["n"] == 2:
            # Append a new message inside build/ subdir on cycle 3.
            with transcript.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2026-12-06T12:05:00Z",
                            "message": {"role": "assistant", "content": "Follow-up in build dir"},
                        }
                    )
                    + "\n"
                )

    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(
            store=str(store),
            sessions=True,
            sessions_out=str(nested_out),
            interval=0.2,
            max_cycles=4,
            json=True,
        ),
        home=tmp_path,
        env=env,
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    # Cycle 1 startup writes into nested_out inside vault: cycle 2 MUST be idle (no loop).
    # Cycle 3 detects the append under build/ and syncs once; cycle 4 MUST be idle.
    assert [e["cycle"] for e in events] == [1, 3]
    assert events[1]["session_runs"][0]["messages"] == 1


def test_watch_shared_signed_root_and_idle_cache_and_interrupt(tmp_path, monkeypatch):
    vault, store = _init_vault(tmp_path)
    # Compile and activate a real signed bundle sharing the same vault root; watch must STILL track the unsigned bundle.
    from coldmemory import ingest
    sign_key = tmp_path / "sign.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(sign_key)], check=True)
    os.chmod(sign_key, 0o600)
    signed_bundle = spec.compile_bundle(
        store,
        "signedbundle",
        [ingest.Source("obsidian", "vault", str(vault))],
        "team",
        sign_key=sign_key,
        policy={"mosaics": []},
    )
    spec.activate(store, "signedbundle", signed_bundle.revision)

    load_calls = {"count": 0}
    real_load = spec.load

    def counting_load(*a, **kw):
        load_calls["count"] += 1
        return real_load(*a, **kw)

    monkeypatch.setattr(spec, "load", counting_load)

    step = {"n": 0}
    loads_after_startup = {"value": None}

    def sleeper(_interval):
        step["n"] += 1
        if step["n"] == 1:
            loads_after_startup["value"] = load_calls["count"]
        elif step["n"] == 2:
            # Idle poll between cycle 1 and 2 must not have reloaded bundles.
            assert load_calls["count"] == loads_after_startup["value"]
            (vault / "shared-edit.md").write_text("# Shared\nUpdated note.\n", encoding="utf-8")

    buf = io.StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), interval=0.2, max_cycles=3, json=True),
        home=tmp_path,
        env={},
        stdout=buf,
        sleep_fn=sleeper,
    )
    assert code == 0
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert [e["cycle"] for e in events] == [1, 3]
    notes_entry = next(b for b in events[1]["bundles"] if b["id"] == "notes")
    assert notes_entry["status"] == "updated"
    assert notes_entry["notes"] == 2

    # KeyboardInterrupt during discovery exits cleanly with 0.
    monkeypatch.setattr(watch_cmd, "_discover_watch_targets", lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt))
    buf2 = io.StringIO()
    assert watch_cmd.run(_watch_args(store=str(store), once=True), home=tmp_path, env={}, stdout=buf2) == 0
    assert "ColdMemory watch stopped" in buf2.getvalue()


def test_watch_missing_raw_ref_warns_in_quiet_mode_and_repo_blocks_intermediate_symlink(tmp_path):
    # 1. Deleting a cited raw/ file warns even in --quiet mode.
    vault = tmp_path / "wiki-vault"
    (vault / "raw").mkdir(parents=True)
    (vault / "wiki").mkdir(parents=True)
    raw_paper = vault / "raw" / "paper.md"
    wiki_summary = vault / "wiki" / "summary.md"
    raw_paper.write_text("# Paper\nInitial.\n", encoding="utf-8")
    wiki_summary.write_text("# Summary\nSee [paper](../raw/paper.md).\n", encoding="utf-8")
    store = tmp_path / "store"
    init_cmd.run(
        _init_args(vault=[str(vault)], store=str(store), preset="llm-wiki"),
        home=tmp_path,
        env={},
        stdout=io.StringIO(),
    )
    raw_paper.unlink()
    qbuf = io.StringIO()
    assert watch_cmd.run(_watch_args(store=str(store), once=True, quiet=True), home=tmp_path, env={}, stdout=qbuf) == 0
    assert "WARN" in qbuf.getvalue()
    assert "missing" in qbuf.getvalue().lower()

    # 2. Repo source with an intermediate symlink directory must never follow or report outside changes.
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "guide.md").write_text("# Guide\nOriginal.\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "docs/guide.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    outside = tmp_path / "outside-dir"
    outside.mkdir()
    (outside / "guide.md").write_text("# Outside\nSecret.\n", encoding="utf-8")
    (repo / "docs" / "guide.md").unlink()
    (repo / "docs").rmdir()
    (repo / "docs").symlink_to(outside)

    from coldmemory import ingest
    src = ingest.Source("repo", "repo", str(repo))
    assert watch_cmd._snapshot_note_source(src) == {}


def test_watch_r2_symlink_session_root_untracked_wiki_and_secret_filenames(tmp_path):
    # 1. Secret-looking filenames are rejected by check_rel and never emitted in NDJSON.
    vault, store = _init_vault(tmp_path)
    secret_name = "sk-ant-api03-" + "A" * 40 + ".md"
    (vault / secret_name).write_text("# Secret name\nBody.\n", encoding="utf-8")
    src = ingest.Source("obsidian", "vault", str(vault))
    snap = watch_cmd._snapshot_note_source(src)
    assert all(secret_name not in k for k in snap)

    # 2. Symlinked session root (~/.claude/projects -> real_projects) still triggers watch on append.
    real_projects = tmp_path / "real-claude-projects" / "demo"
    real_projects.mkdir(parents=True)
    transcript = real_projects / "s1.jsonl"
    transcript.write_text(
        json.dumps(
            {
                "type": "user",
                "timestamp": "2026-12-06T12:00:00Z",
                "message": {"role": "user", "content": "Symlinked root note"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".claude").mkdir(exist_ok=True)
    (tmp_path / ".claude" / "projects").symlink_to(tmp_path / "real-claude-projects")
    s_store = tmp_path / "s-store"
    s_out = tmp_path / "s-out"
    env = {"CODEX_HOME": str(tmp_path / ".codex")}
    init_cmd.run(
        _init_args(vault=[], store=str(s_store), id=None, sessions=True, sessions_out=str(s_out)),
        home=tmp_path,
        env=env,
        stdout=io.StringIO(),
    )

    def sleeper(_interval):
        with transcript.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "type": "assistant",
                        "timestamp": "2026-12-06T12:05:00Z",
                        "message": {"role": "assistant", "content": "Second symlinked message"},
                    }
                )
                + "\n"
            )

    buf = io.StringIO()
    assert (
        watch_cmd.run(
            _watch_args(store=str(s_store), interval=0.2, max_cycles=2, json=True),
            home=tmp_path,
            env=env,
            stdout=buf,
            sleep_fn=sleeper,
        )
        == 0
    )
    events = [json.loads(line) for line in buf.getvalue().strip().splitlines()]
    assert [e["cycle"] for e in events] == [1, 2]
    assert events[1]["session_runs"][0]["messages"] == 1

    # 3. Repo-backed llm-wiki vault watches untracked wiki/ pages too.
    repo = tmp_path / "wiki-repo"
    (repo / "raw").mkdir(parents=True)
    (repo / "wiki").mkdir(parents=True)
    (repo / "raw" / "a.md").write_text("# A\nFact.\n", encoding="utf-8")
    (repo / "wiki" / "tracked.md").write_text("# Tracked\nSee [a](../raw/a.md).\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "raw/a.md", "wiki/tracked.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    # Add an UNTRACKED wiki page with a broken raw ref.
    (repo / "wiki" / "untracked.md").write_text("# Untracked\nSee [missing](../raw/gone.md).\n", encoding="utf-8")
    repo_snap = watch_cmd._snapshot_note_source(ingest.Source("repo", "wiki-repo", str(repo)))
    assert "wiki/untracked.md" in repo_snap


