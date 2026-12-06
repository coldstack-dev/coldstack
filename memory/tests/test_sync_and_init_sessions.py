import json
import os
import subprocess
import sys
from pathlib import Path

from coldmemory import init_cmd

ROOT = Path(__file__).resolve().parent.parent


def _run_cli(argv, *, home, extra_env=None):
    env = {
        **os.environ,
        "HOME": str(home),
        "CODEX_HOME": str(home / ".codex"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "PYTHONPATH": str(ROOT),
        **(extra_env or {}),
    }
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *argv],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _write_claude_session(home, name, rows):
    proj = home / ".claude" / "projects" / "demo-project"
    proj.mkdir(parents=True, exist_ok=True)
    path = proj / f"{name}.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _write_codex_session(home, name, rows):
    sess = home / ".codex" / "sessions" / "2026" / "12"
    sess.mkdir(parents=True, exist_ok=True)
    path = sess / f"{name}.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def test_init_sessions_zero_vault_dry_run_and_live_ask_and_sync(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    sessions_out = home / ".local" / "share" / "coldmemory-sessions"

    # Error when neither vault nor --sessions is provided
    missing = _run_cli(["init", "--store", str(store), "--clients", "none"], home=home)
    assert missing.returncode != 0
    assert "--sessions" in missing.stderr

    # Error when --sessions-out is passed without --sessions
    bad_flag = _run_cli(
        ["init", "--sessions-out", str(tmp_path / "so"), "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert bad_flag.returncode != 0
    assert "--sessions-out requires --sessions" in bad_flag.stderr

    # Seed BOTH a Claude Code transcript and a Codex transcript (with a canary secret)
    session_file = _write_claude_session(
        home,
        "session-01",
        [
            {
                "type": "user",
                "timestamp": "2026-12-01T10:00:00Z",
                "message": {
                    "role": "user",
                    "content": "We decided the billing webhook queue uses NATS JetStream on port 4222. api_token: secret-998811",
                },
            },
            {
                "type": "assistant",
                "timestamp": "2026-12-01T10:00:05Z",
                "message": {
                    "role": "assistant",
                    "content": "Recorded: billing webhook queue uses NATS JetStream on port 4222.",
                },
            },
        ],
    )
    _write_codex_session(
        home,
        "codex-01",
        [
            {
                "type": "response_item",
                "timestamp": "2026-12-01T11:00:00Z",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "Codex deployment region is us-east-2 for worker nodes."}],
                },
            },
        ],
    )

    # 1. --dry-run must write ZERO files to store or sessions_out
    dry = _run_cli(["init", "--sessions", "--store", str(store), "--clients", "none", "--dry-run"], home=home)
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "2 transcript file(s) ready to ingest" in dry.stdout
    assert not store.exists()
    assert not sessions_out.exists()

    # 2. Real zero-vault init --sessions compiles 'sessions' bundle, redacts secret, verifies live quote
    init_res = _run_cli(["init", "--sessions", "--store", str(store), "--clients", "none"], home=home)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr
    assert "ColdMemory ready" in init_res.stdout
    assert "Bundle:  sessions" in init_res.stdout
    assert "2 transcript files scanned (2 updated, 3 new messages)" in init_res.stdout

    ask1 = _run_cli(
        ["ask", "--store", str(store), "--local-unsigned", "What does the billing webhook queue use?"],
        home=home,
    )
    assert ask1.returncode == 0, ask1.stdout + ask1.stderr
    assert "NATS JetStream" in ask1.stdout
    assert "secret-998811" not in ask1.stdout

    ask_codex = _run_cli(
        ["ask", "--store", str(store), "--local-unsigned", "What is the Codex deployment region for worker nodes?"],
        home=home,
    )
    assert ask_codex.returncode == 0, ask_codex.stdout + ask_codex.stderr
    assert "us-east-2" in ask_codex.stdout

    # 3. sync with no new changes reuses revision cleanly (status == unchanged)
    sync_same = _run_cli(["sync", "--store", str(store), "--json"], home=home)
    assert sync_same.returncode == 0, sync_same.stdout + sync_same.stderr
    p_same = json.loads(sync_same.stdout)
    assert p_same["sessions"]["changed"] == 0
    assert p_same["bundles"][0]["id"] == "sessions"
    assert p_same["bundles"][0]["status"] == "unchanged"
    rev_before = p_same["bundles"][0]["revision"]

    # 4. Append a new turn to the Claude Code transcript -> coldmemory sync picks it up incrementally
    with session_file.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({
                "type": "user",
                "timestamp": "2026-12-02T12:00:00Z",
                "message": {
                    "role": "user",
                    "content": "Update: the canary release checklist requires verifying checksums before tagging.",
                },
            }) + "\n"
        )

    sync_updated = _run_cli(["sync", "--store", str(store), "--json"], home=home)
    assert sync_updated.returncode == 0, sync_updated.stdout + sync_updated.stderr
    p_upd = json.loads(sync_updated.stdout)
    assert p_upd["sessions"]["changed"] == 1
    assert p_upd["sessions"]["messages"] == 1
    assert p_upd["bundles"][0]["status"] == "updated"
    assert p_upd["bundles"][0]["previous_revision"] == rev_before
    assert p_upd["bundles"][0]["revision"] != rev_before

    ask2 = _run_cli(
        ["ask", "--store", str(store), "--local-unsigned", "What does the canary release checklist require?"],
        home=home,
    )
    assert ask2.returncode == 0, ask2.stdout + ask2.stderr
    assert "verifying checksums before tagging" in ask2.stdout


def test_init_custom_sessions_out_plain_sync_and_label_collision_and_xdg_safety(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    # Two vaults whose folder names collide with both default session labels
    v1 = home / "sessions"
    v2 = home / "coldmemory-sessions"
    v1.mkdir()
    v2.mkdir()
    (v1 / "arch.md").write_text("# Architecture\n\nPrimary database is PostgreSQL 16.\n", encoding="utf-8")
    (v2 / "ops.md").write_text("# Ops\n\nBackups run nightly at 03:00 UTC.\n", encoding="utf-8")
    session_file = _write_claude_session(
        home,
        "session-02",
        [
            {
                "type": "user",
                "timestamp": "2026-12-03T09:00:00Z",
                "message": {"role": "user", "content": "Frontend deploys run on Cloudflare Pages."},
            }
        ],
    )

    # Relative/tilde XDG_DATA_HOME is ignored by both default_store and default_sessions_out
    for bad_env in ({"XDG_DATA_HOME": "relative/data"}, {"XDG_DATA_HOME": "~nonexistent_user_cm/data"}):
        assert init_cmd.default_store(home=home, env=bad_env) == home / ".local" / "share" / "coldmemory"
        assert init_cmd.default_sessions_out(home=home, env=bad_env) == home / ".local" / "share" / "coldmemory-sessions"

    store = tmp_path / "store"
    custom_out = tmp_path / "custom-sessions"
    both = _run_cli(
        ["init", str(v1), str(v2), "--sessions", "--sessions-out", str(custom_out),
         "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert both.returncode == 0, both.stdout + both.stderr
    assert "Bundle:  notes" in both.stdout

    # Record one decision so sync reports decisions_in_force == 1
    dec = _run_cli(["decide", "--store", str(store), "deploy-target", "Use Cloudflare Pages."], home=home)
    assert dec.returncode == 0, dec.stdout + dec.stderr

    # Append a new turn -> plain `coldmemory sync` auto-discovers custom_out via .sessions.sqlite3!
    with session_file.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({
                "type": "user",
                "timestamp": "2026-12-04T09:00:00Z",
                "message": {"role": "user", "content": "Edge cache TTL is set to 300 seconds."},
            }) + "\n"
        )
    sync_txt = _run_cli(["sync", "--store", str(store)], home=home)
    assert sync_txt.returncode == 0, sync_txt.stdout + sync_txt.stderr
    assert "ColdMemory sync complete" in sync_txt.stdout
    assert "1 updated, 1 new messages" in sync_txt.stdout
    assert "Bundle notes: updated" in sync_txt.stdout
    assert "Ledger:   1 decision(s) in force" in sync_txt.stdout


def test_init_sessions_refuses_symlink_or_overlapping_store(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym = tmp_path / "sym-sessions"
    sym.symlink_to(real_dir)

    res_sym = _run_cli(
        ["init", "--sessions", "--sessions-out", str(sym), "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert res_sym.returncode != 0
    assert "symlink" in res_sym.stderr

    res_overlap = _run_cli(
        ["init", "--sessions", "--sessions-out", str(store / "sub"), "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert res_overlap.returncode != 0
    assert "overlap" in res_overlap.stderr
