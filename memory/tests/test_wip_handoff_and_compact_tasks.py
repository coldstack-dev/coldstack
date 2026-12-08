import json
import os
import stat
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, handoff_cmd, ledger, push, wip_state
from coldmemory.watch_socket import WatchSocket

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 8, 14, 0, tzinfo=timezone.utc)


def _run_cli(argv, *, home, cwd=None, stdin_text=None, extra_env=None):
    env = {
        **os.environ,
        "HOME": str(home),
        "CODEX_HOME": str(home / ".codex"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "COLDMEMORY_NO_USAGE_LOG": "1",
        "PYTHONPATH": str(ROOT),
        **(extra_env or {}),
    }
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *argv],
        input=stdin_text,
        cwd=str(cwd) if cwd else None,
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )


def _init_git_repo(repo, branch="feat/oauth-refresh"):
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test Builder")
    _git(repo, "config", "user.email", "builder@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "checkout", "-q", "-b", branch)
    (repo / "auth.py").write_text("def refresh_token():\n    return 'v1'\n", encoding="utf-8")
    (repo / "billing.py").write_text("def total():\n    return 100\n", encoding="utf-8")
    _git(repo, "add", "auth.py", "billing.py")
    _git(repo, "commit", "-q", "-m", "Initial baseline")
    return _git(repo, "rev-parse", "--short", "HEAD").stdout.strip()


def _write_views(views, owner='- "talk in plain English" (_ledger/private/rules/plain.md:7)'):
    ledger._mkdir(views.parent)
    views.mkdir(parents=True, exist_ok=True)
    streams = {
        "coldmemory": {
            "sid": "coldmemory",
            "name": "coldmemory",
            "corpus": "owner",
            "source_max_ts": NOW.isoformat(),
            "updated_at": NOW.isoformat(),
            "state": "active",
            "slot_a": [],
            "slot_b": [],
            "slot_c": [],
            "spans": [],
            "links": [],
            "milestone_counts": {},
            "search_terms": ["coldmemory", "handoff", "compact"],
        }
    }
    (views / "streams.json").write_text(json.dumps(streams), encoding="utf-8")
    (views / "alias.json").write_text("{}", encoding="utf-8")
    (views / "owner-card-global.txt").write_text(owner, encoding="utf-8")
    (views / "world-map.txt").write_text("coldmemory\n", encoding="utf-8")


def test_task_cli_0600_permissions_redaction_and_lifecycle(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    r1 = _run_cli(
        ["task", "add", "--store", str(store), "--cwd", str(repo), "Fix OAuth refresh race", "--json"],
        home=home,
    )
    assert r1.returncode == 0, r1.stdout + r1.stderr
    d1 = json.loads(r1.stdout)
    assert d1["created"] is True
    assert d1["task"]["id"] == "T1"
    assert d1["task"]["status"] == "open"

    wip_path = Path(d1["wip_path"])
    assert wip_path.is_file()
    assert stat.S_IMODE(wip_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(wip_path.parent.stat().st_mode) == 0o700

    # Secret canary is redacted on write and never hits disk unredacted.
    r2 = _run_cli(
        [
            "task", "add", "--store", str(store), "--cwd", str(repo),
            "--status", "in_progress",
            "Rotate webhook secret api_token: wip-canary-secret-8877",
            "--json",
        ],
        home=home,
    )
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "wip-canary-secret-8877" not in wip_path.read_text(encoding="utf-8")
    assert "wip-canary-secret-8877" not in r2.stdout

    # List puts in_progress before open.
    r_list = _run_cli(["task", "list", "--store", str(store), "--cwd", str(repo), "--json"], home=home)
    assert r_list.returncode == 0
    listed = json.loads(r_list.stdout)
    assert listed["open_count"] == 2
    assert [t["id"] for t in listed["tasks"]] == ["T2", "T1"]
    assert listed["tasks"][0]["status"] == "in_progress"

    # Mark T1 done; list now only shows T2, --all shows both.
    r_done = _run_cli(["task", "done", "--store", str(store), "--cwd", str(repo), "T1"], home=home)
    assert r_done.returncode == 0
    assert "done T1:" in r_done.stdout
    listed_after = json.loads(
        _run_cli(["task", "list", "--store", str(store), "--cwd", str(repo), "--json"], home=home).stdout
    )
    assert listed_after["open_count"] == 1
    assert [t["id"] for t in listed_after["tasks"]] == ["T2"]

    listed_all = json.loads(
        _run_cli(["task", "list", "--store", str(store), "--cwd", str(repo), "--all", "--json"], home=home).stdout
    )
    assert len(listed_all["tasks"]) == 2

    # Public scope is rejected.
    bad = _run_cli(["task", "add", "--store", str(store), "--scope", "public", "Nope"], home=home)
    assert bad.returncode != 0


def test_precompact_to_postcompact_task_survival_push_and_views_paths(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    folder = ledger.book(store, "private")
    ledger.decide(folder, "queue-choice", "Use NATS JetStream for queues.", source="owner")

    hook_args = ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", "150"]

    # 1. PreCompact captures structured todos from hook payload (including in_progress, pending, completed).
    pre_payload = {
        "hook_event_name": "PreCompact",
        "session_id": "claude-400k",
        "cwd": str(repo),
        "todos": [
            {"content": "Fix token refresh deadlock in auth.py", "status": "in_progress"},
            {"content": "Add regression test for concurrent refresh", "status": "pending"},
            {"content": "Set up local SQLite fixture", "status": "completed"},
        ],
    }
    pre = _run_cli(hook_args, home=home, stdin_text=json.dumps(pre_payload))
    assert pre.returncode == 0, pre.stdout + pre.stderr
    pre_msg = json.loads(pre.stdout)["systemMessage"]
    assert "2 open task(s) saved for PostCompact" in pre_msg
    assert "\u2014" not in pre_msg

    # Repeating PreCompact with the same payload is idempotent (no duplicate tasks).
    pre_again = _run_cli(hook_args, home=home, stdin_text=json.dumps(pre_payload))
    assert pre_again.returncode == 0
    assert len(wip_state.open_tasks(folder, cwd=str(repo), session="claude-400k")) == 2

    # 2. PostCompact (without cwd, only session_id!) restores unfinished tasks via session ref within <=150 tokens!
    post = _run_cli(
        hook_args,
        home=home,
        stdin_text=json.dumps({"hook_event_name": "PostCompact", "session_id": "claude-400k"}),
    )
    assert post.returncode == 0, post.stdout + post.stderr
    post_ctx = json.loads(post.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Open tasks (resume after compact):" in post_ctx
    assert "Fix token refresh deadlock in auth.py" in post_ctx
    assert "Add regression test for concurrent refresh" in post_ctx
    assert "Set up local SQLite fixture" not in post_ctx
    assert post_ctx.index("Fix token refresh deadlock") < post_ctx.index("Add regression test")
    assert push.tokens(post_ctx) <= 150
    assert "\u2014" not in post_ctx

    # 3. Subsequent UserPromptSubmit (owed NOW) ALSO includes open tasks + ledger decisions within <=150 tokens.
    turn1 = _run_cli(
        hook_args,
        home=home,
        stdin_text=json.dumps({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "claude-400k",
            "prompt": "continue",
        }),
    )
    assert turn1.returncode == 0, turn1.stdout + turn1.stderr
    turn1_ctx = json.loads(turn1.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Fix token refresh deadlock in auth.py" in turn1_ctx
    assert "NATS JetStream" in turn1_ctx
    assert push.tokens(turn1_ctx) <= 150

    # 3b. Even with a fresh git-diary SessionStart(source=compact), top in_progress task survives within <=150 tokens.
    compact_start = _run_cli(
        hook_args,
        home=home,
        stdin_text=json.dumps({
            "hook_event_name": "SessionStart",
            "source": "compact",
            "session_id": "claude-400k-b",
            "cwd": str(repo),
        }),
    )
    assert compact_start.returncode == 0, compact_start.stdout + compact_start.stderr
    compact_ctx = json.loads(compact_start.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Fix token refresh deadlock in auth.py" in compact_ctx
    assert push.tokens(compact_ctx) <= 150

    # 4. Now materialize live views + WatchSocket and verify PostCompact restores open tasks in views mode too!
    _write_views(folder / "views")
    # Ensure views mtime is newer than ledger decision so hook_cmd takes the views/card_router fast path.
    future = time.time() + 5.0
    os.utime(folder / "views" / "streams.json", (future, future))

    server = WatchSocket(store).start()
    try:
        post_views = _run_cli(
            hook_args,
            home=home,
            stdin_text=json.dumps({"hook_event_name": "PostCompact", "session_id": "claude-400k", "cwd": str(repo)}),
        )
        assert post_views.returncode == 0, post_views.stdout + post_views.stderr
        views_ctx = json.loads(post_views.stdout)["hookSpecificOutput"]["additionalContext"]
        assert "Open tasks (resume after compact):" in views_ctx
        assert "Fix token refresh deadlock in auth.py" in views_ctx
        assert "talk in plain English" in views_ctx
        assert push.tokens(views_ctx) <= 150
        assert "\u2014" not in views_ctx

        # Also test WatchSocket.raw_hook directly (used by fast_hook.py).
        raw_out = server.raw_hook(
            ["--store", str(store), "--local-unsigned", "--max-tokens", "150"],
            json.dumps({"hook_event_name": "PostCompact", "session_id": "claude-400k", "cwd": str(repo)}).encode(),
        )
        assert raw_out is not None
        raw_ctx = json.loads(raw_out[0].decode())["hookSpecificOutput"]["additionalContext"]
        assert "Fix token refresh deadlock in auth.py" in raw_ctx
        assert push.tokens(raw_ctx) <= 150
    finally:
        server.close()


def test_precompact_extracts_tasks_from_claude_and_codex_transcripts(tmp_path):
    store = tmp_path / "store"
    folder = ledger.book(store, "private")

    # Claude Code transcript with TodoWrite snapshots (second snapshot completes first item).
    claude_log = tmp_path / "claude.jsonl"
    claude_rows = [
        {
            "type": "assistant",
            "message": {
                "content": [{
                    "type": "tool_use",
                    "name": "TodoWrite",
                    "input": {
                        "todos": [
                            {"content": "Step A: parse headers", "status": "in_progress"},
                            {"content": "Step B: verify signature", "status": "pending"},
                        ]
                    },
                }]
            },
        },
        {
            "type": "assistant",
            "message": {
                "content": [{
                    "type": "tool_use",
                    "name": "TodoWrite",
                    "input": {
                        "todos": [
                            {"content": "Step A: parse headers", "status": "completed"},
                            {"content": "Step B: verify signature", "status": "in_progress"},
                        ]
                    },
                }]
            },
        },
    ]
    claude_log.write_text("".join(json.dumps(r) + "\n" for r in claude_rows), encoding="utf-8")

    count = wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "session_id": "claude-tx", "transcript_path": str(claude_log)},
        session="claude-tx",
    )
    assert count == 1
    active = wip_state.open_tasks(folder, session="claude-tx")
    assert len(active) == 1
    assert active[0]["text"] == "Step B: verify signature"
    assert active[0]["status"] == "in_progress"

    # Codex transcript with update_plan function_call.
    codex_log = tmp_path / "codex.jsonl"
    codex_row = {
        "type": "response_item",
        "payload": {
            "type": "function_call",
            "name": "update_plan",
            "arguments": json.dumps({
                "plan": [
                    {"step": "Audit WAL lock path", "status": "completed"},
                    {"step": "Patch timeout retry branch", "status": "in_progress"},
                ]
            }),
        },
    }
    codex_log.write_text(json.dumps(codex_row) + "\n", encoding="utf-8")

    count_cx = wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "session_id": "codex-tx", "transcript_path": str(codex_log)},
        session="codex-tx",
    )
    assert count_cx == 1
    cx_active = wip_state.open_tasks(folder, session="codex-tx")
    assert cx_active[0]["text"] == "Patch timeout retry branch"


def test_claude_to_codex_live_wip_handoff_and_expected_fail_persistence(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    vault = home / "notes"
    vault.mkdir()
    (vault / "arch.md").write_text("# Auth\n\nRefresh tokens rotate every 15 minutes.\n", encoding="utf-8")
    store = tmp_path / "store"
    assert _run_cli(["init", str(vault), "--store", str(store), "--clients", "none"], home=home).returncode == 0
    assert _run_cli(
        ["decide", "--store", str(store), "--locked", "auth-rotation", "Always rotate refresh tokens on use."],
        home=home,
    ).returncode == 0

    repo = tmp_path / "project"
    head_sha = _init_git_repo(repo, branch="feat/oauth-refresh")

    # Simulate live WIP changes: 1 staged file, 1 unstaged modified file, 1 untracked file.
    (repo / "auth.py").write_text("def refresh_token():\n    return 'v2-staged'\n", encoding="utf-8")
    _git(repo, "add", "auth.py")
    (repo / "billing.py").write_text("def total():\n    return 250\n", encoding="utf-8")
    (repo / "test_new_refresh.py").write_text("def test_refresh_race():\n    assert False\n", encoding="utf-8")

    # Agent 1 (Claude Code) hits usage cap: tracks open tasks + records pytest output with expected-fail test.
    assert _run_cli(
        ["task", "add", "--store", str(store), "--cwd", str(repo), "--status", "in_progress",
         "Make test_refresh_race pass with per-token mutex"],
        home=home,
    ).returncode == 0
    assert _run_cli(
        ["task", "add", "--store", str(store), "--cwd", str(repo), "Clean up debug logging before PR"],
        home=home,
    ).returncode == 0

    pytest_log = tmp_path / "pytest.out"
    pytest_log.write_text(
        "FAILED tests/test_auth.py::test_refresh_race - AssertionError: race window\n"
        "FAILED tests/test_billing.py::test_rounding - AssertionError: off by 1\n"
        "=== 41 passed, 2 failed in 1.12s ===\n",
        encoding="utf-8",
    )

    r_claude = _run_cli(
        [
            "handoff", "--store", str(store), "--cwd", str(repo),
            "--test-log", str(pytest_log),
            "--expected-fail", "tests/test_auth.py::test_refresh_race",
            "--json",
        ],
        home=home,
    )
    assert r_claude.returncode == 0, r_claude.stdout + r_claude.stderr
    p_claude = json.loads(r_claude.stdout)
    assert p_claude["wip_included"] is True
    assert p_claude["wip"]["git"]["branch"] == "feat/oauth-refresh"
    assert p_claude["wip"]["git"]["head"] == head_sha
    assert p_claude["wip"]["git"]["staged"] == 1
    assert p_claude["wip"]["git"]["modified"] == 1
    assert p_claude["wip"]["git"]["untracked"] == 1
    assert p_claude["wip"]["test_status"]["passed"] == 41
    assert p_claude["wip"]["test_status"]["failed"] == 2
    assert p_claude["wip"]["test_status"]["expected_fail"] == ["tests/test_auth.py::test_refresh_race"]
    assert p_claude["wip"]["test_status"]["unexpected_fail"] == ["tests/test_billing.py::test_rounding"]

    # Agent 2 (Codex, brand-new session, ZERO extra flags!) runs `coldmemory handoff` in the same repo.
    r_codex = _run_cli(
        ["handoff", "--store", str(store), "--cwd", str(repo), "--session", "codex-fresh-99", "--json"],
        home=home,
    )
    assert r_codex.returncode == 0, r_codex.stdout + r_codex.stderr
    p_codex = json.loads(r_codex.stdout)
    brief = p_codex["brief"]
    assert "## Live Work-In-Progress" in brief
    assert "feat/oauth-refresh" in brief
    assert head_sha in brief
    assert "1 staged, 1 modified, 1 untracked" in brief
    assert "auth.py" in brief and "billing.py" in brief and "test_new_refresh.py" in brief
    assert "Make test_refresh_race pass with per-token mutex" in brief
    assert "Clean up debug logging before PR" in brief
    assert "41 passed, 2 failed" in brief
    assert "expected to fail: `tests/test_auth.py::test_refresh_race`" in brief
    assert "unexpected failures: `tests/test_billing.py::test_rounding`" in brief
    assert "auth-rotation" in brief
    assert "\u2014" not in brief

    # Clearing expected-fail persists cleanly.
    r_clear = _run_cli(
        [
            "handoff", "--store", str(store), "--cwd", str(repo),
            "--test-status", "43 passed", "--clear-expected-fail", "--json",
        ],
        home=home,
    )
    assert r_clear.returncode == 0
    p_clear = json.loads(r_clear.stdout)
    assert p_clear["wip"]["test_status"]["expected_fail"] == []
    assert "43 passed" in p_clear["brief"]

    # Outside a git repo: gracefully skips git without crashing, still renders tasks/decisions.
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    r_plain = _run_cli(["handoff", "--store", str(store), "--cwd", str(non_git), "--json"], home=home)
    assert r_plain.returncode == 0
    p_plain = json.loads(r_plain.stdout)
    assert p_plain["wip"]["git"] is None
    assert "auth-rotation" in p_plain["brief"]


def test_postcompact_strict_token_budget_under_heavy_task_load(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "heavy"
    _init_git_repo(repo)
    folder = ledger.book(store, "private")
    ledger.decide(folder, "db-rule", "Keep SQLite WAL mode enabled across all workers.", source="owner")

    # Add 15 long tasks (first one in_progress).
    wip_state.add_task(folder, "CRITICAL: fix race condition in WAL checkpoint lock before deploy", status="in_progress", cwd=str(repo))
    for i in range(14):
        wip_state.add_task(folder, f"Follow-up cleanup task number {i} covering module_{i}.py edge cases and docs", cwd=str(repo))

    # 1. Push/ledger path at 300 (strictly capped <=150), 150, and 90 token limits.
    for limit in (300, 150, 90):
        res = _run_cli(
            ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", str(limit)],
            home=home,
            stdin_text=json.dumps({"hook_event_name": "PostCompact", "session_id": f"cap-{limit}", "cwd": str(repo)}),
        )
        assert res.returncode == 0, res.stdout + res.stderr
        ctx = json.loads(res.stdout)["hookSpecificOutput"]["additionalContext"]
        assert push.tokens(ctx) <= min(limit, 150), f"exceeded {min(limit, 150)}: {push.tokens(ctx)}\n{ctx}"
        assert "CRITICAL: fix race condition" in ctx

    # 2. Views/card_router path with a multi-rule owner card at 150 and 300 tokens (strictly <=150).
    long_owner = "\n".join(
        f'- "Standing owner rule number {i} keeping responses brief and verified." (_ledger/private/rules/r{i}.md:7)'
        for i in range(6)
    )
    _write_views(folder / "views", owner=long_owner)
    snapshot = card_router.load_views(folder / "views")
    tasks = wip_state.open_tasks(folder, cwd=str(repo))
    for limit in (150, 300):
        packet = card_router.route_snapshot(
            snapshot, "", cwd=str(repo), turn_kind="post_compact", max_tokens=limit, now=NOW, open_tasks=tasks
        )
        assert packet
        assert push.tokens(packet) <= 150, f"exceeded 150: {push.tokens(packet)}\n{packet}"
        assert "CRITICAL: fix race condition" in packet
        assert "\u2014" not in packet

    # 3. Single overlong owner rule (~120 tokens) at limit=150 still preserves top open task!
    single_long_owner = (
        '- "' + ("Always verify every database migration and rollback step carefully before shipping " * 5).strip()
        + '" (_ledger/private/rules/long.md:7)'
    )
    _write_views(folder / "views", owner=single_long_owner)
    snap_long = card_router.load_views(folder / "views")
    pkt_long = card_router.route_snapshot(
        snap_long, "", cwd=str(repo), turn_kind="post_compact", max_tokens=150, now=NOW, open_tasks=tasks
    )
    assert pkt_long
    assert push.tokens(pkt_long) <= 150, f"exceeded 150: {push.tokens(pkt_long)}\n{pkt_long}"
    assert "CRITICAL: fix race condition" in pkt_long

    # 4. PostCompact stays <=150 even with max_tokens=300 and NO open tasks, including clean_slate=True,
    #    and a 20-rule owner card trims line-by-line instead of dropping the whole card to empty!
    twenty_rules = "\n".join(
        f'- "Standing owner rule number {i} keeping responses brief and verified." (_ledger/private/rules/r{i}.md:7)'
        for i in range(20)
    )
    _write_views(folder / "views", owner=twenty_rules)
    snap_multi = card_router.load_views(folder / "views")
    pkt_no_tasks = card_router.route_snapshot(snap_multi, "coldmemory", cwd=str(repo), turn_kind="post_compact", max_tokens=300, now=NOW)
    assert pkt_no_tasks and "Standing owner rule number 0" in pkt_no_tasks
    assert push.tokens(pkt_no_tasks) <= 150
    pkt_cs = card_router.route_snapshot(snap_multi, "coldmemory", cwd=str(repo), turn_kind="post_compact", max_tokens=300, clean_slate=True, now=NOW)
    assert pkt_cs and "Standing owner rule number 0" in pkt_cs
    assert push.tokens(pkt_cs) <= 150
    r_cs_hook = _run_cli(
        ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", "300", "--clean-slate"],
        home=home,
        stdin_text=json.dumps({"hook_event_name": "PostCompact", "session_id": "cs-300", "cwd": str(repo)}),
    )
    assert r_cs_hook.returncode == 0
    if r_cs_hook.stdout.strip():
        cs_ctx = json.loads(r_cs_hook.stdout)["hookSpecificOutput"]["additionalContext"]
        assert push.tokens(cs_ctx) <= 150


def test_recall_p50_stays_under_2_5ms_with_wip_tasks_enabled(tmp_path):
    store = tmp_path / "store"
    repo = tmp_path / "speed-repo"
    _init_git_repo(repo)
    folder = ledger.book(store, "private")
    _write_views(folder / "views")
    snapshot = card_router.load_views(folder / "views")

    for i in range(5):
        wip_state.add_task(folder, f"Open task {i} for speed regression test", status="in_progress" if i == 0 else "open", cwd=str(repo))

    # Warm up once.
    tasks = wip_state.open_tasks(folder, cwd=str(repo))
    card_router.route_snapshot(snapshot, "handoff status", cwd=str(repo), turn_kind="turn", max_tokens=150, now=NOW)
    card_router.route_snapshot(snapshot, "", cwd=str(repo), turn_kind="post_compact", max_tokens=150, now=NOW, open_tasks=tasks)

    turn_ms = []
    compact_ms = []
    for _ in range(50):
        t0 = time.perf_counter()
        out = card_router.route_snapshot(snapshot, "handoff status", cwd=str(repo), turn_kind="turn", max_tokens=150, now=NOW)
        turn_ms.append((time.perf_counter() - t0) * 1000)
        assert push.tokens(out) <= 150

        t1 = time.perf_counter()
        loaded = wip_state.open_tasks(folder, cwd=str(repo))
        out_c = card_router.route_snapshot(snapshot, "", cwd=str(repo), turn_kind="post_compact", max_tokens=150, now=NOW, open_tasks=loaded)
        compact_ms.append((time.perf_counter() - t1) * 1000)
        assert push.tokens(out_c) <= 150
        assert "Open task 0" in out_c

    assert statistics.median(turn_ms) < 2.5, f"turn p50={statistics.median(turn_ms):.3f}ms"
    assert statistics.median(compact_ms) < 2.5, f"post_compact p50={statistics.median(compact_ms):.3f}ms"

    # Also time the live WatchSocket.raw_hook entry point (used by fast_hook.py).
    future = time.time() + 5.0
    os.utime(folder / "views" / "streams.json", (future, future))
    server = WatchSocket(store).start()
    try:
        argv = ["--store", str(store), "--local-unsigned", "--no-capture", "--max-tokens", "150"]
        raw_ev = json.dumps({"hook_event_name": "PostCompact", "session_id": "spd", "cwd": str(repo)}).encode()
        env = {"XDG_STATE_HOME": str(tmp_path / "state")}
        assert server.raw_hook(argv, raw_ev, env) is not None
        sock_ms = []
        for _ in range(50):
            t0 = time.perf_counter()
            res = server.raw_hook(argv, raw_ev, env)
            sock_ms.append((time.perf_counter() - t0) * 1000)
            assert res is not None
            ctx = json.loads(res[0].decode())["hookSpecificOutput"]["additionalContext"]
            assert push.tokens(ctx) <= 150 and "Open task 0" in ctx
        assert statistics.median(sock_ms) < 2.5, f"watch_socket raw_hook p50={statistics.median(sock_ms):.3f}ms"
    finally:
        server.close()


def test_wip_symlink_refused_and_zero_em_dashes_in_new_modules(tmp_path):
    store = tmp_path / "store"
    folder = ledger.book(store, "private")
    repo = tmp_path / "sym-repo"
    repo.mkdir()
    _, _, wip_path = wip_state.add_task(folder, "Legit task", cwd=str(repo))
    outside = tmp_path / "outside.json"
    outside.write_text('{"tasks": []}', encoding="utf-8")
    outside.chmod(0o600)
    wip_path.unlink()
    wip_path.symlink_to(outside)

    # Reading refuses symlinked file cleanly; writing raises ValueError.
    assert wip_state.open_tasks(folder, cwd=str(repo)) == []
    with pytest.raises(ValueError):
        wip_state.add_task(folder, "Should fail on symlink", cwd=str(repo))

    # Symlinked parent wip/ directory pointing to an external 0700 dir with a 0600 file is also refused!
    ext_dir = tmp_path / "ext_wip"
    ext_dir.mkdir(mode=0o700)
    ext_file = ext_dir / wip_path.name
    ext_file.write_text(json.dumps({"version": 1, "tasks": [{"id": "T1", "text": "Injected", "status": "open"}]}), encoding="utf-8")
    ext_file.chmod(0o600)
    wip_path.unlink()
    wip_path.parent.rmdir()
    wip_path.parent.symlink_to(ext_dir)
    assert wip_state.open_tasks(folder, cwd=str(repo)) == []
    with pytest.raises(ValueError):
        wip_state.add_task(folder, "Should fail on symlinked wip dir", cwd=str(repo))

    # Static check: 0 em dashes across wip_state.py, handoff_cmd.py, and this test file.
    for rel in ("coldmemory/wip_state.py", "coldmemory/handoff_cmd.py", "tests/test_wip_handoff_and_compact_tasks.py"):
        assert "\u2014" not in (ROOT / rel).read_text(encoding="utf-8"), f"em dash found in {rel}"


def test_task_start_clear_test_status_and_malformed_precompact_safety(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "edge-repo"
    _init_git_repo(repo)
    folder = ledger.book(store, "private")

    # Add two tasks, start T2, mark T1 done, clear --done-only removes only T1.
    assert _run_cli(["task", "add", "--store", str(store), "--cwd", str(repo), "First task"], home=home).returncode == 0
    assert _run_cli(["task", "add", "--store", str(store), "--cwd", str(repo), "Second task"], home=home).returncode == 0
    r_start = _run_cli(["task", "start", "--store", str(store), "--cwd", str(repo), "T2"], home=home)
    assert r_start.returncode == 0 and "in_progress T2" in r_start.stdout
    assert _run_cli(["task", "done", "--store", str(store), "--cwd", str(repo), "1"], home=home).returncode == 0
    r_clear_done = _run_cli(["task", "clear", "--done-only", "--store", str(store), "--cwd", str(repo), "--json"], home=home)
    assert json.loads(r_clear_done.stdout)["removed"] == 1
    remaining = json.loads(_run_cli(["task", "list", "--all", "--store", str(store), "--cwd", str(repo), "--json"], home=home).stdout)
    assert [t["id"] for t in remaining["tasks"]] == ["T2"]

    # Record expected-fail via `task test-status`, then run --test-log WITHOUT repeating --expected-fail:
    # previously declared expected-fail must persist and stay out of unexpected_fail!
    r_ts1 = _run_cli(
        [
            "task", "test-status", "--store", str(store), "--cwd", str(repo),
            "--expected-fail", "tests/test_auth.py::test_refresh_race",
            "--summary", "10 passed, 1 failed api_token: secret-test-3344",
            "--json",
        ],
        home=home,
    )
    assert r_ts1.returncode == 0
    assert "secret-test-3344" not in r_ts1.stdout

    log_file = tmp_path / "run2.log"
    log_file.write_text(
        "FAILED tests/test_auth.py::test_refresh_race - expected TDD failure\n"
        "FAILED tests/test_core.py::test_crash - unexpected regression\n"
        "=== 12 passed, 2 failed in 0.42s ===\n",
        encoding="utf-8",
    )
    r_ts2 = _run_cli(
        ["task", "test-status", "--store", str(store), "--cwd", str(repo), "--test-log", str(log_file), "--json"],
        home=home,
    )
    assert r_ts2.returncode == 0
    ts2 = json.loads(r_ts2.stdout)["test_status"]
    assert ts2["passed"] == 12 and ts2["failed"] == 2
    assert ts2["expected_fail"] == ["tests/test_auth.py::test_refresh_race"]
    assert ts2["unexpected_fail"] == ["tests/test_core.py::test_crash"]

    # Fail-then-pass log replaces stale failed count and clears stale unexpected_fail.
    pass_log = tmp_path / "run3.log"
    pass_log.write_text("=== 3 passed in 0.11s ===\n", encoding="utf-8")
    r_ts3 = _run_cli(
        ["task", "test-status", "--store", str(store), "--cwd", str(repo), "--test-log", str(pass_log), "--json"],
        home=home,
    )
    assert r_ts3.returncode == 0
    ts3 = json.loads(r_ts3.stdout)["test_status"]
    assert ts3["passed"] == 3 and ts3["failed"] == 0 and ts3["unexpected_fail"] == []

    # Unittest log parses real test name and counts, never recording '(failures=1)' as a test ID.
    ut_log = tmp_path / "unittest.log"
    ut_log.write_text(
        "======================================================================\n"
        "FAIL: test_refresh_race (tests.test_auth.AuthTest)\n"
        "----------------------------------------------------------------------\n"
        "AssertionError: mismatch\n\n"
        "----------------------------------------------------------------------\n"
        "Ran 5 tests in 0.012s\n\n"
        "FAILED (failures=1)\n",
        encoding="utf-8",
    )
    r_ut = _run_cli(
        ["task", "test-status", "--store", str(store), "--cwd", str(repo), "--clear-expected-fail", "--test-log", str(ut_log), "--json"],
        home=home,
    )
    assert r_ut.returncode == 0
    ts_ut = json.loads(r_ut.stdout)["test_status"]
    assert ts_ut["passed"] == 4 and ts_ut["failed"] == 1
    assert ts_ut["unexpected_fail"] == ["tests.test_auth.AuthTest.test_refresh_race"]
    assert "(failures=1)" not in ts_ut["unexpected_fail"]
    assert "(failures=1)" not in ts_ut["expected_fail"]

    # handoff --no-git and --no-wip flags work cleanly.
    r_nogit = _run_cli(["handoff", "--store", str(store), "--cwd", str(repo), "--no-git", "--json"], home=home)
    assert r_nogit.returncode == 0
    p_nogit = json.loads(r_nogit.stdout)
    assert p_nogit["wip"]["git"] is None
    assert "Second task" in p_nogit["brief"]

    r_nowip = _run_cli(["handoff", "--store", str(store), "--cwd", str(repo), "--no-wip", "--no-git", "--json"], home=home)
    assert r_nowip.returncode == 0
    assert json.loads(r_nowip.stdout)["wip_included"] is False

    # Claude TaskCreate / TaskUpdate correlation via tool_use.id -> tool_result assigned IDs (42, 43),
    # and a failed TaskCreate (is_error: true) is dropped instead of becoming an open task.
    tx = tmp_path / "task_tools.jsonl"
    rows = [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_a", "name": "TaskCreate", "input": {"subject": "Migrate schema"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_a", "content": "Task #42 created successfully"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_b", "name": "TaskCreate", "input": {"subject": "Verify rollback"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_b", "content": "{\"taskId\": \"43\"}"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_dup_err", "name": "TaskCreate", "input": {"subject": "Verify rollback"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_dup_err", "is_error": True, "content": "Duplicate task"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_err", "name": "TaskCreate", "input": {"subject": "Ghost failed task"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_err", "is_error": True, "content": "Validation error"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_c", "name": "TaskUpdate", "input": {"taskId": "42", "status": "completed"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_c", "content": "Updated task 42"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_d", "name": "TaskUpdate", "input": {"taskId": "43", "status": "in_progress"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_d", "content": "Updated task 43"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_fail_upd", "name": "TaskUpdate", "input": {"taskId": "43", "status": "completed"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_fail_upd", "is_error": True, "content": "Permission denied"}]}},
    ]
    tx.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert wip_state.capture_precompact(folder, {"hook_event_name": "PreCompact", "session_id": "tc", "transcript_path": str(tx)}, session="tc") == 1
    tc_tasks = wip_state.open_tasks(folder, session="tc")
    assert len(tc_tasks) == 1 and tc_tasks[0]["text"] == "Verify rollback" and tc_tasks[0]["status"] == "in_progress"

    # Malformed PreCompact payloads fail safely with 0 crashes.
    for odd in (
        {"hook_event_name": "PreCompact", "tasks": 123, "session_id": "odd"},
        {"hook_event_name": "PreCompact", "todos": [None, {}, 99], "transcript_path": 7, "session_id": "odd"},
        {"hook_event_name": "PreCompact", "wip": "not-a-dict", "session_id": "odd"},
    ):
        r_odd = _run_cli(
            ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10"],
            home=home,
            stdin_text=json.dumps(odd),
        )
        assert r_odd.returncode == 0


def test_session_ref_preserved_multi_session_snapshot_isolation_public_and_git_index_readonly(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "multi-repo"
    _init_git_repo(repo, branch="feat/secret-branch")
    folder = ledger.book(store, "private")

    # 1. Binding a session to a project then writing session-only (no --cwd) preserves the project link!
    wip_state.add_task(folder, "Project task A", cwd=str(repo), session="sess-linked")
    wip_state.add_task(folder, "Session-only task B", session="sess-linked")
    wip_state.record_test_status(folder, summary="5 passed", session="sess-linked")
    assert {t["text"] for t in wip_state.open_tasks(folder, session="sess-linked")} == {"Project task A", "Session-only task B"}
    assert {t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo))} == {"Project task A", "Session-only task B"}
    assert wip_state.load_wip(folder, cwd=str(repo))["test_status"]["summary"] == "5 passed"

    # 2. Two sessions in one checkout: session 2's snapshot must NOT close session 1's tasks,
    #    while an explicit empty snapshot for session 1 DOES close session 1's tasks!
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s1", "todos": [{"content": "S1 work", "status": "in_progress"}]},
        session="s1",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s2", "todos": [{"content": "S2 work", "status": "open"}]},
        session="s2",
    )
    texts_both = {t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo))}
    assert {"S1 work", "S2 work"} <= texts_both

    # Explicit empty snapshot clears S1's pre_compact task without closing S2's task!
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s1", "todos": []},
        session="s1",
    )
    texts_after_clear = {t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo))}
    assert "S1 work" not in texts_after_clear
    assert "S2 work" in texts_after_clear

    # 2b. Standalone session task captured without cwd reconciles both status updates and empty snapshots with cwd!
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "session_id": "s-standalone", "todos": [
            {"content": "No-cwd task A", "status": "open"},
            {"content": "No-cwd task B", "status": "open"},
        ]},
        session="s-standalone",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-standalone", "todos": [
            {"content": "No-cwd task A", "status": "completed"},
            {"content": "No-cwd task B", "status": "in_progress"},
        ]},
        session="s-standalone",
    )
    standalone_after_upd = {t["text"] for t in wip_state.open_tasks(folder, session="s-standalone")}
    assert "No-cwd task A" not in standalone_after_upd and "No-cwd task B" in standalone_after_upd
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-standalone", "todos": []},
        session="s-standalone",
    )
    assert "No-cwd task B" not in {t["text"] for t in wip_state.open_tasks(folder, session="s-standalone")}
    assert "No-cwd task B" not in {t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo), session="s-standalone")}

    # 3. Git inspection never modifies .git/index even when a tracked file's mtime changed.
    auth_file = repo / "auth.py"
    future_t = auth_file.stat().st_mtime + 10.0
    os.utime(auth_file, (future_t, future_t))
    index_path = repo / ".git" / "index"
    before_bytes = index_path.read_bytes()
    before_mtime = index_path.stat().st_mtime_ns
    _ = handoff_cmd._git_wip(repo)
    assert index_path.read_bytes() == before_bytes
    assert index_path.stat().st_mtime_ns == before_mtime

    # 4. Signed public handoff from a dirty git checkout NEVER exposes local git metadata or WIP tasks.
    (repo / "dirty_secret_file.py").write_text("x = 1\n", encoding="utf-8")
    from coldmemory import cartridge_spec as spec
    from coldmemory.ingest import parse_source
    pub_vault = tmp_path / "pub_vault"
    pub_vault.mkdir()
    (pub_vault / "guide.md").write_text("# Public Guide\n\nPublic docs only.\n", encoding="utf-8")
    priv_key, pub_key = tmp_path / "pub.key", tmp_path / "pub.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv_key)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv_key), "-pubout", "-out", str(pub_key)], check=True, capture_output=True)
    pub_store = tmp_path / "pub_store"
    pub_store.mkdir(mode=0o700)
    bundle = spec.compile_bundle(
        pub_store, "public-guide", [parse_source(f"obsidian:{pub_vault}")], "public",
        sign_key=priv_key, policy={"mosaics": []},
    )
    spec.activate(pub_store, "public-guide", bundle.revision)

    pub_payload = handoff_cmd.build_handoff(
        pub_store,
        scope="public",
        trust_keys=[f"public={pub_key}"],
        cwd=str(repo),
    )
    assert pub_payload["wip"]["git"] is None
    assert pub_payload["wip"]["open_tasks"] == []
    assert "feat/secret-branch" not in pub_payload["brief"]
    assert "dirty_secret_file.py" not in pub_payload["brief"]


def test_pr82_cold_review_seven_defect_regressions(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "review-repo"
    _init_git_repo(repo, branch="feat/review-regressions")
    folder = ledger.book(store, "private")

    # Defect 2a: Standalone session with test_status + expected_fail (and empty tasks) preserves test_status
    # when the first project-linked task is added!
    wip_state.record_test_status(
        folder,
        summary="14 passed, 1 failed",
        expected_fail=["tests/test_auth.py::test_known"],
        session="sess-ts-only",
    )
    wip_state.add_task(folder, "First project-linked task", cwd=str(repo), session="sess-ts-only")
    merged_ts_proj = wip_state.load_wip(folder, cwd=str(repo))
    merged_ts_sess = wip_state.load_wip(folder, session="sess-ts-only")
    assert merged_ts_proj["test_status"]["summary"] == "14 passed, 1 failed"
    assert merged_ts_proj["test_status"]["expected_fail"] == ["tests/test_auth.py::test_known"]
    assert merged_ts_sess["test_status"]["summary"] == "14 passed, 1 failed"

    # Defect 2b: Standalone session task + separate project task -> no duplicate T1 IDs, and done completes standalone task!
    repo2 = tmp_path / "merge-repo"
    _init_git_repo(repo2)
    wip_state.add_task(folder, "Project T1 task", cwd=str(repo2))
    wip_state.add_task(folder, "Standalone session task", session="sess-merge")
    shown = wip_state.open_tasks(folder, cwd=str(repo2), session="sess-merge")
    ids = [t["id"] for t in shown]
    assert len(ids) == 2 and len(set(ids)) == 2, f"duplicate task IDs: {shown}"
    standalone_id = next(t["id"] for t in shown if t["text"] == "Standalone session task")
    done_task, _ = wip_state.complete_task(folder, standalone_id, cwd=str(repo2), session="sess-merge")
    assert done_task["text"] == "Standalone session task" and done_task["status"] == "done"
    assert [t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo2), session="sess-merge")] == ["Project T1 task"]
    assert [t["text"] for t in wip_state.open_tasks(folder, session="sess-merge")] == ["Project T1 task"]

    # Defect 3: SessionStart with source=compact on the ledger/push path strictly <=150 tokens even at max_tokens=300!
    for i in range(6):
        ledger.decide(folder, f"rule-{i}", f"Important standing decision number {i} for compaction budget testing.", source="owner")
    for i in range(8):
        wip_state.add_task(folder, f"Active task {i} spanning several words to test compact cap", status="in_progress" if i == 0 else "open", cwd=str(repo))
    res_ss = _run_cli(
        ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", "300"],
        home=home,
        stdin_text=json.dumps({
            "hook_event_name": "SessionStart",
            "source": "compact",
            "session_id": "ss-cap-300",
            "cwd": str(repo),
        }),
    )
    assert res_ss.returncode == 0, res_ss.stdout + res_ss.stderr
    ss_ctx = json.loads(res_ss.stdout)["hookSpecificOutput"]["additionalContext"]
    assert push.tokens(ss_ctx) <= 150, f"SessionStart(compact) exceeded 150: {push.tokens(ss_ctx)}\n{ss_ctx}"
    assert "Active task 0" in ss_ctx

    # Also verify direct push.handle(SessionStart, source=compact, now_tokens=300) with session WIP tasks and no cwd.
    wip_state.add_task(folder, "Direct session compact task", status="in_progress", session="ss-direct-300")
    _, direct_ss = push.handle(
        folder,
        {"hook_event_name": "SessionStart", "source": "compact", "session_id": "ss-direct-300"},
        now_tokens=300,
    )
    assert push.tokens(direct_ss) <= 150, f"direct SessionStart(compact) exceeded 150: {push.tokens(direct_ss)}"
    assert "Direct session compact task" in direct_ss

    # Defect 4: Strict allowlist + ISO-8601 updated_at validation + scrubbing on test_status.
    repo_sec = tmp_path / "sec-repo"
    _init_git_repo(repo_sec)
    wip_state.capture_precompact(
        folder,
        {
            "hook_event_name": "PreCompact",
            "session_id": "sec-s",
            "cwd": str(repo_sec),
            "test_status": {
                "summary": "2 passed",
                "updated_at": "api_token: canary-ts-secret-7788",
                "evil_extra_key": "bearer_token: canary-extra-9900",
                "command": "pytest --token api_token: canary-cmd-5544",
            },
        },
        session="sec-s",
    )
    wip_file = wip_state._proj_path(folder, str(repo_sec))
    disk_raw = wip_file.read_text(encoding="utf-8")
    assert "canary-ts-secret-7788" not in disk_raw
    assert "canary-extra-9900" not in disk_raw
    assert "canary-cmd-5544" not in disk_raw
    assert "evil_extra_key" not in disk_raw
    sec_ts = wip_state.load_wip(folder, cwd=str(repo_sec))["test_status"]
    assert set(sec_ts.keys()) == {"summary", "command", "passed", "failed", "expected_fail", "unexpected_fail", "updated_at"}
    assert wip_state._ISO_TS_RE.fullmatch(sec_ts["updated_at"])

    # Defect 6: Unittest dotted expected-failure matching (`test_known` matches `pkg.mod.TestCase.test_known`).
    ut_dotted = (
        "======================================================================\n"
        "FAIL: test_known (pkg.mod.TestCase)\n"
        "----------------------------------------------------------------------\n"
        "AssertionError: expected wip failure\n\n"
        "----------------------------------------------------------------------\n"
        "Ran 4 tests in 0.005s\n\n"
        "FAILED (failures=1)\n"
    )
    parsed_ut = wip_state.parse_test_log(ut_dotted, expected_fail=["test_known"])
    assert parsed_ut["passed"] == 3 and parsed_ut["failed"] == 1
    assert parsed_ut["expected_fail"] == ["test_known"]
    assert parsed_ut["unexpected_fail"] == []

    # Defect 7: Untracked directory with 3 files reports 3 untracked files (--untracked-files=all).
    repo_untracked = tmp_path / "untracked-repo"
    _init_git_repo(repo_untracked)
    new_dir = repo_untracked / "new_pkg"
    new_dir.mkdir()
    for name in ("a.py", "b.py", "c.py"):
        (new_dir / name).write_text("x = 1\n", encoding="utf-8")
    git_u = handoff_cmd._git_wip(repo_untracked)
    assert git_u["untracked"] == 3
    assert {"new_pkg/a.py", "new_pkg/b.py", "new_pkg/c.py"} <= set(git_u["files"])

    # Defect 5: Tight --max-tokens 120 handoff with long Git paths preserves locked decision!
    repo_tight = tmp_path / "tight-repo"
    _init_git_repo(repo_tight)
    deep = repo_tight / "very_long_subsystem_directory_alpha" / "nested_component_beta" / "implementation_gamma"
    deep.mkdir(parents=True)
    for i in range(10):
        (deep / f"long_generated_module_filename_number_{i:02d}.py").write_text("v = 1\n", encoding="utf-8")
    tight_store = tmp_path / "tight_store"
    tight_folder = ledger.book(tight_store, "private")
    ledger.decide(tight_folder, "cash-lock", "Keep cash spend zero.", locked=True, source="owner")
    tight_payload = handoff_cmd.build_handoff(tight_store, cwd=str(repo_tight), max_tokens=120)
    assert tight_payload["estimated_tokens"] <= 120
    assert "cash-lock" in tight_payload["brief"]
    assert "Keep cash spend zero." in tight_payload["brief"]


def test_pr82_round2_eight_final_polish_regressions(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"
    repo = tmp_path / "r2-repo"
    _init_git_repo(repo, branch="feat/r2-polish")
    folder = ledger.book(store, "private")

    # Finding 1: Persist native_id across PreCompact so rotated-tail TaskUpdate renames & completes saved task!
    tx1 = tmp_path / "tail1.jsonl"
    tx1.write_text(
        "".join(
            json.dumps(r) + "\n"
            for r in [
                {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_1", "name": "TaskCreate", "input": {"subject": "Initial schema task"}}]}},
                {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "Task #42 created"}]}},
            ]
        ),
        encoding="utf-8",
    )
    assert wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-nid", "transcript_path": str(tx1)},
        session="s-nid",
    ) == 1
    saved1 = wip_state.open_tasks(folder, cwd=str(repo), session="s-nid")
    assert len(saved1) == 1 and saved1[0]["native_id"] == "42" and saved1[0]["text"] == "Initial schema task"

    # Tail rotated: TaskCreate is gone, only TaskUpdate with taskId=42 remains -> renames in place!
    tx2 = tmp_path / "tail2.jsonl"
    tx2.write_text(
        "".join(
            json.dumps(r) + "\n"
            for r in [
                {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_2", "name": "TaskUpdate", "input": {"taskId": "42", "subject": "Renamed schema task", "status": "in_progress"}}]}},
                {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_2", "content": "Updated task 42"}]}},
            ]
        ),
        encoding="utf-8",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-nid", "transcript_path": str(tx2)},
        session="s-nid",
    )
    saved2 = wip_state.open_tasks(folder, cwd=str(repo), session="s-nid")
    assert len(saved2) == 1
    assert saved2[0]["text"] == "Renamed schema task"
    assert saved2[0]["status"] == "in_progress"
    assert saved2[0]["native_id"] == "42"

    # Tail rotated again: TaskUpdate marks taskId=42 completed -> closes saved task!
    tx3 = tmp_path / "tail3.jsonl"
    tx3.write_text(
        "".join(
            json.dumps(r) + "\n"
            for r in [
                {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_3", "name": "TaskUpdate", "input": {"taskId": "42", "status": "completed"}}]}},
                {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu_3", "content": "Completed task 42"}]}},
            ]
        ),
        encoding="utf-8",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-nid", "transcript_path": str(tx3)},
        session="s-nid",
    )
    assert wip_state.open_tasks(folder, cwd=str(repo), session="s-nid") == []

    # Finding 2: Nonempty malformed snapshot is ignored and NEVER closes captured tasks; explicit [] does clear!
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-mal", "todos": [{"content": "Keep me alive", "status": "in_progress"}]},
        session="s-mal",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-mal", "todos": [None, {}, 123]},
        session="s-mal",
    )
    assert [t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo), session="s-mal")] == ["Keep me alive"]

    tx_mal = tmp_path / "mal_todo.jsonl"
    tx_mal.write_text(
        json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu_m", "name": "TodoWrite", "input": {"todos": [None, {"content": ""}]}}]}}) + "\n",
        encoding="utf-8",
    )
    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-mal", "transcript_path": str(tx_mal)},
        session="s-mal",
    )
    assert [t["text"] for t in wip_state.open_tasks(folder, cwd=str(repo), session="s-mal")] == ["Keep me alive"]

    wip_state.capture_precompact(
        folder,
        {"hook_event_name": "PreCompact", "cwd": str(repo), "session_id": "s-mal", "todos": []},
        session="s-mal",
    )
    assert wip_state.open_tasks(folder, cwd=str(repo), session="s-mal") == []

    # Finding 3: Merging standalone session test_status into newer project test_status preserves/unions expected_fail!
    repo_ef = tmp_path / "ef-repo"
    _init_git_repo(repo_ef)
    wip_state.record_test_status(
        folder,
        summary="3 passed, 1 failed",
        expected_fail=["tests/test_a.py::test_sess_only"],
        session="s-ef-merge",
    )
    # Force an older timestamp on standalone session so project test_status is strictly newer.
    sess_file = wip_state._sess_path(folder, "s-ef-merge")
    sess_data = json.loads(sess_file.read_text(encoding="utf-8"))
    sess_data["test_status"]["updated_at"] = "2026-01-01T00:00:00Z"
    sess_file.write_text(json.dumps(sess_data), encoding="utf-8")
    wip_state._STATE_CACHE.clear()

    proj_log = (
        "FAILED tests/test_a.py::test_sess_only - standalone expected\n"
        "FAILED tests/test_b.py::test_proj_only - project expected\n"
        "FAILED tests/test_c.py::test_real_bug - unexpected\n"
        "=== 10 passed, 3 failed in 0.20s ===\n"
    )
    parsed_proj = wip_state.parse_test_log(proj_log, expected_fail=["tests/test_b.py::test_proj_only"])
    wip_state.record_test_status(
        folder,
        summary=parsed_proj["summary"],
        passed=parsed_proj["passed"],
        failed=parsed_proj["failed"],
        expected_fail=parsed_proj["expected_fail"],
        unexpected_fail=parsed_proj["unexpected_fail"],
        cwd=str(repo_ef),
    )
    wip_state.add_task(folder, "Link session to project", cwd=str(repo_ef), session="s-ef-merge")
    merged_ef = wip_state.load_wip(folder, cwd=str(repo_ef))["test_status"]
    assert set(merged_ef["expected_fail"]) == {"tests/test_a.py::test_sess_only", "tests/test_b.py::test_proj_only"}
    assert merged_ef["unexpected_fail"] == ["tests/test_c.py::test_real_bug"]

    # Finding 4: Unconditional <=150-token cap on SessionStart(source=compact) even with ZERO open tasks!
    notask_store = tmp_path / "notask_store"
    notask_folder = ledger.book(notask_store, "private")
    repo_notask = tmp_path / "notask-repo"
    _init_git_repo(repo_notask)
    for i in range(6):
        ledger.decide(
            notask_folder,
            f"standing-rule-{i}",
            f"Important standing owner decision number {i} that spans many words for compact cap testing.",
            source="owner",
        )
    r_nt_hook = _run_cli(
        ["hook", "--store", str(notask_store), "--local-unsigned", "--deadline", "10", "--max-tokens", "300"],
        home=home,
        stdin_text=json.dumps({
            "hook_event_name": "SessionStart",
            "source": "compact",
            "session_id": "ss-notask-hook",
            "cwd": str(repo_notask),
        }),
    )
    assert r_nt_hook.returncode == 0, r_nt_hook.stdout + r_nt_hook.stderr
    nt_hook_ctx = json.loads(r_nt_hook.stdout)["hookSpecificOutput"]["additionalContext"]
    assert nt_hook_ctx and push.tokens(nt_hook_ctx) <= 150, f"hook SessionStart(compact) no-task exceeded 150: {push.tokens(nt_hook_ctx)}"

    _, nt_direct_ctx = push.handle(
        notask_folder,
        {"hook_event_name": "SessionStart", "source": "compact", "session_id": "ss-notask-direct", "cwd": str(repo_notask)},
        now_tokens=300,
    )
    assert nt_direct_ctx and push.tokens(nt_direct_ctx) <= 150, f"direct SessionStart(compact) no-task exceeded 150: {push.tokens(nt_direct_ctx)}"

    # Finding 5: Locked decision core quote+citation survives when why_not reasons exceed --max-tokens 120!
    why_store = tmp_path / "why_store"
    why_folder = ledger.book(why_store, "private")
    ledger.decide(
        why_folder,
        "zero-deps",
        "Stay pure Python stdlib.",
        locked=True,
        source="owner",
        why_not=[
            "Third-party dependency alpha brings heavy native build chains and breaks air-gapped installs across every developer laptop and CI container image.",
            "Third-party dependency beta introduces transitive supply-chain churn and violates our zero-dependency packaging invariant across releases.",
        ],
    )
    why_payload = handoff_cmd.build_handoff(why_store, cwd=str(repo_notask), max_tokens=120)
    assert why_payload["estimated_tokens"] <= 120
    assert "zero-deps" in why_payload["brief"]
    assert "Stay pure Python stdlib." in why_payload["brief"]
    assert "Third-party dependency beta" not in why_payload["brief"]

    # Finding 6: Bounded streaming git status & git_status: unavailable instead of false clean working tree!
    repo_many = tmp_path / "many-repo"
    _init_git_repo(repo_many)
    for i in range(15):
        (repo_many / f"untracked_module_{i:02d}.py").write_text("x = 1\n", encoding="utf-8")
    rc_b, text_b, trunc_b = handoff_cmd._git_run_bounded(repo_many, "status", "--porcelain=v1", "--untracked-files=all", max_bytes=64)
    assert rc_b == 0 and trunc_b is True and len(text_b.encode("utf-8")) <= 64

    for fake_ret in ((128, "", False), (None, "", False)):
        monkeypatch.setattr(handoff_cmd, "_git_run_bounded", lambda *a, _r=fake_ret, **kw: _r)
        gw = handoff_cmd._git_wip(repo_many)
        assert gw["status_available"] is False
        assert gw["git_status"] == "unavailable"
        assert gw["dirty"] is None
        unavail_payload = handoff_cmd.build_handoff(why_store, cwd=str(repo_many), max_tokens=300)
        assert "git_status: unavailable" in unavail_payload["brief"]
        assert "clean working tree" not in unavail_payload["brief"]
    monkeypatch.undo()

    # Finding 7: TOCTOU-safe _read_cached_entry rejects symlink & FIFO without blocking, and invalidates on inode swap!
    wip_file = wip_state._proj_path(folder, str(repo))
    wip_state.add_task(folder, "Cache v1", cwd=str(repo))
    _, st1 = wip_state._read_cached_entry(wip_file)
    assert st1 is not None and any(t["text"] == "Cache v1" for t in st1["tasks"])
    # Atomic inode replacement updates cache immediately.
    wip_state.add_task(folder, "Cache v2", cwd=str(repo))
    _, st2 = wip_state._read_cached_entry(wip_file)
    assert st2 is not None and any(t["text"] == "Cache v2" for t in st2["tasks"])
    # Symlink rejected.
    sym_f = tmp_path / "sym_wip.json"
    sym_f.symlink_to(wip_file)
    assert wip_state._read_cached_entry(sym_f) == (None, None)
    # FIFO rejected immediately without blocking!
    fifo_f = tmp_path / "fifo_wip.json"
    os.mkfifo(fifo_f, 0o600)
    t_fifo = time.perf_counter()
    assert wip_state._read_cached_entry(fifo_f) == (None, None)
    assert (time.perf_counter() - t_fifo) < 0.5

    # Finding 8: Dead _load_one_file removed & 0 em dashes across all touched files.
    assert not hasattr(wip_state, "_load_one_file")
    for rel in (
        "coldmemory/wip_state.py",
        "coldmemory/handoff_cmd.py",
        "coldmemory/push.py",
        "coldmemory/hook_cmd.py",
        "coldmemory/card_router.py",
        "coldmemory/watch_socket.py",
        "coldmemory/__main__.py",
        "tests/test_wip_handoff_and_compact_tasks.py",
    ):
        assert "\u2014" not in (ROOT / rel).read_text(encoding="utf-8"), f"em dash found in {rel}"
