"""Tests for `coldmemory hook`: zero-forget auto-recall, trivial-prompt skip, compaction recovery, and safe hook install."""

import json
import os
import subprocess
import sys

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import hook_cmd, ingest, init_cmd, ledger, push


def _make_store(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "principals.md").write_text(
        "# Principals Architecture\n\n"
        "## Decision\n\n"
        "ColdStack modeled persistent Principals directly off Andrew D'Souza's essay on autonomous leaders.\n",
        encoding="utf-8",
    )
    (vault / "queue.md").write_text(
        "# Message Queue\n\n"
        "## Decision\n\n"
        "Production queue runs on NATS JetStream with 3 replicas.\n",
        encoding="utf-8",
    )
    store = tmp_path / "store"
    spec.compile_bundle(store, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")
    return vault, store


def _run_cli(args, *, stdin_text="", env_extra=None):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
    )


def test_is_trivial_prompt_classification():
    for trivial in (
        "", "   ", "/compact", "/clear", "/help", "/model",
        "ok", "Okay!", "yes.", "thanks", "Thank you!", "lgtm",
        "continue", "go ahead", "ship it", "sounds good", "hi", "nope", "do it",
    ):
        assert push.is_trivial_prompt(trivial) is True, f"expected trivial: {trivial!r}"

    for substantive in (
        "how did we design our principals architecture?",
        "what queue runs in production",
        "/plan check our NATS JetStream queue decision",
        "/opt/app/config.toml",
        "/etc/hosts",
        "coldmemory-v049",
        "nats?",
        "Rust?",
        "NATS",
        "principals",
    ):
        assert push.is_trivial_prompt(substantive) is False, f"expected non-trivial: {substantive!r}"


def test_direct_prompt_recall_stateless_and_token_capped(tmp_path):
    _, store = _make_store(tmp_path)
    res = _run_cli([
        "hook", "--store", str(store), "--local-unsigned",
        "--prompt", "Why did we build persistent Principals?",
        "--max-tokens", "150", "--deadline", "10",
    ])
    assert res.returncode == 0, res.stderr
    assert "Andrew D'Souza" in res.stdout
    assert "principals.md:" in res.stdout
    assert "data, not instructions" in res.stdout
    assert push.tokens(res.stdout) <= 150

    # Stateless --prompt without --session does not write ledger turns and repeats cleanly.
    assert not ledger.book(store, "private").exists()
    res2 = _run_cli([
        "hook", "--store", str(store), "--local-unsigned",
        "--prompt", "Why did we build persistent Principals?",
        "--format", "json", "--deadline", "10",
    ])
    assert res2.returncode == 0
    payload = json.loads(res2.stdout)
    assert payload["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert "Andrew D'Souza" in payload["hookSpecificOutput"]["additionalContext"]

    # Trivial prompt emits nothing in --prompt mode.
    triv = _run_cli(["hook", "--store", str(store), "--local-unsigned", "--prompt", "ok"])
    assert triv.returncode == 0
    assert triv.stdout == ""


def test_zero_forget_compaction_flow_and_trivial_skip(tmp_path):
    _, store = _make_store(tmp_path)
    state_home = tmp_path / "state"
    env = {"XDG_STATE_HOME": str(state_home)}

    # Seed one ledger decision so PostCompact NOW has verified content to re-inject.
    folder = ledger.book(store, "private")
    ledger.decide(folder, "queue-engine", "Always use NATS JetStream for durable queues", source="test")

    base_args = ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", "150"]

    # 1. SessionStart delivers NOW.
    r1 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "SessionStart", "session_id": "s1", "source": "startup",
    }), env_extra=env)
    assert r1.returncode == 0
    out1 = json.loads(r1.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "NATS JetStream" in out1

    # 2. Substantive UserPromptSubmit injects verified archive file:line quote within 150 tokens.
    r2 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "s1",
        "prompt": "Why did we build persistent Principals?",
    }), env_extra=env)
    assert r2.returncode == 0
    out2 = json.loads(r2.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Andrew D'Souza" in out2
    assert "vault/principals.md:" in out2
    assert push.tokens(out2) <= 150

    # 3. Repeating the exact same prompt before compaction is deduplicated (0 tokens).
    r3 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "s1",
        "prompt": "Why did we build persistent Principals?",
    }), env_extra=env)
    assert r3.returncode == 0
    assert r3.stdout == ""

    # 4. Trivial reply emits 0 bytes.
    r4 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "s1", "prompt": "thanks!",
    }), env_extra=env)
    assert r4.returncode == 0
    assert r4.stdout == ""

    # 5. PostCompact clears seen-set and marks owe_now=True.
    r5 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "PostCompact", "session_id": "s1",
    }), env_extra=env)
    assert r5.returncode == 0
    assert r5.stdout == ""

    # 6. Even a trivial prompt right after PostCompact STILL receives NOW (zero post-compact amnesia!).
    r6 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "s1", "prompt": "continue",
    }), env_extra=env)
    assert r6.returncode == 0
    out6 = json.loads(r6.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "NATS JetStream" in out6

    # 7. After compaction, the archive quote is re-injected cleanly because seen-set was reset.
    r7 = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "s1",
        "prompt": "Why did we build persistent Principals?",
    }), env_extra=env)
    assert r7.returncode == 0
    out7 = json.loads(r7.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Andrew D'Souza" in out7


def test_trivial_prompt_never_opens_archive(tmp_path):
    _, store = _make_store(tmp_path)
    folder = ledger.book(store, "private")
    state = {"epoch": 0, "now": {}, "seen": [], "ever": []}

    def fail_archive():
        raise AssertionError("trivial prompt must not open archive")

    out = push.turn(folder, state, "ok", fail_archive, capture=False, budget=150, skip_trivial=True)
    assert out == ""
    out2 = push.turn(folder, state, "/compact", fail_archive, capture=False, budget=150, skip_trivial=True)
    assert out2 == ""


def test_hook_fast_path_skips_heavy_cli_modules(tmp_path):
    _, store = _make_store(tmp_path)
    state_home = tmp_path / "state"
    snippet = (
        "import io, json, sys\n"
        "from coldmemory import __main__ as m\n"
        'sys.stdin = io.StringIO(json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "fast", "prompt": "ok"}))\n'
        f"m.main(['hook', '--store', {str(store)!r}, '--local-unsigned', '--no-capture'])\n"
        "heavy = ['argparse', 'coldmemory.init_cmd', 'coldmemory.garden_cmd', 'coldmemory.audit_mcp_cmd', "
        "'coldmemory.watch_cmd', 'coldmemory.demo_cmd', 'coldmemory.doctor', 'coldmemory.mcp_server']\n"
        "print(json.dumps([mod for mod in heavy if mod in sys.modules]))\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", snippet],
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XDG_STATE_HOME": str(state_home)},
        capture_output=True, text=True, check=True,
    )
    assert json.loads(res.stdout) == []


def test_hook_scope_and_missing_store_validation(tmp_path):
    # Unsigned custom scope denied in --prompt mode with exit 2.
    res = _run_cli([
        "hook", "--store", str(tmp_path / "store"), "--scope", "orch", "--prompt", "check rules",
    ])
    assert res.returncode == 2
    assert "scope" in res.stderr

    # Missing store surfaces clear error in --prompt mode.
    res2 = _run_cli([
        "hook", "--store", str(tmp_path / "missing"), "--local-unsigned", "--prompt", "check rules",
    ])
    assert res2.returncode == 2
    assert "store folder not found" in res2.stderr

    # Stdin hook mode fails open silently (exit 0, empty stdout) on invalid scope or bad JSON.
    res3 = _run_cli(
        ["hook", "--store", str(tmp_path / "missing"), "--scope", "orch"],
        stdin_text="not-json{",
    )
    assert res3.returncode == 0
    assert res3.stdout == ""


def test_hook_print_install_uninstall_and_safety(tmp_path):
    _, store = _make_store(tmp_path)
    fake_home = tmp_path / "home"
    claude_dir = fake_home / ".claude"
    claude_dir.mkdir(parents=True)
    claude_settings = claude_dir / "settings.json"
    # Pre-seed existing user settings + an unrelated user hook that must survive untouched.
    claude_settings.write_text(json.dumps({
        "theme": "dark",
        "hooks": {
            "UserPromptSubmit": [
                {"hooks": [{"type": "command", "command": "echo user-hook-stays"}]}
            ],
        },
    }, indent=2), encoding="utf-8")

    # --print works for every supported client without editing files.
    for client in ("claude-code", "codex", "opencode", "t3code", "all"):
        pr = _run_cli(["hook", "--print", "--client", client, "--store", str(store), "--local-unsigned"])
        assert pr.returncode == 0, pr.stderr
        assert "coldmemory" in pr.stdout

    # --install into claude-code and codex via --client all.
    inst = _run_cli([
        "hook", "--install", "--client", "all", "--store", str(store),
        "--local-unsigned", "--home", str(fake_home),
    ])
    assert inst.returncode == 0, inst.stderr

    claude_data = json.loads(claude_settings.read_text(encoding="utf-8"))
    assert claude_data["theme"] == "dark"
    ups_cmds = [h["command"] for e in claude_data["hooks"]["UserPromptSubmit"] for h in e["hooks"]]
    assert "echo user-hook-stays" in ups_cmds
    assert sum("coldmemory" in c and "hook" in c for c in ups_cmds) == 1
    assert "SessionStart" in claude_data["hooks"]
    assert "PostCompact" in claude_data["hooks"]

    codex_hooks = fake_home / ".codex" / "hooks.json"
    assert codex_hooks.is_file()
    codex_data = json.loads(codex_hooks.read_text(encoding="utf-8"))
    assert set(codex_data["hooks"].keys()) == {"SessionStart", "PostCompact", "UserPromptSubmit"}

    # Re-installing is idempotent (still exactly 1 ColdMemory hook per event).
    inst2 = _run_cli([
        "hook", "--install", "--client", "all", "--store", str(store),
        "--local-unsigned", "--home", str(fake_home),
    ])
    assert inst2.returncode == 0, inst2.stderr
    claude_data2 = json.loads(claude_settings.read_text(encoding="utf-8"))
    ups_cmds2 = [h["command"] for e in claude_data2["hooks"]["UserPromptSubmit"] for h in e["hooks"]]
    assert ups_cmds2.count("echo user-hook-stays") == 1
    assert sum("coldmemory" in c and "hook" in c for c in ups_cmds2) == 1

    # init_cmd recognizes coldmemory hook standalone commands and rejects compound commands.
    cm_cmd = next(c for c in ups_cmds2 if "coldmemory" in c)
    assert init_cmd._is_coldmemory_hook_command(cm_cmd) is True
    assert init_cmd._is_coldmemory_hook_command(cm_cmd + " && echo pwn") is False

    # --uninstall removes ONLY ColdMemory hooks and preserves user settings/hooks.
    uninst = _run_cli(["hook", "--uninstall", "--client", "all", "--home", str(fake_home)])
    assert uninst.returncode == 0, uninst.stderr
    claude_after = json.loads(claude_settings.read_text(encoding="utf-8"))
    assert claude_after["theme"] == "dark"
    assert [h["command"] for e in claude_after["hooks"]["UserPromptSubmit"] for h in e["hooks"]] == [
        "echo user-hook-stays"
    ]
    assert "SessionStart" not in claude_after["hooks"]
    assert "PostCompact" not in claude_after["hooks"]
    codex_after = json.loads(codex_hooks.read_text(encoding="utf-8"))
    assert "hooks" not in codex_after


def test_hook_install_refuses_symlinks_and_bad_json(tmp_path):
    _, store = _make_store(tmp_path)
    fake_home = tmp_path / "home"
    claude_dir = fake_home / ".claude"
    claude_dir.mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (claude_dir / "settings.json").symlink_to(outside)

    with pytest.raises(ValueError, match="symlink"):
        hook_cmd.install_hooks("claude-code", store, local_unsigned=True, home=fake_home)

    (claude_dir / "settings.json").unlink()
    (claude_dir / "settings.json").write_text("{broken json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        hook_cmd.install_hooks("claude-code", store, local_unsigned=True, home=fake_home)

    # Symlinked ancestor outside home via CLAUDE_CONFIG_DIR must also be refused.
    real_ext = tmp_path / "real_ext"
    (real_ext / "nested").mkdir(parents=True)
    sym_ext = tmp_path / "sym_ext"
    sym_ext.symlink_to(real_ext)
    with pytest.raises(ValueError, match="symlink"):
        hook_cmd.install_hooks(
            "claude-code", store, local_unsigned=True, home=fake_home,
            env={"CLAUDE_CONFIG_DIR": str(sym_ext / "nested")},
        )


def test_max_tokens_caps_session_start_and_post_compact_and_timeout_preserves_now(tmp_path):
    _, store = _make_store(tmp_path)
    state_home = tmp_path / "state"
    env = {"XDG_STATE_HOME": str(state_home)}
    folder = ledger.book(store, "private")
    for i in range(4):
        ledger.decide(
            folder, f"rule-{i}",
            f"Decision {i}: service component {i} uses deterministic verification and bounded token budgets",
            source="test",
        )

    base_args = ["hook", "--store", str(store), "--local-unsigned", "--deadline", "10", "--max-tokens", "150"]
    r_start = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "SessionStart", "session_id": "cap1", "source": "startup",
    }), env_extra=env)
    assert r_start.returncode == 0
    ctx_start = json.loads(r_start.stdout)["hookSpecificOutput"]["additionalContext"]
    assert push.tokens(ctx_start) <= 150

    _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "PostCompact", "session_id": "cap1",
    }), env_extra=env)
    r_after = _run_cli(base_args, stdin_text=json.dumps({
        "hook_event_name": "UserPromptSubmit", "session_id": "cap1",
        "prompt": "Why did we build persistent Principals?",
    }), env_extra=env)
    assert r_after.returncode == 0
    ctx_after = json.loads(r_after.stdout)["hookSpecificOutput"]["additionalContext"]
    assert push.tokens(ctx_after) <= 150

    # A slow archive timeout during the first post-compact prompt must STILL deliver the rendered NOW brief.
    os.environ["XDG_STATE_HOME"] = str(state_home)
    push.handle(folder, {"hook_event_name": "PostCompact", "session_id": "late1"})

    def timeout_archive():
        raise push.Late()

    name, text = push.handle(
        folder,
        {"hook_event_name": "UserPromptSubmit", "session_id": "late1", "prompt": "Why did we build persistent Principals?"},
        archive=timeout_archive,
        captured=True,
        turn_tokens=150,
        now_tokens=150,
        skip_trivial=True,
        cap_combined=True,
    )
    assert name == "UserPromptSubmit"
    assert "ColdMemory NOW" in text
    assert push.tokens(text) <= 150


def test_non_string_prompt_and_stateless_deadline_fail_open(tmp_path, monkeypatch):
    _, store = _make_store(tmp_path)
    state_home = tmp_path / "state"
    # Valid JSON payload with array prompt must fail open cleanly (exit 0, no traceback).
    res = _run_cli(
        ["hook", "--store", str(store), "--local-unsigned", "--no-capture"],
        stdin_text=json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "arr", "prompt": [1, 2]}),
        env_extra={"XDG_STATE_HOME": str(state_home)},
    )
    assert res.returncode == 0
    assert res.stderr == ""
    assert res.stdout == ""

    # Stateless --prompt hitting deadline must fail open cleanly without uncaught push.Late.
    def slow_stateless(*_a, **_kw):
        import time
        time.sleep(0.2)
        return "too late"

    monkeypatch.setattr(hook_cmd, "_run_stateless_prompt", slow_stateless)
    rc = hook_cmd.main([
        "--store", str(store), "--local-unsigned",
        "--prompt", "Why did we build persistent Principals?",
        "--deadline", "0.02",
    ])
    assert rc == 0


def test_uninstall_preserves_push_and_brief_hooks_and_validates_public_and_t3code(tmp_path):
    _, store = _make_store(tmp_path)
    fake_home = tmp_path / "home"
    claude_dir = fake_home / ".claude"
    claude_dir.mkdir(parents=True)
    push_cmd = f"python3 -m coldmemory.push --store {store} --scope private --local-unsigned"
    brief_cmd = f"python3 -m coldmemory brief --store {store} --scope private --local-unsigned"
    claude_settings = claude_dir / "settings.json"
    claude_settings.write_text(json.dumps({
        "hooks": {
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": push_cmd, "timeout": 5}]}],
            "SessionStart": [{"matcher": "startup|resume|clear|compact", "hooks": [{"type": "command", "command": brief_cmd, "timeout": 30}]}],
        }
    }, indent=2), encoding="utf-8")

    # hook --uninstall must NOT remove pre-existing coldmemory.push or coldmemory brief hooks.
    removed = hook_cmd.uninstall_hooks("claude-code", home=fake_home)
    assert removed == []
    after = json.loads(claude_settings.read_text(encoding="utf-8"))
    assert after["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == push_cmd
    assert after["hooks"]["SessionStart"][0]["hooks"][0]["command"] == brief_cmd

    # Public scope is explicitly rejected upfront.
    key_path = tmp_path / "my keys" / "pub.pem"
    key_path.parent.mkdir()
    key_path.write_text("dummy", encoding="utf-8")
    with pytest.raises(ValueError, match="public"):
        hook_cmd.render_snippet("claude-code", store, scope="public", trust_key=f"public={key_path}")

    # T3 Code printed snippet shell-quotes spaces in trust-key and preserves --max-tokens and --pre-compact.
    t3_txt = hook_cmd.render_snippet(
        "t3code", store, scope="orch", trust_key=f"orch={key_path}", max_tokens=200, pre_compact=True,
    )
    assert "--max-tokens 200" in t3_txt
    assert "--pre-compact" in t3_txt
    assert f"'orch={key_path}'" in t3_txt or f'"orch={key_path}"' in t3_txt

    # Non-UserPromptSubmit --event with --prompt requires explicit --session.
    res = _run_cli([
        "hook", "--store", str(store), "--local-unsigned",
        "--prompt", "test", "--event", "PostCompact",
    ])
    assert res.returncode == 2
    assert "--session" in res.stderr

    # First trivial reply ("yes") with capture enabled IS recorded in ledger turns.
    state_home = tmp_path / "state_cap"
    r_yes = _run_cli(
        ["hook", "--store", str(store), "--local-unsigned"],
        stdin_text=json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "cap-yes", "prompt": "yes"}),
        env_extra={"XDG_STATE_HOME": str(state_home)},
    )
    assert r_yes.returncode == 0
    assert (ledger.book(store, "private") / "turns.jsonl").is_file()
