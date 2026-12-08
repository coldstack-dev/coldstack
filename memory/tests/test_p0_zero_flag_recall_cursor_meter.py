"""Zero-flag private default, Cursor auto-recall hook, context meter, `coldmemory recall`, and the Python API."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import coldmemory
from coldmemory import cartridge_spec as spec
from coldmemory import hook_cmd, ingest, init_cmd, ledger, push, scope_keys
from coldmemory.mcp_server import Server, resolve_unsigned

ROOT = Path(__file__).resolve().parents[1]
PROMPT = "Why did we build persistent Principals?"


def _vault(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "principals.md").write_text(
        "# Principals Architecture\n\n## Decision\n\n"
        "ColdStack modeled persistent Principals directly off Andrew D'Souza's essay on autonomous leaders.\n",
        encoding="utf-8")
    (vault / "queue.md").write_text(
        "# Message Queue\n\n## Decision\n\nProduction queue runs on NATS JetStream with 3 replicas.\n", encoding="utf-8")
    return vault


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "store"
    spec.compile_bundle(path, "notes", [ingest.Source("obsidian", "vault", str(_vault(tmp_path)))], "private")
    return path


@pytest.fixture
def signed_store(tmp_path, store):
    key = scope_keys.generate(tmp_path, "private")
    spec.compile_bundle(store, "signed", [ingest.Source("obsidian", "vault", str(tmp_path / "vault"))], "private",
                        sign_key=key / "sign.pem", policy={"mosaics": []})
    return store, key / "trust.pem"


def _env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("COLD_ALLOWED_SCOPES", "XDG_DATA_HOME")}
    return env | {"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"} | extra


def _cli(args, *, stdin_text="", **extra):
    return subprocess.run([sys.executable, "-B", "-m", "coldmemory", *args], input=stdin_text, capture_output=True,
                          text=True, env=_env(**extra), timeout=60)


def test_local_default_fails_closed(store, signed_store, tmp_path):
    unsigned = tmp_path / "plain"
    spec.compile_bundle(unsigned, "notes", [ingest.Source("obsidian", "vault", str(tmp_path / "vault"))], "private")
    assert spec.local_default(unsigned, ["private"], env={}) is True
    assert spec.local_default(unsigned, ["private"], ["private=/k.pem"], env={}) is False
    assert spec.local_default(unsigned, ["private"], require_signed=True, env={}) is False
    assert spec.local_default(unsigned, ["public"], env={}) is False
    assert spec.local_default(unsigned, ["orch"], env={}) is False
    assert spec.local_default(unsigned, ["private", "orch"], env={}) is False
    assert spec.local_default(unsigned, ["private"], env={"COLD_ALLOWED_SCOPES": "public,private"}) is False
    assert spec.local_default(unsigned, ["private"], env={"COLD_ALLOWED_SCOPES": "orch"}) is True
    assert spec.local_default(tmp_path / "missing", ["private"], env={}) is False
    signed, _ = signed_store
    assert spec.local_default(signed, ["private"], env={}) is False
    assert resolve_unsigned(unsigned, ["private:rw,auto", "orch:ro,auto"]) is False
    with pytest.raises(ValueError, match="cannot be combined"):
        resolve_unsigned(unsigned, ["private"], local_unsigned=True, require_signed=True)


def test_server_class_default_stays_strict(store):
    with pytest.raises(ValueError):
        Server(store)
    assert "notes" in Server(store, local_unsigned=resolve_unsigned(store, ["private"])).memory_list_cartridges()


def test_zero_flag_cli_ask_status_brief_and_mcp(store):
    asked = _cli(["ask", "--store", str(store), "Which queue runs in production?"])
    assert asked.returncode == 0, asked.stderr
    assert "NATS JetStream" in asked.stdout
    assert _cli(["status", "--store", str(store)]).returncode == 0
    brief = _cli(["brief", "--store", str(store), "--scope", "private"])
    assert brief.returncode == 0, brief.stderr
    assert "L0 brief (private)" in brief.stdout
    calls = [{"jsonrpc": "2.0", "id": 1, "method": "ping"},
             {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "memory_ask", "arguments": {"query": "Which queue runs in production?"}}}]
    mcp = _cli(["mcp", "--store", str(store)], stdin_text="".join(json.dumps(c) + "\n" for c in calls))
    assert mcp.returncode == 0, mcp.stderr
    replies = [json.loads(line) for line in mcp.stdout.splitlines()]
    assert replies[0]["result"] == {} and "NATS JetStream" in replies[1]["result"]["content"][0]["text"]


def test_zero_flag_never_downgrades(store, signed_store):
    signed, trust = signed_store
    for args in (["ask", "--store", str(signed), "queue?"], ["status", "--store", str(signed)],
                 ["recall", "--store", str(signed), "queue?"]):
        done = _cli(args)
        assert done.returncode != 0 and "trust-key" in done.stderr, (args, done.stdout, done.stderr)
    with_key = _cli(["ask", "--store", str(signed), "--trust-key", f"private={trust}", "Which queue runs?"])
    assert with_key.returncode == 0, with_key.stderr
    mcp = _cli(["mcp", "--store", str(signed)], stdin_text='{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    assert mcp.returncode == 2 and mcp.stdout == ""
    hook = _cli(["hook", "--store", str(signed), "--prompt", PROMPT])
    assert hook.returncode == 2 and "scope" in hook.stderr


def test_signed_flag_and_other_scopes_refuse_the_default(tmp_path):
    plain = tmp_path / "plain"
    spec.compile_bundle(plain, "notes", [ingest.Source("obsidian", "vault", str(_vault(tmp_path)))], "private")
    for args in (["ask", "--store", str(plain), "--require-signed", "queue?"],
                 ["status", "--store", str(plain), "--signed"],
                 ["ask", "--store", str(plain), "--scope", "public", "queue?"],
                 ["recall", "--store", str(plain), "--require-signed", "queue?"]):
        done = _cli(args)
        assert done.returncode != 0, args
    brief = _cli(["brief", "--store", str(plain), "--scope", "private"], COLD_ALLOWED_SCOPES="public,private")
    assert brief.returncode != 0
    mcp = _cli(["mcp", "--store", str(plain), "--require-signed"], stdin_text='{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    assert mcp.returncode == 2
    hook = _cli(["hook", "--store", str(plain), "--require-signed", "--prompt", PROMPT])
    assert hook.returncode == 2
    assert _cli(["hook", "--store", str(plain), "--local-unsigned", "--signed", "--prompt", PROMPT]).returncode == 2


def test_hook_zero_flag_with_meter_inside_budget(store):
    for limit in ("150", "60"):
        done = _cli(["hook", "--store", str(store), "--prompt", PROMPT, "--max-tokens", limit, "--deadline", "10"])
        assert done.returncode == 0, done.stderr
        assert push.tokens(done.stdout.strip()) <= int(limit)
        if done.stdout.strip():
            assert done.stdout.strip().splitlines()[-1].startswith("[ColdMemory: ")
    out = _cli(["hook", "--store", str(store), "--prompt", PROMPT, "--deadline", "10"]).stdout.strip()
    assert "Andrew D'Souza" in out
    assert out.splitlines()[-1] == hook_cmd.meter("\n".join(out.splitlines()[:-1]))
    assert " 1 quote(s)" in out.splitlines()[-1] or " 2 quote(s)" in out.splitlines()[-1]
    bare = _cli(["hook", "--store", str(store), "--prompt", PROMPT, "--no-meter", "--deadline", "10"]).stdout
    assert "Andrew D'Souza" in bare and "[ColdMemory:" not in bare
    assert _cli(["hook", "--store", str(store), "--prompt", "ok"]).stdout == ""
    assert _cli(["hook", "--store", str(store), "--prompt", PROMPT, "--max-tokens", "2000"]).returncode == 2


def test_meter_counts_quotes_and_decisions():
    text = "\n".join([push.TURN_HEADER, '- NEW: queue (2026-12-07, _ledger/private/queue.md:5): "Use NATS"',
                      '- vault/a.md:3: "first"', '- vault/b.md:4-6: "second"', "- RETRACTED: decision x was deleted"])
    assert hook_cmd.meter(text) == f"[ColdMemory: {push.tokens(text)} tok | 2 quote(s) | 1 decision(s)]"
    fast = hook_cmd._fast_parse_exec_args(["--store", "/s", "--no-meter", "--signed", "--format", "cursor"])
    assert (fast.no_meter, fast.require_signed, fast.format) == (True, True, "cursor")


def test_cursor_before_submit_prompt_event(store, tmp_path):
    state = {"XDG_STATE_HOME": str(tmp_path / "state")}
    event = {"hook_event_name": "beforeSubmitPrompt", "conversation_id": "c1", "generation_id": "g1",
             "prompt": PROMPT, "workspace_roots": [str(tmp_path)]}
    done = _cli(["hook", "--store", str(store), "--format", "cursor", "--deadline", "10"],
                stdin_text=json.dumps(event), **state)
    assert done.returncode == 0, done.stderr
    reply = json.loads(done.stdout)
    assert reply["continue"] is True and "Andrew D'Souza" in reply["additional_context"]
    assert push.tokens(reply["additional_context"]) <= hook_cmd.DEFAULT_MAX_TOKENS
    assert (ledger.book(store, "private") / "turns.jsonl").is_file()
    assert push._event_name(event) == "UserPromptSubmit" and push.session_of(event) == "c1"
    again = _cli(["hook", "--store", str(store), "--format", "cursor"], stdin_text=json.dumps(event), **state)
    assert json.loads(again.stdout) == {"continue": True}
    broken = _cli(["hook", "--store", str(store), "--format", "cursor", "--max-tokens", "5"], stdin_text="{}")
    assert broken.returncode == 0 and json.loads(broken.stdout) == {"continue": True}


def test_cursor_install_print_uninstall_are_safe_and_idempotent(store, tmp_path):
    home = tmp_path / "home"
    hooks = home / ".cursor" / "hooks.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(json.dumps({"version": 1, "hooks": {"beforeSubmitPrompt": [{"command": "./audit.sh"}],
                                                         "stop": [{"command": "./stop.sh"}]}}), encoding="utf-8")
    printed = _cli(["hook", "--print", "--client", "cursor", "--store", str(store)])
    assert printed.returncode == 0, printed.stderr
    command = json.loads(printed.stdout)["hooks"]["beforeSubmitPrompt"][0]["command"]
    assert command.endswith("--scope private --format cursor")
    assert "--local-unsigned" not in command
    for _ in range(2):
        done = _cli(["hook", "--install", "--client", "cursor", "--store", str(store), "--home", str(home)])
        assert done.returncode == 0, done.stderr
        data = json.loads(hooks.read_text(encoding="utf-8"))
        assert data["version"] == 1 and data["hooks"]["stop"] == [{"command": "./stop.sh"}]
        assert data["hooks"]["beforeSubmitPrompt"] == [{"command": "./audit.sh"}, {"command": command}]
    ran = subprocess.run(command, shell=True, input=json.dumps({"hook_event_name": "beforeSubmitPrompt",
                                                                "conversation_id": "x", "prompt": PROMPT}),
                         capture_output=True, text=True, env=_env(XDG_STATE_HOME=str(tmp_path / "s")), timeout=60)
    assert json.loads(ran.stdout)["continue"] is True and "Andrew D'Souza" in ran.stdout
    # Installed zero-flag hook re-evaluates local_default dynamically and fails closed if COLD_ALLOWED_SCOPES=private!
    restricted = subprocess.run(
        command, shell=True,
        input=json.dumps({"hook_event_name": "beforeSubmitPrompt", "conversation_id": "x2", "prompt": PROMPT}),
        capture_output=True, text=True,
        env=_env(XDG_STATE_HOME=str(tmp_path / "s2"), COLD_ALLOWED_SCOPES="private"), timeout=60,
    )
    assert json.loads(restricted.stdout) == {"continue": True}
    removed = _cli(["hook", "--uninstall", "--client", "cursor", "--home", str(home)])
    assert removed.returncode == 0, removed.stderr
    assert json.loads(hooks.read_text(encoding="utf-8"))["hooks"] == {
        "beforeSubmitPrompt": [{"command": "./audit.sh"}], "stop": [{"command": "./stop.sh"}]}
    link_home = tmp_path / "link"
    (link_home / ".cursor").mkdir(parents=True)
    (link_home / ".cursor" / "hooks.json").symlink_to(hooks)
    with pytest.raises(ValueError, match="symlink"):
        hook_cmd.install_hooks("cursor", store, local_unsigned=True, home=link_home)


def test_recall_json_schema_staleness_and_bounds(store, tmp_path):
    ledger.decide(ledger.book(store, "private"), "queue-engine", "Always use NATS JetStream for durable queues",
                  why_not=["Kafka: too heavy"])
    done = _cli(["recall", "--store", str(store), "--json", "Which queue engine runs NATS JetStream?"])
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert set(result) == {"query", "matched", "scope", "store", "decisions", "quotes", "raw_text", "elapsed_ms"}
    assert result["matched"] is True and result["scope"] == "private" and result["store"] == str(store)
    assert result["decisions"][0]["key"] == "queue-engine"
    assert set(result["decisions"][0]) == {"key", "decided", "cite", "quote", "why_not"}
    assert result["decisions"][0]["why_not"] == ["Kafka: too heavy"]
    assert result["quotes"] and all(q["is_current"] for q in result["quotes"])
    assert all(set(q) == {"ref", "state", "quote", "is_current"} for q in result["quotes"])
    assert isinstance(result["elapsed_ms"], float)
    small = coldmemory.recall("Which queue engine runs NATS JetStream?", store=store, max_words=40)
    assert len(small["raw_text"].split()) <= 40
    with pytest.raises(ValueError):
        coldmemory.recall("q", store=store, max_words=10)
    with pytest.raises(ValueError, match="store folder not found"):
        coldmemory.recall("q", store=tmp_path / "missing")
    text = _cli(["recall", "--store", str(store), "Which queue engine runs NATS JetStream?"])
    assert "NATS JetStream" in text.stdout and not text.stdout.startswith("{")


def test_recall_hides_superseded_quotes_unless_asked(store):
    folder = ledger.book(store, "private")
    ledger.decide(folder, "queue-engine", "Production queue runs on NATS JetStream with 5 replicas")
    current = coldmemory.recall("How many replicas does the production queue run?", store=store)
    every = coldmemory.recall("How many replicas does the production queue run?", store=store,
                              include_superseded=True)
    assert all(q["is_current"] for q in current["quotes"])
    assert any(not q["is_current"] for q in every["quotes"])
    assert len(every["quotes"]) > len(current["quotes"])


def test_python_api_and_decide_json_use_the_default_store(tmp_path):
    data = tmp_path / "xdg"
    default = data / "coldmemory"
    spec.compile_bundle(default, "notes", [ingest.Source("obsidian", "vault", str(_vault(tmp_path)))], "private")
    done = _cli(["decide", "--json", "--why-not", "Fridays: no on-call", "deploy-day", "Deploy on Tuesdays"],
                XDG_DATA_HOME=str(data))
    assert done.returncode == 0, done.stderr
    row = json.loads(done.stdout)
    assert row["cite"].startswith("_ledger/private/deploy-day.md:")
    assert row == {"key": "deploy-day", "decided": row["decided"], "cite": row["cite"],
                   "quote": "Deploy on Tuesdays", "why_not": ["Fridays: no on-call"], "locked": False,
                   "store": str(default), "scope": "private"}
    recalled = _cli(["recall", "--json", "Which day do we deploy?"], XDG_DATA_HOME=str(data))
    assert recalled.returncode == 0, recalled.stderr
    assert json.loads(recalled.stdout)["decisions"][0]["quote"] == "Deploy on Tuesdays"
    api = coldmemory.decide("deploy-day", "Deploy on Wednesdays", store=default, locked=True)
    assert api["locked"] is True and api["quote"] == "Deploy on Wednesdays"
    found = coldmemory.recall("Which day do we deploy?", store=default)
    assert found["decisions"][0]["quote"] == "Deploy on Wednesdays"


def test_recall_works_on_a_ledger_only_store(tmp_path):
    store = tmp_path / "ledger-only"
    coldmemory.decide("deploy-day", "Deploy on Tuesdays", store=store)
    result = coldmemory.recall("Which day do we deploy?", store=store)
    assert result["matched"] and result["decisions"][0]["key"] == "deploy-day"
    assert "_ledger/private/deploy-day.md:" in result["raw_text"]


def test_import_coldmemory_stays_lazy():
    snippet = ("import sys, json, coldmemory\n"
               "print(json.dumps([m for m in ('coldmemory.recall_cmd', 'coldmemory.mcp_server', 'coldmemory.ledger') "
               "if m in sys.modules]))")
    done = subprocess.run([sys.executable, "-B", "-c", snippet], capture_output=True, text=True, env=_env(), check=True)
    assert json.loads(done.stdout) == []


def test_init_wires_cursor_hook_and_no_hooks_opt_out(tmp_path):
    for no_hooks in (False, True):
        home = tmp_path / ("bare" if no_hooks else "home")
        (home / ".cursor").mkdir(parents=True)
        (home / ".claude").mkdir()
        vault = _vault(home)
        args = ["init", str(vault), "--store", str(home / "store"), "--clients", "cursor,claude", "--apply"]
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
        done = _cli([*args, "--no-hooks"] if no_hooks else args, **env)
        assert done.returncode == 0, done.stdout + done.stderr
        assert (home / ".cursor" / "mcp.json").is_file()
        cursor_hooks = home / ".cursor" / "hooks.json"
        settings = home / ".claude" / "settings.json"
        if no_hooks:
            assert not cursor_hooks.exists() and not settings.exists()
            continue
        command = json.loads(cursor_hooks.read_text(encoding="utf-8"))["hooks"]["beforeSubmitPrompt"][0]["command"]
        tokens = shlex.split(command)
        assert tokens[1:3] == ["-I", "-S"]
        assert tokens[3].endswith("/coldmemory/fast_hook.py")
        assert command.endswith("--local-unsigned --format cursor")
        assert init_cmd._is_coldmemory_hook_command(command)
        assert "UserPromptSubmit" in json.loads(settings.read_text(encoding="utf-8"))["hooks"]
        before = cursor_hooks.read_text(encoding="utf-8")
        again = _cli(args, **env)
        assert again.returncode == 0, again.stdout + again.stderr
        assert cursor_hooks.read_text(encoding="utf-8") == before


def test_round1_review_security_and_contract_fixes(store, tmp_path):
    # 1. Signed recall with failing bundles must NOT fall back to local ledger content.
    ledger.decide(ledger.book(store, "private"), "secret-rule", "Internal ledger rule only")
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    pub = scope_keys.generate(key_dir, "private") / "trust.pem"
    with pytest.raises(ValueError, match="no memory bundle is available"):
        coldmemory.recall("Internal ledger rule", store=store, trust_key=[f"private={pub}"])

    # 2. local_default fails closed on non-private / symlinked manifest.
    bad_store = tmp_path / "bad-store"
    bad_store.mkdir(mode=0o700)
    v2 = tmp_path / "v2"
    v2.mkdir()
    spec.compile_bundle(bad_store, "notes", [ingest.Source("obsidian", "vault", str(_vault(v2)))], "private")
    rev = json.loads((bad_store / "notes" / "current.json").read_text())["active"]
    os.chmod(bad_store / "notes" / rev / "memory.json", 0o644)
    assert spec.local_default(bad_store, ["private"], env={}) is False

    # 3. recall current-only filter applies to BOTH quotes AND raw_text (and CLI output).
    folder = ledger.book(store, "private")
    ledger.decide(folder, "queue-engine", "Production queue runs on NATS JetStream with 5 replicas")
    cur = coldmemory.recall("How many replicas does the production queue run?", store=store)
    full = coldmemory.recall("How many replicas does the production queue run?", store=store, include_superseded=True)
    assert "Stale notes" not in cur["raw_text"]
    assert "[archive" not in cur["raw_text"] and "[stale" not in cur["raw_text"]
    assert len(full["raw_text"]) >= len(cur["raw_text"])

    # 4. init refuses symlinked ~/.cursor directory when wiring Cursor hooks.
    real_cursor = tmp_path / "real-cursor"
    real_cursor.mkdir()
    sym_home = tmp_path / "sym-home"
    sym_home.mkdir()
    (sym_home / ".cursor").symlink_to(real_cursor)
    v3 = tmp_path / "v3"
    v3.mkdir()
    sym_res = _cli(
        ["init", str(_vault(v3)), "--store", str(tmp_path / "init-store"), "--clients", "cursor", "--apply"],
        HOME=str(sym_home), PATH="/usr/bin:/bin",
    )
    assert sym_res.returncode != 0
    assert "symlink" in (sym_res.stderr + sym_res.stdout).lower()
    assert not (real_cursor / "hooks.json").exists()

    # 5. Meter works across the full 40..1000 --max-tokens range (including --max-tokens 40).
    small = _cli(["hook", "--store", str(store), "--prompt", PROMPT, "--max-tokens", "40", "--deadline", "10"])
    assert small.returncode == 0, small.stderr
    assert push.tokens(small.stdout.strip()) <= 40

    # 6. Destructive `forget` still requires explicit --store (never deletes from default store).
    xdg = tmp_path / "xdg-forget"
    default_store = xdg / "coldmemory"
    ledger.decide(ledger.book(default_store, "private"), "keep-me", "Never delete by accident")
    res = _cli(["forget", "keep-me"], XDG_DATA_HOME=str(xdg))
    assert res.returncode != 0
    assert any(d.key == "keep-me" for d in ledger.load(ledger.book(default_store, "private")))


def test_round2_review_fixes_contradictory_flags_retained_signed_rev_and_decision_parity(store, tmp_path):
    # 1. hook --print / --install rejects contradictory --local-unsigned --require-signed.
    bad = _cli(["hook", "--print", "--client", "cursor", "--store", str(store), "--local-unsigned", "--require-signed"])
    assert bad.returncode != 0
    assert "cannot be combined" in (bad.stderr + bad.stdout)

    # 2. local_default blocks unsigned mode if `previous` retained revision is signed v2.
    s2 = tmp_path / "retained-signed"
    v = _vault(tmp_path / "v-ret" if (tmp_path / "v-ret").mkdir() is None else tmp_path)
    key = scope_keys.generate(tmp_path / "k-ret" if (tmp_path / "k-ret").mkdir() is None else tmp_path, "private")
    b_signed = spec.compile_bundle(s2, "notes", [ingest.Source("obsidian", "vault", str(v))], "private",
                                   sign_key=key / "sign.pem", policy={"mosaics": []})
    spec.activate(s2, "notes", b_signed.revision)
    # Manually simulate an unsigned active revision with the signed v2 revision retained as `previous`.
    s3 = tmp_path / "u-tmp"
    b_unsigned = spec.compile_bundle(s3, "notes", [ingest.Source("obsidian", "vault", str(v))], "private")
    import shutil
    shutil.copytree(s3 / "notes" / b_unsigned.revision, s2 / "notes" / b_unsigned.revision)
    os.chmod(s2 / "notes" / b_unsigned.revision, 0o700)
    spec._swap(s2 / "notes", b_unsigned.revision, b_signed.revision)
    assert spec.local_default(s2, ["private"], env={}) is False

    # 3. recall decisions array stays in sync with ledger_answer when a replacement decision is surfaced via an archive excerpt.
    folder = ledger.book(store, "private")
    ledger.decide(folder, "queue-engine", "Switched broker to Valkey streams")
    # Query matches archive note (`NATS JetStream`) which shares `queue-engine` key with the ledger decision.
    res = coldmemory.recall("Does the production queue use NATS JetStream?", store=store)
    if any(q["ref"].startswith("_ledger/private/queue-engine.md:") for q in res["quotes"]):
        assert any(d["key"] == "queue-engine" for d in res["decisions"])
