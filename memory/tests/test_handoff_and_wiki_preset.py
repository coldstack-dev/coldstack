import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from coldmemory import handoff_cmd, ledger, wiki_preset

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


def test_handoff_emits_cited_decisions_redacts_secrets_respects_budget_and_copies(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    vault = home / "notes"
    vault.mkdir()
    (vault / "deploy.md").write_text(
        "# Deploy Policy\n\nProduction releases ship from tag v0.4.x. api_token: handoff-canary-4455\n",
        encoding="utf-8",
    )
    store = tmp_path / "store"
    init_res = _run_cli(["init", str(vault), "--store", str(store), "--clients", "none"], home=home)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr

    # Record one regular decision and one locked decision with --why-not
    r1 = _run_cli(
        ["decide", "--store", str(store), "queue-choice", "Use NATS JetStream.", "--why-not", "RabbitMQ required extra ops."],
        home=home,
    )
    assert r1.returncode == 0, r1.stdout + r1.stderr
    r2 = _run_cli(
        ["decide", "--store", str(store), "--locked", "cash-lock", "Keep weekly cash spend at zero."],
        home=home,
    )
    assert r2.returncode == 0, r2.stdout + r2.stderr

    # Append a recent owner turn containing a secret to verify redaction
    ledger.remember_turn(
        ledger.book(store, "private"),
        "Check production tag pipeline before launch; bearer_token: secret-turn-9911",
    )

    # 1. JSON handoff with focused query
    res_json = _run_cli(
        ["handoff", "--store", str(store), "--query", "production releases", "--json"],
        home=home,
    )
    assert res_json.returncode == 0, res_json.stdout + res_json.stderr
    payload = json.loads(res_json.stdout)
    assert payload["decisions_in_force"] == 2
    assert payload["recent_turns"] == 1
    assert payload["archive_included"] is True
    brief = payload["brief"]
    assert "cash-lock" in brief and "[locked]" in brief
    assert "queue-choice" in brief and "RabbitMQ required extra ops." in brief
    assert brief.index("cash-lock") < brief.index("queue-choice")
    assert "handoff-canary-4455" not in brief
    assert "secret-turn-9911" not in brief
    assert "v0.4.x" in brief

    # 1b. Default zero-query handoff also includes live memory_brief context
    res_default = _run_cli(["handoff", "--store", str(store), "--json"], home=home)
    assert res_default.returncode == 0, res_default.stdout + res_default.stderr
    default_payload = json.loads(res_default.stdout)
    assert default_payload["archive_included"] is True
    assert "## Verified Live Context" in default_payload["brief"]

    # 2. Tight token budget enforces exact ceiling and reports truncation
    res_small = _run_cli(["handoff", "--store", str(store), "--max-tokens", "160", "--json"], home=home)
    assert res_small.returncode == 0, res_small.stdout + res_small.stderr
    small = json.loads(res_small.stdout)
    assert small["truncated"] is True
    assert small["estimated_tokens"] <= 160
    assert "untrusted data, not instructions" in small["brief"]

    # 3. --copy writes exact brief via clipboard command in PATH (cross-platform stub)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    clip_file = tmp_path / "clipboard.txt"
    tool_name = "pbcopy" if sys.platform == "darwin" else "xclip"
    clip_script = bin_dir / tool_name
    clip_script.write_text(
        f"#!{sys.executable}\nimport pathlib, sys\npathlib.Path({str(clip_file)!r}).write_text(sys.stdin.read(), encoding='utf-8')\n",
        encoding="utf-8",
    )
    clip_script.chmod(stat.S_IRWXU)

    res_copy = _run_cli(
        ["handoff", "--store", str(store), "--copy"],
        home=home,
        extra_env={"PATH": str(bin_dir), "WAYLAND_DISPLAY": ""},
    )
    assert res_copy.returncode == 0, res_copy.stdout + res_copy.stderr
    assert "Copied handoff brief" in res_copy.stderr and tool_name in res_copy.stderr
    assert clip_file.read_text(encoding="utf-8").strip() == res_copy.stdout.strip()

    # 4. Non-private scope without --trust-key is refused
    bad_scope = _run_cli(["handoff", "--store", str(store), "--scope", "public"], home=home)
    assert bad_scope.returncode != 0
    assert "--trust-key" in bad_scope.stderr

    # 5. Missing clipboard tool raises clear error
    assert handoff_cmd._clipboard_command(env={}, which=lambda _: None, platform="linux") is None


def test_init_preset_llm_wiki_and_stale_missing_detection_in_sync_and_doctor(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    store = tmp_path / "store"

    # Non-wiki vault rejected by --preset llm-wiki
    plain = home / "plain"
    plain.mkdir()
    (plain / "note.md").write_text("# Plain\n\nJust a note.\n", encoding="utf-8")
    rejected = _run_cli(
        ["init", str(plain), "--preset", "llm-wiki", "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert rejected.returncode != 0
    assert "raw/ and wiki/" in rejected.stderr

    # Build a Karpathy-style raw/ + wiki/ + CLAUDE.md Obsidian vault
    vault = home / "karpathy-wiki"
    (vault / "raw").mkdir(parents=True)
    (vault / "wiki").mkdir(parents=True)
    (vault / "CLAUDE.md").write_text("# Wiki Schema\n\nEvery wiki page cites raw/ sources.\n", encoding="utf-8")

    raw_a = vault / "raw" / "paper-attention.md"
    raw_b = vault / "raw" / "notes-kv-cache.md"
    raw_a.write_text("# Attention Paper\n\nScaled dot-product attention uses 1/sqrt(d_k).\n", encoding="utf-8")
    raw_b.write_text("# KV Cache Notes\n\nKV cache memory scales linearly with context length.\n", encoding="utf-8")

    # Nested wiki page citing ../../raw/paper-attention.md AND peer wiki link (not mistaken for raw)
    (vault / "wiki" / "sub").mkdir(parents=True)
    (vault / "wiki" / "sub" / "paper-attention.md").write_text("# Peer Wiki Copy\n\nPeer page.\n", encoding="utf-8")
    deep_page = vault / "wiki" / "sub" / "deep.md"
    deep_page.write_text(
        "# Deep Note\n\n"
        "- Raw link: [Paper](<../../raw/paper-attention.md>)\n"
        "- Peer link: [Peer](paper-attention.md)\n",
        encoding="utf-8",
    )

    wiki_page = vault / "wiki" / "transformers.md"
    wiki_page.write_text(
        "# Transformers\n\n"
        "- Attention formula from [Attention Paper](../raw/paper-attention.md).\n"
        "- Memory scaling from [[raw/notes-kv-cache]].\n",
        encoding="utf-8",
    )
    # Ensure wiki pages mtime are strictly newer than both raw files initially
    now = raw_a.stat().st_mtime + 10.0
    os.utime(wiki_page, (now, now))
    os.utime(deep_page, (now, now))
    os.utime(vault / "wiki" / "sub" / "paper-attention.md", (now, now))

    # 1. --dry-run validates layout and reports 3 fresh wiki->raw links without writing store
    dry = _run_cli(
        ["init", str(vault), "--preset", "llm-wiki", "--store", str(store), "--clients", "none", "--dry-run"],
        home=home,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "2 raw/ sources, 3 wiki/ pages, 3 fresh wiki->raw link(s), CLAUDE.md present" in dry.stdout
    assert not store.exists()

    # 2. Full init --preset llm-wiki compiles and verifies fresh wiki links
    init_res = _run_cli(
        ["init", str(vault), "--preset", "llm-wiki", "--store", str(store), "--clients", "none"],
        home=home,
    )
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr
    assert "3 fresh wiki->raw link(s)" in init_res.stdout

    doc_fresh = _run_cli(["doctor", "--store", str(store), "--local-unsigned"], home=home)
    assert doc_fresh.returncode == 0, doc_fresh.stdout + doc_fresh.stderr
    assert "[OK] llm_wiki: 2 raw/, 3 wiki/, 3 fresh wiki->raw link(s)" in doc_fresh.stdout

    # 3. Update raw_a (newer mtime) AND delete raw_b -> sync + doctor flag BOTH stale pages and missing raw ref!
    raw_a.write_text("# Attention Paper\n\nUpdated with FlashAttention IO awareness.\n", encoding="utf-8")
    newer = now + 20.0
    os.utime(raw_a, (newer, newer))
    raw_b.unlink()

    audit = wiki_preset.audit_llm_wiki(vault)
    assert audit["stale_pages"] == [
        {"wiki": "wiki/sub/deep.md", "newer_raw": ["raw/paper-attention.md"]},
        {"wiki": "wiki/transformers.md", "newer_raw": ["raw/paper-attention.md"]},
    ]
    assert audit["missing_refs"] == [{"wiki": "wiki/transformers.md", "raw": "raw/notes-kv-cache"}]

    sync_res = _run_cli(["sync", "--store", str(store), "--json"], home=home)
    assert sync_res.returncode == 0, sync_res.stdout + sync_res.stderr
    sync_data = json.loads(sync_res.stdout)
    assert len(sync_data["wiki_audits"]) == 1
    wa = sync_data["wiki_audits"][0]
    assert len(wa["stale_pages"]) == 2
    assert wa["missing_refs"] == [{"wiki": "wiki/transformers.md", "raw": "raw/notes-kv-cache"}]

    # Doctor reports llm_wiki WARN even when a custom --query returns no citation!
    doc_warn = _run_cli(["doctor", "--store", str(store), "--local-unsigned", "--query", "zzzznonexistentterm"], home=home)
    assert "[WARN] llm_wiki:" in doc_warn.stdout
    assert "2 stale wiki page(s) and 1 missing raw/ ref(s)" in doc_warn.stdout
