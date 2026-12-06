import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import __main__ as cli
from coldmemory import cartridge_spec as spec
from coldmemory import hooks_snippet, scope_keys
from coldmemory.ingest import Source

ROOT = Path(__file__).resolve().parent.parent


def _run_cli(argv, *, env=None):
    merged = {**os.environ, "PYTHONPATH": str(ROOT), **(env or {})}
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *argv],
        capture_output=True,
        text=True,
        env=merged,
        timeout=60,
    )


def test_snippet_subcommand_supports_cline_and_goose_and_handles_missing_trust_cleanly(tmp_path):
    store = tmp_path / "store"
    store.mkdir(mode=0o700)

    cline_res = _run_cli([
        "snippet", "cline", "--store", str(store), "--local-unsigned", "--tools", "memory_ask",
    ])
    assert cline_res.returncode == 0, cline_res.stderr
    data = json.loads(cline_res.stdout)
    server = data["mcpServers"]["coldmemory"]
    assert server["command"] == sys.executable
    assert "--tools" in server["args"] and "memory_ask" in server["args"]
    assert "--local-unsigned" in server["args"]

    goose_res = _run_cli([
        "snippet", "goose", "--store", str(store), "--local-unsigned", "--tools", "memory_ask",
    ])
    assert goose_res.returncode == 0, goose_res.stderr
    assert "Name: coldmemory" in goose_res.stdout
    cmd_line = [line for line in goose_res.stdout.splitlines() if line.startswith("Command: ")][0]
    tokens = shlex.split(cmd_line.removeprefix("Command: "))
    assert "coldmemory.mcp_server" in tokens and "--tools" in tokens and "memory_ask" in tokens
    assert "cline" in hooks_snippet.CLIENTS and "goose" in hooks_snippet.CLIENTS

    bad_res = _run_cli(["snippet", "cline", "--store", str(store)])
    assert bad_res.returncode == 2
    assert "Traceback" not in bad_res.stderr
    assert "trust key" in bad_res.stderr


def test_doctor_validates_store_symlinks_perms_and_live_citations(tmp_path):
    missing = tmp_path / "missing-store"
    res_missing = _run_cli(["doctor", "--store", str(missing)])
    assert res_missing.returncode == 1
    assert "[FAIL] store:" in res_missing.stdout

    bad_perms = tmp_path / "open-store"
    bad_perms.mkdir(mode=0o755)
    os.chmod(bad_perms, 0o755)
    res_perms = _run_cli(["doctor", "--store", str(bad_perms)])
    assert res_perms.returncode == 1
    assert "chmod 700" in res_perms.stdout

    real_dir = tmp_path / "real-store"
    real_dir.mkdir(mode=0o700)
    link_store = tmp_path / "link-store"
    link_store.symlink_to(real_dir)
    res_link = _run_cli(["doctor", "--store", str(link_store)])
    assert res_link.returncode == 1
    assert "[FAIL] store:" in res_link.stdout and "[OK] bundles:" not in res_link.stdout

    empty_store = tmp_path / "empty-store"
    empty_store.mkdir(mode=0o700)
    res_empty = _run_cli(["doctor", "--store", str(empty_store)])
    assert res_empty.returncode == 1
    assert "[FAIL] bundles:" in res_empty.stdout

    vault = tmp_path / "vault"
    vault.mkdir()
    note = vault / "policy.md"
    note.write_text("# Policy\n\nReleases ship every Tuesday at 14:00 UTC.\n", encoding="utf-8")
    store = tmp_path / "live-store"
    init_res = _run_cli(["init", str(vault), "--store", str(store), "--clients", "none"])
    assert init_res.returncode == 0, init_res.stderr

    # Auto-derived query must succeed with a real verified file:line citation
    doc_res = _run_cli(["doctor", "--store", str(store)])
    assert doc_res.returncode == 0, doc_res.stdout + doc_res.stderr
    assert "[OK] python:" in doc_res.stdout
    assert "[OK] git:" in doc_res.stdout
    assert "[OK] store:" in doc_res.stdout
    assert "[OK] bundles:" in doc_res.stdout
    assert "[OK] live_query:" in doc_res.stdout and "policy.md:" in doc_res.stdout

    # Custom query with no match must FAIL (never false-OK on NO_MATCH)
    res_nomatch = _run_cli(["doctor", "--store", str(store), "--query", "zzzznonexistenttoken9999"])
    assert res_nomatch.returncode == 1
    assert "[FAIL] live_query:" in res_nomatch.stdout

    # Deleting source notes after init must FAIL live_query even if a ledger decision matches
    dec_res = _run_cli(["decide", "--store", str(store), "--scope", "private", "release-day",
                        "Releases ship every Tuesday at 14:00 UTC."])
    assert dec_res.returncode == 0, dec_res.stderr
    note.unlink()
    res_deleted = _run_cli(["doctor", "--store", str(store), "--query", "When do releases ship?"])
    assert res_deleted.returncode == 1
    assert "[FAIL] live_query:" in res_deleted.stdout


def test_doctor_unsigned_private_ignores_unrelated_signed_scope_and_catches_in_scope_corruption(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    other_dir = scope_keys.generate(keys, "other")
    vault_p = tmp_path / "vault-priv"
    vault_p.mkdir()
    (vault_p / "memo.md").write_text("# Memo\n\nProduction runs on Tuesday.\n", encoding="utf-8")
    vault_o = tmp_path / "vault-other"
    vault_o.mkdir()
    (vault_o / "misc.md").write_text("# Misc\n\nOther scope.\n", encoding="utf-8")

    store = tmp_path / "mixed-store"
    store.mkdir(mode=0o700)
    spec.compile_bundle(store, "notes", [Source("obsidian", "priv", str(vault_p))], "private")
    spec.compile_bundle(store, "other", [Source("obsidian", "other", str(vault_o))], "other",
                        sign_key=other_dir / "sign.pem", policy={"mosaics": []})

    ok_res = _run_cli(["doctor", "--store", str(store)])
    assert ok_res.returncode == 0, ok_res.stdout + ok_res.stderr
    assert "[OK] bundles:" in ok_res.stdout and "[OK] live_query:" in ok_res.stdout

    # Corrupt a second bundle in the SAME requested scope -> doctor must FAIL
    spec.compile_bundle(store, "notes2", [Source("obsidian", "priv", str(vault_p))], "private")
    cur_rev = json.loads((store / "notes2" / "current.json").read_text(encoding="utf-8"))["active"]
    (store / "notes2" / cur_rev / "memory.json").write_text("{corrupt", encoding="utf-8")
    bad_res = _run_cli(["doctor", "--store", str(store)])
    assert bad_res.returncode == 1
    assert "[FAIL] bundles:" in bad_res.stdout


def test_doctor_signed_scope_ignores_unrequested_other_scope_bundles(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    work_dir = scope_keys.generate(keys, "work")
    other_dir = scope_keys.generate(keys, "other")
    vault_w = tmp_path / "vault-work"
    vault_w.mkdir()
    (vault_w / "runbook.md").write_text("# Runbook\n\nDeploy window is Tuesday 14:00 UTC.\n", encoding="utf-8")
    vault_o = tmp_path / "vault-other"
    vault_o.mkdir()
    (vault_o / "misc.md").write_text("# Misc\n\nOther scope content.\n", encoding="utf-8")

    store = tmp_path / "signed-store"
    store.mkdir(mode=0o700)
    spec.compile_bundle(store, "work", [Source("obsidian", "work", str(vault_w))], "work",
                        sign_key=work_dir / "sign.pem", policy={"mosaics": []})
    spec.compile_bundle(store, "other", [Source("obsidian", "other", str(vault_o))], "other",
                        sign_key=other_dir / "sign.pem", policy={"mosaics": []})

    res = _run_cli([
        "doctor", "--store", str(store), "--scope", "work",
        "--trust-key", f"work={work_dir / 'trust.pem'}",
    ])
    assert res.returncode == 0, res.stdout + res.stderr
    assert "[OK] bundles:" in res.stdout
    assert "[OK] live_query:" in res.stdout and "runbook.md:" in res.stdout


def test_doctor_uses_default_store_when_omitted(tmp_path, monkeypatch, capsys):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "rule.md").write_text("# Rule\n\nAlways verify before shipping.\n", encoding="utf-8")
    xdg = tmp_path / "xdg"
    store = xdg / "coldmemory"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    init_res = _run_cli(["init", str(vault), "--store", str(store), "--clients", "none"])
    assert init_res.returncode == 0, init_res.stderr

    cli.main(["doctor", "--query", "What should we always do?"])
    out = capsys.readouterr().out
    assert "[OK] store:" in out and "[OK] live_query:" in out


def test_llms_install_guide_exists_and_uses_supported_commands():
    guide = (ROOT / "llms-install.md").read_text(encoding="utf-8")
    assert "uv tool install coldmemory" in guide
    assert "coldmemory init" in guide
    assert "coldmemory snippet cline" in guide
    assert "coldmemory doctor" in guide
    assert "--source markdown:" not in guide
    with pytest.raises(SystemExit):
        cli.main(["snippet", "--help"])
