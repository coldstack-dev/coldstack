import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import coldconnect
from coldconnect.__main__ import main

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent / "coldconnect"
CANARY = "api_key = " + "sk_live_" + "0123456789abcdefghij0123456789"


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "vault"
    (root / "Notes").mkdir(parents=True)
    (root / ".obsidian").mkdir()
    (root / "Notes" / "Queue.md").write_text("We use NATS for the event queue.\n")
    (root / "Notes" / "Keys.md").write_text(f"Rotate this:\n{CANARY}\n")
    (root / ".obsidian" / "workspace.md").write_text("editor state\n")
    outside = tmp_path / "outside.md"
    outside.write_text("must never be read\n")
    (root / "Notes" / "link.md").symlink_to(outside)
    return root


def test_markdown_rows_follow_the_contract(vault):
    rows = list(coldconnect.obsidian(vault))
    assert sorted(r["text"].splitlines()[0] for r in rows) == ["# Notes/Keys.md", "# Notes/Queue.md"]
    for row in rows:
        assert set(row) == {"id", "source", "created_at", "scope", "trust", "text"}
        assert row["scope"] == "quarantine" and row["trust"] == "untrusted" and row["source"] == "obsidian"


def test_secrets_are_scrubbed_and_links_and_dot_folders_skipped(vault):
    text = "".join(r["text"] for r in coldconnect.markdown(vault))
    assert "sk_live_" not in text and "[REDACTED]" in text
    assert "must never be read" not in text and "editor state" not in text


def test_sources_are_never_modified(vault):
    before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in vault.rglob("*") if p.is_file()}
    list(coldconnect.markdown(vault))
    assert before == {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in vault.rglob("*") if p.is_file()}


def test_jsonl_export_uses_the_named_field(tmp_path):
    path = tmp_path / "export.jsonl"
    path.write_text(json.dumps({"body": "first"}) + "\n\n" + json.dumps({"body": "second", "created_at": "2025-01-01"}) + "\n")
    rows = list(coldconnect.jsonl(path, "body"))
    assert [r["text"] for r in rows] == ["first", "second"] and rows[1]["created_at"] == "2025-01-01"


def test_chat_export_keeps_only_your_turns_by_default(tmp_path):
    lines = [
        {"type": "user", "timestamp": "2025-02-01T10:00:00Z", "message": {"role": "user", "content": "Claude user turn"}},
        {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "Claude reply"}]}},
        {"type": "response_item", "timestamp": "2025-02-02T10:00:00Z",
         "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Codex user turn"}]}},
        {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                                              "content": [{"type": "output_text", "text": "Codex reply"}]}},
        {"type": "summary", "summary": "ignored"},
    ]
    path = tmp_path / "session.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\nnot json\n")
    assert [r["text"] for r in coldconnect.chat_export(path)] == ["Claude user turn", "Codex user turn"]
    both = coldconnect.chat_export(tmp_path, ("user", "assistant"))
    assert [r["source"] for r in both] == ["chat:user", "chat:assistant", "chat:user", "chat:assistant"]


def test_cli_writes_jsonl(vault, capsys):
    main(["markdown", str(vault)])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 2 and all(r["scope"] == "quarantine" for r in rows)


def test_scope_cannot_be_chosen_from_the_command_line(vault):
    with pytest.raises(SystemExit):
        main(["markdown", str(vault), "--scope", "private"])


def test_no_eval_exec_subprocess_or_network():
    banned_calls = {"eval", "exec", "compile", "__import__"}
    banned_modules = {"subprocess", "socket", "urllib", "http", "ssl", "ftplib", "smtplib", "ctypes", "pickle", "shutil"}
    for path in PACKAGE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in banned_calls, f"{path.name}: {node.func.id}"
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else []
            for name in names:
                assert name.split(".")[0] not in banned_modules, f"{path.name}: {name}"
                assert name.split(".")[0] in sys.stdlib_module_names or name.startswith("coldmemory"), name


def test_runs_with_networking_audited_off(vault):
    hook = ("import sys\n"
            "def h(e, a):\n"
            "    if e.startswith('socket.') or e.startswith('subprocess') or e == 'os.system': raise SystemExit('net/exec: ' + e)\n"
            "sys.addaudithook(h)\n"
            "from coldconnect.__main__ import main\nmain(sys.argv[1:])\n")
    env = os.environ | {"PYTHONPATH": os.pathsep.join([str(HERE.parent), str(HERE.parent.parent / "memory")])}
    done = subprocess.run([sys.executable, "-c", hook, "markdown", str(vault)], capture_output=True, text=True,
                          env=env, timeout=60)
    assert done.returncode == 0, done.stderr
    assert len(done.stdout.splitlines()) == 2
