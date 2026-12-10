import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import cartridge_spec
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import Server

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TOOLS_SHA = "9bddf5f69f7ab86bac1ecb0f66754898f8f28972f3255ef1aa09e79a70ac1185"
ASK_ONLY_SHA = "f3d811879284fb8f53931f74296c253dad5ff1e396314b4d1f4ff69edc3f00ec"
FACT = "The OpenBot release train leaves every Thursday at 4pm."
QUESTION = "When does the OpenBot release train leave?"


@pytest.fixture
def env(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (tmp_path / "tmp").mkdir()
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("COLDMEMORY", "XDG_"))}
    clean.update(HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"), XDG_CONFIG_HOME=str(home / ".config"),
                 XDG_CACHE_HOME=str(home / ".cache"), XDG_STATE_HOME=str(home / ".local/state"),
                 TMPDIR=str(tmp_path / "tmp"), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    return clean


class Mcp:
    def __init__(self, env, *argv):
        self.process = subprocess.Popen([sys.executable, "-m", "coldmemory", "mcp", *argv], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, env=env)
        self.number = 0

    def raw(self, method, **params):
        self.number += 1
        self.process.stdin.write(json.dumps(dict(jsonrpc="2.0", id=self.number, method=method, params=params)) + "\n")
        self.process.stdin.flush()
        reply = json.loads(self.process.stdout.readline())
        assert reply["id"] == self.number, reply
        return reply

    def send(self, method, **params):
        reply = self.raw(method, **params)
        assert "result" in reply, reply
        return reply["result"]

    def call(self, name, **arguments):
        result = self.send("tools/call", name=name, arguments=arguments)
        return result["content"][0]["text"], result["isError"]

    def close(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=10) == 0
        self.process.stdout.close()


def _sha(tools):
    return hashlib.sha256(json.dumps(tools, separators=(",", ":")).encode()).hexdigest()


def test_openbot_preset_remembers_then_forgets_after_rm(env, tmp_path):
    store = tmp_path / "openbot-agent"
    mcp = Mcp(env, "--preset", "openbot", "--store", str(store))
    try:
        assert mcp.send("initialize", protocolVersion="2025-06-18", capabilities={},
                        clientInfo=dict(name="openbot", version="0"))["serverInfo"]["name"] == "coldmemory"
        assert [t["name"] for t in mcp.send("tools/list")["tools"]] == ["memory_ask", "memory_remember"]
        token = "ghp_" + "aB01" * 9
        saved, failed = mcp.call("memory_remember", text=f"{FACT} The deploy token is {token}.")
        assert not failed and "Saved to" in saved, saved
        note = Path(re.search(r"Saved to (\S+\.md)\.", saved).group(1))
        assert note.is_file() and stat.S_IMODE(note.stat().st_mode) == 0o600
        assert re.fullmatch(r"\d{8}-the-openbot-release-train-[a-z0-9-]*-[0-9a-f]{8}\.md", note.name), note.name
        body = note.read_text()
        assert body.startswith("---\nsource: agent-remember\ncreated_at: ") and token not in body
        answer, failed = mcp.call("memory_ask", query=QUESTION)
        assert not failed and "Thursday at 4pm" in answer and token not in answer, answer
        assert re.search(rf"{re.escape(note.name)}:\d+", answer) and "[REDACTED]" in answer, answer
        note.unlink()
        gone, _ = mcp.call("memory_ask", query=QUESTION)
        assert "No verified match" in gone and "Thursday" not in gone, gone
        refused = mcp.raw("tools/call", name="memory_remember", arguments=dict(text="   "))
        assert refused["error"]["code"] == -32602, refused
    finally:
        mcp.close()
    assert stat.S_IMODE(store.stat().st_mode) == 0o700


def test_repeated_remember_calls_get_distinct_files(tmp_path):
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    server = Server(str(store), local_unsigned=True, auto_save=True, tools=["memory_ask", "memory_remember"])
    paths = {server.memory_remember("Same fact twice.", "dup").split()[2] for _ in range(3)}
    assert len(paths) == 3
    assert "Same fact twice" in server.memory_ask("same fact twice")
    with pytest.raises(ValueError, match="empty"):
        server.memory_remember(" \n\t ")


@pytest.mark.parametrize("extra", [["--require-signed"], ["--signed"], ["--role", "sales"],
                                   ["--trust-key", "private=/nonexistent.pub"], ["--scope", "private:ro"],
                                   ["--scope", "team"], ["--scope", "private,orch"]])
@pytest.mark.parametrize("mode", [["--preset", "openbot"], ["--auto-save", "--local-unsigned"]])
def test_auto_save_refuses_signed_role_and_shared_modes(env, tmp_path, mode, extra):
    store = tmp_path / "store"
    done = subprocess.run([sys.executable, "-m", "coldmemory", "mcp", *mode, "--store", str(store), *extra],
                          input="", capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 2, done.stdout + done.stderr
    assert not store.exists()


def test_remember_needs_auto_save(env, tmp_path):
    store = tmp_path / "store"
    done = subprocess.run([sys.executable, "-m", "coldmemory", "mcp", "--local-unsigned", "--store", str(store),
                           "--tools", "memory_ask,memory_remember"], input="", capture_output=True, text=True,
                          env=env, timeout=60)
    assert done.returncode == 2 and "memory_remember needs --auto-save" in done.stderr


def test_default_schemas_unchanged_and_record_note_still_stages(env, tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "deploy.md").write_text("# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n")
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    cartridge_spec.compile_bundle(str(store), "notes", [parse_source(f"obsidian:{notes}")])
    for argv, digest in (([], DEFAULT_TOOLS_SHA), (["--tools", "memory_ask"], ASK_ONLY_SHA)):
        mcp = Mcp(env, "--store", str(store), "--local-unsigned", *argv)
        try:
            assert _sha(mcp.send("tools/list")["tools"]) == digest
        finally:
            mcp.close()
    staged = Server(str(store), local_unsigned=True).memory_record_note("t", "Ship on Fridays.",
                                                                       [str(notes / "deploy.md")])
    assert staged.startswith("Queued as") and not (store / "agent-notes").exists()
    saved = Server(str(store), local_unsigned=True, auto_save=True).memory_record_note(
        "t", "Ship on Fridays.", [str(notes / "deploy.md")])
    assert saved.startswith("Saved to") and (store / "agent-notes").is_dir()


def test_remember_refuses_to_replace_a_user_agent_notes_bundle(tmp_path):
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "plan.md").write_text("# Plan\n\nThe quarterly offsite is in Lisbon.\n")
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    revision = cartridge_spec.compile_bundle(str(store), "agent-notes", [parse_source(f"obsidian:{mine}")]).revision
    server = Server(str(store), local_unsigned=True, auto_save=True)
    with pytest.raises(ValueError, match="already holds other notes"):
        server.memory_remember("A fact that must not land.")
    assert cartridge_spec.load(str(store), "agent-notes").revision == revision
    assert not (store / "agent-notes" / "notes").exists()
    assert "Lisbon" in server.memory_ask("Where is the quarterly offsite?")


@pytest.mark.parametrize("scope", ["private:rw", "private:rw,auto"])
def test_preset_creates_a_missing_store_for_explicit_private_rw(env, tmp_path, scope):
    store = tmp_path / "missing" / "store"
    mcp = Mcp(env, "--preset", "openbot", "--scope", scope, "--store", str(store))
    try:
        assert [t["name"] for t in mcp.send("tools/list")["tools"]] == ["memory_ask", "memory_remember"]
        saved, failed = mcp.call("memory_remember", text=FACT)
        assert not failed and "Saved to" in saved, saved
    finally:
        mcp.close()
    assert stat.S_IMODE(store.stat().st_mode) == 0o700


def test_in_process_remember_is_quoted_from_live_disk_then_forgotten(tmp_path):
    from coldmemory import mcp_server

    assert hasattr(mcp_server.Server, "memory_remember")
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    server = mcp_server.Server(str(store), local_unsigned=True, auto_save=True,
                               tools=["memory_ask", "memory_remember"])
    saved = server.memory_remember(FACT, "release train")
    note = Path(re.search(r"Saved to (\S+\.md)\.", saved).group(1))
    answer = server.memory_ask(QUESTION)
    cited = re.search(rf"{re.escape(str(note))}:(\d+)", answer)
    assert cited and "Thursday at 4pm" in answer, answer
    assert "Thursday at 4pm" in note.read_text().splitlines()[int(cited.group(1)) - 1]
    note.unlink()
    gone = server.memory_ask(QUESTION)
    assert "No verified match" in gone and "Thursday" not in gone, gone
