import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
ASK = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
       "params": {"name": "memory_ask", "arguments": {"query": "When do production deploys run?"}}}


class CleanRoom:
    def __init__(self, base):
        self.base = base
        self.home = base / "home"
        self.dirs = {name: base / name for name in ("data", "config", "state", "cache", "t")}
        for path in (self.home, *self.dirs.values()):
            path.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "XDG_DATA_HOME": str(self.dirs["data"]),
            "XDG_CONFIG_HOME": str(self.dirs["config"]),
            "XDG_STATE_HOME": str(self.dirs["state"]),
            "XDG_CACHE_HOME": str(self.dirs["cache"]),
            "TMPDIR": str(self.dirs["t"]),
            "PYTHONPATH": str(ROOT),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    @property
    def store(self):
        return self.dirs["data"] / "coldmemory"

    def run(self, *argv, stdin=None, env=None, module=("-m", "coldmemory")):
        return subprocess.run([sys.executable, *module, *argv], input=stdin, capture_output=True, text=True,
                              env={**self.env, **(env or {})}, cwd=self.base, timeout=120, check=False)

    def files(self):
        roots = (self.home, *(self.dirs[n] for n in ("data", "config", "state", "cache")))
        return sorted(str(p) for root in roots for p in root.rglob("*"))


@pytest.fixture
def room(tmp_path):
    return CleanRoom(tmp_path)


def _notes(room):
    notes = room.base / "notes"
    notes.mkdir()
    (notes / "deploy-policy.md").write_text("# Deploy policy\n\nProduction deploys run Thursday at 14:00 UTC.\n",
                                            encoding="utf-8")
    return notes


def _mcp(room, *argv, env=None):
    stdin = json.dumps(INIT) + "\n" + json.dumps(ASK) + "\n"
    return room.run("mcp", *argv, stdin=stdin, env=env)


def test_demo_leaves_no_usage_log_or_any_file_in_a_clean_home(room):
    done = room.run("demo")
    assert done.returncode == 0, done.stderr
    assert "zero files left behind" in done.stdout
    assert room.files() == []
    assert list(room.dirs["t"].iterdir()) == []


@pytest.mark.parametrize("prior", [None, "0"])
def test_demo_restores_the_usage_log_switch(monkeypatch, prior):
    from coldmemory import demo_cmd

    if prior is None:
        monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    else:
        monkeypatch.setenv("COLDMEMORY_NO_USAGE_LOG", prior)
    seen = []
    real = demo_cmd._build_demo_vault

    def spy(vault):
        seen.append(os.environ.get("COLDMEMORY_NO_USAGE_LOG"))
        return real(vault)

    monkeypatch.setattr(demo_cmd, "_build_demo_vault", spy)
    demo_cmd.run(None, out=open(os.devnull, "w"))
    assert seen == ["1"]
    assert os.environ.get("COLDMEMORY_NO_USAGE_LOG") == prior


def test_bare_ask_uses_the_default_store_after_init(room):
    notes = _notes(room)
    init = room.run("init", str(notes), "--clients", "none", "--apply")
    assert init.returncode == 0, init.stderr
    assert room.store.is_dir()
    done = room.run("ask", "When do production deploys run?")
    assert done.returncode == 0, done.stderr
    assert "deploy-policy.md:3" in done.stdout


def test_ask_explicit_store_still_wins_and_compile_still_needs_store(room):
    other = room.base / "other"
    other.mkdir(mode=0o700)
    done = room.run("ask", "--store", str(other), "When do production deploys run?")
    assert done.returncode == 0, done.stderr
    assert "No verified match" in done.stdout
    assert not room.store.exists()
    missing = room.run("compile", "--id", "notes", "--source", "obsidian:/nowhere")
    assert missing.returncode == 2 and "--store" in missing.stderr


def test_bare_snippet_uses_the_default_store(room):
    done = room.run("snippet", "cursor", "--local-unsigned")
    assert done.returncode == 0, done.stderr
    args = json.loads(done.stdout)["mcpServers"]["coldmemory"]["args"]
    assert args[args.index("--store") + 1] == str(room.store)
    explicit = room.run("snippet", "cursor", "--local-unsigned", "--store", str(room.base / "s"))
    args = json.loads(explicit.stdout)["mcpServers"]["coldmemory"]["args"]
    assert args[args.index("--store") + 1] == str(room.base / "s")
    assert room.files() == []


def test_version_flag(room):
    from coldmemory import __version__

    done = room.run("--version")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"coldmemory {__version__}"


def _assert_empty_store_answers(room, done, store):
    assert done.returncode == 0, done.stderr
    replies = [json.loads(line) for line in done.stdout.splitlines()]
    assert replies[0]["result"]["serverInfo"]["name"] == "coldmemory"
    assert "No verified match" in replies[1]["result"]["content"][0]["text"]
    for path in (store, store / "_ledger", store / "_ledger" / "private"):
        assert path.is_dir() and not path.is_symlink()
        assert path.stat().st_mode & 0o777 == 0o700


def test_readme_mcp_line_before_init_creates_a_private_store(room):
    store = room.home / ".local" / "share" / "coldmemory"
    done = _mcp(room, "--local-unsigned", "--tools", "memory_ask", "--store", "~/.local/share/coldmemory")
    _assert_empty_store_answers(room, done, store)


def test_mcp_argparse_path_creates_a_missing_private_store(room):
    store = room.base / "deep" / "store"
    done = _mcp(room, "--local-unsigned", "--tools", "memory_ask", "--store", str(store), "--rbac",
                str(room.base / "unused.json"))
    _assert_empty_store_answers(room, done, store)


@pytest.mark.parametrize("flags", [
    (),
    ("--require-signed",),
    ("--trust-key", "private=KEY"),
    ("--scope", "public", "--local-unsigned"),
    ("--scope", "private", "--scope", "public", "--local-unsigned"),
    ("--role", "sales"),
    ("--role", "sales", "--local-unsigned"),
    ("--local-unsigned", "--require-signed"),
])
def test_mcp_never_creates_a_store_outside_local_unsigned_private(room, flags):
    store = room.base / "never"
    done = _mcp(room, "--store", str(store), *flags)
    assert done.returncode != 0
    assert not os.path.lexists(store)


def test_mcp_never_creates_through_a_dangling_symlink(room):
    target = room.base / "target"
    link = room.base / "link"
    link.symlink_to(target)
    done = _mcp(room, "--local-unsigned", "--store", str(link))
    assert done.returncode != 0
    assert not os.path.lexists(target)


def test_mcp_leaves_an_existing_store_mode_alone(room):
    store = room.base / "open"
    store.mkdir(mode=0o755)
    os.chmod(store, 0o755)
    _mcp(room, "--local-unsigned", "--store", str(store))
    assert store.stat().st_mode & 0o777 == 0o755


def test_snippet_hermes_and_program_name(room):
    done = room.run("snippet", "hermes")
    assert done.returncode == 0, done.stderr
    assert "hermes_agent.memory_providers" in done.stdout
    assert "hermes memory setup" in done.stdout
    assert "COLDMEMORY_LOCAL_UNSIGNED=1" in done.stdout
    bad = room.run("snippet", "nope")
    assert bad.returncode == 2
    assert "coldmemory snippet: error" in bad.stderr and "coldmemory.hooks_snippet" not in bad.stderr
    assert room.files() == []


def test_readme_names_the_spaced_json_shape_and_the_missing_store():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert '`234` for default-spaced `{"tools": ...}` JSON' in readme
    assert "creates an empty private `$STORE` if it is missing; run `coldmemory init`" in readme


def test_no_em_dashes_in_touched_files():
    for rel in ("coldmemory/__main__.py", "coldmemory/demo_cmd.py", "coldmemory/hooks_snippet.py",
                "coldmemory/mcp_server.py", "README.md", "tests/test_v071_ootb_cli_polish.py"):
        assert chr(0x2014) not in (ROOT / rel).read_text(encoding="utf-8"), rel
