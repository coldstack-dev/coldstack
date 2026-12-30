"""Common mistakes get one plain error line, never a traceback."""

import json
import socket
from pathlib import Path

import pytest

from cold_cartridge import __version__, cli, scan


def test_version_flags(capsys):
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"cold-loader {__version__}"
    for entry in (cli.verify, cli.verify_receipt, scan.main):
        with pytest.raises(SystemExit) as exit_info:
            entry(["--version"])
        assert exit_info.value.code == 0
        assert __version__ in capsys.readouterr().out


@pytest.fixture
def stranger(env, monkeypatch):
    monkeypatch.chdir(env.tmp)
    (env.tmp / "card.json").write_text(json.dumps(env.card("alpha")))
    return env


def _pack(env, **override):
    args = {"--card": "card.json", "--adapter": "adapter.gguf", "--license": "LICENSE.txt",
            "--notice": "NOTICE.txt", "--key": "creator.key", "--base": "base.gguf",
            "--runtime": "llama-server", "--out": "alpha.cold"}
    args.update(override)
    return [x for k, v in args.items() for x in (k, v)]


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


MISTAKES = [
    ("missing trust file", lambda e: cli.verify(["alpha.cold", "--trust", "nope.txt"]),
     "nope.txt: No such file or directory"),
    ("missing bundle", lambda e: cli.verify(["ghost.cold", "--trust", "creator.pub"]),
     "ghost.cold not found; expected a .cold bundle directory"),
    ("missing base", lambda e: cli.verify(["alpha.cold", "--trust", "creator.pub", "--base", "nope.gguf"]),
     "nope.gguf: No such file or directory"),
    ("key exists", lambda e: cli.keygen(["tester", "creator"]), "creator.key already exists"),
    ("key dir missing", lambda e: cli.keygen(["tester", "no-dir/k"]), "No such file or directory"),
    ("no llama-server for pack", lambda e: cli.pack(_pack(e, **{"--runtime": ""})),
     "--runtime '' is not a file; give the right path (is llama.cpp installed?) or pass --runtime-sha256 HEX"),
    ("pack out name", lambda e: cli.pack(_pack(e, **{"--out": "other.cold"})),
     "--out must be named alpha.cold to match the card id"),
    ("bad card json", lambda e: (Path("card.json").write_text("{bad"), cli.pack(_pack(e)))[1],
     "card.json is not valid JSON"),
    ("unknown command", lambda e: cli.main(["bogus"]), "try 'cold-cartridge --help'"),
    ("llama-cli missing", lambda e: cli.run(["alpha.cold", "--base", "base.gguf", "--trust", "creator.pub",
                                            "--llama-cli", "nope/llama-cli"]), "nope/llama-cli not found"),
    ("backend down", lambda e: cli.serve_main(["alpha.cold", "--base", "base.gguf", "--trust", "creator.pub",
                                               "--backend-url", f"http://127.0.0.1:{_closed_port()}"]),
     "start llama-server there first"),
]


@pytest.mark.parametrize("name,call,expected", MISTAKES, ids=[m[0] for m in MISTAKES])
def test_stranger_mistakes_get_one_plain_error(stranger, capsys, name, call, expected):
    assert cli.pack(_pack(stranger)) == 0
    capsys.readouterr()
    assert call(stranger) == 1
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if not line.startswith("note:")]
    assert len(lines) == 1 and lines[0].startswith("FAIL: "), err
    assert expected in lines[0]
    assert "Traceback" not in err and "[Errno" not in err and "urlopen error" not in err


def test_bad_port_is_a_usage_error(stranger, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.serve_main(["alpha.cold", "--base", "base.gguf", "--trust", "creator.pub", "--port", "99999"])
    assert exit_info.value.code == 2
    assert "99999 is not a port number (0-65535)" in capsys.readouterr().err


def test_missing_receipt_says_so(tmp_path, capsys):
    assert cli.verify_receipt([str(tmp_path / "nope.json")]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err == f"FAIL: cannot open {tmp_path / 'nope.json'} as a regular file: No such file or directory\n"


def test_module_names_resolve_without_running_a_command_first():
    import subprocess
    import sys
    code = ("from cold_cartridge import cli\nimport sys, tempfile\n"
            "assert 'cold_cartridge.serve' not in sys.modules\n"
            "with cli._workdir('cold-test-', dir=tempfile.mkdtemp()): pass\n"
            "assert cli.serve.LOOPBACK and cli.bundle.MANIFEST and cli.registry.pull_cartridge and cli.wrap.run")
    subprocess.run([sys.executable, "-c", code], check=True,
                   env={"PYTHONPATH": str(Path(cli.__file__).parents[1])})
