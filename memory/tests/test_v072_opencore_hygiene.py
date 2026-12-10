import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_memory_arena import _find_arena_dir


def cli(args, pythonpath):
    env = dict(os.environ, PYTHONPATH=str(pythonpath))
    return subprocess.run([sys.executable, "-m", "coldmemory", *args], capture_output=True, text=True,
                          env=env, cwd=pythonpath)


def commands(help_text):
    return set(re.search(r"\{([^}]*)\}", help_text).group(1).split(","))


def test_open_core_cli_has_no_train_command(tmp_path):
    shutil.copytree(ROOT / "coldmemory", tmp_path / "coldmemory",
                    ignore=shutil.ignore_patterns("train_cartridge.py", "__pycache__"))
    top = cli(["--help"], tmp_path)
    assert top.returncode == 0, top.stderr
    found = commands(top.stdout)
    assert "compile" in found and "train" not in found
    compile_help = cli(["compile", "--help"], tmp_path).stdout
    assert "--source" in compile_help
    assert "--host" not in compile_help and "--dry-run" not in compile_help
    assert cli(["train", "--help"], tmp_path).returncode != 0


def test_private_cli_keeps_train_command():
    if not (ROOT / "coldmemory" / "train_cartridge.py").is_file():
        pytest.skip("open-core build omits train_cartridge.py")
    top = cli(["--help"], ROOT)
    assert top.returncode == 0, top.stderr
    assert {"compile", "train"} <= commands(top.stdout)
    assert "--dry-run" in cli(["train", "--help"], ROOT).stdout


def test_version_is_0_7_2():
    import coldmemory
    assert coldmemory.__version__ == "0.7.2"


@pytest.mark.parametrize("repo, tests_dir", [("private_repo", "tests"), ("public_repo", "memory/tests")])
def test_find_arena_dir_both_layouts(tmp_path, repo, tests_dir):
    arena = tmp_path / repo / "benchmarks" / "memory-arena"
    arena.mkdir(parents=True)
    test_file = tmp_path / repo / tests_dir / "test_memory_arena.py"
    test_file.parent.mkdir(parents=True)
    test_file.touch()
    assert _find_arena_dir(test_file) == arena


def test_find_arena_dir_missing_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        _find_arena_dir(tmp_path / "tests" / "test_memory_arena.py")
