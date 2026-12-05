import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def tracked_python_files():
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__"]
        yield from (Path(folder) / name for name in files if name.endswith(".py"))


def test_no_training_code_ships():
    names = {path.name for path in tracked_python_files()}
    assert not {name for name in names if name.startswith("train") or "trainer" in name}


def test_memory_cli_has_no_train_command():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "memory")}
    help_text = subprocess.run([sys.executable, "-m", "coldmemory", "--help"], env=env, capture_output=True, text=True, check=True).stdout
    commands = help_text.split("{", 1)[1].split("}", 1)[0].split(",")
    assert "compile" in commands
    assert "train" not in commands


def test_every_component_ships_the_same_license():
    root = (ROOT / "LICENSE").read_bytes()
    assert (ROOT / "loader" / "LICENSE").read_bytes() == root
    assert (ROOT / "memory" / "LICENSE").read_bytes() == root
