import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run_cli(argv, *, extra_env=None, cwd=None):
    env = {**os.environ, "PYTHONPATH": str(ROOT), **(extra_env or {})}
    return subprocess.run(
        [sys.executable, "-m", "coldmemory", *argv],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=60,
    )


def test_demo_command_runs_self_contained_proof_and_leaves_no_files(tmp_path):
    tmp_dir = tmp_path / "[current]"
    cwd_dir = tmp_path / "cwd"
    ext_idx = tmp_path / "ext_idx"
    ext_notes = tmp_path / "ext_notes"
    ext_vec = tmp_path / "ext_vec"
    tmp_dir.mkdir()
    cwd_dir.mkdir()

    res = _run_cli(
        ["demo"],
        extra_env={
            "TMPDIR": str(tmp_dir),
            "TEMP": str(tmp_dir),
            "TMP": str(tmp_dir),
            "COLDMEMORY_INDEX_CACHE": str(ext_idx),
            "COLDMEMORY_NOTE_CACHE": str(ext_notes),
            "COLDMEMORY_VECTOR_CACHE": str(ext_vec),
        },
        cwd=cwd_dir,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "stale logs overridden: PASS" in res.stdout
    assert "secret redacted: PASS" in res.stdout
    assert "0 ghost quotes: PASS" in res.stdout
    assert "demo-canary-99887766" not in res.stdout
    assert "coldmemory init ~/notes --apply" in res.stdout
    assert list(tmp_dir.iterdir()) == []
    assert list(cwd_dir.iterdir()) == []
    assert not ext_idx.exists()
    assert not ext_notes.exists()
    assert not ext_vec.exists()


def test_demo_command_json_output_reports_all_proofs_and_timings(tmp_path):
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    res = _run_cli(
        ["demo", "--json"],
        extra_env={"TMPDIR": str(tmp_dir), "TEMP": str(tmp_dir), "TMP": str(tmp_dir)},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    payload = json.loads(res.stdout)
    assert payload["passed"] is True
    assert payload["stale_logs_overridden"] is True
    assert payload["secret_redacted"] is True
    assert payload["rm_forgotten"] is True
    assert payload["timings_ms"]["total"] > 0
    assert list(tmp_dir.iterdir()) == []
