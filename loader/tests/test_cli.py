import argparse
import json
import os
import signal
import socket
from ipaddress import IPv4Address
import stat
import sys
import time

import pytest

from cold_cartridge import bundle, cli


def write_card(env, cid="alpha"):
    path = env.tmp / f"{cid}.card.json"
    path.write_text(json.dumps(env.card(cid)))
    return path


def pack_args(env, cid="alpha"):
    return ["--card", str(write_card(env, cid)), "--adapter", str(env.adapter), "--license", str(env.license),
            "--notice", str(env.notice), "--key", str(env.tmp / "creator.key"), "--base", str(env.base),
            "--runtime", str(env.runtime), "--out", str(env.tmp / f"{cid}.cold")]


def test_keygen_writes_private_key_and_trust_line(tmp_path, capsys):
    assert cli.keygen(["acme", str(tmp_path / "acme")]) == 0
    line = (tmp_path / "acme.pub").read_text().split()
    assert line[0] == "acme" and len(line[1]) == 64
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "acme.key").stat().st_mode) == 0o600
    assert cli.keygen(["acme", str(tmp_path / "acme")]) == 1
    assert "FAIL:" in capsys.readouterr().err


def test_pack_then_verify_cli(env, capsys):
    assert cli.pack(pack_args(env)) == 0
    packed = json.loads(capsys.readouterr().out)
    assert packed["manifest"]["base"]["runtime_sha256"] == bundle.sha256_file(env.runtime)
    assert cli.verify([str(env.tmp / "alpha.cold"), "--trust", str(env.trust_file), "--base", str(env.base)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["revision"]) == ("PASS", packed["revision"])
    assert cli.verify([str(env.tmp / "alpha.cold"), "--trust", str(env.trust_file)]) == 0
    assert "base not checked" in capsys.readouterr().out


def test_verify_cli_fails_on_tamper(env, capsys):
    cli.pack(pack_args(env))
    (env.tmp / "alpha.cold" / "LICENSE.txt").write_text("changed")
    assert cli.verify([str(env.tmp / "alpha.cold"), "--trust", str(env.trust_file)]) == 1
    assert capsys.readouterr().err.startswith("FAIL: LICENSE.txt does not match")


def test_pack_cli_refuses_private_notice(env, capsys):
    env.notice.write_text("Source: /mnt/private-vault/pairs.jsonl\n")
    assert cli.pack(pack_args(env)) == 1
    assert "refusing to bundle private data" in capsys.readouterr().err
    assert not (env.tmp / "alpha.cold").exists()


def test_serve_dry_run_plans_multi_cartridge_server(env, capsys):
    for cid in ("alpha", "beta"):
        cli.pack(pack_args(env, cid))
    capsys.readouterr()
    code = cli.serve_main([str(env.tmp / "alpha.cold"), str(env.tmp / "beta.cold"), "--base", str(env.base),
                           "--trust", str(env.trust_file), "--dry-run", "--port", "9100", "--", "-c", "8192"])
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["models"] == ["cold/alpha", "cold/beta"]
    assert plan["listen"] == f"http://{IPv4Address(socket.INADDR_LOOPBACK)}:9100/v1"
    cmd = plan["backend"]
    assert cmd[cmd.index("-m") + 1] == str(env.base)
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "--lora"] == [
        f'{env.tmp / "alpha.cold" / "adapter.gguf"},{env.tmp / "beta.cold" / "adapter.gguf"}']
    assert cmd[-3:] == ["--lora-init-without-apply", "-c", "8192"]
    assert all(v["base_checked"] for v in plan["verified"])


def test_serve_dry_run_refuses_unverified_bundle(env, capsys):
    cli.pack(pack_args(env))
    (env.tmp / "alpha.cold" / "train.py").write_text("x")
    code = cli.serve_main([str(env.tmp / "alpha.cold"), "--base", str(env.base),
                           "--trust", str(env.trust_file), "--dry-run"])
    assert code == 1
    assert "unexpected=['train.py']" in capsys.readouterr().err


def test_run_dry_run_prints_llama_cli_command(env, capsys):
    cli.pack(pack_args(env))
    capsys.readouterr()
    code = cli.run([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                    "--dry-run", "--", "-p", "Review this diff", "-n", "64"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["command"] == ["llama-cli", "-m", str(env.base), "--lora",
                              str(env.tmp / "alpha.cold" / "adapter.gguf"), "-p", "Review this diff", "-n", "64"]


def test_run_refuses_wrong_base(env, capsys):
    cli.pack(pack_args(env))
    other = env.tmp / "other.gguf"
    other.write_bytes(env.base.read_bytes() + b"\0")
    code = cli.run([str(env.tmp / "alpha.cold"), "--base", str(other), "--trust", str(env.trust_file),
                    "--dry-run"])
    assert code == 1
    assert "base model mismatch" in capsys.readouterr().err


@pytest.mark.parametrize("main", [cli.run, cli.serve_main])
def test_missing_llama_binary_is_a_clear_failure(env, capsys, main, monkeypatch):
    cli.pack(pack_args(env))
    monkeypatch.setenv("PATH", str(env.tmp / "empty"))
    code = main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file)])
    assert code == 1
    assert "not on PATH" in capsys.readouterr().err


RECORDER = r'''
import hashlib, json, os, sys
args = sys.argv[1:]
files = {flag: args[args.index(flag) + 1] for flag in ("-m", "--lora")}
digests = {flag: hashlib.sha256(open(path, "rb").read()).hexdigest() for flag, path in files.items()}
json.dump({"files": files, "digests": digests, "llama_arg": sorted(k for k in os.environ if k.startswith("LLAMA_ARG_"))},
          open(os.environ["COLD_TEST_RECORD"], "w"))
'''


@pytest.mark.skipif(os.name == "nt", reason="uses a shebang script as the fake llama-cli")
def test_run_loads_the_verified_private_copies(env, monkeypatch):
    cli.pack(pack_args(env))
    exe, record = recorder(env, monkeypatch)
    monkeypatch.setenv("LLAMA_ARG_MODEL", str(env.tmp / "other.gguf"))
    assert cli.run([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                    "--llama-cli", exe, "--", "-n", "8"]) == 0
    seen = record()
    assert seen["files"]["-m"] != str(env.base)
    assert seen["files"]["--lora"] != str(env.tmp / "alpha.cold" / "adapter.gguf")
    assert seen["digests"] == {"-m": bundle.sha256_file(env.base),
                               "--lora": bundle.sha256_file(env.tmp / "alpha.cold" / "adapter.gguf")}
    assert seen["llama_arg"] == []
    assert not os.path.exists(seen["files"]["-m"])


def recorder(env, monkeypatch):
    exe = env.tmp / "fake-llama-cli"
    exe.write_text(f"#!{sys.executable}\n{RECORDER}")
    exe.chmod(0o755)
    monkeypatch.setenv("COLD_TEST_RECORD", str(env.tmp / "record.json"))
    return str(exe), lambda: json.loads((env.tmp / "record.json").read_text())


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership checks")
def test_run_base_in_place_uses_a_trusted_read_only_base(env, monkeypatch, capsys):
    cli.pack(pack_args(env))
    store = env.tmp / "store"
    store.mkdir(mode=0o755)
    base = store / "base.gguf"
    base.write_bytes(env.base.read_bytes())
    base.chmod(0o444)
    exe, seen = recorder(env, monkeypatch)
    args = [str(env.tmp / "alpha.cold"), "--base", str(base), "--trust", str(env.trust_file), "--base-in-place",
            "--llama-cli", exe]
    assert cli.run(args) == 0
    assert seen()["files"]["-m"] == str(base)
    base.chmod(0o644)
    capsys.readouterr()
    assert cli.run(args) == 1
    assert "not a trusted immutable base" in capsys.readouterr().err


@pytest.mark.parametrize("main", [cli.run, cli.serve_main])
@pytest.mark.parametrize("bad", [["--lora", "a.gguf"], ["--lora_scaled", "a:1"], ["--spec-draft-model", "d.gguf"]])
def test_reserved_runtime_arguments_are_refused(env, capsys, main, bad):
    if not (env.tmp / "alpha.cold").exists():
        cli.pack(pack_args(env))
        capsys.readouterr()
    code = main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                 "--dry-run", "--", *bad])
    assert code == 1
    assert "not an allowed" in capsys.readouterr().err


def test_serve_refuses_an_empty_listen_host(env, capsys):
    cli.pack(pack_args(env))
    code = cli.serve_main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                           "--host", "", "--dry-run"])
    assert code == 1
    assert "--host must not be empty" in capsys.readouterr().err


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://localhost/", "localhost:8080"])
def test_serve_backend_url_must_be_http(env, capsys, url):
    cli.pack(pack_args(env))
    code = cli.serve_main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                           "--backend-url", url, "--dry-run"])
    assert code == 1
    assert "--backend-url must be an http:// or https:// URL" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_serve_backend_url_attaches_to_original_adapter_paths_and_routes(env, monkeypatch):
    import re
    import signal
    import subprocess
    import time
    import urllib.request
    from pathlib import Path
    from test_serve import FakeLlama, post

    for cid in ("alpha", "beta"):
        assert cli.pack(pack_args(env, cid)) == 0
    alpha, beta = env.tmp / "alpha.cold", env.tmp / "beta.cold"
    backend = FakeLlama([str(alpha / "adapter.gguf"), str(beta / "adapter.gguf")])
    monkeypatch.setenv("PYTHONPATH", str(Path(cli.__file__).parent.parent))
    log = env.tmp / "attach.log"
    try:
        with log.open("w") as out:
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import sys; from cold_cartridge.cli import serve_main; sys.exit(serve_main())",
                 str(alpha), str(beta), "--base", str(env.base), "--trust", str(env.trust_file),
                 "--backend-url", backend.url, "--port", "0"],
                stdout=out, stderr=out,
            )
            try:
                url = None
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    text = log.read_text(errors="replace")
                    m = re.search(r"serving .* at (http://[^/]+)/v1", text)
                    if m:
                        url = m.group(1)
                        break
                    assert proc.poll() is None, text
                    time.sleep(0.05)
                assert url is not None, log.read_text(errors="replace")
                assert "operator-trusted" in log.read_text(errors="replace")
                with urllib.request.urlopen(url + "/health") as r:
                    assert r.status == 200
                with urllib.request.urlopen(url + "/v1/models") as r:
                    assert [m["id"] for m in json.load(r)["data"]] == ["cold/alpha", "cold/beta"]
                status, body = post(url + "/v1/chat/completions", {"model": "cold/alpha", "messages": []})
                assert status == 200 and json.loads(body)["choices"][0]["message"]["content"] == "adapter [0]"
                status, body = post(url + "/v1/chat/completions", {"model": "cold/beta", "messages": []})
                assert status == 200 and json.loads(body)["choices"][0]["message"]["content"] == "adapter [1]"
                status, _ = post(url + "/v1/chat/completions", {"model": "unknown", "messages": []})
                assert status == 404
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=15)
        assert proc.returncode == 0
        # Swapped order must still be refused in attach mode.
        code = cli.serve_main([str(beta), str(alpha), "--base", str(env.base), "--trust", str(env.trust_file),
                               "--backend-url", backend.url, "--port", "0"])
        assert code == 1
    finally:
        backend.close()


def test_pack_cli_rejects_oversized_notice_before_publishing(env, capsys):
    env.notice.write_text(("public notice line\n" * (bundle.TEXT_LIMIT // 19 + 2))[:bundle.TEXT_LIMIT + 1])
    assert cli.pack(pack_args(env)) == 1
    assert f"NOTICE.txt exceeds the maximum allowed size of {bundle.TEXT_LIMIT}" in capsys.readouterr().err
    assert not (env.tmp / "alpha.cold").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_during_attach_snapshot_cleanup_aborts_before_serving(env, monkeypatch):
    import shutil
    import signal
    from pathlib import Path

    assert cli.pack(pack_args(env)) == 0
    real_rmtree = shutil.rmtree
    entered = []
    cleaned = []

    def rmtree_with_sigterm(path, *args, **kwargs):
        cleaned.append(Path(path))
        os.kill(os.getpid(), signal.SIGTERM)
        return real_rmtree(path, *args, **kwargs)

    def fail_if_serving(*args, **kwargs):
        entered.append(True)
        return 0

    monkeypatch.setattr(cli.shutil, "rmtree", rmtree_with_sigterm)
    monkeypatch.setattr(cli, "_serve_live", fail_if_serving)
    code = cli.serve_main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                           "--backend-url", "http://localhost:9", "--port", "0"])
    assert code == 130
    assert entered == []
    assert len(cleaned) == 1 and not cleaned[0].exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_during_failed_attach_cleanup_preserves_verification_error(env, monkeypatch, capsys):
    import shutil
    import signal
    from pathlib import Path

    assert cli.pack(pack_args(env)) == 0
    (env.tmp / "alpha.cold" / "NOTICE.txt").write_text("tampered")
    real_rmtree = shutil.rmtree
    cleaned = []

    def rmtree_with_sigterm(path, *args, **kwargs):
        cleaned.append(Path(path))
        os.kill(os.getpid(), signal.SIGTERM)
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(cli.shutil, "rmtree", rmtree_with_sigterm)
    capsys.readouterr()
    code = cli.serve_main([str(env.tmp / "alpha.cold"), "--base", str(env.base), "--trust", str(env.trust_file),
                           "--backend-url", "http://localhost:9", "--port", "0"])
    assert code == 1
    assert "NOTICE.txt does not match" in capsys.readouterr().err
    assert len(cleaned) == 1 and not cleaned[0].exists()


def test_serve_cartridge_dir_loads_every_bundle(env, capsys):
    for cid in ("alpha", "beta"):
        env.make(cid)
    code = cli.serve_main(["--cartridge-dir", str(env.tmp / "bundles"), "--base", str(env.base),
                           "--trust", str(env.trust_file), "--dry-run"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["models"] == ["cold/alpha", "cold/beta"]


def test_serve_needs_at_least_one_cartridge(env, capsys):
    code = cli.serve_main(["--cartridge-dir", str(env.tmp), "--base", str(env.base), "--dry-run"])
    assert code == 1
    assert "at least one cartridge" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [[], ["--help"], ["-h"]])
def test_top_level_help_describes_every_command(capsys, argv):
    assert cli.main(argv) == 0
    lines = capsys.readouterr().out.splitlines()
    described = {line.split()[0]: line.split(None, 1)[1] for line in lines if line.startswith("  ")}
    assert list(described)[0] == "try" and len(described) == 15
    assert {"try", "serve", "pull", "list", "scan", "verify", "wrap", "pack", "run", "keygen", "sign-receipt",
            "verify-receipt", "certify", "doctor", "upgrade-base"} == set(described)
    assert all(len(about.split()) >= 4 for about in described.values())


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
@pytest.mark.parametrize("name", ["SIGHUP", "SIGTERM"])
def test_a_closed_terminal_still_cleans_up_the_private_copy(tmp_path, monkeypatch, name):
    monkeypatch.setattr(cli.tempfile, "tempdir", str(tmp_path))
    signum = getattr(signal, name)
    seen = []

    def ignore(*_):
        pass

    def serve_until_told_to_stop(args):
        with cli._workdir("cold-serve-") as workdir:
            seen.append(workdir)
            (tmp_path / workdir / "base.gguf").write_bytes(b"base")
            os.kill(os.getpid(), signum)
            time.sleep(2)
            pytest.fail("the signal did not interrupt the command")

    original = signal.signal(signum, ignore)
    try:
        assert cli._main(argparse.ArgumentParser, serve_until_told_to_stop)([]) == 130
        assert signal.getsignal(signum) is ignore
    finally:
        signal.signal(signum, original)
    assert len(seen) == 1 and list(tmp_path.iterdir()) == []


def test_starting_removes_private_copies_a_killed_run_left_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.tempfile, "tempdir", str(tmp_path / "system"))
    day = 24 * 3600
    made = {}
    for root in ("system", "models"):
        for kind, age in (("old", 2 * day), ("recent", day - 600)):
            folder = tmp_path / root / f"cold-serve-{kind}"
            folder.mkdir(parents=True)
            (folder / "base.gguf").write_bytes(b"base")
            os.utime(folder, (time.time() - age,) * 2)
            made[root, kind] = folder
    other = tmp_path / "system" / "cold-run-old"
    other.mkdir()
    plain = tmp_path / "system" / "cold-serve-file"
    plain.write_bytes(b"keep")
    kept = tmp_path / "elsewhere"
    kept.mkdir()
    (kept / "data").write_bytes(b"keep")
    for path in (other, plain, kept):
        os.utime(path, (time.time() - 2 * day,) * 2)
    if os.name != "nt":
        (tmp_path / "system" / "cold-serve-link").symlink_to(kept, target_is_directory=True)
    with cli._workdir("cold-serve-", dir=tmp_path / "models") as workdir:
        assert workdir.startswith(str(tmp_path / "models" / "cold-serve-"))
        assert [made[root, "old"].exists() for root in ("system", "models")] == [False, False]
        assert all((made[root, "recent"] / "base.gguf").is_file() for root in ("system", "models"))
        assert other.is_dir() and plain.read_bytes() == b"keep" and (kept / "data").read_bytes() == b"keep"
    assert not os.path.exists(workdir)


def test_a_missing_scratch_folder_does_not_stop_the_sweep(tmp_path):
    cli._sweep_stale(tmp_path / "missing", "cold-serve-")
    cli._sweep_stale(tmp_path / "file-not-folder", "cold-serve-")


def test_stale_sweep_never_deletes_an_active_aged_workdir(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setattr(cli.tempfile, "tempdir", str(tmp_path))
    old_ts = time.time() - 3 * 24 * 3600
    with cli._workdir("cold-serve-", dir=tmp_path) as active:
        adapter = Path(active) / "adapter.gguf"
        adapter.write_bytes(b"live")
        os.utime(active, (old_ts, old_ts))
        with cli._workdir("cold-serve-", dir=tmp_path) as second:
            assert Path(active).is_dir() and adapter.read_bytes() == b"live"
            assert Path(second).is_dir()
    assert not os.path.exists(active)


@pytest.mark.skipif(os.name == "nt", reason="POSIX flock")
def test_stale_sweep_respects_cross_process_owner_lock(tmp_path):
    import fcntl
    import subprocess
    old_ts = time.time() - 3 * 24 * 3600
    held = tmp_path / "cold-serve-live"
    held.mkdir()
    (held / "adapter.gguf").write_bytes(b"live")
    lock_path = held / cli._OWNER_LOCK
    # Hold flock in a real child process so flock enforces cross-process exclusion.
    child = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl, sys, time; "
         "f = open(sys.argv[1], 'a+b'); "
         "fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB); "
         "print('LOCKED', flush=True); "
         "time.sleep(30)", str(lock_path)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert child.stdout.readline().strip() == "LOCKED"
        os.utime(held, (old_ts, old_ts))
        cli._sweep_stale(tmp_path, "cold-serve-")
        assert held.is_dir() and (held / "adapter.gguf").read_bytes() == b"live"
    finally:
        child.terminate()
        child.wait(timeout=10)
    # Once the owner process is dead, the aged directory is reclaimed cleanly.
    assert fcntl is not None
    os.utime(held, (old_ts, old_ts))
    cli._sweep_stale(tmp_path, "cold-serve-")
    assert not held.exists()
