"""Cross-platform tests for `coldmemory watch` background service management (macOS launchd & Linux systemd)."""

import argparse
from io import StringIO
import json
from pathlib import Path
import plistlib
import stat
from types import SimpleNamespace

import pytest

from coldmemory import __main__ as cli_main
from coldmemory import init_cmd, watch_cmd, watch_service


def _init_vault_store(tmp_path, *, name="notes"):
    vault = tmp_path / "vault"
    vault.mkdir(exist_ok=True)
    (vault / "rules.md").write_text("# Rules\n\n## Decision\n\nAlways pin UTC.\n", encoding="utf-8")
    store = tmp_path / "store"
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    init_cmd.register(sub)
    args = parser.parse_args(["init", str(vault), "--store", str(store), "--id", name])
    init_cmd.run(args, home=tmp_path, env={"HOME": str(tmp_path)}, stdout=StringIO(), stderr=StringIO())
    return store


def _watch_args(**overrides):
    defaults = dict(
        store=None,
        id=None,
        sessions=False,
        sessions_out=None,
        interval=5.0,
        once=False,
        max_cycles=None,
        quiet=False,
        json=False,
        install_service=False,
        uninstall_service=False,
        service_status=False,
        dry_run=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _ok(stdout="", stderr="", returncode=0):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_macos_install_status_uninstall_lifecycle(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    fake_bin = tmp_path / "bin" / "coldmemory"
    fake_bin.parent.mkdir()
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    calls = []

    def runner(cmd):
        calls.append(cmd)
        if cmd[:2] == ["launchctl", "bootout"] and len(calls) == 1:
            return _ok(stderr="Could not find service", returncode=3)
        if cmd[:2] == ["launchctl", "print"]:
            return _ok(stdout="gui/501/dev.coldstack.coldmemory.watch = {\n\tstate = running\n\tpid = 4242\n}\n")
        if cmd[:2] == ["launchctl", "print-disabled"]:
            return _ok(stdout=f'disabled services = {{\n\t"{watch_service.LAUNCHD_LABEL}" => false\n}}\n')
        return _ok()

    env = {
        "PATH": "/usr/bin:/bin",
        "XDG_DATA_HOME": str(tmp_path / "xdg-data"),
        "CODEX_HOME": "~/.codex-custom",
    }

    out = StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), sessions=True, interval=3.0, quiet=True, install_service=True, json=True),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        argv0=str(fake_bin),
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=runner,
        stdout=out,
    )
    assert code == 0
    payload = json.loads(out.getvalue())
    assert payload["action"] == "install"
    assert payload["manager"] == "launchd"
    assert payload["installed"] is True
    assert payload["service_name"] == watch_service.LAUNCHD_LABEL

    plist_path = home / "Library" / "LaunchAgents" / f"{watch_service.LAUNCHD_LABEL}.plist"
    assert plist_path.is_file()
    assert stat.S_IMODE(plist_path.stat().st_mode) == 0o600
    parsed = plistlib.loads(plist_path.read_bytes())
    assert parsed["Label"] == watch_service.LAUNCHD_LABEL
    assert parsed["ProgramArguments"] == [
        str(fake_bin),
        "watch",
        "--store", str(store),
        "--interval", "3",
        "--sessions",
        "--quiet",
    ]
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] == {"SuccessfulExit": False}
    assert parsed["StandardOutPath"] == str(home / "Library" / "Logs" / "coldmemory-watch.log")
    assert parsed["StandardErrorPath"] == str(home / "Library" / "Logs" / "coldmemory-watch.log")
    # Console script entrypoint does not pollute EnvironmentVariables with PYTHONPATH.
    assert parsed["EnvironmentVariables"] == {
        "CODEX_HOME": str(home / ".codex-custom"),
        "XDG_DATA_HOME": str(tmp_path / "xdg-data"),
    }
    assert calls == [
        ["launchctl", "bootout", f"gui/501/{watch_service.LAUNCHD_LABEL}"],
        ["launchctl", "bootstrap", "gui/501", str(plist_path)],
    ]

    # Status reports running + pid + enabled
    status_out = StringIO()
    code = watch_cmd.run(
        _watch_args(service_status=True, json=True),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=runner,
        stdout=status_out,
    )
    assert code == 0
    st = json.loads(status_out.getvalue())
    assert st["installed"] is True
    assert st["loaded"] is True
    assert st["active"] is True
    assert st["enabled"] is True
    assert st["state"] == "running"
    assert st["pid"] == 4242

    # Human status prints loaded, enabled, and pid
    human_status = StringIO()
    watch_cmd.run(
        _watch_args(service_status=True, json=False),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=runner,
        stdout=human_status,
    )
    human_text = human_status.getvalue()
    assert "Loaded:   yes" in human_text
    assert "Enabled:  yes" in human_text
    assert "PID:      4242" in human_text

    # Disabled launchd override is reflected in enabled=False
    disabled_out = StringIO()
    watch_cmd.run(
        _watch_args(service_status=True, json=True),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=lambda cmd: (
            _ok(stdout=f'"{watch_service.LAUNCHD_LABEL}" => true\n')
            if cmd[:2] == ["launchctl", "print-disabled"]
            else _ok(stderr="Could not find service", returncode=113)
        ),
        stdout=disabled_out,
    )
    assert json.loads(disabled_out.getvalue())["enabled"] is False

    # Uninstall boots out and removes plist
    uninstall_out = StringIO()
    code = watch_cmd.run(
        _watch_args(uninstall_service=True, json=True),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=runner,
        stdout=uninstall_out,
    )
    assert code == 0
    un = json.loads(uninstall_out.getvalue())
    assert un["was_installed"] is True
    assert un["removed"] is True
    assert not plist_path.exists()

    # Second uninstall is idempotent when launchctl confirms absence
    uninstall_out2 = StringIO()
    code = watch_cmd.run(
        _watch_args(uninstall_service=True, json=True),
        home=home,
        env=env,
        platform="darwin",
        uid=501,
        which=lambda name, path="": f"/bin/{name}" if name == "launchctl" else None,
        runner=lambda cmd: _ok(stderr="Could not find service", returncode=3),
        stdout=uninstall_out2,
    )
    assert code == 0
    assert json.loads(uninstall_out2.getvalue())["removed"] is False


def test_linux_install_status_uninstall_and_xdg_config(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    xdg_cfg = tmp_path / "xdg-config"

    calls = []

    def runner(cmd):
        calls.append(cmd)
        if cmd[:3] == ["systemctl", "--user", "show"]:
            return _ok(stdout="LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=8080\n")
        return _ok()

    out = StringIO()
    code = watch_cmd.run(
        _watch_args(store=str(store), id="notes", interval=2.5, install_service=True, json=True),
        home=home,
        env={"PATH": "/usr/bin", "XDG_CONFIG_HOME": str(xdg_cfg)},
        platform="linux",
        python="/usr/bin/python3",
        argv0="pytest",
        which=lambda name, path="": f"/usr/bin/{name}" if name == "systemctl" else None,
        runner=runner,
        stdout=out,
    )
    assert code == 0
    payload = json.loads(out.getvalue())
    assert payload["manager"] == "systemd"
    assert payload["installed"] is True
    unit_path = xdg_cfg / "systemd" / "user" / watch_service.SYSTEMD_UNIT
    assert unit_path.is_file()
    assert stat.S_IMODE(unit_path.stat().st_mode) == 0o600
    text = unit_path.read_text(encoding="utf-8")
    assert "[Unit]" in text
    assert "After=default.target" not in text
    assert f"ExecStart=/usr/bin/python3 -m coldmemory watch --store {store} --interval 2.5 --id notes" in text
    assert "Restart=on-failure" in text
    assert "WantedBy=default.target" in text
    assert calls == [
        ["systemctl", "--user", "show-environment"],
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", watch_service.SYSTEMD_UNIT],
        ["systemctl", "--user", "restart", watch_service.SYSTEMD_UNIT],
    ]

    # Status reports active + enabled + loaded + pid via systemctl show
    status_out = StringIO()
    watch_cmd.run(
        _watch_args(service_status=True, json=True),
        home=home,
        env={"PATH": "/usr/bin", "XDG_CONFIG_HOME": str(xdg_cfg)},
        platform="linux",
        which=lambda name, path="": f"/usr/bin/{name}" if name == "systemctl" else None,
        runner=runner,
        stdout=status_out,
    )
    st = json.loads(status_out.getvalue())
    assert st["installed"] is True
    assert st["loaded"] is True
    assert st["active"] is True
    assert st["enabled"] is True
    assert st["state"] == "active"
    assert st["pid"] == 8080

    # Uninstall disables, removes unit, and reloads daemon
    calls.clear()
    uninstall_out = StringIO()
    watch_cmd.run(
        _watch_args(uninstall_service=True, json=True),
        home=home,
        env={"PATH": "/usr/bin", "XDG_CONFIG_HOME": str(xdg_cfg)},
        platform="linux",
        which=lambda name, path="": f"/usr/bin/{name}" if name == "systemctl" else None,
        runner=runner,
        stdout=uninstall_out,
    )
    assert json.loads(uninstall_out.getvalue())["removed"] is True
    assert not unit_path.exists()
    assert calls == [
        ["systemctl", "--user", "disable", "--now", watch_service.SYSTEMD_UNIT],
        ["systemctl", "--user", "daemon-reload"],
    ]


def test_source_checkout_module_invocation_sets_pythonpath(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    checkout_root = tmp_path / "checkout"
    checkout_root.mkdir()
    site_dir = tmp_path / "site-packages"
    site_dir.mkdir()

    # Running via `python -m coldmemory` from a checkout outside site-packages injects PYTHONPATH.
    for plat in ("linux", "darwin"):
        out = StringIO()
        watch_service.install_service(
            _watch_args(store=str(store), install_service=True, dry_run=True, json=True),
            home=home,
            env={},
            platform=plat,
            uid=501,
            python="/usr/bin/python3",
            argv0="pytest",
            stdout=out,
            package_root=checkout_root,
            site_dirs={site_dir},
        )
        payload = json.loads(out.getvalue())
        assert payload["environment"]["PYTHONPATH"] == str(checkout_root.resolve())
        if plat == "linux":
            assert f'Environment="PYTHONPATH={checkout_root.resolve()}"' in payload["content"]
        else:
            parsed = plistlib.loads(payload["content"].encode("utf-8"))
            assert parsed["EnvironmentVariables"]["PYTHONPATH"] == str(checkout_root.resolve())

    # Installed inside site-packages does not inject PYTHONPATH.
    out_site = StringIO()
    watch_service.install_service(
        _watch_args(store=str(store), install_service=True, dry_run=True, json=True),
        home=home,
        env={},
        platform="linux",
        python="/usr/bin/python3",
        argv0="pytest",
        stdout=out_site,
        package_root=site_dir,
        site_dirs={site_dir},
    )
    assert "PYTHONPATH" not in json.loads(out_site.getvalue())["environment"]


def test_uninstall_preserves_service_file_on_stop_failure(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    # Linux: bus failure preserves unit file
    unit_path = home / ".config" / "systemd" / "user" / watch_service.SYSTEMD_UNIT
    unit_path.parent.mkdir(parents=True)
    unit_path.write_text("[Unit]\n", encoding="utf-8")
    with pytest.raises(OSError, match="Failed to connect to bus"):
        watch_cmd.run(
            _watch_args(uninstall_service=True),
            home=home,
            env={"PATH": "/usr/bin"},
            platform="linux",
            which=lambda name, path="": f"/usr/bin/{name}",
            runner=lambda cmd: _ok(stderr="Failed to connect to bus", returncode=1),
            stdout=StringIO(),
        )
    assert unit_path.is_file()

    # Linux: missing systemctl while unit exists refuses to orphan the daemon
    with pytest.raises(ValueError, match="systemctl not found"):
        watch_cmd.run(
            _watch_args(uninstall_service=True),
            home=home,
            env={"PATH": ""},
            platform="linux",
            which=lambda *a, **kw: None,
            stdout=StringIO(),
        )
    assert unit_path.is_file()

    # macOS: permission error while service is still loaded preserves plist
    plist_path = home / "Library" / "LaunchAgents" / f"{watch_service.LAUNCHD_LABEL}.plist"
    plist_path.parent.mkdir(parents=True)
    plist_path.write_text("<plist/>", encoding="utf-8")
    with pytest.raises(OSError, match="Operation not permitted"):
        watch_cmd.run(
            _watch_args(uninstall_service=True),
            home=home,
            env={"PATH": "/bin"},
            platform="darwin",
            uid=501,
            which=lambda name, path="": f"/bin/{name}",
            runner=lambda cmd: (
                _ok(stderr="Operation not permitted", returncode=1)
                if cmd[:2] == ["launchctl", "bootout"]
                else _ok(stdout="state = running\n", returncode=0)
            ),
            stdout=StringIO(),
        )
    assert plist_path.is_file()


def test_linux_ignores_relative_or_tilde_xdg_config_home(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()

    for bad_xdg in ("relative/cfg", "~/.config-other"):
        out = StringIO()
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True, dry_run=True, json=True),
            home=home,
            env={"XDG_CONFIG_HOME": bad_xdg},
            platform="linux",
            python="/usr/bin/python3",
            argv0="pytest",
            stdout=out,
        )
        payload = json.loads(out.getvalue())
        assert payload["service_file"] == str(home / ".config" / "systemd" / "user" / watch_service.SYSTEMD_UNIT)


def test_systemd_escaping_and_control_char_injection_defense():
    argv = [
        "/opt/my $apps/%bin/coldmemory",
        "watch",
        "--store",
        '/home/you/my notes/$HOME/%u/"quoted"\\slash;semi',
    ]
    unit = watch_service.render_systemd_unit(
        argv,
        env_vars={"XDG_DATA_HOME": '/home/you/data %h "q" \\b'},
    )
    # Executable keeps literal single `$` (no env substitution in argv[0]), while `%` is doubled;
    # arguments double both `$` and `%`.
    assert (
        'ExecStart="/opt/my $apps/%%bin/coldmemory" watch --store '
        '"/home/you/my notes/$$HOME/%%u/\\"quoted\\"\\\\slash;semi"'
    ) in unit
    assert 'Environment="XDG_DATA_HOME=/home/you/data %%h \\"q\\" \\\\b"' in unit

    for bad in ("/tmp/a\nExecStart=/bin/sh", "/tmp/a\rb", "/tmp/a\x00b"):
        with pytest.raises(ValueError, match="control characters"):
            watch_service.render_systemd_unit(["/usr/bin/coldmemory", "--store", bad])
        with pytest.raises(ValueError, match="control characters"):
            watch_service.render_launchd_plist(["/usr/bin/coldmemory", "--store", bad], log_path="/tmp/ok.log")


def test_dry_run_makes_no_changes_and_runs_no_commands(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    called = []

    for plat in ("darwin", "linux"):
        out = StringIO()
        code = watch_cmd.run(
            _watch_args(store=str(store), install_service=True, dry_run=True, json=True),
            home=home,
            env={},
            platform=plat,
            uid=501,
            python="/usr/bin/python3",
            argv0="pytest",
            which=lambda *a, **kw: None,
            runner=lambda cmd: called.append(cmd),
            stdout=out,
        )
        assert code == 0
        payload = json.loads(out.getvalue())
        assert payload["dry_run"] is True
        assert payload["installed"] is False
        assert "content" in payload
        assert not Path(payload["service_file"]).exists()
    assert called == []


def test_symlink_refusal_on_service_parent_and_log_paths(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")

    # Linux symlinked unit file refused on install, status, uninstall
    unit_dir = home / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True)
    unit_link = unit_dir / watch_service.SYSTEMD_UNIT
    unit_link.symlink_to(victim)
    for flag in ({"install_service": True}, {"service_status": True}, {"uninstall_service": True}):
        with pytest.raises(ValueError, match="symlink"):
            watch_cmd.run(
                _watch_args(store=str(store), **flag),
                home=home,
                env={"PATH": "/usr/bin"},
                platform="linux",
                python="/usr/bin/python3",
                argv0="pytest",
                which=lambda name, path="": f"/usr/bin/{name}",
                runner=lambda cmd: _ok(),
                stdout=StringIO(),
            )
    assert victim.read_text(encoding="utf-8") == "keep"

    # Symlinked parent directory refused via O_NOFOLLOW dir_fd traversal
    home2 = tmp_path / "home2"
    (home2 / ".config" / "systemd").mkdir(parents=True)
    redirect_dir = tmp_path / "redirect"
    redirect_dir.mkdir()
    (home2 / ".config" / "systemd" / "user").symlink_to(redirect_dir)
    with pytest.raises(ValueError, match="symlink"):
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True),
            home=home2,
            env={"PATH": "/usr/bin"},
            platform="linux",
            python="/usr/bin/python3",
            argv0="pytest",
            which=lambda name, path="": f"/usr/bin/{name}",
            runner=lambda cmd: _ok(),
            stdout=StringIO(),
        )
    assert list(redirect_dir.iterdir()) == []

    # macOS symlinked log path refused on install
    logs_dir = home / "Library" / "Logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "coldmemory-watch.log").symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True),
            home=home,
            env={"PATH": "/bin"},
            platform="darwin",
            uid=501,
            python="/usr/bin/python3",
            argv0="pytest",
            which=lambda name, path="": f"/bin/{name}",
            runner=lambda cmd: _ok(),
            stdout=StringIO(),
        )


def test_validation_and_error_paths(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()

    with pytest.raises(ValueError, match="mutually exclusive"):
        watch_cmd.run(_watch_args(store=str(store), install_service=True, uninstall_service=True), home=home)

    with pytest.raises(ValueError, match="--dry-run requires"):
        watch_cmd.run(_watch_args(store=str(store), dry_run=True), home=home)

    with pytest.raises(ValueError, match="--once or --max-cycles"):
        watch_cmd.run(_watch_args(store=str(store), install_service=True, once=True), home=home)

    with pytest.raises(ValueError, match="supported on macOS"):
        watch_cmd.run(_watch_args(store=str(store), install_service=True), home=home, platform="win32")

    with pytest.raises(ValueError, match="does not exist"):
        watch_cmd.run(
            _watch_args(store=str(tmp_path / "missing"), install_service=True, dry_run=True),
            home=home,
            platform="linux",
        )

    with pytest.raises(ValueError, match="not found in"):
        watch_cmd.run(
            _watch_args(store=str(store), id="missing-bundle", install_service=True, dry_run=True),
            home=home,
            platform="linux",
        )

    with pytest.raises(ValueError, match="must not overlap"):
        watch_cmd.run(
            _watch_args(
                store=str(store),
                sessions=True,
                sessions_out=str(store / "nested"),
                install_service=True,
                dry_run=True,
            ),
            home=home,
            platform="linux",
        )

    with pytest.raises(ValueError, match="systemctl not found"):
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True),
            home=home,
            env={"PATH": ""},
            platform="linux",
            which=lambda *a, **kw: None,
            stdout=StringIO(),
        )

    # Failing systemctl raises OSError (cleanly caught by CLI __main__)
    with pytest.raises(OSError, match="Failed to connect to bus"):
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True),
            home=home,
            env={"PATH": "/usr/bin"},
            platform="linux",
            python="/usr/bin/python3",
            argv0="pytest",
            which=lambda name, path="": f"/usr/bin/{name}",
            runner=lambda cmd: _ok(stderr="Failed to connect to bus", returncode=1),
            stdout=StringIO(),
        )


def test_linux_enabled_runtime_xdg_mismatch_and_no_fd_leak(tmp_path):
    store = _init_vault_store(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    custom_xdg = tmp_path / "shell-only-xdg"

    # Reject shell-only XDG_CONFIG_HOME when systemd --user reports a different config dir, before writing anything.
    with pytest.raises(ValueError, match="does not match the running systemd --user"):
        watch_cmd.run(
            _watch_args(store=str(store), install_service=True),
            home=home,
            env={"PATH": "/usr/bin", "XDG_CONFIG_HOME": str(custom_xdg)},
            platform="linux",
            python="/usr/bin/python3",
            argv0="pytest",
            which=lambda name, path="": f"/usr/bin/{name}",
            runner=lambda cmd: _ok(stdout=f"HOME={home}\n"),
            stdout=StringIO(),
        )
    assert not (custom_xdg / "systemd" / "user" / watch_service.SYSTEMD_UNIT).exists()

    # enabled-runtime is treated as enabled=True.
    status_out = StringIO()
    watch_cmd.run(
        _watch_args(service_status=True, json=True),
        home=home,
        env={"PATH": "/usr/bin"},
        platform="linux",
        which=lambda name, path="": f"/usr/bin/{name}",
        runner=lambda cmd: _ok(
            stdout="LoadState=loaded\nActiveState=active\nUnitFileState=enabled-runtime\nMainPID=9090\n"
        ),
        stdout=status_out,
    )
    st = json.loads(status_out.getvalue())
    assert st["enabled"] is True
    assert st["pid"] == 9090

    # Missing nested directories must not leak file descriptors.
    fd_dir = Path("/proc/self/fd")
    if fd_dir.is_dir():
        before = len(list(fd_dir.iterdir()))
        for _ in range(5):
            assert watch_service._open_safe_dir_fd(
                home / ".config" / "systemd" / "user",
                stop_at=home,
                create=False,
            ) is None
        after = len(list(fd_dir.iterdir()))
        assert after == before


def test_cli_main_dry_run_json_end_to_end(tmp_path, capsys):
    store = _init_vault_store(tmp_path)
    cli_main.main(["watch", "--store", str(store), "--install-service", "--dry-run", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "install"
    assert payload["dry_run"] is True
    assert payload["store"] == str(store)
    assert "watch" in payload["command"]
