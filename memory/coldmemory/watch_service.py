"""User-level background service management for `coldmemory watch` (macOS launchd and Linux systemd --user)."""

import errno
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shlex
import shutil
import site
import stat
import subprocess
import sys
import sysconfig

from . import __version__, ingest, init_cmd, sync_cmd
from . import cartridge_spec as spec

LAUNCHD_LABEL = "dev.coldstack.coldmemory.watch"
SYSTEMD_UNIT = "coldmemory-watch.service"
_SAFE_SYSTEMD_TOKEN = re.compile(r"^[A-Za-z0-9_./:=+-]+$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LAUNCHD_STATE = re.compile(r"^\s*state\s*=\s*(\S+)", re.M)
_LAUNCHD_PID = re.compile(r"^\s*pid\s*=\s*(\d+)", re.M)
_LAUNCHD_ABSENT_HINTS = (
    "could not find service",
    "no such process",
    "cannot find",
    "not found",
)
_SYSTEMD_ABSENT_HINTS = (
    "does not exist",
    "not-found",
    "no such file",
    "not loaded",
    "not found",
)


def _check_no_control_chars(value, label):
    if not isinstance(value, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} must not contain control characters")
    return value


def _normalize_platform(platform):
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        return "darwin", "launchd"
    if plat.startswith("linux"):
        return "linux", "systemd"
    raise ValueError(
        f"background watch service is supported on macOS (launchd) and Linux (systemd --user), not {plat!r}"
    )


def _service_paths(plat, home_dir, env):
    if plat == "darwin":
        plist_path = (home_dir / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist").absolute()
        log_path = (home_dir / "Library" / "Logs" / "coldmemory-watch.log").absolute()
        _check_no_control_chars(str(plist_path), "service file path")
        _check_no_control_chars(str(log_path), "service log path")
        return {
            "service_name": LAUNCHD_LABEL,
            "service_file": plist_path,
            "service_stop_at": home_dir.absolute(),
            "log_file": log_path,
            "log_stop_at": home_dir.absolute(),
            "custom_xdg_config": False,
        }
    xdg_config = env.get("XDG_CONFIG_HOME", "")
    if xdg_config and Path(xdg_config).is_absolute():
        _check_no_control_chars(xdg_config, "XDG_CONFIG_HOME")
        config_base = Path(xdg_config).absolute()
        stop_at = config_base
        custom_xdg = True
    else:
        config_base = (home_dir / ".config").absolute()
        stop_at = home_dir.absolute()
        custom_xdg = False
    unit_path = (config_base / "systemd" / "user" / SYSTEMD_UNIT).absolute()
    _check_no_control_chars(str(unit_path), "service file path")
    return {
        "service_name": SYSTEMD_UNIT,
        "service_file": unit_path,
        "service_stop_at": stop_at,
        "log_file": None,
        "log_stop_at": None,
        "custom_xdg_config": custom_xdg,
    }


def _service_argv(*, python=sys.executable, argv0=None, env=None, which=shutil.which):
    """Resolve an absolute executable argv prefix for running ColdMemory inside a background service."""
    env_map = os.environ if env is None else env
    path_env = env_map.get("PATH", "")
    prog = (sys.argv[0] if sys.argv else "") if argv0 is None else argv0
    if prog and Path(prog).name == "coldmemory":
        if os.sep in prog:
            candidate = Path(prog).expanduser().absolute()
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return [_check_no_control_chars(str(candidate), "executable path")]
        else:
            found = which(prog, path=path_env)
            if found:
                candidate = Path(found).expanduser().absolute()
                return [_check_no_control_chars(str(candidate), "executable path")]

    py_str = str(python or sys.executable)
    if os.sep not in py_str:
        found_py = which(py_str, path=path_env)
        py_path = Path(found_py).expanduser().absolute() if found_py else Path(py_str).expanduser().absolute()
    else:
        py_path = Path(py_str).expanduser().absolute()

    sibling = py_path.with_name("coldmemory")
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return [_check_no_control_chars(str(sibling), "executable path")]
    return [_check_no_control_chars(str(py_path), "python executable"), "-m", "coldmemory"]


def _standard_site_dirs():
    dirs = set()
    for key in ("purelib", "platlib"):
        val = sysconfig.get_path(key)
        if val:
            dirs.add(str(Path(val).resolve()))
    for candidate in getattr(site, "getsitepackages", lambda: [])():
        dirs.add(str(Path(candidate).resolve()))
    user_site = getattr(site, "getusersitepackages", lambda: None)()
    if user_site:
        dirs.add(str(Path(user_site).resolve()))
    return dirs


def _module_pythonpath(argv, env, *, package_root=None, site_dirs=None):
    """Return a PYTHONPATH entry when running via `python -m coldmemory` from a non-site checkout."""
    if len(argv) < 3 or argv[1:3] != ["-m", "coldmemory"]:
        return None
    pkg_root = Path(__file__).resolve().parent.parent if package_root is None else Path(package_root).resolve()
    known_site = _standard_site_dirs() if site_dirs is None else {str(Path(d).resolve()) for d in site_dirs}
    entries = []
    if str(pkg_root) not in known_site:
        entries.append(_check_no_control_chars(str(pkg_root), "PYTHONPATH"))
    raw_pp = env.get("PYTHONPATH", "")
    if raw_pp:
        for item in raw_pp.split(os.pathsep):
            item = item.strip()
            if not item:
                continue
            p = Path(item)
            if p.is_absolute():
                norm = _check_no_control_chars(str(p), "PYTHONPATH")
                if norm not in entries:
                    entries.append(norm)
    return os.pathsep.join(entries) if entries else None


def _expand_against_home(raw, home_dir):
    if raw == "~":
        return str(home_dir.absolute())
    if raw.startswith("~/"):
        return str((home_dir / raw[2:]).absolute())
    return raw


def _service_env_vars(home_dir, env, *, argv=(), package_root=None, site_dirs=None):
    """Collect explicit, safe path environment variables needed by the background watcher."""
    forwarded = {}
    xdg_data = env.get("XDG_DATA_HOME", "").strip()
    if xdg_data and Path(xdg_data).is_absolute():
        forwarded["XDG_DATA_HOME"] = _check_no_control_chars(xdg_data, "XDG_DATA_HOME")
    codex_home = env.get("CODEX_HOME", "").strip()
    if codex_home:
        expanded = _expand_against_home(codex_home, home_dir)
        if Path(expanded).is_absolute():
            forwarded["CODEX_HOME"] = _check_no_control_chars(expanded, "CODEX_HOME")
    t3_db = env.get("COLDMEMORY_T3_DB", "").strip()
    if t3_db:
        expanded = _expand_against_home(t3_db, home_dir)
        if Path(expanded).is_absolute():
            forwarded["COLDMEMORY_T3_DB"] = _check_no_control_chars(expanded, "COLDMEMORY_T3_DB")
    py_path = _module_pythonpath(argv, env, package_root=package_root, site_dirs=site_dirs)
    if py_path:
        forwarded["PYTHONPATH"] = py_path
    return forwarded


def _systemd_escape_exec_token(token, *, is_executable=False):
    _check_no_control_chars(token, "service command argument")
    escaped = token.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    if not is_executable:
        escaped = escaped.replace("$", "$$")
    if not token or not _SAFE_SYSTEMD_TOKEN.fullmatch(token):
        return f'"{escaped}"'
    return escaped


def _systemd_escape_env_line(key, value):
    if not _ENV_KEY.fullmatch(key):
        raise ValueError(f"invalid environment variable name: {key!r}")
    _check_no_control_chars(value, f"environment variable {key}")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'Environment="{key}={escaped}"'


def render_launchd_plist(argv, *, log_path, env_vars=None):
    """Render a macOS launchd LaunchAgent XML plist using stdlib plistlib."""
    clean_argv = [_check_no_control_chars(a, "service command argument") for a in argv]
    clean_log = _check_no_control_chars(str(log_path), "service log path")
    payload = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": clean_argv,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 10,
        "StandardOutPath": clean_log,
        "StandardErrorPath": clean_log,
    }
    if env_vars:
        clean_env = {}
        for k, v in sorted(env_vars.items()):
            if not _ENV_KEY.fullmatch(k):
                raise ValueError(f"invalid environment variable name: {k!r}")
            clean_env[k] = _check_no_control_chars(v, f"environment variable {k}")
        payload["EnvironmentVariables"] = clean_env
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def render_systemd_unit(argv, *, env_vars=None):
    """Render a Linux systemd --user unit file with strict ExecStart and Environment escaping."""
    if not argv:
        raise ValueError("service command must not be empty")
    exec_tokens = [
        _systemd_escape_exec_token(tok, is_executable=(idx == 0))
        for idx, tok in enumerate(argv)
    ]
    exec_start = " ".join(exec_tokens)
    lines = [
        "[Unit]",
        "Description=ColdMemory local note and session watcher",
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={exec_start}",
        "Restart=on-failure",
        "RestartSec=5",
    ]
    for k, v in sorted((env_vars or {}).items()):
        lines.append(_systemd_escape_env_line(k, v))
    lines += [
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def _dir_open_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _is_symlink_at(name, dir_fd=None):
    try:
        info = os.lstat(name) if dir_fd is None else os.lstat(name, dir_fd=dir_fd)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode)


def _open_safe_dir_fd(directory, *, stop_at, create=False, mode=0o700):
    """Open `directory` using component-wise O_NOFOLLOW from `stop_at` to eliminate parent TOCTOU races."""
    dir_flags = _dir_open_flags()
    target = Path(directory).absolute()
    anchor = Path(stop_at).absolute()
    try:
        rel = target.relative_to(anchor)
        parts = rel.parts
    except ValueError:
        anchor = target
        parts = ()

    if create and not anchor.exists() and not anchor.is_symlink():
        anchor.mkdir(mode=mode, parents=True, exist_ok=True)
        os.chmod(anchor, mode)

    try:
        cur_fd = os.open(anchor, dir_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            if _is_symlink_at(anchor):
                raise ValueError(f"refusing symlinked service directory: {anchor}") from exc
            if exc.errno == errno.ENOTDIR:
                raise ValueError(f"expected directory at {anchor}") from exc
        if exc.errno == errno.ENOENT and not create:
            return None
        raise

    cur_path = anchor
    try:
        for part in parts:
            cur_path = cur_path / part
            if create:
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            try:
                child_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    if _is_symlink_at(part, dir_fd=cur_fd):
                        raise ValueError(f"refusing symlinked service directory: {cur_path}") from exc
                    if exc.errno == errno.ENOTDIR:
                        raise ValueError(f"expected directory at {cur_path}") from exc
                if exc.errno == errno.ENOENT and not create:
                    os.close(cur_fd)
                    cur_fd = None
                    return None
                raise
            os.close(cur_fd)
            cur_fd = child_fd
        result_fd = cur_fd
        cur_fd = None
        return result_fd
    finally:
        if cur_fd is not None:
            os.close(cur_fd)


def _check_safe_log_path(log_path, *, stop_at):
    target = Path(log_path).absolute()
    dir_fd = _open_safe_dir_fd(target.parent, stop_at=stop_at, create=True, mode=0o700)
    try:
        try:
            info = os.lstat(target.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"refusing symlinked log path: {target}")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing non-regular log path: {target}")
    finally:
        os.close(dir_fd)


def _write_private_file(path, text, *, stop_at):
    """Atomically write `text` as a 0600 regular file anchored to a verified O_NOFOLLOW parent dir_fd."""
    target = Path(path).absolute()
    data = text.encode("utf-8")
    dir_fd = _open_safe_dir_fd(target.parent, stop_at=stop_at, create=True, mode=0o700)
    tmp_name = None
    try:
        try:
            info = os.lstat(target.name, dir_fd=dir_fd)
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"refusing symlinked service file: {target}")
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"refusing non-regular service path: {target}")
        except FileNotFoundError:
            pass

        for _ in range(16):
            candidate = f".{target.name}.{secrets.token_hex(6)}.tmp"
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_name is None:
            raise OSError(f"unable to allocate temporary file in {target.parent}")

        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                info = os.lstat(target.name, dir_fd=dir_fd)
                if stat.S_ISLNK(info.st_mode):
                    raise ValueError(f"refusing symlinked service file: {target}")
            except FileNotFoundError:
                pass
            os.replace(tmp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = None
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
    finally:
        os.close(dir_fd)


def _remove_regular_file(path, *, stop_at):
    target = Path(path).absolute()
    dir_fd = _open_safe_dir_fd(target.parent, stop_at=stop_at, create=False)
    if dir_fd is None:
        return False
    try:
        try:
            info = os.lstat(target.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"refusing symlinked service file: {target}")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing non-regular service path: {target}")
        os.unlink(target.name, dir_fd=dir_fd)
        return True
    finally:
        os.close(dir_fd)


def _is_installed_regular_file(path, *, stop_at):
    target = Path(path).absolute()
    dir_fd = _open_safe_dir_fd(target.parent, stop_at=stop_at, create=False)
    if dir_fd is None:
        return False
    try:
        try:
            info = os.lstat(target.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"refusing symlinked service file: {target}")
        return stat.S_ISREG(info.st_mode)
    finally:
        os.close(dir_fd)


def _make_runner(runner, env_map):
    if runner is not None:
        return runner
    return lambda cmd: subprocess.run(cmd, capture_output=True, text=True, check=False, env=dict(env_map))


def _command_detail(result):
    text = (result.stderr or "").strip() or (result.stdout or "").strip()
    return text or f"exit status {result.returncode}"


def _matches_hints(result, hints):
    combined = f"{result.stderr or ''}\n{result.stdout or ''}".lower()
    return any(hint in combined for hint in hints)


def _resolve_manager_bin(plat, env, which):
    name = "launchctl" if plat == "darwin" else "systemctl"
    found = which(name, path=env.get("PATH", ""))
    return name, found


def _validate_service_flags(args):
    install = bool(getattr(args, "install_service", False))
    uninstall = bool(getattr(args, "uninstall_service", False))
    status = bool(getattr(args, "service_status", False))
    dry_run = bool(getattr(args, "dry_run", False))

    selected = [name for name, flag in (
        ("--install-service", install),
        ("--uninstall-service", uninstall),
        ("--service-status", status),
    ) if flag]
    if len(selected) > 1:
        raise ValueError(f"{' and '.join(selected)} are mutually exclusive")
    if dry_run and not (install or uninstall):
        raise ValueError("--dry-run requires --install-service or --uninstall-service")
    if not selected:
        return None
    if bool(getattr(args, "once", False)) or getattr(args, "max_cycles", None) is not None:
        raise ValueError(f"{selected[0]} cannot be combined with --once or --max-cycles")
    return selected[0]


def _build_watch_command(args, *, store_path, interval, explicit_out, env, python, argv0, which):
    from . import watch_cmd

    argv = _service_argv(python=python, argv0=argv0, env=env, which=which)
    cmd = [
        *argv,
        "watch",
        "--store", _check_no_control_chars(str(store_path), "store path"),
        "--interval", f"{interval:g}",
    ]
    requested_id = getattr(args, "id", None)
    if requested_id:
        cmd += ["--id", spec.slug(requested_id)]
    if bool(getattr(args, "sessions", False)):
        cmd.append("--sessions")
        if getattr(args, "sessions_out", None):
            cmd += ["--sessions-out", _check_no_control_chars(str(explicit_out), "sessions-out path")]
    if bool(getattr(args, "quiet", False)):
        cmd.append("--quiet")
    if bool(getattr(args, "owner_memory", False)):
        cmd.append("--owner-memory")
    for flag, attr in (("--t3-db", "t3_db"), ("--belt", "belt")):
        if getattr(args, attr, None):
            cmd += [flag, _check_no_control_chars(str(Path(getattr(args, attr)).expanduser().absolute()), flag)]
    every = getattr(args, "diary_interval", None)
    if every is not None and every != watch_cmd.DEFAULT_DIARY_INTERVAL:
        cmd += ["--diary-interval", f"{every:g}"]
    return cmd


def _get_uid(uid):
    if uid is not None:
        return int(uid)
    if hasattr(os, "getuid"):
        return os.getuid()
    raise ValueError("unable to determine user UID for launchd domain")


def _parse_systemctl_show(stdout):
    props = {}
    for line in (stdout or "").splitlines():
        if "=" in line:
            key, _, val = line.partition("=")
            props[key.strip()] = val.strip()
    return props


def _parse_launchd_disabled(stdout, label):
    pattern = re.compile(rf'"{re.escape(label)}"\s*=>\s*(true|false|enabled|disabled)', re.I)
    match = pattern.search(stdout or "")
    if not match:
        return None
    token = match.group(1).lower()
    if token in ("true", "disabled"):
        return False
    if token in ("false", "enabled"):
        return True
    return None


def install_service(
    args,
    *,
    home=None,
    env=None,
    platform=None,
    uid=None,
    python=sys.executable,
    argv0=None,
    which=shutil.which,
    runner=None,
    stdout=None,
    package_root=None,
    site_dirs=None,
):
    from . import watch_cmd

    out = sys.stdout if stdout is None else stdout
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    exec_cmd = _make_runner(runner, env_map)

    plat, manager = _normalize_platform(platform)
    interval, _ = watch_cmd._validate_watch_args(args)

    store_path = (
        Path(args.store).expanduser().absolute()
        if getattr(args, "store", None)
        else init_cmd.default_store(home=home_dir, env=env_map)
    )
    if not store_path.exists():
        raise ValueError(
            f"{store_path} does not exist; run 'coldmemory init <vault>' or 'coldmemory init --sessions' first"
        )
    spec._check_private(store_path, directory=True)

    requested_id = getattr(args, "id", None)
    if requested_id:
        sync_cmd._discover_bundle_ids(store_path, requested_id=requested_id)

    explicit_sessions = bool(getattr(args, "sessions", False))
    sessions_out_arg = getattr(args, "sessions_out", None)
    default_sessions = init_cmd.default_sessions_out(home=home_dir, env=env_map)
    explicit_out = Path(sessions_out_arg).expanduser().absolute() if sessions_out_arg else default_sessions
    if explicit_sessions and sessions_out_arg:
        init_cmd._check_sessions_out(store_path, explicit_out)
        init_cmd._check_store_outside_sources(
            store_path,
            [ingest.Source("obsidian", "sessions", str(explicit_out))],
        )

    paths = _service_paths(plat, home_dir, env_map)
    service_file = paths["service_file"]
    log_file = paths["log_file"]
    watch_argv = _build_watch_command(
        args,
        store_path=store_path,
        interval=interval,
        explicit_out=explicit_out,
        env=env_map,
        python=python,
        argv0=argv0,
        which=which,
    )
    env_vars = _service_env_vars(
        home_dir,
        env_map,
        argv=watch_argv,
        package_root=package_root,
        site_dirs=site_dirs,
    )

    if plat == "darwin":
        content = render_launchd_plist(watch_argv, log_path=log_file, env_vars=env_vars)
        domain = f"gui/{_get_uid(uid)}"
        commands = [
            ["launchctl", "bootout", f"{domain}/{LAUNCHD_LABEL}"],
            ["launchctl", "bootstrap", domain, str(service_file)],
        ]
    else:
        content = render_systemd_unit(watch_argv, env_vars=env_vars)
        commands = [
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", SYSTEMD_UNIT],
            ["systemctl", "--user", "restart", SYSTEMD_UNIT],
        ]

    dry_run = bool(getattr(args, "dry_run", False))
    as_json = bool(getattr(args, "json", False))

    if not dry_run:
        bin_name, bin_path = _resolve_manager_bin(plat, env_map, which)
        if not bin_path:
            raise ValueError(f"{bin_name} not found on PATH; cannot install {manager} service")
        if log_file is not None:
            _check_safe_log_path(log_file, stop_at=paths["log_stop_at"])
        if plat == "linux" and paths["custom_xdg_config"]:
            env_res = exec_cmd(["systemctl", "--user", "show-environment"])
            if env_res.returncode == 0 and (env_res.stdout or "").strip():
                mgr_env = _parse_systemctl_show(env_res.stdout)
                mgr_xdg = mgr_env.get("XDG_CONFIG_HOME", "")
                if mgr_xdg and Path(mgr_xdg).is_absolute():
                    mgr_base = Path(mgr_xdg).absolute()
                elif mgr_env.get("HOME") and Path(mgr_env["HOME"]).is_absolute():
                    mgr_base = (Path(mgr_env["HOME"]) / ".config").absolute()
                else:
                    mgr_base = None
                if mgr_base is not None and mgr_base != paths["service_stop_at"]:
                    raise ValueError(
                        f"XDG_CONFIG_HOME ({paths['service_stop_at']}) does not match the running "
                        f"systemd --user config directory ({mgr_base}); unset XDG_CONFIG_HOME or "
                        f"match the user manager's environment"
                    )
        _write_private_file(service_file, content, stop_at=paths["service_stop_at"])
        for idx, cmd in enumerate(commands):
            res = exec_cmd(cmd)
            if plat == "darwin" and idx == 0:
                if res.returncode != 0 and not _matches_hints(res, _LAUNCHD_ABSENT_HINTS):
                    probe = exec_cmd(["launchctl", "print", f"gui/{_get_uid(uid)}/{LAUNCHD_LABEL}"])
                    if probe.returncode == 0:
                        raise OSError(
                            f"{shlex.join(cmd)} failed: {_command_detail(res)} (service file written to {service_file})"
                        )
                continue
            if res.returncode != 0:
                extra = ""
                if plat == "linux" and paths["custom_xdg_config"]:
                    extra = "; note: systemd --user may have started with a different XDG_CONFIG_HOME"
                raise OSError(
                    f"{shlex.join(cmd)} failed: {_command_detail(res)} "
                    f"(service file written to {service_file}{extra})"
                )

    payload = {
        "version": __version__,
        "action": "install",
        "dry_run": dry_run,
        "manager": manager,
        "service_name": paths["service_name"],
        "service_file": str(service_file),
        "log_file": str(log_file) if log_file is not None else None,
        "store": str(store_path),
        "command": watch_argv,
        "environment": env_vars,
        "commands": commands,
        "installed": not dry_run,
    }
    if dry_run:
        payload["content"] = content

    if as_json:
        print(json.dumps(payload, indent=2), file=out)
        return 0

    if dry_run:
        print(f"Dry run ({manager}): would write {service_file}", file=out)
        if log_file is not None:
            print(f"  Log file: {log_file}", file=out)
        for cmd in commands:
            print(f"  Would run: {shlex.join(cmd)}", file=out)
        print("", file=out)
        print(content.rstrip("\n"), file=out)
        return 0

    print(f"ColdMemory watch service installed and started ({manager})", file=out)
    print(f"  Service:  {paths['service_name']}", file=out)
    print(f"  File:     {service_file}", file=out)
    if log_file is not None:
        print(f"  Logs:     {log_file}", file=out)
    else:
        print(f"  Logs:     journalctl --user -u {SYSTEMD_UNIT} -f", file=out)
    print("  Check:    coldmemory watch --service-status", file=out)
    print("  Remove:   coldmemory watch --uninstall-service", file=out)
    return 0


def uninstall_service(
    args,
    *,
    home=None,
    env=None,
    platform=None,
    uid=None,
    which=shutil.which,
    runner=None,
    stdout=None,
):
    out = sys.stdout if stdout is None else stdout
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    exec_cmd = _make_runner(runner, env_map)

    plat, manager = _normalize_platform(platform)
    paths = _service_paths(plat, home_dir, env_map)
    service_file = paths["service_file"]
    was_installed = _is_installed_regular_file(service_file, stop_at=paths["service_stop_at"])

    if plat == "darwin":
        domain = f"gui/{_get_uid(uid)}"
        service_target = f"{domain}/{LAUNCHD_LABEL}"
        commands = [["launchctl", "bootout", service_target]]
    else:
        service_target = SYSTEMD_UNIT
        commands = [
            ["systemctl", "--user", "disable", "--now", SYSTEMD_UNIT],
            ["systemctl", "--user", "daemon-reload"],
        ]

    dry_run = bool(getattr(args, "dry_run", False))
    as_json = bool(getattr(args, "json", False))
    removed = False

    if not dry_run:
        bin_name, bin_path = _resolve_manager_bin(plat, env_map, which)
        if not bin_path:
            if was_installed:
                raise ValueError(
                    f"{bin_name} not found on PATH; cannot stop {manager} service before removing {service_file}"
                )
        else:
            stop_res = exec_cmd(commands[0])
            if stop_res.returncode != 0:
                if plat == "darwin":
                    confirmed_absent = _matches_hints(stop_res, _LAUNCHD_ABSENT_HINTS)
                    if not confirmed_absent:
                        probe = exec_cmd(["launchctl", "print", service_target])
                        confirmed_absent = probe.returncode != 0 and _matches_hints(probe, _LAUNCHD_ABSENT_HINTS)
                    if not confirmed_absent:
                        raise OSError(
                            f"{shlex.join(commands[0])} failed: {_command_detail(stop_res)} "
                            f"(kept {service_file} so the watcher is not orphaned)"
                        )
                else:
                    if not _matches_hints(stop_res, _SYSTEMD_ABSENT_HINTS):
                        raise OSError(
                            f"{shlex.join(commands[0])} failed: {_command_detail(stop_res)} "
                            f"(kept {service_file} so the watcher is not orphaned)"
                        )
            removed = _remove_regular_file(service_file, stop_at=paths["service_stop_at"])
            if plat == "linux":
                reload_res = exec_cmd(commands[1])
                if reload_res.returncode != 0:
                    raise OSError(f"{shlex.join(commands[1])} failed: {_command_detail(reload_res)}")

    payload = {
        "version": __version__,
        "action": "uninstall",
        "dry_run": dry_run,
        "manager": manager,
        "service_name": paths["service_name"],
        "service_file": str(service_file),
        "was_installed": was_installed,
        "removed": removed,
        "commands": commands,
    }

    if as_json:
        print(json.dumps(payload, indent=2), file=out)
        return 0

    if dry_run:
        print(f"Dry run ({manager}): would remove {service_file} (present={was_installed})", file=out)
        for cmd in commands:
            print(f"  Would run: {shlex.join(cmd)}", file=out)
        return 0

    if removed:
        print(f"ColdMemory watch service stopped and removed ({manager}): {service_file}", file=out)
    else:
        print(f"ColdMemory watch service was not installed ({manager}): {service_file}", file=out)
    return 0


def service_status(
    args,
    *,
    home=None,
    env=None,
    platform=None,
    uid=None,
    which=shutil.which,
    runner=None,
    stdout=None,
):
    out = sys.stdout if stdout is None else stdout
    env_map = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    exec_cmd = _make_runner(runner, env_map)

    plat, manager = _normalize_platform(platform)
    paths = _service_paths(plat, home_dir, env_map)
    service_file = paths["service_file"]
    log_file = paths["log_file"]
    installed = _is_installed_regular_file(service_file, stop_at=paths["service_stop_at"])

    loaded = False
    active = False
    state = "not_installed" if not installed else "installed"
    pid = None
    enabled = None

    bin_name, bin_path = _resolve_manager_bin(plat, env_map, which)
    if bin_path:
        if plat == "darwin":
            domain = f"gui/{_get_uid(uid)}"
            res = exec_cmd(["launchctl", "print", f"{domain}/{LAUNCHD_LABEL}"])
            if res.returncode == 0:
                loaded = True
                text = res.stdout or ""
                m_state = _LAUNCHD_STATE.search(text)
                m_pid = _LAUNCHD_PID.search(text)
                if m_pid:
                    pid = int(m_pid.group(1))
                state = m_state.group(1) if m_state else ("running" if pid is not None else "loaded")
                active = (state == "running") or (pid is not None)
            elif installed:
                state = "not_loaded"
            res_dis = exec_cmd(["launchctl", "print-disabled", domain])
            if res_dis.returncode == 0:
                override = _parse_launchd_disabled(res_dis.stdout, LAUNCHD_LABEL)
                if override is not None:
                    enabled = override
                else:
                    enabled = installed
            elif installed:
                enabled = True
            else:
                enabled = False
        else:
            res_show = exec_cmd([
                "systemctl", "--user", "show", SYSTEMD_UNIT,
                "--property=LoadState,ActiveState,UnitFileState,MainPID",
            ])
            props = _parse_systemctl_show(res_show.stdout) if res_show.returncode == 0 else {}
            if props:
                load_state = props.get("LoadState", "")
                active_state = props.get("ActiveState", "")
                unit_file_state = props.get("UnitFileState", "")
                main_pid = props.get("MainPID", "")
                loaded = (load_state == "loaded")
                active = (active_state == "active")
                enabled = unit_file_state in ("enabled", "enabled-runtime")
                if main_pid.isdigit() and int(main_pid) > 0:
                    pid = int(main_pid)
                if not installed and load_state == "not-found":
                    state = "not_installed"
                elif active_state:
                    state = active_state
                elif installed:
                    state = "inactive"
            elif installed:
                state = "unavailable"
    elif installed:
        state = f"{bin_name}_unavailable"

    payload = {
        "version": __version__,
        "action": "status",
        "manager": manager,
        "service_name": paths["service_name"],
        "service_file": str(service_file),
        "log_file": str(log_file) if log_file is not None else None,
        "installed": installed,
        "loaded": loaded,
        "active": active,
        "enabled": enabled,
        "state": state,
        "pid": pid,
    }

    if bool(getattr(args, "json", False)):
        print(json.dumps(payload, indent=2), file=out)
        return 0

    status_word = "active" if active else ("installed (not running)" if installed else "not installed")
    print(f"ColdMemory watch service ({manager}): {status_word} [{state}]", file=out)
    print(f"  Service:  {paths['service_name']}", file=out)
    print(f"  File:     {service_file} ({'present' if installed else 'missing'})", file=out)
    print(f"  Loaded:   {'yes' if loaded else 'no'}", file=out)
    if enabled is not None:
        print(f"  Enabled:  {'yes' if enabled else 'no'}", file=out)
    if pid is not None:
        print(f"  PID:      {pid}", file=out)
    if log_file is not None:
        print(f"  Logs:     {log_file}", file=out)
    elif installed:
        print(f"  Logs:     journalctl --user -u {SYSTEMD_UNIT} -n 50", file=out)
    return 0


def run(
    args,
    *,
    home=None,
    env=None,
    platform=None,
    uid=None,
    python=sys.executable,
    argv0=None,
    which=shutil.which,
    runner=None,
    stdout=None,
):
    action = _validate_service_flags(args)
    if action == "--install-service":
        return install_service(
            args,
            home=home,
            env=env,
            platform=platform,
            uid=uid,
            python=python,
            argv0=argv0,
            which=which,
            runner=runner,
            stdout=stdout,
        )
    if action == "--uninstall-service":
        return uninstall_service(
            args,
            home=home,
            env=env,
            platform=platform,
            uid=uid,
            which=which,
            runner=runner,
            stdout=stdout,
        )
    if action == "--service-status":
        return service_status(
            args,
            home=home,
            env=env,
            platform=platform,
            uid=uid,
            which=which,
            runner=runner,
            stdout=stdout,
        )
    raise ValueError("no service management flag specified")
