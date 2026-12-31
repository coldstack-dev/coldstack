"""Entry points: cold-cartridge, cold-keygen, cold-pack, cold-verify, cold-run, cold-serve."""

import argparse
import contextlib
import importlib
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from . import __version__, pipeline
from . import scan as gguf_scan


class _Lazy:
    """A sibling module imported on first use, so `scan` runs without cryptography."""

    def __init__(self, name):
        self._name = name

    def __getattr__(self, attr):
        return getattr(importlib.import_module(f".{self._name}", __package__), attr)


bundle, conformance, doctor, eval_safety, registry, serve, upgrade_base, wrap = map(
    _Lazy, ("bundle", "conformance", "doctor", "eval_safety", "registry", "serve", "upgrade_base", "wrap"))
VERSION = f"cold-loader {__version__}"


STALE_SECONDS = 24 * 3600
_OWNER_LOCK = ".owner.lock"
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_WORKDIRS = set()


def _acquire_owner_lock(path):
    """Hold an exclusive lock inside `path` so another process cannot sweep an active workdir."""
    handle = open(Path(path) / _OWNER_LOCK, "a+b")
    try:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()}\n".encode("ascii"))
        handle.flush()
    except OSError:
        handle.close()
        raise
    return handle


def _pid_alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _owner_alive(entry):
    """True when `entry` belongs to a live workdir in this or another process."""
    try:
        real = os.path.realpath(entry)
    except OSError:
        return True
    with _ACTIVE_LOCK:
        if real in _ACTIVE_WORKDIRS:
            return True
    lock_file = entry / _OWNER_LOCK
    if not lock_file.is_file() or lock_file.is_symlink():
        return False
    try:
        with open(lock_file, "r+b") as handle:
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    return True
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                return False
            raw = handle.read(32).strip()
            if raw.isdigit():
                pid = int(raw)
                return pid != os.getpid() and _pid_alive(pid)
    except OSError:
        return True
    return False


def _sweep_stale(root, prefix):
    """Remove scratch folders that a killed run left behind more than a day ago."""
    cutoff = time.time() - STALE_SECONDS
    try:
        for entry in Path(root).glob(f"{prefix}*"):
            try:
                if (entry.is_dir() and not entry.is_symlink()
                        and entry.lstat().st_mtime < cutoff and not _owner_alive(entry)):
                    shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                continue
    except OSError:
        pass


@contextlib.contextmanager
def _workdir(prefix, *, reraise=False, dir=None):
    for root in filter(None, (dir, tempfile.gettempdir())):
        _sweep_stale(root, prefix)
    path = tempfile.mkdtemp(prefix=prefix, dir=dir)
    real = os.path.realpath(path)
    lock_handle = _acquire_owner_lock(path)
    with _ACTIVE_LOCK:
        _ACTIVE_WORKDIRS.add(real)
    failed = False
    try:
        yield path
    except BaseException:
        failed = True
        raise
    finally:
        with serve.defer_interrupts(reraise=reraise and not failed):
            with _ACTIVE_LOCK:
                _ACTIVE_WORKDIRS.discard(real)
            try:
                lock_handle.close()
            except OSError:
                pass
            shutil.rmtree(path, ignore_errors=True)


def _main(build, run):
    def main(argv=None):
        argv = list(sys.argv[1:] if argv is None else argv)
        cut = argv.index("--") if "--" in argv else len(argv)
        argv, extra = argv[:cut], argv[cut + 1:]
        parser = build()
        parser.add_argument("--version", action="version", version=VERSION)
        args = parser.parse_args(argv)
        args.extra = extra
        previous = {s: signal.signal(s, _interrupt) for s in serve.STOP_SIGNALS}
        try:
            return run(args) or 0
        except (bundle.BundleError, serve.ServeError, registry.RegistryError, OSError, ValueError) as exc:
            if getattr(args, "format", None) == "json":
                print(json.dumps({"status": "FAIL", "error": _describe(exc)}))
            print(f"FAIL: {_describe(exc)}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            return 130
        finally:
            for s, handler in previous.items():
                signal.signal(s, handler)
    return main


def _describe(exc):
    if isinstance(exc, OSError) and exc.filename is not None and exc.strerror:
        return f"{exc.filename}: {exc.strerror}"
    return str(exc)


def _port(value):
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"{value} is not a port number (0-65535)")
    return port


def _resolve_trust(trust):
    if trust is not None:
        return trust
    return bundle.default_trust_path()


def _resolve_cert_ids(trust, certified_key_ids):
    if certified_key_ids:
        return list(certified_key_ids)
    if trust is None:
        return sorted(bundle.DEFAULT_CERTIFIED_KEY_IDS)
    return None


def _resolve_paths(refs):
    return [registry.resolve_bundle_ref(p) for p in refs]


def _verify_all(paths, trust, base, certified_key_ids=None, require_safety_eval=False, regression_limits=None):
    trusted = bundle.load_trust(_resolve_trust(trust))
    eff_cert = _resolve_cert_ids(trust, certified_key_ids)
    return [bundle.verify(p, trusted, base, certified_key_ids=eff_cert, require_safety_eval=require_safety_eval,
                          regression_limits=regression_limits)
            for p in _resolve_paths(paths)]


def _verify_snapshots(a, workdir):
    trusted = bundle.load_trust(_resolve_trust(a.trust))
    base = bundle.stage_base(a.base, workdir, a.base_in_place) if a.base else None
    eff_cert = _resolve_cert_ids(a.trust, getattr(a, "certified_key_id", None))
    verified = [
        bundle.verify(p, trusted, base, Path(workdir) / f"{n}.cold", certified_key_ids=eff_cert)
        for n, p in enumerate(_resolve_paths(a.bundles))
    ]
    return verified, base


def _add_base(p):
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--base-in-place", action="store_true",
                   help="load the base where it is instead of from a private copy; it must be a read-only, "
                        "single-link file in directories only you or root can change")


def _summary(v):
    m = v.manifest
    out = {"bundle": str(v.source), "id": m["id"], "creator": m["creator"], "release": m["release"],
           "revision": v.revision, "architecture": m["base"]["architecture"],
           "base_sha256": m["base"]["sha256"], "base_checked": v.base_checked}
    if "eval_receipt" in m:
        rec = m["eval_receipt"]
        att = rec["attestation"]
        out["eval_receipt"] = {
            "schema": rec["schema"],
            "benchmark_id": rec["benchmark_id"],
            "dataset_sha256": rec["dataset_sha256"],
            "seed": rec["seed"],
            "evaluated_at": rec["evaluated_at"],
            "issuer": att["issuer"],
            "certification_level": att["certification_level"],
            "key_id": att["key_id"],
            "revocation_url": att["revocation_url"],
            "base_metrics": rec["base_metrics"],
            "adapter_metrics": rec["adapter_metrics"],
            **bundle.regression_blocks(rec),
        }
    return out


DRY_RUN_NOTE = "a real run verifies and loads private copies of these files, not these paths"


def _keygen_parser():
    p = argparse.ArgumentParser(prog="cold-keygen", description="Create an Ed25519 creator key pair.")
    p.add_argument("creator", help="lowercase creator slug, e.g. coldstack")
    p.add_argument("prefix", type=Path, help="writes PREFIX.key (secret) and PREFIX.pub (trust line)")
    return p


def _keygen(a):
    try:
        bundle.generate_key(a.creator, a.prefix.with_suffix(".key"), a.prefix.with_suffix(".pub"))
    except FileExistsError as exc:
        raise bundle.BundleError(
            f"{exc.filename} already exists; pick another PREFIX or move the old key away") from None
    print(f"wrote {a.prefix.with_suffix('.key')} (keep secret) and {a.prefix.with_suffix('.pub')}")


def _pack_parser():
    p = argparse.ArgumentParser(prog="cold-pack", description="Build and sign a .cold v2 bundle.")
    p.add_argument("--card", type=Path, required=True,
                   help="JSON: id, creator, release, kind, registers, license{adapter,base,commercial_safe}")
    p.add_argument("--adapter", type=Path, required=True, help="GGUF LoRA adapter")
    p.add_argument("--license", type=Path, required=True, help="adapter license text")
    p.add_argument("--notice", type=Path, required=True, help="data sources and rights statement")
    p.add_argument("--key", type=Path, required=True, help="creator private key from cold-keygen")
    base = p.add_mutually_exclusive_group(required=True)
    base.add_argument("--base", help="base GGUF the adapter was trained for")
    base.add_argument("--base-sha256", help="SHA-256 of that base GGUF")
    runtime = p.add_mutually_exclusive_group(required=True)
    runtime.add_argument("--runtime", help="llama-server binary you tested with")
    runtime.add_argument("--runtime-sha256", help="SHA-256 of that binary")
    p.add_argument("--deny", action="append", default=[], metavar="REGEX",
                   help="extra private pattern to refuse (repeatable), e.g. your host names")
    p.add_argument("--strip-metadata", action="store_true",
                   help="drop adapter GGUF metadata except what llama.cpp needs")
    p.add_argument("--eval-receipt", type=Path, default=None,
                   help="optional JSON eval_receipt (coldcartridge-eval/v1) to embed in manifest.v2.json")
    p.add_argument("--prompt-profile", type=Path, default=None,
                   help="optional JSON prompt_profile (system_prompt, temperature, enable_thinking, etc.) to embed")
    p.add_argument("--out", type=Path, required=True, help="output directory, <id>.cold")
    return p


def _pack(a):
    for flag, path in (("--base", a.base), ("--runtime", a.runtime)):
        if path is not None and not Path(path).is_file():
            hint = " (is llama.cpp installed?)" if flag == "--runtime" else ""
            raise bundle.BundleError(
                f"{flag} {path!r} is not a file; give the right path{hint} or pass {flag}-sha256 HEX")
    card = bundle.parse(bundle._read_regular_bounded(a.card, bundle.META_LIMIT, str(a.card)), label=str(a.card))
    if isinstance(card, dict) and a.out.name != f"{card.get('id')}.cold":
        raise bundle.BundleError(f"--out must be named {card.get('id')}.cold to match the card id, not {a.out.name}")
    eval_receipt = (
        bundle.parse(bundle._read_regular_bounded(a.eval_receipt, bundle.META_LIMIT, str(a.eval_receipt)),
                     label=str(a.eval_receipt))
        if a.eval_receipt
        else None
    )
    prompt_profile = (
        bundle.parse(bundle._read_regular_bounded(a.prompt_profile, bundle.META_LIMIT, str(a.prompt_profile)),
                     label=str(a.prompt_profile))
        if a.prompt_profile
        else None
    )
    revision, manifest = bundle.pack(
        a.out, card=card, adapter=a.adapter,
        license_text=a.license.read_text("utf-8"), notice_text=a.notice.read_text("utf-8"),
        key=bundle.load_private_key(a.key),
        base_sha256=a.base_sha256 or bundle.sha256_file(a.base),
        runtime_sha256=a.runtime_sha256 or bundle.sha256_file(a.runtime),
        deny=a.deny, strip_metadata=a.strip_metadata, eval_receipt=eval_receipt, prompt_profile=prompt_profile)
    print(json.dumps({"bundle": str(a.out), "revision": revision, "manifest": manifest}, indent=2))


def _regression_limit(value):
    try:
        limit = float(value)
        bundle.validate_regression_limit("limit", limit)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a finite number in [0, 1)") from None
    return limit


def _eval_options(p, default_format=None):
    p.add_argument("--require-safety-eval", action="store_true",
                   help="require both safety_regression and off_task_regression in the eval receipt")
    for limit, (block, _) in bundle.REGRESSION_LIMITS.items():
        p.add_argument("--" + limit.replace("_", "-"), type=_regression_limit, metavar="FRACTION",
                       help=f"require {block} and tighten {limit} to at most FRACTION in [0, 1)")
    p.add_argument("--format", choices=("text", "json"), default=default_format,
                   help=f"output format (default: {default_format or 'json'})")


def _regression_limits(a):
    return {name: getattr(a, name) for name in bundle.REGRESSION_LIMITS if getattr(a, name) is not None}


def _verify_parser():
    p = argparse.ArgumentParser(prog="cold-verify", description="Verify .cold v2 bundles.")
    _eval_options(p)
    p.add_argument("bundles", nargs="+", type=Path, help="bundle directory paths or installed cartridge IDs")
    p.add_argument("--trust", type=Path, default=None,
                   help="file of '<creator> <hex public key>' lines (default: bundled ColdStack keys)")
    p.add_argument("--base", type=Path, help="also check the base pin and adapter shapes against this GGUF")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    return p


def _verify(a):
    for v in _verify_all(a.bundles, a.trust, a.base, certified_key_ids=a.certified_key_id or None,
                         require_safety_eval=a.require_safety_eval, regression_limits=_regression_limits(a)):
        status = "PASS" if v.base_checked else "PASS (base not checked; pass --base)"
        if a.format == "text":
            print(f"{status} {v.manifest['id']} {bundle.regression_text(v.eval_receipt)}".rstrip())
        else:
            print(json.dumps(dict(_summary(v), status=status)))


def _profile_cli_args(profile, existing_extra):
    """Build llama-cli flags from a signed prompt_profile without overriding caller flags."""
    if not profile:
        return []
    present = {arg for arg in existing_extra if arg.startswith("-")}
    added = []
    if "system_prompt" in profile and not ({"-sys", "--system-prompt"} & present):
        added.extend(("--system-prompt", profile["system_prompt"]))
    if "temperature" in profile and not ({"--temp", "--temperature"} & present):
        added.extend(("--temp", str(profile["temperature"])))
    if "top_p" in profile and "--top-p" not in present:
        added.extend(("--top-p", str(profile["top_p"])))
    if "max_tokens" in profile and not ({"-n", "--predict", "--n-predict"} & present):
        added.extend(("-n", str(profile["max_tokens"])))
    if "enable_thinking" in profile and not ({"--reasoning", "-rea"} & present):
        added.extend(("--reasoning", "on" if profile["enable_thinking"] else "off"))
    if "stop" in profile and not ({"-r", "--reverse-prompt"} & present):
        for s in profile["stop"]:
            added.extend(("-r", s))
    return added


def _run_parser():
    p = argparse.ArgumentParser(prog="cold-run", description="Verify a cartridge, then run llama-cli with it.",
                                epilog="Arguments after -- go to llama-cli, e.g. -- -p 'Review this diff' -n 256")
    p.add_argument("bundle", type=Path, help="bundle directory path or installed cartridge ID")
    _add_base(p)
    p.add_argument("--trust", type=Path, default=None,
                   help="trust keys file (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    inp = p.add_mutually_exclusive_group()
    inp.add_argument("--input", type=Path, default=None, help="read user prompt from this text file (via llama-cli -f)")
    inp.add_argument("--prompt", default=None, help="user prompt text to run single-turn")
    p.add_argument("--raw", action="store_true", help="skip auto-injecting manifest prompt_profile defaults")
    p.add_argument("--llama-cli", help="path to llama-cli (default: from PATH)")
    p.add_argument("--dry-run", action="store_true", help="verify and print the command without running it")
    return p


def _run(a):
    extra = serve.check_extra(a.extra, mode="cli")
    if a.input is not None and not a.input.is_file():
        raise serve.ServeError(f"input file not found: {a.input}")

    def _build_cmd(exe_name, base_path, v):
        flags = [] if a.raw else _profile_cli_args(v.prompt_profile, extra)
        if a.input is not None:
            flags.extend(("--single-turn", "-f", str(a.input)))
        elif a.prompt is not None:
            flags.extend(("--single-turn", "-p", a.prompt))
        return [exe_name, "-m", str(base_path), "--lora", str(v.adapter), *flags, *extra]

    if a.dry_run:
        v, = _verify_all([a.bundle], a.trust, a.base, certified_key_ids=a.certified_key_id or None)
        cmd = _build_cmd(a.llama_cli or "llama-cli", a.base, v)
        print(json.dumps({"verified": _summary(v), "command": cmd, "note": DRY_RUN_NOTE}, indent=2))
        return 0
    a.bundles = [a.bundle]
    with _workdir("cold-run-") as workdir:
        (v,), base = _verify_snapshots(a, workdir)
        exe = serve.find_executable("llama-cli", a.llama_cli)
        cmd = _build_cmd(exe, base, v)
        if note := bundle.runtime_warning(v, exe):
            print(note, file=sys.stderr)
        process = None
        try:
            with serve.defer_interrupts(reraise=True):
                process = subprocess.Popen(cmd, env=serve.child_env())
            return process.wait()
        finally:
            if process is not None:
                serve.stop(process)


def _add_pipeline(p):
    group = p.add_mutually_exclusive_group()
    group.add_argument("--pipeline", choices=sorted(pipeline.TYPES),
                       help="run this pipeline for every cartridge (default: what each cartridge declares)")
    group.add_argument("--no-pipeline", dest="pipeline", action="store_const", const=pipeline.OFF,
                       help="send requests straight to the cartridge with no automatic pipeline")


def _serve_parser():
    p = argparse.ArgumentParser(prog="cold-serve",
                                description="Verify cartridges and serve them behind one OpenAI-compatible endpoint.",
                                epilog="Arguments after -- go to llama-server, e.g. -- -c 8192 -ngl 99")
    p.add_argument("bundles", nargs="*", type=Path, help="bundle paths or installed cartridge IDs")
    p.add_argument("--cartridge-dir", action="append", default=[], type=Path, metavar="DIR",
                   help="also serve every <id>.cold bundle in DIR (repeatable); one base stays loaded and "
                        "requests pick an adapter with model, the cartridge field, or the X-Cold-Cartridge header")
    _add_base(p)
    p.add_argument("--trust", type=Path, default=None,
                   help="trust keys file (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified eval_receipts (repeatable)")
    p.add_argument("--llama-server", help="path to llama-server (default: from PATH)")
    p.add_argument("--backend-url", help="operator-trusted: use a llama-server you already started; the kit "
                                         "checks its adapter paths but cannot prove which bytes it loaded")
    p.add_argument("--host", default=serve.LOOPBACK)
    p.add_argument("--port", type=_port, default=8740)
    p.add_argument("--no-ui", action="store_true", help="API only: do not serve the web page at /")
    _add_pipeline(p)
    p.add_argument("--dry-run", action="store_true", help="verify and print the plan without starting anything")
    return p


def _serve(a):
    if not a.host:
        raise serve.ServeError("--host must not be empty; use localhost or name an interface")
    if a.backend_url and not a.backend_url.startswith(("http://", "https://")):
        raise serve.ServeError("--backend-url must be an http:// or https:// URL")
    extra = serve.check_extra(a.extra, mode="server")
    for folder in a.cartridge_dir:
        if not folder.is_dir():
            raise serve.ServeError(f"--cartridge-dir {folder} is not a directory")
        a.bundles = [*a.bundles, *sorted(p for p in folder.iterdir() if p.suffix == ".cold" and p.is_dir())]
    if not a.bundles:
        raise serve.ServeError("name at least one cartridge, or a --cartridge-dir that holds <id>.cold bundles")
    if a.dry_run:
        verified = _verify_all(a.bundles, a.trust, a.base, certified_key_ids=a.certified_key_id or None)
        plan = {"verified": [_summary(v) for v in verified],
                "models": sorted(serve.routes(verified)),
                "listen": f"http://{a.host}:{a.port}/v1",
                "backend": ({"url": a.backend_url, "trust": "operator"} if a.backend_url else
                            serve.server_command(a.llama_server or "llama-server", a.base, verified,
                                                 serve.LOOPBACK, "<free-port>", extra)),
                "note": DRY_RUN_NOTE}
        print(json.dumps(plan, indent=2))
        return 0
    if a.backend_url:
        with _workdir("cold-serve-", reraise=True) as workdir:
            verified, _ = _verify_snapshots(a, workdir)
        return _serve_live(a, verified, None, serve.routes(verified), extra)
    with _workdir("cold-serve-", dir=getattr(a, "workdir_root", None)) as workdir:
        verified, base = _verify_snapshots(a, workdir)
        return _serve_live(a, verified, base, serve.routes(verified), extra)


def _serve_live(a, verified, base, table, extra):
    if not _is_loopback(a.host):
        print(f"note: {a.host} is not a loopback address; anyone who can reach it can use these cartridges",
              file=sys.stderr)
    children = []
    proxy = None
    try:
        if a.backend_url:
            backend = a.backend_url.rstrip("/")
            print("note: --backend-url is operator-trusted; the kit cannot prove which base or adapter bytes "
                  "that server loaded", file=sys.stderr)
            try:
                serve.check_backend(backend, verified, match_source=True)
            except urllib.error.URLError as exc:
                reason = getattr(exc.reason, "strerror", None) or exc.reason
                raise serve.ServeError(f"cannot reach --backend-url {backend}: {reason}; start llama-server "
                                       "there first, or drop --backend-url to let cold-serve start one") from None
        else:
            exe = serve.find_executable("llama-server", a.llama_server)
            for v in verified:
                if note := bundle.runtime_warning(v, exe):
                    print(note, file=sys.stderr)
            serve.check_listen(a.host, a.port)
            print("starting llama-server (loading the base model can take a minute)...", file=sys.stderr)
            _, backend = serve.launch(exe, base, verified, extra, owner=children.append)
        proxy = serve.make_proxy(backend, verified, a.host, a.port, ui=not a.no_ui,
                                 pipeline_override=getattr(a, "pipeline", None))
        root = f"http://{a.host}:{proxy.server_address[1]}"
        print(f"serving {', '.join(sorted(table))} at {root}/v1", file=sys.stderr)
        if not a.no_ui:
            print(f"open {root}/ in your browser to try them", file=sys.stderr)
        if on_ready := getattr(a, "on_ready", None):
            on_ready(root, sorted(table))
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with serve.defer_interrupts(reraise=False):
            if proxy is not None:
                proxy.server_close()
            for process in children:
                serve.stop(process)
    return 0


def _is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _interrupt(*_):
    raise KeyboardInterrupt


def _sign_receipt_parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge sign-receipt",
        description="Sign a standalone coldcartridge-eval/v1 receipt (.eval-receipt.json + .sig).",
    )
    p.add_argument("--receipt", type=Path, required=True, help="input JSON file with benchmark and metrics fields")
    p.add_argument("--key", type=Path, required=True, help="creator private key from cold-keygen")
    p.add_argument("--out", type=Path, required=True, help="output receipt JSON path (<name>.eval-receipt.json)")
    p.add_argument("--sig-out", type=Path, default=None, help="output signature path (default: <out>.sig)")
    p.add_argument("--bundle", type=Path, default=None,
                   help="optional .cold bundle directory to bind revision, adapter_sha256, and base_sha256")
    p.add_argument("--revision", default=None, help="64-hex cartridge manifest revision SHA-256")
    p.add_argument("--adapter-sha256", default=None, help="64-hex adapter.gguf SHA-256")
    p.add_argument("--base-sha256", default=None, help="64-hex base GGUF SHA-256")
    p.add_argument("--issuer", default="self", help="attestation issuer ('self' or 'coldstack.dev')")
    p.add_argument("--certification-level", default="self-attested",
                   help="attestation level ('self-attested' or 'coldstack-certified')")
    p.add_argument("--revocation-url", default=None,
                   help="https:// revocation URL (required for coldstack-certified, omitted for self-attested)")
    p.add_argument("--deny", action="append", default=[], metavar="REGEX",
                   help="extra private pattern to refuse (repeatable)")
    return p


def _sign_receipt(a):
    receipt_data = bundle.parse(bundle._read_regular_bounded(a.receipt, bundle.META_LIMIT, str(a.receipt)))
    revision, adapter_sha, base_sha = a.revision, a.adapter_sha256, a.base_sha256
    if a.bundle is not None:
        b_rev, b_adapter, b_base = bundle.read_bundle_binding(a.bundle)
        if revision is not None and revision != b_rev:
            raise bundle.BundleError("--revision conflicts with --bundle manifest revision")
        if adapter_sha is not None and adapter_sha != b_adapter:
            raise bundle.BundleError("--adapter-sha256 conflicts with --bundle adapter.gguf")
        if base_sha is not None and base_sha != b_base:
            raise bundle.BundleError("--base-sha256 conflicts with --bundle base.sha256")
        revision, adapter_sha, base_sha = b_rev, b_adapter, b_base
    digest, receipt = bundle.sign_eval_receipt(
        receipt_data,
        key=bundle.load_private_key(a.key),
        out_json=a.out,
        out_sig=a.sig_out,
        revision=revision,
        adapter_sha256=adapter_sha,
        base_sha256=base_sha,
        issuer=a.issuer,
        certification_level=a.certification_level,
        revocation_url=a.revocation_url,
        deny=a.deny,
    )
    sig_path = bundle._default_sig_path(a.out) if a.sig_out is None else a.sig_out
    print(json.dumps({
        "receipt": str(a.out),
        "signature": str(sig_path),
        "receipt_sha256": digest,
        "eval_receipt": receipt,
    }, indent=2))


def _verify_receipt_parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge verify-receipt",
        description="Verify a signed coldcartridge-eval/v1 receipt (with .sig) or coldvoice-receipt/v1 receipt.",
    )
    _eval_options(p)
    p.add_argument("receipt", type=Path, help="path to <name>.eval-receipt.json")
    p.add_argument("--sig", type=Path, default=None, help="path to .sig file (default: <receipt>.sig)")
    p.add_argument("--trust", type=Path, default=None,
                   help="file of '<creator> <hex public key>' lines (default: bundled ColdStack keys)")
    p.add_argument("--creator", default=None, help="restrict verification to this creator slug")
    p.add_argument("--bundle", type=Path, default=None,
                   help="optional .cold bundle to verify and confirm receipt binding against")
    p.add_argument("--revision", default=None, help="expected 64-hex cartridge revision SHA-256")
    p.add_argument("--adapter-sha256", default=None, help="expected 64-hex adapter SHA-256")
    p.add_argument("--base-sha256", default=None, help="expected 64-hex base SHA-256")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified receipts (repeatable)")
    p.add_argument("--artifacts-dir", type=Path, default=None,
                   help="coldvoice-receipt/v1: also check the listed adapter files under this directory")
    p.add_argument("--certified-keys", type=Path, default=None,
                   help="coldvoice-receipt/v1: JSON list of key_ids trusted for coldstack-certified receipts")
    p.add_argument("--revocation-list", type=Path, default=None,
                   help="coldvoice-receipt/v1: local JSON list of revoked key_ids")
    p.add_argument("--check-revocations", action="store_true",
                   help="coldvoice-receipt/v1: after the receipt authenticates, fetch its revocation_url")
    return p


def _is_coldvoice_receipt(a):
    if a.artifacts_dir or a.certified_keys or a.revocation_list or a.check_revocations:
        return True
    try:
        data = json.loads(bundle._read_regular_bounded(a.receipt, 2 * bundle.META_LIMIT, str(a.receipt)))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    payload = data.get("payload")
    if isinstance(payload, dict) and payload.get("schema_version") == "coldvoice-receipt/v1":
        return True
    sig = a.sig or a.receipt.with_suffix(".sig")
    return "payload" in data and "signature" in data and not sig.exists()


_EVAL_ONLY_RECEIPT_FLAGS = (
    ("sig", "--sig"),
    ("trust", "--trust"),
    ("creator", "--creator"),
    ("bundle", "--bundle"),
    ("revision", "--revision"),
    ("adapter_sha256", "--adapter-sha256"),
    ("base_sha256", "--base-sha256"),
)


def _verify_coldvoice_receipt(a):
    disallowed = [flag for attr, flag in _EVAL_ONLY_RECEIPT_FLAGS if getattr(a, attr, None) is not None]
    if a.require_safety_eval:
        disallowed.append("--require-safety-eval")
    disallowed.extend("--" + name.replace("_", "-") for name in _regression_limits(a))
    if disallowed:
        print(
            f"FAIL: {', '.join(disallowed)} can only be used with coldcartridge-eval/v1 receipts, "
            f"not coldvoice-receipt/v1",
            file=sys.stderr,
        )
        return 2
    receipt = importlib.import_module(".receipt", __package__)
    certified = None
    if a.certified_keys is not None:
        try:
            certified = receipt.load_certified_key_ids(a.certified_keys)
        except (OSError, ValueError) as exc:
            print(f"FAIL: invalid --certified-keys {a.certified_keys}: {exc}", file=sys.stderr)
            return 2
    if a.certified_key_id:
        try:
            norm_ids = frozenset(receipt._normalize_key_id(k) for k in a.certified_key_id)
        except ValueError as exc:
            print(f"FAIL: invalid --certified-key-id: {exc}", file=sys.stderr)
            return 2
        certified = (certified or frozenset()) | norm_ids
    res = receipt.verify_receipt(a.receipt, artifacts_dir=a.artifacts_dir, certified_key_ids=certified,
                                 revocation_list_path=a.revocation_list,
                                 check_revocations_online=a.check_revocations)
    if a.format == "text":
        adapter = gguf_scan._sanitize_terminal(res.get("adapter_id") or "")
        print(f"{res['status']} {receipt.SCHEMA_VERSION} {adapter}".rstrip())
        for error in res["errors"]:
            print(f"  {gguf_scan._sanitize_terminal(error)}")
    else:
        print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 1


def _verify_receipt(a):
    if _is_coldvoice_receipt(a):
        return _verify_coldvoice_receipt(a)
    trusted = bundle.load_trust(_resolve_trust(a.trust))
    cert_ids = a.certified_key_id or (sorted(bundle.DEFAULT_CERTIFIED_KEY_IDS) if a.trust is None else None)
    bundle_path = registry.resolve_bundle_ref(a.bundle) if a.bundle is not None else None
    res = bundle.verify_eval_receipt(
        a.receipt,
        trusted,
        sig_path=a.sig,
        creator=a.creator,
        certified_key_ids=cert_ids,
        revision=a.revision,
        adapter_sha256=a.adapter_sha256,
        base_sha256=a.base_sha256,
        bundle_path=bundle_path,
        require_safety_eval=a.require_safety_eval,
        regression_limits=_regression_limits(a),
    )
    if a.format == "text":
        print(f"{res['status']} {res['creator']} {bundle.regression_text(res['eval_receipt'])}".rstrip())
    else:
        print(json.dumps(res, indent=2))


def _pull_parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge pull",
        description="Download, scan (STATUS: CLEAN), verify Ed25519 signature, and install a .cold cartridge.",
    )
    p.add_argument("ids", nargs="+", help="cartridge ID(s) from catalog.json (e.g. doc-extract-v1-9b)")
    p.add_argument("--catalog", default=registry.DEFAULT_CATALOG_URL,
                   help="catalog.json URL or local file path (default: ColdStack official catalog)")
    p.add_argument("--trust", type=Path, default=None,
                   help="trust keys file (default: bundled ColdStack keys)")
    p.add_argument("--certified-key-id", action="append", default=[], metavar="HEX",
                   help="64-hex key_id trusted for coldstack-certified embedded eval_receipts (repeatable)")
    p.add_argument("--store", type=Path, default=None,
                   help="override local install dir (default: ~/.local/share/coldstack/cartridges)")
    p.add_argument("--force", action="store_true", help="re-download and replace if already installed")
    return p


def _pull(a):
    results = [
        registry.pull_cartridge(
            cid,
            catalog_source=a.catalog,
            trust_path=a.trust,
            certified_key_ids=a.certified_key_id or None,
            store_dir=a.store,
            force=a.force,
        )
        for cid in a.ids
    ]
    print(json.dumps(results[0] if len(results) == 1 else results, indent=2))


def _list_parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge list",
        description="List locally installed verified cartridges (or the remote catalog with --remote).",
    )
    p.add_argument("--remote", action="store_true", help="list available cartridges from the catalog")
    p.add_argument("--catalog", default=registry.DEFAULT_CATALOG_URL,
                   help="catalog.json URL or local file path (with --remote)")
    p.add_argument("--store", type=Path, default=None,
                   help="override local install dir (default: ~/.local/share/coldstack/cartridges)")
    p.add_argument("--json", dest="as_json", action="store_true", help="output JSON")
    return p


def _list(a):
    items = (
        registry.list_remote(catalog_source=a.catalog)
        if a.remote
        else registry.list_installed(store_dir=a.store)
    )
    if a.as_json:
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print("No cartridges installed. Run `cold-cartridge list --remote` or `cold-cartridge pull <id>`.")
        return 0
    for it in items:
        if a.remote:
            mb = (it.get("adapter_bytes") or 0) / 1_000_000
            print(f"{it['id']:<28} {str(it.get('base_model') or ''):<18} {mb:6.1f} MB  {it.get('summary', '')}")
        else:
            mb = (it.get("adapter_bytes") or 0) / 1_000_000
            prof = "prompt-profile" if it.get("has_prompt_profile") else "raw"
            print(f"{it['id']:<28} v{it['release']:<8} {mb:6.1f} MB  [{prof}]  {it['path']}")
    return 0


keygen = _main(_keygen_parser, _keygen)
pack = _main(_pack_parser, _pack)
verify = _main(_verify_parser, _verify)
run = _main(_run_parser, _run)
serve_main = _main(_serve_parser, _serve)
sign_receipt = _main(_sign_receipt_parser, _sign_receipt)
eval_safety_main = _main(lambda: eval_safety.parser(), lambda a: eval_safety.run(a))
wrap_main = _main(lambda: wrap.parser(), lambda a: wrap.run(a))
upgrade_base_main = _main(lambda: upgrade_base.parser(), lambda a: upgrade_base.run(a))
verify_receipt = _main(_verify_receipt_parser, _verify_receipt)
pull_main = _main(_pull_parser, _pull)
list_main = _main(_list_parser, _list)


def main(argv=None):
    """Unified `cold-cartridge <command>` entry point."""
    args = list(sys.argv[1:] if argv is None else argv)
    commands = {
        "try": (lambda rest: importlib.import_module(".try_cmd", __package__).main(rest),
                "Download a cartridge, start it, and open a chat page in your browser"),
        "serve": (serve_main, "Serve cartridges you already have behind one OpenAI-compatible endpoint"),
        "run": (run, "Check a cartridge, then run one prompt through it in the terminal"),
        "pull": (pull_main, "Download a cartridge from the registry and install it"),
        "list": (list_main, "List the cartridges installed on this machine"),
        "scan": (gguf_scan.main, "Check a model file or Hugging Face repo for hidden dangers"),
        "verify": (verify, "Check that a cartridge is signed by a key you trust"),
        "wrap": (wrap_main, "Turn a LoRA adapter into a signed draft cartridge"),
        "pack": (pack, "Build and sign a cartridge from an adapter and its card"),
        "keygen": (keygen, "Create a signing key pair for your own cartridges"),
        "sign-receipt": (sign_receipt, "Sign a benchmark result so others can check it"),
        "verify-receipt": (verify_receipt, "Check the signature on a benchmark result"),
        "certify": (lambda rest: conformance.main(rest), "Grade a cartridge against every clause of the .cold spec"),
        "doctor": (lambda rest: doctor.main(rest), "Check a whole folder of cartridges for damage, drift and collisions"),
        "upgrade-base": (upgrade_base_main, "Move a cartridge to a changed base file if your eval passes, or roll it back"),
    }
    if not args or args[0] in ("-h", "--help"):
        print("usage: cold-cartridge <command> [args...]\n\nCommands:")
        for name, (_, about) in commands.items():
            print(f"  {name:<16}{about}")
        print("\nCompare safety and off-task answers with the base model using cold-cartridge eval-safety.")
        print("Run cold-cartridge <command> --help for the options of one command.")
        return 0
    if args[0] == "--version":
        print(VERSION)
        return 0
    cmd, rest = args[0], args[1:]
    if cmd == "eval-safety":
        return eval_safety_main(rest)
    if cmd not in commands:
        print(f"FAIL: unknown command {cmd!r}; expected one of {', '.join(commands)}, eval-safety "
              "(try 'cold-cartridge --help')", file=sys.stderr)
        return 1
    return commands[cmd][0](rest)


if __name__ == "__main__":
    raise SystemExit(main())
