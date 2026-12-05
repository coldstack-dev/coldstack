"""Entry points: cold-keygen, cold-pack, cold-verify, cold-run, cold-serve."""

import argparse
import contextlib
import importlib
import ipaddress
import json
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from . import scan as gguf_scan


def _ensure_runtime():
    g = globals()
    if "bundle" not in g:
        g["bundle"] = importlib.import_module(".bundle", __package__)
    if "serve" not in g:
        g["serve"] = importlib.import_module(".serve", __package__)


def __getattr__(name):
    if name in ("bundle", "serve"):
        _ensure_runtime()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@contextlib.contextmanager
def _workdir(prefix, *, reraise=False):
    path = tempfile.mkdtemp(prefix=prefix)
    failed = False
    try:
        yield path
    except BaseException:
        failed = True
        raise
    finally:
        with serve.defer_interrupts(reraise=reraise and not failed):
            shutil.rmtree(path, ignore_errors=True)


def _main(build, run):
    def main(argv=None):
        _ensure_runtime()
        argv = list(sys.argv[1:] if argv is None else argv)
        cut = argv.index("--") if "--" in argv else len(argv)
        argv, extra = argv[:cut], argv[cut + 1:]
        args = build().parse_args(argv)
        args.extra = extra
        previous = signal.signal(signal.SIGTERM, _interrupt)
        try:
            return run(args) or 0
        except (bundle.BundleError, serve.ServeError, OSError, ValueError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            return 130
        finally:
            signal.signal(signal.SIGTERM, previous)
    return main


def _verify_all(paths, trust, base):
    trusted = bundle.load_trust(trust)
    return [bundle.verify(p, trusted, base) for p in paths]


def _verify_snapshots(a, workdir):
    trusted = bundle.load_trust(a.trust)
    base = bundle.stage_base(a.base, workdir, a.base_in_place)
    verified = [bundle.verify(p, trusted, base, Path(workdir) / f"{n}.cold") for n, p in enumerate(a.bundles)]
    return verified, base


def _add_base(p):
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--base-in-place", action="store_true",
                   help="load the base where it is instead of from a private copy; it must be a read-only, "
                        "single-link file in directories only you or root can change")


def _summary(v):
    m = v.manifest
    return {"bundle": str(v.source), "id": m["id"], "creator": m["creator"], "release": m["release"],
            "revision": v.revision, "architecture": m["base"]["architecture"],
            "base_sha256": m["base"]["sha256"], "base_checked": v.base_checked}


DRY_RUN_NOTE = "a real run verifies and loads private copies of these files, not these paths"


def _keygen_parser():
    p = argparse.ArgumentParser(prog="cold-keygen", description="Create an Ed25519 creator key pair.")
    p.add_argument("creator", help="lowercase creator slug, e.g. coldstack")
    p.add_argument("prefix", type=Path, help="writes PREFIX.key (secret) and PREFIX.pub (trust line)")
    return p


def _keygen(a):
    bundle.generate_key(a.creator, a.prefix.with_suffix(".key"), a.prefix.with_suffix(".pub"))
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
    base.add_argument("--base", type=Path, help="base GGUF the adapter was trained for")
    base.add_argument("--base-sha256", help="SHA-256 of that base GGUF")
    runtime = p.add_mutually_exclusive_group(required=True)
    runtime.add_argument("--runtime", type=Path, help="llama-server binary you tested with")
    runtime.add_argument("--runtime-sha256", help="SHA-256 of that binary")
    p.add_argument("--deny", action="append", default=[], metavar="REGEX",
                   help="extra private pattern to refuse (repeatable), e.g. your host names")
    p.add_argument("--strip-metadata", action="store_true",
                   help="drop adapter GGUF metadata except what llama.cpp needs")
    p.add_argument("--out", type=Path, required=True, help="output directory, <id>.cold")
    return p


def _pack(a):
    card = bundle.parse(a.card.read_bytes())
    revision, manifest = bundle.pack(
        a.out, card=card, adapter=a.adapter,
        license_text=a.license.read_text("utf-8"), notice_text=a.notice.read_text("utf-8"),
        key=bundle.load_private_key(a.key),
        base_sha256=a.base_sha256 or bundle.sha256_file(a.base),
        runtime_sha256=a.runtime_sha256 or bundle.sha256_file(a.runtime),
        deny=a.deny, strip_metadata=a.strip_metadata)
    print(json.dumps({"bundle": str(a.out), "revision": revision, "manifest": manifest}, indent=2))


def _verify_parser():
    p = argparse.ArgumentParser(prog="cold-verify", description="Verify .cold v2 bundles.")
    p.add_argument("bundles", nargs="+", type=Path)
    p.add_argument("--trust", type=Path, required=True, help="file of '<creator> <hex public key>' lines")
    p.add_argument("--base", type=Path, help="also check the base pin and adapter shapes against this GGUF")
    return p


def _verify(a):
    for v in _verify_all(a.bundles, a.trust, a.base):
        status = "PASS" if v.base_checked else "PASS (base not checked; pass --base)"
        print(json.dumps(dict(_summary(v), status=status)))


def _run_parser():
    p = argparse.ArgumentParser(prog="cold-run", description="Verify a cartridge, then run llama-cli with it.",
                                epilog="Arguments after -- go to llama-cli, e.g. -- -p 'Review this diff' -n 256")
    p.add_argument("bundle", type=Path)
    _add_base(p)
    p.add_argument("--trust", type=Path, required=True)
    p.add_argument("--llama-cli", help="path to llama-cli (default: from PATH)")
    p.add_argument("--dry-run", action="store_true", help="verify and print the command without running it")
    return p


def _run(a):
    extra = serve.check_extra(a.extra, mode="cli")
    if a.dry_run:
        v, = _verify_all([a.bundle], a.trust, a.base)
        cmd = [a.llama_cli or "llama-cli", "-m", str(a.base), "--lora", str(v.adapter), *extra]
        print(json.dumps({"verified": _summary(v), "command": cmd, "note": DRY_RUN_NOTE}, indent=2))
        return 0
    a.bundles = [a.bundle]
    with _workdir("cold-run-") as workdir:
        (v,), base = _verify_snapshots(a, workdir)
        exe = serve.find_executable("llama-cli", a.llama_cli)
        cmd = [exe, "-m", str(base), "--lora", str(v.adapter), *extra]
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


def _serve_parser():
    p = argparse.ArgumentParser(prog="cold-serve",
                                description="Verify cartridges and serve them behind one OpenAI-compatible endpoint.",
                                epilog="Arguments after -- go to llama-server, e.g. -- -c 8192 -ngl 99")
    p.add_argument("bundles", nargs="+", type=Path)
    _add_base(p)
    p.add_argument("--trust", type=Path, required=True)
    p.add_argument("--llama-server", help="path to llama-server (default: from PATH)")
    p.add_argument("--backend-url", help="operator-trusted: use a llama-server you already started; the kit "
                                         "checks its adapter paths but cannot prove which bytes it loaded")
    p.add_argument("--host", default=serve.LOOPBACK)
    p.add_argument("--port", type=int, default=8740)
    p.add_argument("--dry-run", action="store_true", help="verify and print the plan without starting anything")
    return p


def _serve(a):
    if not a.host:
        raise serve.ServeError("--host must not be empty; use localhost or name an interface")
    if a.backend_url and not a.backend_url.startswith(("http://", "https://")):
        raise serve.ServeError("--backend-url must be an http:// or https:// URL")
    extra = serve.check_extra(a.extra, mode="server")
    if a.dry_run:
        verified = _verify_all(a.bundles, a.trust, a.base)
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
    with _workdir("cold-serve-") as workdir:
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
            serve.check_backend(backend, verified, match_source=True)
        else:
            exe = serve.find_executable("llama-server", a.llama_server)
            for v in verified:
                if note := bundle.runtime_warning(v, exe):
                    print(note, file=sys.stderr)
            print("starting llama-server (loading the base model can take a minute)...", file=sys.stderr)
            _, backend = serve.launch(exe, base, verified, extra, owner=children.append)
        proxy = serve.make_proxy(backend, verified, a.host, a.port)
        print(f"serving {', '.join(sorted(table))} at http://{a.host}:{proxy.server_address[1]}/v1", file=sys.stderr)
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


keygen = _main(_keygen_parser, _keygen)
pack = _main(_pack_parser, _pack)
verify = _main(_verify_parser, _verify)
run = _main(_run_parser, _run)
serve_main = _main(_serve_parser, _serve)


def main(argv=None):
    """Unified `cold-cartridge <command>` entry point (`scan`, `keygen`, `pack`, `verify`, `run`, `serve`)."""
    args = list(sys.argv[1:] if argv is None else argv)
    commands = {
        "scan": gguf_scan.main,
        "keygen": keygen,
        "pack": pack,
        "verify": verify,
        "run": run,
        "serve": serve_main,
    }
    if not args or args[0] in ("-h", "--help"):
        print("usage: cold-cartridge {scan,keygen,pack,verify,run,serve} [args...]")
        return 0
    cmd, rest = args[0], args[1:]
    if cmd not in commands:
        print(f"FAIL: unknown command {cmd!r}; expected one of {', '.join(commands)}", file=sys.stderr)
        return 1
    return commands[cmd](rest)
