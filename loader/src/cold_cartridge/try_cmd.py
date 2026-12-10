"""cold-cartridge try: pull a verified cartridge, serve it, and open the web UI on it."""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import urllib.parse
import webbrowser
from pathlib import Path

from . import bundle, cli, registry, scan, serve, wrap

SLUGS = {
    "coldvoice-rewrite": "Coldstack/coldvoice-rewrite-v3-9b",
    "email-newsletter": "Coldstack/email-newsletter-v1-9b",
    "social-captions": "Coldstack/social-captions-v1-9b",
    "anti-slop": "Coldstack/anti-slop-editor-v2-9b",
    "anti-slop-editor": "Coldstack/anti-slop-editor-v2-9b",
    "substack-editor": "Coldstack/substack-editor-v2-9b",
    "context-compactor": "Coldstack/context-compactor-v1-9b",
    "ui-editorial": "Coldstack/ui-editorial-v2-9b",
    "invoice-extract": "Coldstack/invoice-extract-v2-9b",
    "code-debloat": "Coldstack/code-debloat-v1-9b",
}
TAR = ".cold.tar.gz"
SUMS = "SHA256SUMS"
SUMS_LIMIT = 1 << 20
BASE_MODEL_NAME = bundle.PINNED_BASE_NAME
BASE_MODEL_URL = ("https://huggingface.co/unsloth/Qwen3.5-9B-GGUF/resolve/"
                  f"3885219b6810b007914f3a7950a8d1b469d598a5/{BASE_MODEL_NAME}")
BASE_MODEL_SHA256 = bundle.PINNED_BASE_SHA256
BASE_MODEL_BYTES = 5_680_522_464
BASE_MODEL_SIZE_HINT = "~5.7 GB"
OWN_BASE = (f"  --base-model /path/to/{BASE_MODEL_NAME}    (a copy you already have)\n"
            "  --backend-url http://127.0.0.1:8080    (a llama-server you already started)")
RELEASES = "https://github.com/ggml-org/llama.cpp/releases"


def _fail(message):
    raise bundle.BundleError(message)


def default_cache():
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "coldstack" / "try"


def default_models_dir():
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "coldstack" / "models"


def _find_llama_server(given=None):
    return given or shutil.which("llama-server")


def llama_server_hint(platform=None):
    platform = platform or sys.platform
    if platform == "darwin":
        how = "  brew install llama.cpp"
    elif platform == "win32":
        how = f"  winget install ggml.llamacpp\n  or download a build from {RELEASES}"
    else:
        how = f"  brew install llama.cpp\n  or download a release binary from {RELEASES}"
    return ("cold-cartridge try runs the cartridge with llama-server, which was not found on your PATH. "
            f"Install it with:\n{how}\nThen run this command again. Already running a llama-server? "
            "Pass --backend-url http://127.0.0.1:8080")


def models_folder(models_dir=None):
    """Create the models folder; other users get no write access to folders made here or to the default one.

    A base model is only loaded in place from folders that other users cannot change.
    """
    folder = models_dir or default_models_dir()
    for path in reversed([p for p in (folder, *folder.parents) if not p.exists()]):
        path.mkdir(mode=0o700, exist_ok=True)
    if models_dir is None and os.name != "nt":
        for path in (folder.parent, folder):
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o022:
                with contextlib.suppress(OSError):
                    os.chmod(path, mode & ~0o022)
    return folder


def fetch_base(dest, opener=None):
    """Download the pinned base model to dest; only a file that matches the pinned SHA-256 is kept."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".part", dir=dest.parent)
    os.close(fd)
    part = Path(tmp_name)
    digest, seen = hashlib.sha256(), [0, ""]

    def on_chunk(chunk):
        digest.update(chunk)
        seen[0] += len(chunk)
        line = f"downloading {BASE_MODEL_NAME}: {seen[0] / 1e9:.1f} of {BASE_MODEL_BYTES / 1e9:.1f} GB"
        if line != seen[1]:
            seen[1] = line
            print(f"\r{line}", end="", file=sys.stderr, flush=True)

    try:
        wrap._hf_get(opener or scan._hf_build_opener(), BASE_MODEL_URL, dest=part, limit=BASE_MODEL_BYTES,
                     on_chunk=on_chunk)
        print(file=sys.stderr)
        if digest.hexdigest() != BASE_MODEL_SHA256:
            _fail(f"the downloaded {BASE_MODEL_NAME} does not match its pinned SHA-256, so it was deleted; "
                  "run the command again")
        os.replace(part, dest)
        if os.name != "nt":
            os.chmod(dest, 0o444)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return dest


def ensure_base(models_dir, yes, opener=None):
    """Return the cached pinned base model, downloading it once after a yes; None when there is no yes."""
    dest = (models_dir or default_models_dir()) / BASE_MODEL_NAME
    if dest.is_file():
        models_folder(models_dir)
        if os.name != "nt" and dest.stat().st_mode & 0o222:
            with contextlib.suppress(OSError):
                os.chmod(dest, 0o444)
        return dest
    if not yes:
        if not sys.stdin.isatty():
            print(f"cold-cartridge try needs the base model {BASE_MODEL_NAME} ({BASE_MODEL_SIZE_HINT}). "
                  f"Pass one of:\n  --yes    (download it once to {dest})\n{OWN_BASE}", file=sys.stderr)
            return None
        try:
            answer = input(f"Base model {BASE_MODEL_NAME} ({BASE_MODEL_SIZE_HINT}) is needed once and cached at "
                           f"{dest}.\nDownload now from Hugging Face? [Y/n] ")
        except EOFError:
            answer = "n"
        if answer.strip().lower() not in ("", "y", "yes"):
            print(f"Nothing was downloaded. To use your own base model, pass one of:\n{OWN_BASE}", file=sys.stderr)
            return None
    models_folder(models_dir)
    return fetch_base(dest, opener)


def resolve(target):
    """Map a short slug, org/repo, hf://org/repo or local path to a repo id string or a Path."""
    if target in SLUGS:
        return SLUGS[target]
    path = Path(target)
    if path.exists():
        return path
    repo = target.removeprefix(wrap.HF_PREFIX).strip("/")
    if scan.HF_REPO_RE.fullmatch(repo):
        return scan._validate_hf_repo_id(repo)
    _fail(f"{target!r} is not a known cartridge ({', '.join(SLUGS)}), a Hugging Face org/repo, "
          "or a local .cold, .cold.tar.gz or .gguf path")


def parse_sums(text):
    sums = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not match:
            _fail(f"malformed {SUMS} line: {line[:80]!r}")
        digest, name = match.groups()
        if "/" in name or "\\" in name or name in (".", ".."):
            _fail(f"{SUMS} names a path outside the repo root: {name!r}")
        if sums.setdefault(name, digest) != digest:
            _fail(f"{SUMS} lists {name!r} twice with different hashes")
    return sums


def check(path, trust):
    """Scan the adapter and check the signature; raises on anything unsafe."""
    wrap.scan_source(wrap.Source("bundle", "gguf", Path(path) / "adapter.gguf", Path(path).name))
    bundle.verify(path, bundle.load_trust(cli._resolve_trust(trust)),
                  certified_key_ids=cli._resolve_cert_ids(trust, None))
    return path


def _cached(path, trust):
    """True for a usable cached bundle; a broken one is removed so the caller rebuilds it."""
    if not path.exists():
        return False
    try:
        check(path, trust)
        return True
    except (bundle.BundleError, OSError, ValueError) as exc:
        print(f"discarding bad cache entry {path}: {exc}", file=sys.stderr)
        shutil.rmtree(path, ignore_errors=True)
        return False


def _unpack(archive, cid, dest, trust):
    """Extract a .cold.tar.gz, check it, and publish it at dest, reusing a bundle another run published first."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".try-", dir=dest.parent) as work:
        extracted = check(registry._safe_extract_bundle_tar(Path(archive), Path(work), cid), trust)
        try:
            os.replace(extracted, dest)
        except OSError:
            if not _cached(dest, trust):
                raise
    return dest


def _wrap(source, cid, out, base):
    """Wrap raw adapter weights into a draft-signed bundle at out (cached); returns (bundle, trust file)."""
    trust = out.parent / f"{cid}.draft.pub"
    if not _cached(out, trust):
        if not base:
            _fail(f"{cid} ships raw adapter weights, which are wrapped into a draft bundle first; "
                  "pass --base-model <base GGUF>")
        out.parent.mkdir(parents=True, exist_ok=True)
        wrap.run(wrap.parser().parse_args([str(source), "--base", str(base), "--id", cid, "--out", str(out)]))
        check(out, trust)
    return out, trust


def _draft_trust(path, trust):
    draft = path.parent / f"{path.stem}.draft.pub"
    return draft if draft.is_file() else trust


def pull_hf(repo, cache, base=None, trust=None, opener=None):
    """Return (bundle, trust file) for a Hugging Face repo, from the cache when a good copy is there."""
    root = cache / "hf" / repo
    for cached in sorted(root.glob("*/*.cold")):
        if _cached(cached, _draft_trust(cached, trust)):
            print(f"using cached {cached}", file=sys.stderr)
            return cached, _draft_trust(cached, trust)
    opener = opener or scan._hf_build_opener()
    try:
        meta = json.loads(wrap._hf_get(opener, f"https://huggingface.co/api/models/{repo}", limit=wrap.HF_API_LIMIT))
    except ValueError as exc:
        _fail(f"unexpected Hugging Face API response for {repo}: {exc}")
    sha = meta.get("sha") if isinstance(meta, dict) else None
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        _fail(f"Hugging Face API response for {repo} is missing a valid 40-hex commit sha; refusing unpinned download")
    siblings = meta.get("siblings")
    names = [s.get("rfilename") for s in siblings if isinstance(s, dict)] if isinstance(siblings, list) else []
    names = [n for n in names if isinstance(n, str) and "/" not in n]
    tars = [n for n in names if n.endswith(TAR)]
    if len(tars) > 1:
        _fail(f"{repo} holds {len(tars)} *{TAR} bundles; pass a local path to the one you want")

    def url(file):
        return f"https://huggingface.co/{repo}/resolve/{sha}/{urllib.parse.quote(file)}"

    sums = parse_sums(wrap._hf_get(opener, url(SUMS), limit=SUMS_LIMIT).decode("utf-8", "replace")) \
        if SUMS in names or tars else None
    if not tars:
        cid = wrap._slug(repo)
        out = root / sha / f"{cid}.cold"
        if not base:
            _fail(f"{repo} has no {TAR} bundle, only raw adapter weights, which are wrapped into a draft bundle "
                  "first; pass --base-model <base GGUF>")
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".dl-", dir=root) as work:
            src = wrap._fetch_hf(repo, work, opener)
            if src.revision != sha:
                _fail(f"{repo} changed while downloading ({sha[:12]} -> {src.revision[:12]}); try again")
            files = [src.path / n for n in wrap.PEFT_FILES] if src.format == "peft" else [src.path]
            for f in files if sums is not None else []:
                if sums.get(f.name) != bundle.sha256_file(f):
                    _fail(f"{f.name} does not match {SUMS} in {repo}@{sha}; refusing it")
            return _wrap(src.path, cid, out, base)
    name, cid = tars[0], tars[0][:-len(TAR)]
    if name not in sums:
        _fail(f"{repo} {SUMS} has no entry for {name}; refusing an unchecked download")
    dest = root / sha / f"{cid}.cold"
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".dl-", dir=dest.parent) as work:
        archive = Path(work) / name
        print(f"downloading {repo}@{sha[:12]} {name} ...", file=sys.stderr)
        wrap._hf_get(opener, url(name), dest=archive, limit=registry.ARCHIVE_MAX_BYTES)
        if bundle.sha256_file(archive) != sums[name]:
            _fail(f"{name} does not match {SUMS} in {repo}@{sha}; refusing it")
        return _unpack(archive, cid, dest, trust), trust


def local_bundle(path, cache, base, trust=None):
    """Return (bundle dir, trust file) for a local .cold dir, .cold.tar.gz or raw .gguf adapter."""
    if path.is_dir() and path.suffix == ".cold":
        return check(path, trust), trust
    if path.is_file() and path.name.endswith(TAR):
        cid = path.name[:-len(TAR)]
        dest = cache / "local" / bundle.sha256_file(path) / f"{cid}.cold"
        return (dest if _cached(dest, trust) else _unpack(path, cid, dest, trust)), trust
    if path.is_file() and path.suffix.lower() == ".gguf":
        cid = wrap._slug(path.name.removesuffix(".gguf").removesuffix(".adapter"))
        return _wrap(path, cid, cache / "local" / bundle.sha256_file(path) / f"{cid}.cold", base)
    _fail(f"{path} is not a .cold bundle, a {TAR} archive, or a .gguf adapter")


def parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge try",
        description="Pull a verified cartridge, serve it locally, and open the web UI on it.",
        epilog=f"Short names: {', '.join(SLUGS)}. Arguments after -- go to llama-server.")
    p.add_argument("target", help="short name, Hugging Face org/repo, or local .cold / .cold.tar.gz / .gguf path")
    p.add_argument("--base-model", "--base", type=Path,
                   help=f"base GGUF to run the cartridge on (default: {BASE_MODEL_NAME}, downloaded once)")
    p.add_argument("-y", "--yes", action="store_true",
                   help=f"download the base model ({BASE_MODEL_SIZE_HINT}) without asking")
    p.add_argument("--models-dir", type=Path, default=None,
                   help="where the base model is kept (default: ~/.cache/coldstack/models)")
    p.add_argument("--backend-url", help="use a llama-server you already started instead of --base-model")
    p.add_argument("--trust", type=Path, default=None, help="trust keys file (default: bundled ColdStack keys)")
    p.add_argument("--llama-server", help="path to llama-server (default: from PATH)")
    p.add_argument("--port", type=int, default=8740)
    p.add_argument("--cache-dir", type=Path, default=None, help="where verified bundles are kept (default: "
                                                                "~/.cache/coldstack/try)")
    p.add_argument("--no-open", action="store_true", help="do not open a browser")
    cli._add_pipeline(p)
    return p


def _loads_in_place(base):
    """True when the base this command downloaded can be loaded where it is instead of from a private copy."""
    if os.name == "nt":
        return False
    try:
        bundle.check_trusted_store(base)
    except (bundle.BundleError, OSError):
        return False
    return True


def _scratch_root(models_dir):
    """The models folder when scratch copies can go there, which keeps them off a RAM-backed system temp folder."""
    try:
        root = models_folder(models_dir)
    except OSError:
        return None
    return root if os.access(root, os.W_OK) else None


def run(a, opener=None):
    source = resolve(a.target)
    own_base = not a.backend_url and a.base_model is None
    workdir_root = None
    if not a.backend_url:
        if not _find_llama_server(a.llama_server):
            print(llama_server_hint(), file=sys.stderr)
            return 2
        a.base_model = a.base_model or ensure_base(a.models_dir, a.yes, opener)
        if not a.base_model:
            return 2
        workdir_root = _scratch_root(a.models_dir)
    cache = a.cache_dir or default_cache()
    path, trust = (pull_hf(source, cache, a.base_model, a.trust, opener) if isinstance(source, str)
                   else local_bundle(source, cache, a.base_model, a.trust))

    def ready(root, models):
        url = f"{root}/?model={urllib.parse.quote(models[0], safe='')}"
        print(f"opening {url}", file=sys.stderr)
        if not a.no_open:
            webbrowser.open(url)

    s = argparse.Namespace(bundles=[path], cartridge_dir=[], base=a.base_model,
                           base_in_place=own_base and _loads_in_place(a.base_model), workdir_root=workdir_root,
                           trust=trust, certified_key_id=[], llama_server=a.llama_server, backend_url=a.backend_url,
                           host=serve.LOOPBACK, port=a.port, no_ui=False, dry_run=False, extra=a.extra,
                           pipeline=a.pipeline, on_ready=ready)
    return cli._serve(s)


main = cli._main(parser, run)
