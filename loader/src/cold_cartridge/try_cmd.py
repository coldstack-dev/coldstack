"""cold-cartridge try: pull a verified cartridge, serve it, and open the web UI on it."""

import argparse
import json
import os
import re
import sys
import tempfile
import urllib.parse
import webbrowser
from pathlib import Path

from . import bundle, cli, registry, scan, serve, wrap

SLUGS = {
    "email-newsletter": "Coldstack/email-newsletter-v1-9b",
    "social-captions": "Coldstack/social-captions-v1-9b",
    "anti-slop": "Coldstack/anti-slop-editor-v2-9b",
    "substack-editor": "Coldstack/substack-editor-v2-9b",
    "context-compactor": "Coldstack/context-compactor-v1-9b",
    "ui-editorial": "Coldstack/ui-editorial-v2-9b",
}
TAR = ".cold.tar.gz"
SUMS = "SHA256SUMS"
SUMS_LIMIT = 1 << 20
NEEDS_BACKEND = ("cold-cartridge try needs a base model to run the cartridge on. Pass one of:\n"
                 "  --base-model Qwen3.5-9B.gguf    (path to the base GGUF; llama-server must be on PATH)\n"
                 "  --backend-url http://127.0.0.1:8080    (a llama-server you already started)")


def _fail(message):
    raise bundle.BundleError(message)


def default_cache():
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "coldstack" / "try"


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


def _unpack(archive, cid, dest):
    """Extract a .cold.tar.gz, scan its adapter, and move the bundle into dest atomically."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".try-", dir=dest.parent) as work:
        extracted = registry._safe_extract_bundle_tar(Path(archive), Path(work), cid)
        wrap.scan_source(wrap.Source("bundle", "gguf", extracted / "adapter.gguf", cid))
        os.replace(extracted, dest)
    return dest


def pull_hf(repo, cache, opener=None):
    root = cache / "hf" / repo
    cached = sorted(root.glob("*/*.cold"))
    if cached:
        print(f"using cached {cached[0]}", file=sys.stderr)
        return cached[0]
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
    tars = [n for n in names if isinstance(n, str) and "/" not in n and n.endswith(TAR)]
    if len(tars) != 1:
        _fail(f"{repo} must hold exactly one top-level *{TAR} bundle; found {len(tars)}")
    name, cid = tars[0], tars[0][:-len(TAR)]

    def url(file):
        return f"https://huggingface.co/{repo}/resolve/{sha}/{urllib.parse.quote(file)}"

    sums = parse_sums(wrap._hf_get(opener, url(SUMS), limit=SUMS_LIMIT).decode("utf-8", "replace"))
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
        return _unpack(archive, cid, dest)


def local_bundle(path, cache, base):
    """Return (bundle dir, trust file or None) for a local .cold dir, .cold.tar.gz or raw .gguf adapter."""
    if path.is_dir() and path.suffix == ".cold":
        return path, None
    if path.is_file() and path.name.endswith(TAR):
        cid = path.name[:-len(TAR)]
        dest = cache / "local" / bundle.sha256_file(path) / f"{cid}.cold"
        return (dest if dest.is_dir() else _unpack(path, cid, dest)), None
    if path.is_file() and path.suffix.lower() == ".gguf":
        if not base:
            _fail("a raw .gguf adapter is wrapped into a draft bundle first, which needs --base-model <base GGUF>")
        cid = wrap._slug(path.name.removesuffix(".gguf").removesuffix(".adapter"))
        out = cache / "local" / bundle.sha256_file(path) / f"{cid}.cold"
        trust = out.parent / f"{cid}.draft.pub"
        if not out.is_dir():
            out.parent.mkdir(parents=True, exist_ok=True)
            wrap.run(wrap.parser().parse_args([str(path), "--base", str(base), "--id", cid, "--out", str(out)]))
        return out, trust
    _fail(f"{path} is not a .cold bundle, a {TAR} archive, or a .gguf adapter")


def parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge try",
        description="Pull a verified cartridge, serve it locally, and open the web UI on it.",
        epilog=f"Short names: {', '.join(SLUGS)}. Arguments after -- go to llama-server.")
    p.add_argument("target", help="short name, Hugging Face org/repo, or local .cold / .cold.tar.gz / .gguf path")
    p.add_argument("--base-model", type=Path, help="base GGUF to run the cartridge on (e.g. Qwen3.5-9B.gguf)")
    p.add_argument("--backend-url", help="use a llama-server you already started instead of --base-model")
    p.add_argument("--trust", type=Path, default=None, help="trust keys file (default: bundled ColdStack keys)")
    p.add_argument("--llama-server", help="path to llama-server (default: from PATH)")
    p.add_argument("--port", type=int, default=8740)
    p.add_argument("--cache-dir", type=Path, default=None, help="where verified bundles are kept (default: "
                                                                "~/.cache/coldstack/try)")
    p.add_argument("--no-open", action="store_true", help="do not open a browser")
    return p


def run(a, opener=None):
    if not a.base_model and not a.backend_url:
        print(NEEDS_BACKEND, file=sys.stderr)
        return 2
    cache = a.cache_dir or default_cache()
    source = resolve(a.target)
    path, trust = ((pull_hf(source, cache, opener), None) if isinstance(source, str)
                   else local_bundle(source, cache, a.base_model))

    def ready(root, models):
        url = f"{root}/?model={urllib.parse.quote(models[0], safe='')}"
        print(f"opening {url}", file=sys.stderr)
        if not a.no_open:
            webbrowser.open(url)

    s = argparse.Namespace(bundles=[path], cartridge_dir=[], base=a.base_model, base_in_place=False, trust=trust or a.trust,
                           certified_key_id=[], llama_server=a.llama_server, backend_url=a.backend_url,
                           host=serve.LOOPBACK, port=a.port, no_ui=False, dry_run=False, extra=a.extra,
                           on_ready=ready)
    return cli._serve(s)


main = cli._main(parser, run)
