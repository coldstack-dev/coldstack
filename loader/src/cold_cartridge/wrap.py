"""cold-cartridge wrap: scan any LoRA adapter (local or Hugging Face) and package it as a .cold bundle."""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import bundle, scan

RECEIPT_SCHEMA = "cold-wrap-receipt/v1"
HF_PREFIX = "hf://"
HF_API_LIMIT = 4 << 20
BLOCKING = ("CRITICAL", "HIGH")
PEFT_FILES = ("adapter_config.json", "adapter_model.safetensors")
PICKLE_SUFFIXES = (".bin", ".pt", ".pth", ".pkl", ".ckpt")
CONVERTER = "convert_lora_to_gguf.py"
UNPINNED = "0" * 64


class Source:
    def __init__(self, kind, fmt, path, ref, revision=None):
        self.kind, self.format, self.path, self.ref, self.revision = kind, fmt, path, ref, revision


def _fail(message):
    raise bundle.BundleError(message)


def _layout(names, where):
    names = set(names)
    if set(PEFT_FILES) <= names:
        return "peft", None
    ggufs = sorted(n for n in names if n.lower().endswith(".gguf"))
    if len(ggufs) == 1:
        return "gguf", ggufs[0]
    if len(ggufs) > 1:
        _fail(f"{where} holds several .gguf files ({', '.join(ggufs[:4])}); pass the adapter file itself")
    if any(n.lower().endswith(PICKLE_SUFFIXES) for n in names):
        _fail(f"{where} only has pickle weights (.bin/.pt), which can run code when loaded; "
              "ask for adapter_model.safetensors or a .gguf adapter")
    _fail(f"no LoRA adapter in {where}: expected one .gguf file, or {PEFT_FILES[0]} + {PEFT_FILES[1]}")


def _hf_get(opener, url, dest=None, limit=bundle.ADAPTER_LIMIT, on_chunk=None):
    """GET a huggingface.co URL, following only validated HF redirects; stream into dest or return bytes."""
    current = scan._validate_hf_url(url)
    for _ in range(scan.MAX_REDIRECTS + 1):
        request = urllib.request.Request(current, headers={"User-Agent": "cold-cartridge-wrap/1"})
        try:
            with opener.open(request, timeout=scan.REMOTE_TIMEOUT_SECONDS) as resp:
                if dest is None:
                    data = resp.read(limit + 1)
                    if len(data) > limit:
                        _fail(f"response from {url} is larger than {limit} bytes")
                    return data
                total = 0
                with open(dest, "wb") as out:
                    while chunk := resp.read(1 << 20):
                        total += len(chunk)
                        if total > limit:
                            _fail(f"{url} is larger than {limit} bytes")
                        out.write(chunk)
                        if on_chunk:
                            on_chunk(chunk)
                return None
        except scan._RedirectSignal as redirect:
            current = scan._validate_hf_url(urllib.parse.urljoin(current, redirect.location))
        except urllib.error.HTTPError as exc:
            hint = " (private, gated, or missing; download it yourself and wrap the local path)" \
                if exc.code in (401, 403, 404) else ""
            _fail(f"Hugging Face returned HTTP {exc.code} for {url}{hint}")
    _fail(f"too many redirects fetching {url}")


def _fetch_hf(repo, workdir, opener=None):
    scan._validate_hf_repo_id(repo)
    opener = opener or scan._hf_build_opener()
    try:
        meta = json.loads(_hf_get(opener, f"https://huggingface.co/api/models/{repo}", limit=HF_API_LIMIT))
    except ValueError as exc:
        _fail(f"unexpected Hugging Face API response for {repo}: {exc}")
    siblings = meta.get("siblings") if isinstance(meta, dict) else None
    if not isinstance(siblings, list):
        _fail(f"unexpected Hugging Face API response for {repo}")
    names = [s["rfilename"] for s in siblings
             if isinstance(s, dict) and isinstance(s.get("rfilename"), str)
             and scan._validate_hf_rfilename(s["rfilename"]) is not None]
    top = [n for n in names if "/" not in n]
    fmt, gguf_name = _layout(top, f"hf://{repo}")
    sha = meta.get("sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        _fail(f"Hugging Face API response for {repo} is missing a valid 40-hex commit sha; refusing unpinned download")
    revision = sha
    wanted = PEFT_FILES if fmt == "peft" else (gguf_name,)
    folder = Path(workdir) / "source"
    folder.mkdir()
    for name in wanted:
        print(f"downloading {repo}/{name} ...", file=sys.stderr)
        url = f"https://huggingface.co/{repo}/resolve/{revision}/{urllib.parse.quote(name)}"
        _hf_get(opener, url, dest=folder / name)
    path = folder if fmt == "peft" else folder / gguf_name
    return Source("hf", fmt, path, repo, revision)


def resolve_source(source, workdir, opener=None):
    text = str(source)
    if text.startswith(HF_PREFIX):
        return _fetch_hf(text[len(HF_PREFIX):].strip("/"), workdir, opener)
    path = Path(text)
    if path.is_file():
        if not path.name.lower().endswith(".gguf"):
            _fail(f"{path.name} is not a .gguf adapter; pass a .gguf file or a PEFT adapter folder")
        return Source("local", "gguf", path, path.name)
    if path.is_dir():
        fmt, gguf_name = _layout([p.name for p in path.iterdir() if p.is_file()], path.name)
        return Source("local", fmt, path if fmt == "peft" else path / gguf_name, path.name)
    if scan.HF_REPO_RE.fullmatch(text):
        return _fetch_hf(text, workdir, opener)
    _fail(f"source {text!r} is not a local .gguf file, a PEFT adapter folder, or a Hugging Face repo id")


def scan_source(src):
    report = scan.scan_path(src.path)
    blocking = [f for f in report["findings"] if f.get("severity") in BLOCKING]
    if blocking or report.get("incomplete"):
        _fail("refusing to wrap: the security scan found problems\n" + scan.format_report(report))
    return report


def _converter(given):
    if given:
        if not Path(given).is_file():
            _fail(f"--convert-script {given} not found")
        return str(given)
    found = shutil.which(CONVERTER)
    if not found:
        _fail(f"this is a PEFT safetensors adapter and llama.cpp needs GGUF. Install llama.cpp and pass "
              f"--convert-script /path/to/llama.cpp/{CONVERTER}, or convert it yourself and wrap the .gguf")
    return found


def convert_peft(src, out, a):
    script = _converter(a.convert_script)
    base = Path(a.base)
    if base.is_dir():
        base_args = ["--base", str(base)]
    elif a.base_model_id or not base.exists():
        base_args = ["--base-model-id", a.base_model_id or a.base]
    else:
        _fail("converting a PEFT adapter needs the base model's Hugging Face config; "
              "pass --base-model-id org/name (for example Qwen/Qwen3.5-9B)")
    cmd = [sys.executable, script, str(src.path), "--outfile", str(out), "--outtype", "f16", *base_args]
    print("converting PEFT adapter to GGUF with llama.cpp ...", file=sys.stderr)
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if result.returncode != 0 or not out.is_file():
        tail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-8:])
        _fail(f"{CONVERTER} failed (exit {result.returncode}):\n{tail}")
    return out


def _slug(text):
    stem = re.sub(r"\.gguf$", "", text.rsplit("/", 1)[-1], flags=re.I)
    slug = re.sub(r"[^a-z0-9-]+", "-", stem.lower()).strip("-")[:64].strip("-")
    if not re.fullmatch(bundle.SLUG, slug or "-"):
        _fail("cannot derive a cartridge id from the source name; pass --id my-adapter")
    return slug


def _sanitize_base_label(raw_base, base_model_id=None):
    """Return a clean model name or basename without leaking local filesystem paths."""
    if base_model_id and scan.HF_REPO_RE.fullmatch(str(base_model_id).strip()):
        return str(base_model_id).strip()
    text = str(raw_base).strip()
    if scan.HF_REPO_RE.fullmatch(text) and not Path(text).exists():
        return text
    p = Path(text)
    if p.exists() or p.is_absolute() or text.startswith((".", "~")) or "\\" in text or ":" in text or text.count("/") > 1:
        return p.name or "local-base"
    return text


def pin_base(a, adapter):
    base = Path(a.base)
    if base.is_file():
        sha = bundle.sha256_file(base)
        if a.base_sha256 and a.base_sha256 != sha:
            _fail("--base-sha256 does not match the --base file")
        bundle.check_against_base(bundle._index(adapter), bundle._index(base, adapter=False))
        return sha, base.name
    if not a.base_sha256:
        _fail(f"--base {a.base} is not a local file, so pass --base-sha256 <SHA-256 of the base GGUF you will "
              "serve>, or point --base at that GGUF")
    if not re.fullmatch(bundle.HEX, a.base_sha256):
        _fail("--base-sha256 must be 64 lowercase hex characters")
    return a.base_sha256, _sanitize_base_label(a.base, getattr(a, "base_model_id", None))


def pin_runtime(a):
    if a.runtime_sha256:
        if not re.fullmatch(bundle.HEX, a.runtime_sha256):
            _fail("--runtime-sha256 must be 64 lowercase hex characters")
        return a.runtime_sha256
    runtime = a.runtime or shutil.which("llama-server")
    if runtime:
        return bundle.sha256_file(runtime)
    print("note: llama-server not found, so the runtime is not pinned (cold-serve only warns about this)",
          file=sys.stderr)
    return UNPINNED


def signing_key(a, out, creator, workdir):
    if a.key:
        return bundle.load_private_key(a.key), "key", None
    folder = out.parent
    if a.sign_local:
        key, pub = folder / f"{creator}.key", folder / f"{creator}.pub"
        if not key.exists():
            bundle.generate_key(creator, key, pub)
        return bundle.load_private_key(key), "local", pub
    tmp = Path(workdir) / "draft"
    bundle.generate_key(creator, tmp.with_suffix(".key"), tmp.with_suffix(".pub"))
    pub = folder / f"{out.stem}.draft.pub"
    shutil.copyfile(tmp.with_suffix(".pub"), pub)
    return bundle.load_private_key(tmp.with_suffix(".key")), "draft", pub


def _texts(a, src, source_sha, base_label):
    license_text = a.license.read_text("utf-8") if a.license else (
        f"SPDX-License-Identifier: {a.license_id}\n"
        "See the original adapter's repository for the full license text.\n")
    origin = f"hf://{src.ref}" + (f"@{src.revision}" if src.revision else "") if src.kind == "hf" else src.ref
    notice_text = a.notice.read_text("utf-8") if a.notice else (
        f"Wrapped with cold-cartridge wrap from {origin}.\n"
        f"Source adapter SHA-256: {source_sha}.\n"
        f"Base model: {base_label}.\n"
        "Training data and rights are as stated by the original adapter author.\n")
    return license_text, notice_text


def _severity_counts(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def parser():
    p = argparse.ArgumentParser(
        prog="cold-cartridge wrap",
        description="Scan a LoRA adapter (local .gguf, local PEFT folder, or Hugging Face repo), "
                    "pin its base model, and package it as a signed .cold bundle with a wrap receipt.")
    p.add_argument("source", help="adapter .gguf file, PEFT folder, or Hugging Face repo (org/name or hf://org/name)")
    p.add_argument("--base", required=True,
                   help="base GGUF file, or a base model name such as Qwen/Qwen3.5-9B (then pass --base-sha256)")
    p.add_argument("--base-sha256", help="SHA-256 of the base GGUF you will serve (computed when --base is a file)")
    p.add_argument("--base-model-id", help="Hugging Face id of the base, used only to convert PEFT adapters")
    p.add_argument("--convert-script", type=Path, help=f"path to llama.cpp {CONVERTER} (default: from PATH)")
    p.add_argument("--id", help="cartridge id (default: from the source name)")
    p.add_argument("--creator", default="local", help="creator slug in the manifest (default: local)")
    p.add_argument("--release", default="0.1.0")
    p.add_argument("--kind", choices=("expert", "voice"), default="expert")
    p.add_argument("--register", action="append", dest="registers", metavar="NAME",
                   help="register tag (repeatable, default: general)")
    p.add_argument("--license-id", choices=bundle.LICENSES, default="Apache-2.0", help="adapter license")
    p.add_argument("--base-license", choices=bundle.LICENSES, default="Apache-2.0", help="base model license")
    p.add_argument("--commercial-safe", action="store_true", help="mark the cartridge safe for commercial use")
    p.add_argument("--license", type=Path, help="adapter license text file (default: a short SPDX notice)")
    p.add_argument("--notice", type=Path, help="data sources and rights text file (default: generated)")
    sign = p.add_mutually_exclusive_group()
    sign.add_argument("--key", type=Path, help="sign with this creator private key from cold-keygen")
    sign.add_argument("--sign-local", action="store_true",
                      help="sign with <creator>.key next to the bundle, creating it the first time")
    runtime = p.add_mutually_exclusive_group()
    runtime.add_argument("--runtime", type=Path, help="llama-server binary to pin (default: from PATH)")
    runtime.add_argument("--runtime-sha256", help="SHA-256 of the llama-server binary to pin")
    p.add_argument("--out", type=Path, help="output bundle directory (default: ./<id>.cold)")
    p.add_argument("--receipt", type=Path, help="wrap receipt path (default: <id>.wrap-receipt.v1.json next to it)")
    return p


def run(a, opener=None):
    with tempfile.TemporaryDirectory(prefix="cold-wrap-") as workdir:
        src = resolve_source(a.source, workdir, opener)
        report = scan_source(src)
        source_files = ({n: bundle.sha256_file(src.path / n) for n in PEFT_FILES} if src.format == "peft"
                        else {src.path.name: bundle.sha256_file(src.path)})
        adapter = src.path if src.format == "gguf" else convert_peft(src, Path(workdir) / "converted.gguf", a)
        if src.format == "peft":
            scan_source(Source(src.kind, "gguf", adapter, src.ref))
        cid = a.id or _slug(src.ref)
        out = a.out or Path(f"{cid}.cold")
        if out.exists():
            _fail(f"{out} already exists")
        base_sha, base_label = pin_base(a, adapter)
        runtime_sha = pin_runtime(a)
        out.parent.mkdir(parents=True, exist_ok=True)
        key, mode, pub = signing_key(a, out, a.creator, workdir)
        source_sha = bundle.sha256_file(adapter) if src.format == "gguf" else source_files[PEFT_FILES[1]]
        license_text, notice_text = _texts(a, src, source_sha, base_label)
        card = {"id": cid, "creator": a.creator, "release": a.release, "kind": a.kind,
                "registers": a.registers or ["general"],
                "license": {"adapter": a.license_id, "base": a.base_license, "commercial_safe": a.commercial_safe}}
        revision, manifest = bundle.pack(
            out, card=card, adapter=adapter, license_text=license_text, notice_text=notice_text, key=key,
            base_sha256=base_sha, runtime_sha256=runtime_sha, strip_metadata=True)
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cartridge": {"id": cid, "creator": a.creator, "release": a.release, "revision": revision,
                      "bundle": out.name},
        "source": {"kind": src.kind, "format": src.format, "ref": src.ref, "revision": src.revision,
                   "sha256": source_files},
        "base": {"model": base_label, "sha256": base_sha, "architecture": manifest["base"]["architecture"]},
        "runtime_sha256": None if runtime_sha == UNPINNED else runtime_sha,
        "adapter": manifest["files"]["adapter.gguf"],
        "scan": {"status": report["status"], "findings": _severity_counts(report["findings"])},
        "signing": {"mode": mode, "key_id": bundle.public_key_id(key.public_key()),
                    "trust_file": pub.name if pub else None},
    }
    receipt_path = a.receipt or out.parent / f"{cid}.wrap-receipt.v1.json"
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", "utf-8")
    if mode == "draft":
        print(f"note: DRAFT bundle signed with a throwaway key; verify it with --trust {pub}. "
              "Re-wrap with --key or --sign-local to keep a signing key.", file=sys.stderr)
    elif pub is not None:
        print(f"note: signed with local key {pub.with_suffix('.key')} (keep it secret); "
              f"verify with --trust {pub}", file=sys.stderr)
    print(json.dumps({"bundle": str(out), "revision": revision, "receipt": str(receipt_path),
                      "trust": str(pub) if pub else None, "scan": report["status"]}, indent=2))
    return 0
