import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_serve import FakeLlama
from test_webui import get, ui_stack  # noqa: F401

from cold_cartridge import bundle, cli, serve, try_cmd

REPO = "Coldstack/email-newsletter-v1-9b"
CID = "email-newsletter-v1-9b"
SHA = "b5700f4fe77dd9fb733be5aa14b58febbf9b0b24"


def tar_bytes(folder, cid=CID):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        tf.add(folder, arcname=f"{cid}.cold")
    return buf.getvalue()


def sums_for(files):
    return "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in files.items()).encode()


class FakeHub:
    """Answers the HF model API and pinned resolve URLs for one repo; anything else is 404."""

    def __init__(self, files, sha=SHA, sums=None, repo=REPO):
        self.files = dict(files, SHA256SUMS=sums if sums is not None else sums_for(files))
        self.sha, self.repo, self.urls = sha, repo, []

    def open(self, request, timeout=None):
        url = request.full_url
        self.urls.append(url)
        if url == f"https://huggingface.co/api/models/{self.repo}":
            return io.BytesIO(json.dumps({"sha": self.sha, "siblings": [{"rfilename": n} for n in self.files]}).encode())
        prefix = f"https://huggingface.co/{self.repo}/resolve/{self.sha}/"
        name = url[len(prefix):]
        if not url.startswith(prefix) or name not in self.files:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return io.BytesIO(self.files[name])


class Offline:
    def open(self, request, timeout=None):
        raise AssertionError(f"network used on a cache hit: {request.full_url}")


@pytest.fixture
def hub(env):
    return FakeHub({"README.md": b"# hi", f"{CID}.cold.tar.gz": tar_bytes(env.make(CID))})


@pytest.mark.parametrize("slug, repo", [("email-newsletter", REPO), ("substack-editor", "Coldstack/substack-editor-v2-9b"),
                                        ("anti-slop", "Coldstack/anti-slop-editor-v2-9b"),
                                        ("anti-slop-editor", "Coldstack/anti-slop-editor-v2-9b"),
                                        ("code-debloat", "Coldstack/code-debloat-v1-9b"),
                                        ("coldvoice-rewrite", "Coldstack/coldvoice-rewrite-v3-9b"),
                                        ("org/some-repo", "org/some-repo"), ("hf://org/some-repo", "org/some-repo")])
def test_resolve_maps_slugs_and_repo_ids(slug, repo):
    assert try_cmd.resolve(slug) == repo


def test_resolve_prefers_existing_local_paths_and_refuses_junk(env):
    cold = env.make("alpha")
    assert try_cmd.resolve(str(cold)) == cold
    assert try_cmd.resolve(str(env.adapter)) == env.adapter
    for bad in ("not a repo", "org/../x", "../x/y", "a/b/c"):
        with pytest.raises((bundle.BundleError, ValueError)):
            try_cmd.resolve(bad)


def test_parse_sums_accepts_identical_duplicates_and_refuses_conflicts_and_traversal():
    good = "a" * 64
    assert try_cmd.parse_sums(f"{good}  x.tar.gz\n{good} *x.tar.gz\n\n") == {"x.tar.gz": good}
    for text in (f"{good}  x\n{'b' * 64}  x\n", f"{good}  ../x\n", f"{good}  dir/x\n", f"{good}  ..\n",
                 "nothex  x\n", f"{good.upper()}  x\n"):
        with pytest.raises(bundle.BundleError):
            try_cmd.parse_sums(text)


def test_pull_verifies_pins_and_caches(env, hub):
    cache = env.tmp / "cache"
    path, trust = try_cmd.pull_hf(REPO, cache, trust=env.trust_file, opener=hub)
    assert trust == env.trust_file and path == cache / "hf" / REPO / SHA / f"{CID}.cold"
    assert bundle.verify(path, env.trust, env.base).manifest["id"] == CID
    assert all(u.startswith("https://huggingface.co/") for u in hub.urls)
    assert all(f"/resolve/{SHA}/" in u for u in hub.urls if "/api/" not in u)
    assert try_cmd.pull_hf(REPO, cache, trust=env.trust_file, opener=Offline()) == (path, trust)
    assert not list(path.parent.glob(".*"))


@pytest.mark.parametrize("bad_sha", [None, "main", "0" * 39, SHA.upper(), SHA + "\n"])
def test_pull_refuses_unpinned_revisions(env, hub, bad_sha):
    hub.sha = bad_sha
    with pytest.raises(bundle.BundleError, match="40-hex commit sha"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", trust=env.trust_file, opener=hub)
    assert all("/resolve/" not in u for u in hub.urls)


def test_pull_refuses_mismatched_or_missing_checksums(env, hub):
    hub.files["SHA256SUMS"] = f"{'0' * 64}  {CID}.cold.tar.gz\n".encode()
    with pytest.raises(bundle.BundleError, match="does not match SHA256SUMS"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", trust=env.trust_file, opener=hub)
    hub.files["SHA256SUMS"] = b""
    with pytest.raises(bundle.BundleError, match="no entry"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", trust=env.trust_file, opener=hub)
    assert not list((env.tmp / "cache").rglob("*.cold"))


def test_pull_refuses_a_trojan_adapter_before_loading(env):
    folder = env.tmp / "trojan"
    shutil.copytree(env.make(CID), folder)
    with open(folder / "adapter.gguf", "ab") as f:
        f.write(b"\x90" * 4096)
    hub = FakeHub({f"{CID}.cold.tar.gz": tar_bytes(folder)})
    with pytest.raises(bundle.BundleError, match="security scan found problems"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", trust=env.trust_file, opener=hub)
    assert not list((env.tmp / "cache").rglob("*.cold"))


def test_local_bundle_dir_archive_and_raw_gguf(env, capsys):
    cache = env.tmp / "cache"
    cold = env.make("alpha")
    assert try_cmd.local_bundle(cold, cache, None, env.trust_file) == (cold, env.trust_file)
    archive = env.tmp / "alpha.cold.tar.gz"
    archive.write_bytes(tar_bytes(cold, "alpha"))
    path, trust = try_cmd.local_bundle(archive, cache, None, env.trust_file)
    assert trust == env.trust_file and bundle.verify(path, env.trust).manifest["id"] == "alpha"
    assert try_cmd.local_bundle(archive, cache, None, env.trust_file) == (path, trust)
    raw = env.tmp / "my-voice.adapter.gguf"
    shutil.copyfile(env.adapter, raw)
    with pytest.raises(bundle.BundleError, match="--base-model"):
        try_cmd.local_bundle(raw, cache, None)
    path, trust = try_cmd.local_bundle(raw, cache, env.base)
    assert path.name == "my-voice.cold" and trust.is_file()
    assert bundle.verify(path, bundle.load_trust(trust), env.base).manifest["id"] == "my-voice"
    assert try_cmd.local_bundle(raw, cache, env.base) == (path, trust)


def trojan(env, cid=CID):
    folder = env.tmp / f"trojan-{cid}" / f"{cid}.cold"
    made = env.tmp / "bundles" / f"{cid}.cold"
    shutil.copytree(made if made.exists() else env.make(cid), folder)
    with open(folder / "adapter.gguf", "ab") as f:
        f.write(b"\x90" * 4096)
    return folder


def test_local_cold_dir_is_scanned_before_serving(env, monkeypatch):
    monkeypatch.setattr(serve, "make_proxy", lambda *a, **k: pytest.fail("proxy started"))
    with pytest.raises(bundle.BundleError, match="security scan found problems"):
        try_cmd.local_bundle(trojan(env), env.tmp / "cache", None, env.trust_file)
    assert cli.main(["try", str(trojan(env, "beta")), "--backend-url", "http://127.0.0.1:9", "--no-open",
                     "--trust", str(env.trust_file), "--cache-dir", str(env.tmp / "cache")]) == 1


@pytest.mark.parametrize("damage", ["empty", "truncated", "trojan"])
def test_bad_cache_entries_are_discarded_and_refetched(env, hub, capsys, damage):
    cache = env.tmp / "cache"
    path, _ = try_cmd.pull_hf(REPO, cache, trust=env.trust_file, opener=hub)
    if damage == "empty":
        shutil.rmtree(path)
        path.mkdir()
    elif damage == "truncated":
        (path / "adapter.gguf").write_bytes(b"GGUF")
    else:
        shutil.rmtree(path)
        shutil.copytree(trojan(env), path)
    hub.urls.clear()
    assert try_cmd.pull_hf(REPO, cache, trust=env.trust_file, opener=hub) == (path, env.trust_file)
    assert "discarding bad cache entry" in capsys.readouterr().err
    assert any(u.endswith(".cold.tar.gz") for u in hub.urls)
    try_cmd.check(path, env.trust_file)


def test_concurrent_publish_reuses_the_winning_bundle(env, hub, monkeypatch):
    cache = env.tmp / "cache"
    dest = cache / "hf" / REPO / SHA / f"{CID}.cold"
    real = try_cmd.os.replace

    def race(src, dst):
        shutil.copytree(src, dst)
        real(src, dst)

    monkeypatch.setattr(try_cmd.os, "replace", race)
    assert try_cmd.pull_hf(REPO, cache, trust=env.trust_file, opener=hub) == (dest, env.trust_file)
    assert sorted(p.name for p in dest.parent.iterdir()) == [f"{CID}.cold"]
    try_cmd.check(dest, env.trust_file)


@pytest.mark.parametrize("sums", [True, False])
def test_adapter_only_repo_is_wrapped_with_base_model(env, sums):
    repo, cache = "org/voice-lora", env.tmp / "cache"
    weights = env.adapter.read_bytes()
    hub = FakeHub({"voice-lora.adapter.gguf": weights, "README.md": b"# hi"}, repo=repo,
                  sums=None if sums else b"")
    if not sums:
        del hub.files["SHA256SUMS"]
    with pytest.raises(bundle.BundleError, match="--base-model"):
        try_cmd.pull_hf(repo, cache, opener=hub)
    assert all("/resolve/" not in u or u.endswith("SHA256SUMS") for u in hub.urls)
    path, trust = try_cmd.pull_hf(repo, cache, base=env.base, opener=hub)
    assert path == cache / "hf" / repo / SHA / "voice-lora.cold" and trust.name == "voice-lora.draft.pub"
    assert bundle.verify(path, bundle.load_trust(trust), env.base).manifest["id"] == "voice-lora"
    assert try_cmd.pull_hf(repo, cache, opener=Offline()) == (path, trust)


def test_adapter_only_repo_refuses_weights_that_miss_sha256sums(env):
    hub = FakeHub({"voice-lora.adapter.gguf": env.adapter.read_bytes()}, repo="org/voice-lora",
                  sums=f"{'0' * 64}  voice-lora.adapter.gguf\n".encode())
    with pytest.raises(bundle.BundleError, match="does not match SHA256SUMS"):
        try_cmd.pull_hf("org/voice-lora", env.tmp / "cache", base=env.base, opener=hub)
    assert not list((env.tmp / "cache").rglob("*.cold"))


def test_slugs_cover_the_nine_text_cartridges():
    assert len(set(try_cmd.SLUGS.values())) == 9
    assert all(re.fullmatch(r"Coldstack/[a-z-]+-v\d-9b", repo) for repo in try_cmd.SLUGS.values())


BASE = b"pretend base model " * 100_000
BASE_REPO, BASE_REV = try_cmd.BASE_MODEL_URL.removeprefix("https://huggingface.co/").split("/resolve/")
BASE_REV = BASE_REV.split("/")[0]


@pytest.fixture
def no_tty(monkeypatch):
    """A machine with llama-server installed, no terminal, and a small stand-in for the pinned base model."""
    monkeypatch.setattr(try_cmd, "_find_llama_server", lambda given=None: "/usr/bin/llama-server")
    monkeypatch.setattr(try_cmd.sys, "stdin", io.StringIO())
    monkeypatch.setattr(try_cmd, "BASE_MODEL_SHA256", hashlib.sha256(BASE).hexdigest())
    monkeypatch.setattr(cli, "_serve", lambda s: pytest.fail("served"))
    return FakeHub({try_cmd.BASE_MODEL_NAME: BASE}, sha=BASE_REV, repo=BASE_REPO)


def test_pinned_base_url_is_an_immutable_commit_and_names_the_file():
    assert re.fullmatch(r"[0-9a-f]{40}", BASE_REV) and re.fullmatch(r"[0-9a-f]{64}", try_cmd.BASE_MODEL_SHA256)
    assert try_cmd.BASE_MODEL_URL.endswith("/" + try_cmd.BASE_MODEL_NAME)


def test_missing_base_and_backend_is_a_clear_exit_2(env, no_tty, capsys):
    models = env.tmp / "models"
    assert cli.main(["try", "email-newsletter", "--no-open", "--models-dir", str(models)]) == 2
    err = capsys.readouterr().err
    assert all(s in err for s in ("--yes", "--base-model", "--backend-url", try_cmd.BASE_MODEL_NAME, str(models)))
    assert not models.exists()


def test_unknown_target_fails_before_llama_server_and_base_checks(monkeypatch, capsys):
    monkeypatch.setattr(try_cmd, "_find_llama_server", lambda given=None: pytest.fail("looked for llama-server"))
    monkeypatch.setattr(try_cmd, "ensure_base", lambda *a: pytest.fail("looked for the base model"))
    assert cli.main(["try", "nonsense-name"]) == 1
    err = capsys.readouterr().err
    assert "'nonsense-name' is not a known cartridge" in err and "code-debloat" in err


@pytest.mark.parametrize("platform, wanted", [("darwin", "brew install llama.cpp"),
                                              ("win32", "winget install ggml.llamacpp"),
                                              ("linux", "github.com/ggml-org/llama.cpp/releases")])
def test_missing_llama_server_prints_the_install_command_before_any_download(env, monkeypatch, capsys, platform,
                                                                             wanted):
    monkeypatch.setattr(try_cmd.shutil, "which", lambda name: None)
    monkeypatch.setattr(try_cmd.sys, "platform", platform)
    monkeypatch.setattr(try_cmd, "ensure_base", lambda *a: pytest.fail("downloaded before the llama-server check"))
    assert cli.main(["try", "email-newsletter", "--yes", "--models-dir", str(env.tmp / "models")]) == 2
    err = capsys.readouterr().err
    assert wanted in err and "--backend-url http://127.0.0.1:8080" in err and "llama-server" in err
    assert ("brew" in err) == (platform != "win32")


def test_llama_server_flag_or_path_satisfies_the_check(monkeypatch):
    monkeypatch.setattr(try_cmd.shutil, "which", lambda name: None)
    assert try_cmd._find_llama_server() is None and try_cmd._find_llama_server("/opt/llama-server")
    monkeypatch.setattr(try_cmd.shutil, "which", lambda name: f"/bin/{name}")
    assert try_cmd._find_llama_server() == "/bin/llama-server"


def test_yes_downloads_verifies_and_caches_the_base_model(env, no_tty, capsys):
    models = env.tmp / "models"
    dest = try_cmd.ensure_base(models, True, no_tty)
    assert dest == models / try_cmd.BASE_MODEL_NAME and dest.read_bytes() == BASE
    assert no_tty.urls == [try_cmd.BASE_MODEL_URL] and [p.name for p in models.iterdir()] == [dest.name]
    assert f"downloading {try_cmd.BASE_MODEL_NAME}" in capsys.readouterr().err
    assert try_cmd.ensure_base(models, False, Offline()) == dest


def test_try_passes_the_downloaded_base_and_base_alias_to_serve(env, no_tty, hub, monkeypatch):
    served = []
    monkeypatch.setattr(cli, "_serve", lambda s: served.append(s.base) or 0)
    both = SimpleNamespace(open=lambda request, timeout=None: (
        no_tty if BASE_REPO in request.full_url else hub).open(request, timeout))
    common = ["email-newsletter", "--no-open", "--cache-dir", str(env.tmp / "cache"), "--trust", str(env.trust_file)]
    for flags in (["-y", "--models-dir", str(env.tmp / "models")], ["--base", str(env.base)]):
        args = try_cmd.parser().parse_args([*common, *flags])
        args.extra = []
        assert try_cmd.run(args, opener=both) == 0
    assert served == [env.tmp / "models" / try_cmd.BASE_MODEL_NAME, env.base]


@pytest.mark.parametrize("failure", ["wrong bytes", "interrupt"])
def test_a_bad_or_interrupted_base_download_leaves_nothing_behind(env, no_tty, monkeypatch, failure):
    models = env.tmp / "models"
    if failure == "wrong bytes":
        no_tty.files[try_cmd.BASE_MODEL_NAME] = BASE[:-1] + b"!"
        with pytest.raises(bundle.BundleError, match="does not match its pinned SHA-256"):
            try_cmd.ensure_base(models, True, no_tty)
    else:
        class Cut(io.BytesIO):
            def read(self, size=-1):
                if self.tell():
                    assert list(models.glob(f".{try_cmd.BASE_MODEL_NAME}.*.part"))
                    raise KeyboardInterrupt
                return super().read(size)

        no_tty.open = lambda request, timeout=None: Cut(BASE)
        with pytest.raises(KeyboardInterrupt):
            try_cmd.ensure_base(models, True, no_tty)
    assert list(models.iterdir()) == []


@pytest.mark.parametrize("answer, downloads", [("", True), ("y", True), ("Yes", True), ("n", False), ("no", False),
                                               (EOFError, False)])
def test_interactive_prompt_downloads_on_yes_and_declines_cleanly(env, no_tty, monkeypatch, capsys, answer,
                                                                  downloads):
    models, asked = env.tmp / "models", []
    monkeypatch.setattr(try_cmd.sys.stdin, "isatty", lambda: True)

    def ask(prompt):
        asked.append(prompt)
        if answer is EOFError:
            raise EOFError
        return answer

    monkeypatch.setattr("builtins.input", ask)
    monkeypatch.setattr(cli, "_serve", lambda s: 0)
    monkeypatch.setattr(try_cmd, "pull_hf", lambda *a: (env.tmp, None))
    args = try_cmd.parser().parse_args(["email-newsletter", "--no-open", "--models-dir", str(models)])
    args.extra = []
    assert try_cmd.run(args, opener=no_tty) == (0 if downloads else 2)
    assert try_cmd.BASE_MODEL_SIZE_HINT in asked[0] and asked[0].endswith("Download now from Hugging Face? [Y/n] ")
    assert (models / try_cmd.BASE_MODEL_NAME).is_file() == downloads
    err = capsys.readouterr().err
    assert downloads or ("--base-model" in err and "--backend-url" in err)


def drive(monkeypatch, checks):
    """Let cold-serve bind its real proxy, run checks against it, then stop it like Ctrl-C."""
    real = serve.make_proxy

    def make(*args, **kwargs):
        proxy = real(*args, **kwargs)
        inner = proxy.serve_forever

        def forever():
            thread = threading.Thread(target=inner, daemon=True)
            thread.start()
            try:
                checks(f"http://127.0.0.1:{proxy.server_address[1]}")
            finally:
                proxy.shutdown()
                thread.join(5)
            raise KeyboardInterrupt

        proxy.serve_forever = forever
        return proxy

    monkeypatch.setattr(serve, "make_proxy", make)


@pytest.mark.parametrize("no_open", [True, False])
def test_try_end_to_end_serves_the_pulled_cartridge(env, hub, monkeypatch, capsys, no_open):
    cache = env.tmp / "cache"
    adapter = cache / "hf" / REPO / SHA / f"{CID}.cold" / "adapter.gguf"
    backend = FakeLlama([str(adapter)])
    opened, seen = [], {}
    monkeypatch.setattr(try_cmd.webbrowser, "open", opened.append)

    def checks(root):
        seen["page"] = get(root + "/")
        seen["models"] = json.loads(get(root + "/v1/models")[2])

    drive(monkeypatch, checks)
    args = try_cmd.parser().parse_args(["email-newsletter", "--backend-url", backend.url, "--port", "0",
                                        "--cache-dir", str(cache), "--trust", str(env.trust_file),
                                        *(["--no-open"] if no_open else [])])
    args.extra = []
    try:
        assert try_cmd.run(args, opener=hub) == 0
    finally:
        backend.close()
    assert seen["page"][0] == 200 and "<select id=\"model\">" in seen["page"][2].decode()
    assert [m["id"] for m in seen["models"]["data"]] == [f"cold/{CID}"]
    url = re.search(r"opening (\S+)", capsys.readouterr().err).group(1)
    assert re.fullmatch(rf"http://127\.0\.0\.1:\d+/\?model=cold%2F{CID}", url)
    assert opened == ([] if no_open else [url])


def test_try_cli_refuses_unknown_targets_without_serving(env, monkeypatch, capsys):
    monkeypatch.setattr(serve, "make_proxy", lambda *a, **k: pytest.fail("proxy started"))
    assert cli.main(["try", "nope nope", "--backend-url", "http://127.0.0.1:9", "--no-open",
                     "--cache-dir", str(env.tmp / "cache")]) == 1
    assert "is not a known cartridge" in capsys.readouterr().err


SELECT_SHIM = r"""
globalThis.location = { search: process.argv[3] };
const els = {};
class El { constructor() { this.value = ""; this.textContent = ""; this.children = []; }
  addEventListener() {} appendChild(c) { this.children.push(c); } replaceChildren(...c) { this.children = c; } }
globalThis.document = { getElementById: (id) => (els[id] ||= new El()), createElement: () => new El() };
const realFetch = fetch;
globalThis.fetch = (path, opts) => realFetch(process.argv[1] + path, opts);
eval(process.argv[2]);
(async () => {
  for (let i = 0; i < 50 && !document.getElementById("model").children.length; i++) await new Promise((r) => setTimeout(r, 20));
  console.log(JSON.stringify(document.getElementById("model").value));
})();
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page script")
@pytest.mark.parametrize("search, picked", [("?model=cold%2Fbeta", "cold/beta"), ("?model=cold/alpha", "cold/alpha"),
                                            ("?model=cold%2Fmissing", ""), ("", "")])
def test_page_preselects_the_model_from_the_query_string(ui_stack, search, picked):  # noqa: F811
    url, _ = ui_stack
    script = re.search(r"<script nonce=\"[^\"]+\">(.*?)</script>", get(url + "/")[2].decode(), re.S).group(1)
    result = subprocess.run(["node", "-e", SELECT_SHIM, url, script, search], capture_output=True, text=True,
                            timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == picked


def test_default_trust_and_cert_ids_work_in_fresh_process():
    src = str(Path(__file__).resolve().parents[1] / "src")
    code = "from cold_cartridge import cli; assert cli._resolve_trust(None); assert cli._resolve_cert_ids(None, None)"
    env = {"PYTHONPATH": src, "PATH": ""}
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_concurrent_base_downloads_use_isolated_temp_files(tmp_path, monkeypatch):
    payload = b"GGUF" + b"x" * 128
    monkeypatch.setattr(try_cmd, "BASE_MODEL_SHA256", hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(try_cmd, "BASE_MODEL_BYTES", len(payload))
    seen_parts = []
    real_get = try_cmd.wrap._hf_get

    def spy_get(opener, url, *, dest=None, limit=None, on_chunk=None):
        seen_parts.append(dest)
        return real_get(opener, url, dest=dest, limit=limit, on_chunk=on_chunk)

    class BaseHub:
        def open(self, request, timeout=None):
            return io.BytesIO(payload)

    monkeypatch.setattr(try_cmd.wrap, "_hf_get", spy_get)
    dest = tmp_path / try_cmd.BASE_MODEL_NAME
    try_cmd.fetch_base(dest, opener=BaseHub())
    try_cmd.fetch_base(dest, opener=BaseHub())
    assert len(seen_parts) == 2 and seen_parts[0] != seen_parts[1]
    assert dest.read_bytes() == payload and list(tmp_path.glob("*.part")) == []


def try_args(env, *flags):
    args = try_cmd.parser().parse_args(["email-newsletter", "--no-open", "--cache-dir", str(env.tmp / "cache"),
                                        "--trust", str(env.trust_file), *flags])
    args.extra = []
    return args


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_cached_base_is_kept_read_only(env, no_tty):
    models = env.tmp / "models"
    dest = try_cmd.ensure_base(models, True, no_tty)
    assert dest.stat().st_mode & 0o777 == 0o444
    dest.chmod(0o644)
    assert try_cmd.ensure_base(models, False, Offline()) == dest and dest.stat().st_mode & 0o777 == 0o444


@pytest.fixture
def loose_umask():
    """The Ubuntu default, under which new folders are writable by the user's group."""
    old = os.umask(0o002)
    yield
    os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_default_models_folder_is_closed_to_other_users(tmp_path, monkeypatch, loose_umask):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    (tmp_path / "cache" / "coldstack" / "try").mkdir(parents=True)
    assert (tmp_path / "cache" / "coldstack").stat().st_mode & 0o020
    folder = try_cmd.models_folder()
    assert folder == tmp_path / "cache" / "coldstack" / "models"
    assert [p.stat().st_mode & 0o022 for p in (folder, folder.parent)] == [0, 0]
    shared = tmp_path / "shared"
    shared.mkdir()
    assert try_cmd.models_folder(shared / "new") == shared / "new"
    assert shared.stat().st_mode & 0o020 and not (shared / "new").stat().st_mode & 0o077


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership checks")
def test_try_loads_its_own_base_in_place_and_copies_any_other(env, no_tty, hub, monkeypatch, loose_umask):
    served = []
    monkeypatch.setattr(cli, "_serve", lambda s: served.append(s) or 0)
    both = SimpleNamespace(open=lambda request, timeout=None: (
        no_tty if BASE_REPO in request.full_url else hub).open(request, timeout))
    models = env.tmp / "models"
    assert try_cmd.run(try_args(env, "-y", "--models-dir", str(models)), opener=both) == 0
    assert try_cmd.run(try_args(env, "--base", str(env.base), "--models-dir", str(models)), opener=both) == 0
    own, given = served
    assert bundle.stage_base(own.base, env.tmp / "scratch", own.base_in_place) == own.base

    def untrusted_store(path):
        raise bundle.BundleError("not a trusted store")

    monkeypatch.setattr(bundle, "check_trusted_store", untrusted_store)
    assert try_cmd.run(try_args(env, "-y", "--models-dir", str(models)), opener=both) == 0
    assert own.base == served[2].base == models / try_cmd.BASE_MODEL_NAME and given.base == env.base
    assert [s.base_in_place for s in served] == [True, False, False]
    assert [s.workdir_root for s in served] == [models, models, models]
    assert [p.name for p in models.iterdir()] == [own.base.name] and not (env.tmp / "scratch").exists()


def test_try_with_a_running_backend_keeps_the_system_temp_folder(env, hub, monkeypatch):
    served = []
    monkeypatch.setattr(cli, "_serve", lambda s: served.append(s) or 0)
    assert try_cmd.run(try_args(env, "--backend-url", "http://127.0.0.1:9", "--models-dir", str(env.tmp / "models")),
                       opener=hub) == 0
    assert served[0].workdir_root is None and served[0].base_in_place is False
    assert not (env.tmp / "models").exists()


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs a folder this user cannot write to")
def test_a_models_folder_that_cannot_be_written_falls_back_to_the_system_temp_folder(tmp_path):
    locked = tmp_path / "models"
    locked.mkdir(mode=0o555)
    assert try_cmd._scratch_root(locked) is None
    assert try_cmd._scratch_root(locked / "below") is None
    assert try_cmd._scratch_root(tmp_path / "new" / "models") == tmp_path / "new" / "models"
