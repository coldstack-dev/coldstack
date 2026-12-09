import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import threading
import urllib.error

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
    path = try_cmd.pull_hf(REPO, cache, hub)
    assert path == cache / "hf" / REPO / SHA / f"{CID}.cold"
    assert bundle.verify(path, env.trust, env.base).manifest["id"] == CID
    assert all(u.startswith("https://huggingface.co/") for u in hub.urls)
    assert all(f"/resolve/{SHA}/" in u for u in hub.urls if "/api/" not in u)
    assert try_cmd.pull_hf(REPO, cache, Offline()) == path
    assert not list(path.parent.glob(".*"))


@pytest.mark.parametrize("bad_sha", [None, "main", "0" * 39, SHA.upper(), SHA + "\n"])
def test_pull_refuses_unpinned_revisions(env, hub, bad_sha):
    hub.sha = bad_sha
    with pytest.raises(bundle.BundleError, match="40-hex commit sha"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", hub)
    assert all("/resolve/" not in u for u in hub.urls)


def test_pull_refuses_mismatched_or_missing_checksums(env, hub):
    hub.files["SHA256SUMS"] = f"{'0' * 64}  {CID}.cold.tar.gz\n".encode()
    with pytest.raises(bundle.BundleError, match="does not match SHA256SUMS"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", hub)
    hub.files["SHA256SUMS"] = b""
    with pytest.raises(bundle.BundleError, match="no entry"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", hub)
    assert not list((env.tmp / "cache").rglob("*.cold"))


def test_pull_refuses_a_trojan_adapter_before_loading(env):
    folder = env.tmp / "trojan"
    shutil.copytree(env.make(CID), folder)
    with open(folder / "adapter.gguf", "ab") as f:
        f.write(b"\x90" * 4096)
    hub = FakeHub({f"{CID}.cold.tar.gz": tar_bytes(folder)})
    with pytest.raises(bundle.BundleError, match="security scan found problems"):
        try_cmd.pull_hf(REPO, env.tmp / "cache", hub)
    assert not list((env.tmp / "cache").rglob("*.cold"))


def test_local_bundle_dir_archive_and_raw_gguf(env, capsys):
    cache = env.tmp / "cache"
    cold = env.make("alpha")
    assert try_cmd.local_bundle(cold, cache, None) == (cold, None)
    archive = env.tmp / "alpha.cold.tar.gz"
    archive.write_bytes(tar_bytes(cold, "alpha"))
    path, trust = try_cmd.local_bundle(archive, cache, None)
    assert trust is None and bundle.verify(path, env.trust).manifest["id"] == "alpha"
    assert try_cmd.local_bundle(archive, cache, None) == (path, None)
    raw = env.tmp / "my-voice.adapter.gguf"
    shutil.copyfile(env.adapter, raw)
    with pytest.raises(bundle.BundleError, match="--base-model"):
        try_cmd.local_bundle(raw, cache, None)
    path, trust = try_cmd.local_bundle(raw, cache, env.base)
    assert path.name == "my-voice.cold" and trust.is_file()
    assert bundle.verify(path, bundle.load_trust(trust), env.base).manifest["id"] == "my-voice"
    assert try_cmd.local_bundle(raw, cache, env.base) == (path, trust)


def test_missing_base_and_backend_is_a_clear_exit_2(capsys):
    assert cli.main(["try", "email-newsletter", "--no-open"]) == 2
    err = capsys.readouterr().err
    assert "--base-model" in err and "--backend-url" in err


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
