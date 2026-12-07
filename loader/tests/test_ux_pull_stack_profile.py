"""Tests for Priority Zero UX features: default trust keys, signed prompt_profile,
XDG registry pull/list/resolve, simultaneous ('a+b') & sequential ('a>>b') LoRA stacking,
and cold_cartridge.serve.stack_chat helper."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cold_cartridge import bundle, cli, registry, serve


class _MockBackend:
    def __init__(self, adapters):
        self.adapters = adapters
        self.requests: list[tuple[str, dict]] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/health":
                    return self._send(200, {"status": "ok"})
                self._send(200, [{"id": i, "path": p, "scale": 0.0} for i, p in enumerate(owner.adapters)])

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                owner.requests.append((self.path, body))
                scales = [(a["id"], a["scale"]) for a in body.get("lora", []) if a["scale"] > 0]
                msgs = body.get("messages") or []
                sys_txt = next((m["content"] for m in msgs if m.get("role") == "system"), "")
                user_txt = next((m["content"] for m in reversed(msgs) if m.get("role") == "user"), "")
                reply = f"scales={scales}|sys={sys_txt}|user={user_txt}"
                self._send(200, {"id": "cmpl-test", "choices": [{"message": {"role": "assistant", "content": reply}}]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _http_post(url, body):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_default_trust_keys_include_coldstack_and_blitz():
    path = bundle.default_trust_path()
    trusted = bundle.load_trust(path)
    assert "coldstack" in trusted
    assert "coldstack-blitz" in trusted
    blitz_kid = bundle.public_key_id(trusted["coldstack-blitz"][0])
    assert blitz_kid in bundle.DEFAULT_CERTIFIED_KEY_IDS


def test_prompt_profile_pack_verify_and_privacy_rejection(env):
    profile = {
        "system_prompt": "Return raw JSON only.",
        "temperature": 0.0,
        "top_p": 1.0,
        "enable_thinking": False,
        "max_tokens": 512,
        "stop": ["```"],
    }
    bdir = env.make("prof-ok", prompt_profile=profile)
    verified = bundle.verify(bdir, env.trust, env.base)
    assert verified.prompt_profile == profile

    with pytest.raises(bundle.BundleError, match="private data"):
        env.make("prof-leak", prompt_profile={"system_prompt": "Read /home/alice/secret.txt"})

    with pytest.raises(bundle.BundleError, match="temperature"):
        env.make("prof-bad-temp", prompt_profile={"temperature": 5.0})

    with pytest.raises(bundle.BundleError, match="enable_thinking"):
        env.make("prof-bad-think", prompt_profile={"enable_thinking": "no"})


def test_cold_run_dry_run_injects_prompt_profile_and_input_file(env, capsys):
    profile = {
        "system_prompt": "Extract JSON strictly.",
        "temperature": 0.0,
        "enable_thinking": True,
        "max_tokens": 256,
        "stop": ["END_JSON"],
    }
    bdir = env.make("doc-runner", prompt_profile=profile)
    inp = env.tmp / "receipt.txt"
    inp.write_text("Coffee $4.50\n", encoding="utf-8")

    rc = cli.run([
        str(bdir), "--base", str(env.base), "--trust", str(env.trust_file),
        "--input", str(inp), "--dry-run",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    cmd = out["command"]
    assert "--system-prompt" in cmd and "Extract JSON strictly." in cmd
    assert "--temp" in cmd and "0.0" in cmd
    assert "--reasoning" in cmd and "on" in cmd
    assert "-r" in cmd and "END_JSON" in cmd
    assert "--single-turn" in cmd and "-f" in cmd and str(inp) in cmd

    # --raw opts out of prompt_profile injection
    rc2 = cli.run([
        str(bdir), "--base", str(env.base), "--trust", str(env.trust_file),
        "--prompt", "hi", "--raw", "--dry-run",
    ])
    assert rc2 == 0
    cmd2 = json.loads(capsys.readouterr().out)["command"]
    assert "--system-prompt" not in cmd2
    assert "--reasoning" not in cmd2


def test_registry_pull_list_resolve_and_security_gates(env, tmp_path):
    bdir = env.make("demo-skill", prompt_profile={"system_prompt": "Be exact.", "temperature": 0.0})
    tar_path = tmp_path / "demo-skill.cold.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(bdir, arcname="demo-skill.cold")
    tar_bytes = tar_path.read_bytes()
    tar_sha = hashlib.sha256(tar_bytes).hexdigest()
    rev = hashlib.sha256((bdir / bundle.MANIFEST).read_bytes()).hexdigest()

    cat_path = tmp_path / "catalog.json"
    cat_path.write_text(json.dumps({
        "cartridges": [{
            "id": "demo-skill",
            "family": "demo",
            "tier": "9b",
            "base_model": "Qwen/Qwen3.5-9B",
            "revision": rev,
            "bundle_sha256": tar_sha,
            "bundle_bytes": len(tar_bytes),
            "adapter_bytes": (bdir / "adapter.gguf").stat().st_size,
            "release_url": "demo-skill.cold.tar.gz",
            "summary": "Demo cartridge",
        }]
    }), encoding="utf-8")

    store = tmp_path / "store"
    res = registry.pull_cartridge(
        "demo-skill", catalog_source=cat_path, trust_path=env.trust_file, store_dir=store,
    )
    assert res["status"] == "installed"
    assert res["scan_status"] == "CLEAN"
    assert res["has_prompt_profile"] is True

    # Idempotent pull without --force
    res2 = registry.pull_cartridge(
        "demo-skill", catalog_source=cat_path, trust_path=env.trust_file, store_dir=store,
    )
    assert res2["status"] == "already_installed"

    # Installed list and ID resolution
    installed = registry.list_installed(store_dir=store)
    assert len(installed) == 1 and installed[0]["id"] == "demo-skill"
    assert registry.resolve_bundle_ref("demo-skill", store_dir=store) == store / "demo-skill" / "demo-skill.cold"

    # Reject SHA-256 mismatch
    bad_cat = tmp_path / "bad_sha_catalog.json"
    bad_cat.write_text(cat_path.read_text().replace(tar_sha, "0" * 64), encoding="utf-8")
    with pytest.raises(registry.RegistryError, match="SHA-256 mismatch"):
        registry.pull_cartridge(
            "demo-skill", catalog_source=bad_cat, trust_path=env.trust_file, store_dir=store, force=True,
        )

    # Reject tar path traversal
    evil_tar = tmp_path / "evil.cold.tar.gz"
    with tarfile.open(evil_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"nope"))
    evil_bytes = evil_tar.read_bytes()
    evil_cat = tmp_path / "evil_catalog.json"
    evil_cat.write_text(json.dumps({
        "cartridges": [{
            "id": "demo-skill",
            "bundle_sha256": hashlib.sha256(evil_bytes).hexdigest(),
            "bundle_bytes": len(evil_bytes),
            "release_url": "evil.cold.tar.gz",
        }]
    }), encoding="utf-8")
    with pytest.raises(registry.RegistryError, match="path traversal|unsafe tar"):
        registry.pull_cartridge(
            "demo-skill", catalog_source=evil_cat, trust_path=env.trust_file, store_dir=store, force=True,
        )

    # Reject symlink inside tar
    sym_tar = tmp_path / "sym.cold.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        info = tarfile.TarInfo("demo-skill.cold/adapter.gguf")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    sym_bytes = sym_tar.read_bytes()
    sym_cat = tmp_path / "sym_catalog.json"
    sym_cat.write_text(json.dumps({
        "cartridges": [{
            "id": "demo-skill",
            "bundle_sha256": hashlib.sha256(sym_bytes).hexdigest(),
            "bundle_bytes": len(sym_bytes),
            "release_url": "sym.cold.tar.gz",
        }]
    }), encoding="utf-8")
    with pytest.raises(registry.RegistryError, match="unsafe tar entry type"):
        registry.pull_cartridge(
            "demo-skill", catalog_source=sym_cat, trust_path=env.trust_file, store_dir=store, force=True,
        )


def test_serve_stacking_simultaneous_sequential_prompt_profile_and_helper(env):
    b_skill = env.make("skill-a", prompt_profile={
        "system_prompt": "SKILL_SYS",
        "temperature": 0.0,
        "enable_thinking": False,
    })
    b_voice = env.make("voice-b", prompt_profile={
        "system_prompt": "VOICE_SYS",
        "temperature": 0.3,
    })
    v_skill = bundle.verify(b_skill, env.trust, env.base)
    v_voice = bundle.verify(b_voice, env.trust, env.base)
    verified = [v_skill, v_voice]

    backend = _MockBackend([str(v_skill.adapter), str(v_voice.adapter)])
    proxy = serve.make_proxy(backend.url, verified, host="127.0.0.1", port=0)
    t = threading.Thread(target=proxy.serve_forever, daemon=True)
    t.start()
    proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}/v1/chat/completions"

    try:
        # 1. Bare ID (without 'cold/' prefix) + auto prompt_profile injection
        code, resp = _http_post(proxy_url, {
            "model": "skill-a",
            "messages": [{"role": "user", "content": "hello"}],
        })
        assert code == 200
        assert "scales=[(0, 1.0)]|sys=SKILL_SYS|user=hello" in resp["choices"][0]["message"]["content"]
        sent = backend.requests[-1][1]
        assert sent["temperature"] == 0.0
        assert sent["chat_template_kwargs"]["enable_thinking"] is False

        # 2. cold_raw opt-out skips prompt_profile
        code, resp = _http_post(proxy_url, {
            "model": "cold/skill-a",
            "cold_raw": True,
            "messages": [{"role": "user", "content": "raw"}],
        })
        assert code == 200
        assert "sys=|user=raw" in resp["choices"][0]["message"]["content"]

        # 3. Simultaneous multi-LoRA stacking with explicit scales
        code, resp = _http_post(proxy_url, {
            "model": "cold/skill-a@1.0+voice-b@0.75",
            "messages": [{"role": "user", "content": "stacked"}],
        })
        assert code == 200
        assert "scales=[(0, 1.0), (1, 0.75)]" in resp["choices"][0]["message"]["content"]

        # 4. Sequential 2-pass pipeline ('skill-a>>voice-b')
        code, resp = _http_post(proxy_url, {
            "model": "cold/skill-a>>voice-b",
            "messages": [{"role": "user", "content": "raw facts 42"}],
        })
        assert code == 200
        final_txt = resp["choices"][0]["message"]["content"]
        assert "scales=[(1, 1.0)]|sys=VOICE_SYS|user=scales=[(0, 1.0)]|sys=SKILL_SYS|user=raw facts 42" == final_txt
        assert len(resp["cold_pipeline_stages"]) == 2
        assert resp["cold_pipeline_stages"][0]["adapters"] == [{"id": "skill-a", "scale": 1.0}]
        assert resp["cold_pipeline_stages"][1]["adapters"] == [{"id": "voice-b", "scale": 1.0}]

        # 5. Error rejections: stream=true on >>, duplicate in +, bad scale
        code, _ = _http_post(proxy_url, {
            "model": "skill-a>>voice-b", "stream": True, "messages": [{"role": "user", "content": "x"}],
        })
        assert code == 400
        code, _ = _http_post(proxy_url, {
            "model": "skill-a+skill-a", "messages": [{"role": "user", "content": "x"}],
        })
        assert code == 400
        code, _ = _http_post(proxy_url, {
            "model": "skill-a@9.9", "messages": [{"role": "user", "content": "x"}],
        })
        assert code == 400

        # 6. Importable helper serve.stack_chat(...)
        helper_resp = serve.stack_chat(
            backend.url, verified, "skill-a>>voice-b",
            [{"role": "user", "content": "helper-in"}],
            stage_user_templates=[None, "Rewrite cleanly:\n{prev}"],
        )
        assert "Rewrite cleanly:\nscales=[(0, 1.0)]|sys=SKILL_SYS|user=helper-in" in helper_resp["choices"][0]["message"]["content"]
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()


def test_codex_round1_hardening_regressions(env, tmp_path, monkeypatch):
    # 1. URL / SSRF / redirect-downgrade protections
    for bad_url in (
        "http://example.com/catalog.json",
        "https://localhost/catalog.json",
        "https://127.0.0.1/catalog.json",
        "https://10.0.0.5/catalog.json",
        "https://169.254.169.254/latest/meta-data",
        "https://host.internal/catalog.json",
        "https://user:pass@example.com/catalog.json",
    ):
        with pytest.raises(registry.RegistryError):
            registry._validate_remote_url(bad_url)

    handler = registry._SafeHTTPSRedirectHandler()
    dummy_req = urllib.request.Request("https://example.com/a")
    with pytest.raises(registry.RegistryError, match="non-HTTPS"):
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "http://example.com/downgrade")
    with pytest.raises(registry.RegistryError, match="non-public|private"):
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://127.0.0.1/secret")

    # 2. Remote catalog cannot select a local archive path
    monkeypatch.setattr(
        registry,
        "load_catalog",
        lambda src: {
            "cartridges": [{
                "id": "demo-local",
                "bundle_sha256": "a" * 64,
                "bundle_bytes": 100,
                "release_url": "/etc/passwd",
            }]
        },
    )
    with pytest.raises(registry.RegistryError, match="https:// release_url"):
        registry.pull_cartridge(
            "demo-local",
            catalog_source="https://example.com/catalog.json",
            trust_path=env.trust_file,
            store_dir=tmp_path / "store",
        )
    monkeypatch.undo()

    # 3. Tar streaming rejects duplicate root dir entries
    dup_tar = tmp_path / "dup.cold.tar.gz"
    with tarfile.open(dup_tar, "w:gz") as tf:
        for _ in range(2):
            dinfo = tarfile.TarInfo("demo-dup.cold")
            dinfo.type = tarfile.DIRTYPE
            tf.addfile(dinfo)
    (tmp_path / "ext").mkdir()
    with pytest.raises(registry.RegistryError, match="duplicate root directory"):
        registry._safe_extract_bundle_tar(dup_tar, tmp_path / "ext", "demo-dup")

    # 4. pull_cartridge verifies embedded coldstack-certified eval_receipt when certified_key_ids passed
    kid = bundle.public_key_id(env.key.public_key())
    cert_receipt = {
        "schema": "coldcartridge-eval/v1",
        "attestation": {
            "issuer": "coldstack.dev",
            "certification_level": "coldstack-certified",
            "key_id": kid,
            "revocation_url": "https://coldstack.dev/.well-known/coldstack-revocations.json",
        },
        "benchmark_id": "demo-100",
        "dataset_sha256": "b" * 64,
        "seed": 42,
        "repro_cmd": "python3 eval.py",
        "evaluated_at": "2026-12-07T00:00:00Z",
        "base_metrics": {"pass_rate": 0.5},
        "adapter_metrics": {"pass_rate": 0.99},
    }
    b_cert = env.make("cert-skill", eval_receipt=cert_receipt)
    cert_tar = tmp_path / "cert-skill.cold.tar.gz"
    with tarfile.open(cert_tar, "w:gz") as tf:
        tf.add(b_cert, arcname="cert-skill.cold")
    cb = cert_tar.read_bytes()
    cat = tmp_path / "cert_cat.json"
    cat.write_text(json.dumps({
        "cartridges": [{
            "id": "cert-skill",
            "bundle_sha256": hashlib.sha256(cb).hexdigest(),
            "bundle_bytes": len(cb),
            "release_url": "cert-skill.cold.tar.gz",
        }]
    }), encoding="utf-8")
    res = registry.pull_cartridge(
        "cert-skill",
        catalog_source=cat,
        trust_path=env.trust_file,
        certified_key_ids=[kid],
        store_dir=tmp_path / "cert-store",
    )
    assert res["status"] == "installed"

    # 5. validate_prompt_profile rejects private paths in stop strings
    with pytest.raises(bundle.BundleError, match="private data"):
        bundle.validate_prompt_profile({"stop": ["/home/alice/stop"]})

    # 6. Sequential pipeline rejects empty/malformed upstream assistant output cleanly (HTTP 502 / ServeError)
    b1 = env.make("s1")
    b2 = env.make("s2")
    verified = [bundle.verify(b1, env.trust, env.base), bundle.verify(b2, env.trust, env.base)]

    class _EmptyBackendHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            _ = self.rfile.read(int(self.headers["Content-Length"]))
            raw = json.dumps({"choices": [{"message": {"content": ""}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    empty_srv = ThreadingHTTPServer(("127.0.0.1", 0), _EmptyBackendHandler)
    empty_url = f"http://127.0.0.1:{empty_srv.server_address[1]}"
    threading.Thread(target=empty_srv.serve_forever, daemon=True).start()
    proxy = serve.make_proxy(empty_url, verified, host="127.0.0.1", port=0)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        code, body = _http_post(
            f"http://127.0.0.1:{proxy.server_address[1]}/v1/chat/completions",
            {"model": "s1>>s2", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert code == 502
        assert "empty or malformed assistant message" in body["error"]["message"]
        with pytest.raises(serve.ServeError, match="empty or malformed"):
            serve.stack_chat(empty_url, verified, "s1>>s2", [{"role": "user", "content": "hi"}])
    finally:
        proxy.shutdown()
        proxy.server_close()
        empty_srv.shutdown()
        empty_srv.server_close()
