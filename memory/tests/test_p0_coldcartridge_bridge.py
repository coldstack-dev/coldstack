"""ColdCartridge local bridge: strict v2 discovery, TOCTOU-safe symlink refusal, loopback IP pinning & recall."""

import json
import os
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

import coldmemory
from coldmemory import cartridge_bridge as bridge
from coldmemory import cartridge_spec as spec
from coldmemory import ingest
from coldmemory.__main__ import main as cli_main

ROOT = Path(__file__).resolve().parents[1]
CID = "fact-researcher-v1-9b"
PROFILE = {"system_prompt": "You are a careful fact researcher.", "temperature": 0.0, "enable_thinking": False}
MATCHED = "Which queue engine runs NATS JetStream?"
UNMATCHED = "What colour is the office kettle?"


def _install(root, cid=CID, *, profile=PROFILE, profile_in_manifest=True, signed=True,
             include_license=True, include_notice=True, manifest_id=None,
             adapter=b"GGUF" + b"\0" * 2_000_000):
    cold = root / cid / f"{cid}.cold"
    cold.mkdir(parents=True)
    manifest = {"id": cid if manifest_id is None else manifest_id, "version": 2}
    if profile is not None and profile_in_manifest:
        manifest["prompt_profile"] = profile
    (cold / "manifest.v2.json").write_text(json.dumps(manifest), encoding="utf-8")
    (cold / "adapter.gguf").write_bytes(adapter)
    if include_license:
        (cold / "LICENSE.txt").write_text("Apache-2.0\n", encoding="utf-8")
    if include_notice:
        (cold / "NOTICE.txt").write_text("synthetic\n", encoding="utf-8")
    if signed:
        (cold / "manifest.v2.sig").write_bytes(b"sig")
    if profile is not None and not profile_in_manifest:
        (cold / "prompt_profile.json").write_text(json.dumps(profile), encoding="utf-8")
    return cold


@pytest.fixture
def cartridges(tmp_path):
    root = tmp_path / "data" / "coldstack" / "cartridges"
    _install(root)
    return root


@pytest.fixture
def store(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "queue.md").write_text(
        "# Message Queue\n\n## Decision\n\nProduction queue runs on NATS JetStream with 3 replicas.\n", encoding="utf-8")
    path = tmp_path / "store"
    spec.compile_bundle(path, "notes", [ingest.Source("obsidian", "vault", str(vault))], "private")
    return path


@pytest.fixture
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append({"path": self.path, "body": body, "host": self.headers.get("Host")})
            evidence = body["messages"][-1]["content"]
            answer = "NOT_FOUND" if "Evidence:\nNOT_FOUND" in evidence else "NATS JetStream [queue.md]"
            reply = json.dumps({"model": body["model"], "choices": [{"message": {"content": answer}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", seen
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def cli(capsys, monkeypatch):
    def run(args, **env):
        for name in ("XDG_DATA_HOME", "COLDMEMORY_CARTRIDGE_URL"):
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        code = 0
        try:
            cli_main(args)
        except SystemExit as error:
            code = error.code
        out = capsys.readouterr()
        return SimpleNamespace(returncode=0 if code in (None, 0) else 1, stdout=out.out,
                               stderr=(code if isinstance(code, str) else "") + out.err)
    return run


def test_default_url_matches_cold_serve_port_8740():
    assert bridge.DEFAULT_URL == "http://127.0.0.1:8740"


def test_default_dir_follows_xdg_then_home(tmp_path):
    assert bridge.default_cartridge_dir({"XDG_DATA_HOME": str(tmp_path)}) == tmp_path / "coldstack" / "cartridges"
    assert bridge.default_cartridge_dir({"HOME": str(tmp_path)}) == tmp_path / ".local/share/coldstack/cartridges"


def test_discovery_lists_only_strict_safe_v2_cartridges(cartridges, tmp_path):
    _install(cartridges, "plain-v1", profile=None, signed=True, adapter=b"GGUF")
    _install(cartridges, "sidecar-v1", profile=PROFILE, profile_in_manifest=False, signed=True, adapter=b"GGUF")
    _install(cartridges, "unsigned-v1", signed=False)
    _install(cartridges, "no-license", include_license=False)
    _install(cartridges, "no-notice", include_notice=False)
    _install(cartridges, "wrong-id", manifest_id="different-id")
    (_install(cartridges, "no-adapter") / "adapter.gguf").unlink()
    elsewhere = tmp_path / "elsewhere"
    _install(elsewhere, "linked")
    (cartridges / "linked").symlink_to(elsewhere / "linked")
    _install(tmp_path / "bad", "BadName")
    (cartridges / "BadName").symlink_to(tmp_path / "bad" / "BadName")

    found = bridge.list_installed_cartridges(cartridges)

    assert [c["id"] for c in found] == [CID, "plain-v1", "sidecar-v1"]
    first, plain, sidecar = found
    assert first["prompt_profile"] == PROFILE and first["prompt_profile_source"] == "manifest"
    assert first["has_signature"] is True
    assert first["manifest"]["id"] == CID and first["adapter_bytes"] == 2_000_004
    assert first["cold_dir"] == str(cartridges / CID / f"{CID}.cold")
    assert first["adapter_path"].endswith(f"{CID}.cold/adapter.gguf")
    assert plain["prompt_profile"] is None and plain["prompt_profile_source"] is None
    assert sidecar["prompt_profile"] == PROFILE and sidecar["prompt_profile_source"] == "sidecar"
    assert bridge.list_installed_cartridges(tmp_path / "missing") == []
    assert bridge.list_installed_cartridges(env={"XDG_DATA_HOME": str(tmp_path / "data")})[0]["id"] == CID


def test_resolve_requires_all_strict_v2_members_and_matching_manifest_id(cartridges):
    _install(cartridges, "unsigned-v1", signed=False)
    with pytest.raises(ValueError, match="missing manifest.v2.sig"):
        bridge.resolve_cartridge("unsigned-v1", cartridge_dir=cartridges)
    _install(cartridges, "no-license", include_license=False)
    with pytest.raises(ValueError, match="missing LICENSE.txt"):
        bridge.resolve_cartridge("no-license", cartridge_dir=cartridges)
    _install(cartridges, "no-notice", include_notice=False)
    with pytest.raises(ValueError, match="missing NOTICE.txt"):
        bridge.resolve_cartridge("no-notice", cartridge_dir=cartridges)
    _install(cartridges, "wrong-id", manifest_id="other-id")
    with pytest.raises(ValueError, match="manifest id mismatch"):
        bridge.resolve_cartridge("wrong-id", cartridge_dir=cartridges)


def test_resolve_accepts_prefix_and_explains_missing_cartridge(cartridges):
    assert bridge.resolve_cartridge(f"cold/{CID}", cartridge_dir=cartridges)["id"] == CID
    with pytest.raises(ValueError, match="run cold-cartridge pull other-v1"):
        bridge.resolve_cartridge("other-v1", cartridge_dir=cartridges)
    for bad in ("../etc", "Fact", "", "a/b", None):
        with pytest.raises(ValueError, match="invalid cartridge id"):
            bridge.resolve_cartridge(bad, cartridge_dir=cartridges)


@pytest.mark.parametrize("name", ["adapter.gguf", "manifest.v2.json", "manifest.v2.sig", "LICENSE.txt", "NOTICE.txt"])
def test_resolve_refuses_symlinked_v2_files(cartridges, tmp_path, name):
    target = cartridges / CID / f"{CID}.cold" / name
    copy = tmp_path / name
    copy.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(copy)
    with pytest.raises(ValueError, match="refusing .*not a symlink"):
        bridge.resolve_cartridge(CID, cartridge_dir=cartridges)
    assert bridge.list_installed_cartridges(cartridges) == []


def test_resolve_refuses_symlinked_root_and_ancestor_directories(cartridges, tmp_path):
    symlink_root = tmp_path / "linked-root"
    symlink_root.symlink_to(cartridges)
    with pytest.raises(ValueError, match="refusing .*expected a real folder"):
        bridge.resolve_cartridge(CID, cartridge_dir=symlink_root)
    with pytest.raises(ValueError, match="refusing .*expected a real folder"):
        bridge.list_installed_cartridges(symlink_root)

    parent_link = tmp_path / "linked-parent"
    parent_link.symlink_to(tmp_path / "data")
    with pytest.raises(ValueError, match="refusing .*expected a real folder"):
        bridge.resolve_cartridge(CID, cartridge_dir=parent_link / "coldstack" / "cartridges")


def test_resolve_refuses_oversized_manifest_and_sidecar_profile(cartridges):
    _install(cartridges, "sidecar-big", profile=PROFILE, profile_in_manifest=False)
    (cartridges / "sidecar-big" / "sidecar-big.cold" / "prompt_profile.json").write_text(
        json.dumps({"system_prompt": "x" * (1 << 20)}), encoding="utf-8")
    with pytest.raises(ValueError, match="larger than 1 MiB"):
        bridge.resolve_cartridge("sidecar-big", cartridge_dir=cartridges)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1:8740",
    "http://169.254.169.254/latest/meta-data",
    "http://" + "user" + ":" + "pw" + "@127.0.0.1:8740",
    "http://localhost@example.com",
    "http://example.com:8740",
    "http://127.0.0.1.nip.io:8740",
    "http://10.0.0.1:8740",
    "http://127.0.0.1:8740/admin",
    "http://127.0.0.1:8740/v1/chat/completions?x=1",
    "file:///etc/passwd",
    "http://127.0.0.1:99999",
    "",
])
def test_url_guard_rejects_everything_but_loopback_http(cartridges, url):
    with pytest.raises(ValueError, match="must be http://127.0.0.1:PORT"):
        bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"", url=url, cartridge_dir=cartridges)


def test_loopback_dns_or_hosts_rebinding_is_refused(cartridges, monkeypatch):
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.42", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="refusing non-loopback address"):
        bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"",
                                     url="http://localhost:8740", cartridge_dir=cartridges)


def test_loopback_hosts_reach_the_server(cartridges, server):
    url, seen = server
    port = url.rsplit(":", 1)[1]
    for base in (url, f"http://localhost:{port}", f"{url}/v1/chat/completions"):
        reply = bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"", url=base,
                                             cartridge_dir=cartridges)
        assert reply["url"].endswith("/v1/chat/completions") and reply["cartridge"] == CID
        assert reply["model"] == f"cold/{CID}"
    assert {s["path"] for s in seen} == {"/v1/chat/completions"}


def test_connection_refused_says_how_to_start_the_server_with_base(cartridges):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(ValueError, match=f"start local server with: cold-serve {CID} --base <model.gguf>"):
        bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"",
                                     url=f"http://127.0.0.1:{port}", cartridge_dir=cartridges, timeout=5)


def test_default_port_8740_used_when_url_omitted(cartridges, monkeypatch):
    seen_targets = []

    class FakeResp:
        status = 200

        def read(self, limit=-1):
            return json.dumps({
                "model": f"cold/{CID}",
                "choices": [{"message": {"content": "ok"}}],
            }).encode()

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            seen_targets.append((host, port))

        def request(self, method, path, body, headers):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    import http.client
    monkeypatch.setattr(http.client, "HTTPConnection", FakeConn)
    reply = bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"", cartridge_dir=cartridges)
    assert seen_targets == [("127.0.0.1", 8740)]
    assert reply["url"] == "http://127.0.0.1:8740/v1/chat/completions"


def test_unmatched_evidence_short_circuits_deterministically_without_llm_call(cartridges, server):
    url, seen = server
    reply = bridge.query_local_cartridge(CID, UNMATCHED, context_text="   ", url=url, cartridge_dir=cartridges)
    assert reply["answer"] == "NOT_FOUND"
    assert reply["cartridge"] == CID
    assert reply["model"] == f"cold/{CID}"
    assert seen == []


def test_manifest_prompt_profile_not_overridden_while_sidecar_and_plain_send_defaults(cartridges, server):
    url, seen = server
    _install(cartridges, "sidecar-v1", profile=PROFILE, profile_in_manifest=False)
    _install(cartridges, "plain-v1", profile=None)

    bridge.query_local_cartridge(CID, MATCHED, context_text="- queue.md:1\n  \"NATS\"", url=url, cartridge_dir=cartridges)
    signed_body = seen[-1]["body"]
    assert signed_body["model"] == f"cold/{CID}"
    assert "temperature" not in signed_body
    assert "chat_template_kwargs" not in signed_body
    assert [m["role"] for m in signed_body["messages"]] == ["user"]
    assert "Answer only from the Evidence below" in signed_body["messages"][0]["content"]

    bridge.query_local_cartridge("sidecar-v1", MATCHED, context_text="- queue.md:1\n  \"NATS\"", url=url,
                                 cartridge_dir=cartridges)
    sidecar_body = seen[-1]["body"]
    assert sidecar_body["messages"][0] == {"role": "system", "content": PROFILE["system_prompt"]}
    assert sidecar_body["temperature"] == 0.0
    assert sidecar_body["chat_template_kwargs"] == {"enable_thinking": False}

    bridge.query_local_cartridge("plain-v1", MATCHED, context_text="- queue.md:1\n  \"NATS\"", url=url,
                                 cartridge_dir=cartridges)
    plain_body = seen[-1]["body"]
    assert plain_body["messages"][0] == {"role": "system", "content": bridge.SYSTEM_PROMPT}
    assert plain_body["temperature"] == 0.0


def test_recall_cli_with_cartridge_sends_grounded_evidence_and_short_circuits_misses(store, cartridges, server, tmp_path, cli):
    url, seen = server
    done = cli(["recall", MATCHED, "--store", str(store), "--cartridge", CID, "--url", url, "--json"],
                XDG_DATA_HOME=str(tmp_path / "data"))
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert result["matched"] is True and result["quotes"]
    assert result["cartridge"]["id"] == CID and result["cartridge"]["answer"] == "NATS JetStream [queue.md]"
    assert result["cartridge"]["model"] == f"cold/{CID}" and result["cartridge"]["url"] == f"{url}/v1/chat/completions"
    body = seen[-1]["body"]
    assert body["model"] == f"cold/{CID}" and body["stream"] is False
    assert "queue.md:" in body["messages"][-1]["content"] and MATCHED in body["messages"][-1]["content"]

    before_miss = len(seen)
    missed = cli(["recall", UNMATCHED, "--store", str(store), "--cartridge", f"cold/{CID}",
                   "--cartridge-dir", str(cartridges), "--json"], COLDMEMORY_CARTRIDGE_URL=url)
    assert missed.returncode == 0, missed.stderr
    assert json.loads(missed.stdout)["cartridge"]["answer"] == "NOT_FOUND"
    assert len(seen) == before_miss

    text = cli(["recall", MATCHED, "--store", str(store), "--cartridge", CID, "--url", url,
                 "--cartridge-dir", str(cartridges)])
    assert text.returncode == 0, text.stderr
    assert text.stdout.startswith("NATS JetStream [queue.md]\n\n") and "queue.md:" in text.stdout


def test_recall_cli_reports_missing_cartridge_and_bad_url(store, cartridges, cli):
    missing = cli(["recall", MATCHED, "--store", str(store), "--cartridge", "other-v1",
                    "--cartridge-dir", str(cartridges)])
    assert missing.returncode != 0 and "cold-cartridge pull other-v1" in missing.stderr
    remote = cli(["recall", MATCHED, "--store", str(store), "--cartridge", CID, "--cartridge-dir", str(cartridges),
                   "--url", "http://169.254.169.254"])
    assert remote.returncode != 0 and "must be http://127.0.0.1:PORT" in remote.stderr


def test_python_api_with_cartridge(store, cartridges, server):
    url, seen = server
    result = coldmemory.recall(MATCHED, store=store, cartridge=CID, url=url, cartridge_dir=cartridges)
    assert result["cartridge"]["answer"] == "NATS JetStream [queue.md]" and len(seen) == 1


def test_recall_without_cartridge_is_unchanged(store, server, cli):
    _, seen = server
    result = coldmemory.recall(MATCHED, store=store)
    assert set(result) == {"query", "matched", "scope", "store", "decisions", "quotes", "raw_text", "elapsed_ms"}
    assert result["matched"] is True and any("queue.md:" in q["ref"] for q in result["quotes"])
    text = cli(["recall", MATCHED, "--store", str(store)])
    assert text.returncode == 0 and text.stdout == result["raw_text"] + "\n"
    assert "cartridge" not in json.loads(cli(["recall", MATCHED, "--store", str(store), "--json"]).stdout)
    assert seen == []
    snippet = ("import json, sys, coldmemory\n"
               f"coldmemory.recall({MATCHED!r}, store={str(store)!r})\n"
               "print(json.dumps([m for m in ('coldmemory.cartridge_bridge', 'http.client') if m in sys.modules]))")
    done = subprocess.run([sys.executable, "-c", snippet], capture_output=True, text=True, check=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"})
    assert json.loads(done.stdout) == []


def test_cartridges_command_lists_json_and_text(cartridges, tmp_path, cli):
    done = cli(["cartridges", "--json"], XDG_DATA_HOME=str(tmp_path / "data"))
    assert done.returncode == 0, done.stderr
    listed = json.loads(done.stdout)
    assert listed["dir"] == str(cartridges)
    assert [(c["id"], c["has_signature"], c["prompt_profile"]) for c in listed["cartridges"]] == [(CID, True, PROFILE)]
    text = cli(["cartridges", "--dir", str(cartridges)])
    assert text.returncode == 0, text.stderr
    assert f"{CID}  2.0 MB  signature file present  prompt profile" in text.stdout
    assert f'coldmemory recall "<question>" --cartridge {CID}' in text.stdout
    empty = cli(["cartridges", "--dir", str(tmp_path / "none")])
    assert "no ColdCartridges installed" in empty.stdout and "cold-cartridge pull" in empty.stdout


def test_bridge_declares_no_dependencies_and_imports_only_stdlib():
    import ast
    import tomllib

    assert tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"] == []
    tree = ast.parse(Path(bridge.__file__).read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom) and node.level == 0}
    assert imported and imported <= sys.stdlib_module_names
    assert bridge.default_cartridge_dir({"XDG_DATA_HOME": "/x"}) == Path("/x/coldstack/cartridges")


def test_fifo_member_empty_signature_and_bad_manifest_version_are_rejected(cartridges):
    # Wrong manifest version
    cold_v1 = _install(cartridges, "wrong-ver")
    (cold_v1 / "manifest.v2.json").write_text(json.dumps({"id": "wrong-ver", "version": 1}), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest version must be 2"):
        bridge.resolve_cartridge("wrong-ver", cartridge_dir=cartridges)

    # Empty manifest.v2.sig
    cold_empty_sig = _install(cartridges, "empty-sig")
    (cold_empty_sig / "manifest.v2.sig").write_bytes(b"")
    with pytest.raises(ValueError, match="empty manifest.v2.sig"):
        bridge.resolve_cartridge("empty-sig", cartridge_dir=cartridges)

    # FIFO in place of a required member must fail immediately (never block)
    if hasattr(os, "mkfifo"):
        cold_fifo = _install(cartridges, "fifo-member")
        target = cold_fifo / "manifest.v2.sig"
        target.unlink()
        os.mkfifo(target)
        with pytest.raises(ValueError, match="refusing .*not a symlink or special file"):
            bridge.resolve_cartridge("fifo-member", cartridge_dir=cartridges)
        assert all(c["id"] != "fifo-member" for c in bridge.list_installed_cartridges(cartridges))


def test_http_protocol_error_is_wrapped_as_value_error(cartridges, monkeypatch):
    import http.client

    class BadConn:
        def __init__(self, host, port, timeout=None):
            pass

        def request(self, method, path, body, headers):
            pass

        def getresponse(self):
            raise http.client.BadStatusLine("garbage")

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", BadConn)
    with pytest.raises(ValueError, match="local cartridge server at .* failed"):
        bridge.query_local_cartridge(CID, "q", context_text="- a.md:1\n  \"x\"", cartridge_dir=cartridges)


def test_low_max_words_preserves_complete_decision_quote_for_cartridge(store, cartridges, server):
    url, seen = server
    coldmemory.decide("queue-engine", "Production queue runs on NATS JetStream with 3 replicas and TLS.", store=store)
    result = coldmemory.recall("What runs the production queue?", store=store, max_words=40,
                               cartridge=CID, url=url, cartridge_dir=cartridges)
    assert result["matched"] is True and result["decisions"]
    sent_user = seen[-1]["body"]["messages"][-1]["content"]
    assert "NATS JetStream with 3 replicas and TLS." in sent_user
