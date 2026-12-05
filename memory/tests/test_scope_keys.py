import json
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from coldmemory import scope_keys
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import Server


@pytest.fixture
def pilot(tmp_path):
    keys = {s: scope_keys.generate(tmp_path, s) for s in ("public", "private", "support")}
    docs = tmp_path / "news"
    docs.mkdir()
    (docs / "entry.md").write_text("# Routing\n\nThe route is amber.")
    source = parse_source(f"notion:{docs}")
    return keys, source, tmp_path / "store"


def compile_for(pilot, scope, signer=None):
    keys, source, store = pilot
    return compile_bundle(store, "news", [source], scope, sign_key=keys[signer or scope] / "sign.pem",
                          policy={"mosaics": []})


def test_scope_key_generation_and_no_overwrite(pilot):
    keys, _, _ = pilot
    pubs = {scope_keys.public_der(folder / "trust.pem") for folder in keys.values()}
    assert len(pubs) == len(keys)
    for folder in keys.values():
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        assert stat.S_IMODE((folder / "sign.pem").stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        scope_keys.generate(keys["public"].parent, "public")


def test_trust_map_rejects_missing_extra_and_reused_material(pilot, tmp_path):
    keys, _, _ = pilot
    pub = keys["public"] / "trust.pem"
    alias = tmp_path / "alias.pem"
    shutil.copy(pub, alias)
    for bindings in ([], [f"public={pub}"], [f"public={pub}", f"support={alias}"],
                     [f"public={pub}", f"public={pub}"], [f"other={pub}"]):
        with pytest.raises(ValueError):
            scope_keys.anchors(bindings, {"public", "support"})


def test_other_algorithms_are_rejected(tmp_path):
    key = tmp_path / "ec.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-out", str(key)], check=True)
    with pytest.raises(ValueError, match="Ed25519"):
        scope_keys.sign({"scope": "public"}, key)


def test_scope_and_payload_are_authenticated(pilot):
    keys, _, _ = pilot
    bundle = compile_for(pilot, "private")
    anchor = scope_keys.public_der(keys["private"] / "trust.pem")
    scope_keys.verify(bundle.manifest, {"private": anchor})
    for field, value in (("scope", "public"), ("sources", []), ("files", {})):
        modified = bundle.manifest | {field: value}
        with pytest.raises(ValueError):
            scope_keys.verify(modified, {modified["scope"]: anchor})


def test_copied_private_bundle_and_wrong_signer_fail_on_stdio(pilot, tmp_path):
    keys, _, store = pilot
    bundle = compile_for(pilot, "private")
    copied = tmp_path / "copied"
    shutil.copytree(store, copied)

    def start(root, scope):
        return subprocess.run([sys.executable, "-m", "coldmemory.mcp_server", "--store", str(root),
                               "--scope", scope, "--trust-key", f"{scope}={keys[scope] / 'trust.pem'}"],
                              input='{"jsonrpc":"2.0","id":1,"method":"ping"}\n', capture_output=True, text=True)

    assert json.loads(start(copied, "private").stdout)["result"] == {}
    denied = start(copied, "public")
    assert denied.returncode == 2 and not denied.stdout
    manifest = copied / "news" / bundle.revision / "memory.json"
    manifest.write_text(json.dumps(bundle.manifest | {"scope": "public"}))
    assert start(copied, "public").returncode == 2
    compile_for(pilot, "public", signer="private")
    assert start(store, "public").returncode == 2
    compile_for(pilot, "public")
    assert json.loads(start(store, "public").stdout)["result"] == {}


def test_signed_query_uses_only_approved_source_bytes(pilot):
    keys, source, store = pilot
    compile_for(pilot, "support")
    server = Server(store, ["support"], trust_keys=[f"support={keys['support'] / 'trust.pem'}"])
    assert "amber" in server.memory_ask("What is the route?")
    (Path(source.root) / "entry.md").write_text("# Routing\n\nThe route is violet.")
    (Path(source.root) / "later.md").write_text("# Later\n\nThe route is copper.")
    response = server.memory_ask("What is the route?") + server.memory_locate("route") + server.memory_status()
    assert all(word not in response for word in ("violet", "copper", "later.md"))


def test_unsigned_requires_explicit_private_local_mode(pilot):
    keys, source, store = pilot
    compile_bundle(store, "news", [source])
    with pytest.raises(ValueError):
        Server(store)
    with pytest.raises(ValueError):
        Server(store, ["public"], local_unsigned=True)
    with pytest.raises(ValueError):
        Server(store, trust_keys=[f"private={keys['private'] / 'trust.pem'}"])
    assert "news" in Server(store, local_unsigned=True).memory_list_cartridges()


def test_signed_compile_cli_and_ask(pilot, tmp_path):
    keys, source, store = pilot
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"mosaics": []}))
    common = ["--store", str(store), "--id", "news", "--scope", "public"]
    subprocess.run([sys.executable, "-m", "coldmemory", "compile", *common, "--source", f"notion:{source.root}",
                    "--policy", str(policy), "--sign-key", str(keys["public"] / "sign.pem")],
                   capture_output=True, text=True, check=True)
    answer = subprocess.run([sys.executable, "-m", "coldmemory", "ask", *common, "--trust-key",
                             f"public={keys['public'] / 'trust.pem'}", "What is the route?"],
                            capture_output=True, text=True, check=True)
    assert "amber" in answer.stdout
