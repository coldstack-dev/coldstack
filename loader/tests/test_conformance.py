"""Portable v2 conformance checks at the verifier and server launch boundaries."""

import struct
import tarfile
import zipfile

import pytest

from cold_cartridge import bundle, cli, serve
from cold_cartridge.gguf import read_index
from test_bundle import fails


@pytest.mark.parametrize("member,region,error", [
    ("adapter.gguf", "magic", "adapter.gguf does not match"),
    ("adapter.gguf", "tensor", "adapter.gguf does not match"),
    ("LICENSE.txt", "text", "LICENSE.txt does not match"),
    ("NOTICE.txt", "text", "NOTICE.txt does not match"),
    (bundle.MANIFEST, "release", "bad signature"),
    (bundle.SIGNATURE, "signature", "bad signature"),
])
def test_single_bit_change_fails_verification(env, member, region, error):
    path = env.make()
    target = path / member
    data = bytearray(target.read_bytes())
    offset = 0
    if region == "tensor":
        with target.open("rb") as stream:
            offset = read_index(stream, adapter=True).data_start
    elif region == "release":
        offset = data.index(b"0.1.0")
    data[offset] ^= 1
    target.write_bytes(data)
    fails(error, path, env.trust, env.base)


@pytest.mark.parametrize("size", [0, 63, 65])
def test_signature_requires_exact_size(env, size):
    path = env.make()
    sig = path / bundle.SIGNATURE
    sig.write_bytes((sig.read_bytes() + b"\0")[:size])
    snap = env.tmp / "snapshot"
    fails("must be 64 bytes", path, env.trust, env.base, into=snap)
    assert not (snap / "adapter.gguf").exists()


def test_oversized_manifest_stops_before_payload_copy(env):
    path = env.make()
    manifest = path / bundle.MANIFEST
    manifest.write_bytes(manifest.read_bytes().ljust(bundle.META_LIMIT + 1))
    snap = env.tmp / "snapshot"
    fails("manifest.v2.json is too large", path, env.trust, into=snap)
    assert not (snap / "adapter.gguf").exists()


@pytest.mark.parametrize("length,reason", [(4097, "oversized GGUF string"), (1024, "header exceeds file")])
def test_signed_adapter_metadata_length_is_checked(env, length, reason):
    path = env.make()
    adapter = path / "adapter.gguf"
    data = bytearray(adapter.read_bytes())
    struct.pack_into("<Q", data, struct.calcsize("<4sIQQ"), length)
    adapter.write_bytes(data)
    env.resign(path, lambda m: m["files"]["adapter.gguf"].update(sha256=bundle.sha256_file(adapter)))
    fails(reason, path, env.trust, env.base)


@pytest.mark.parametrize("container", ["zip", "tar.gz"])
def test_verify_accepts_only_directories_even_with_cold_suffix(env, container):
    path = env.tmp / "transport.cold"
    if container == "zip":
        with zipfile.ZipFile(path, "w"):
            pass
    else:
        with tarfile.open(path, "w:gz"):
            pass
    fails("expected a .cold bundle directory", path, env.trust, env.base)


@pytest.mark.parametrize("cid", ["", "Alpha", "-alpha", "alpha/beta", "a" * 65])
def test_signed_id_must_be_a_slug(env, cid):
    path = env.make()
    env.resign(path, lambda m: m.update(id=cid))
    fails("invalid cartridge identity", path, env.trust, env.base)


@pytest.mark.parametrize("case,reason", [
    ("version", "invalid cartridge identity"),
    ("missing-pin", "expected exactly these fields"),
    ("empty-pin", "invalid base/runtime pin"),
    ("other-base", "base model mismatch"),
    ("signature", "bad signature"),
    ("payload", "adapter.gguf does not match"),
    ("duplicate", "share the id"),
])
def test_serve_rejects_second_cartridge_before_launch(env, monkeypatch, capsys, case, reason):
    first, second = env.make("alpha"), env.make("beta")
    if case == "version":
        env.resign(second, lambda m: m.update(version=1))
    elif case == "missing-pin":
        env.resign(second, lambda m: m["base"].pop("sha256"))
    elif case == "empty-pin":
        env.resign(second, lambda m: m["base"].update(sha256=""))
    elif case == "other-base":
        env.resign(second, lambda m: m["base"].update(sha256="0" * 64))
    elif case == "signature":
        (second / bundle.SIGNATURE).write_bytes((first / bundle.SIGNATURE).read_bytes())
    elif case == "payload":
        (second / "adapter.gguf").write_bytes(b"short")
    else:
        second = first
    monkeypatch.setattr(serve, "launch", lambda *a, **kw: pytest.fail("unexpected launch"))
    code = cli.serve_main([str(first), str(second), "--trust", str(env.trust_file),
                           "--base", str(env.base), "--llama-server", str(env.runtime)])
    assert code == 1 and reason in capsys.readouterr().err


def test_serve_completes_all_private_verifications_before_launch(env, monkeypatch):
    sources = [env.make("alpha"), env.make("beta")]
    verify = bundle.verify
    events = []

    def checked(*args, **kwargs):
        result = verify(*args, **kwargs)
        assert result.base_checked and result.path != result.source
        events.append(result)
        return result

    def launch(exe, base, verified, extra, owner):
        assert events == verified and [v.source for v in verified] == sources
        assert base != env.base and base.read_bytes() == env.base.read_bytes()
        assert all(bundle.sha256_file(v.adapter) == v.manifest["files"]["adapter.gguf"]["sha256"]
                   for v in verified)
        events.append("launch")
        return None, "unused"

    monkeypatch.setattr(bundle, "verify", checked)
    monkeypatch.setattr(serve, "launch", launch)
    monkeypatch.setattr(serve.Proxy, "serve_forever", lambda self: None)
    assert cli.serve_main([*map(str, sources), "--trust", str(env.trust_file), "--port", "0",
                           "--base", str(env.base), "--llama-server", str(env.runtime)]) == 0
    assert len(events) == 3 and events[-1] == "launch"
    assert all(not v.path.exists() for v in events[:-1])
