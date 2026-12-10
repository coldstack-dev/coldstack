import hashlib
import json
import os
import shutil
import stat
import struct
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cold_cartridge import bundle
from cold_cartridge.gguf import read_index
from conftest import TARGET, lora, write_gguf


def fails(match, *args, **kwargs):
    with pytest.raises(bundle.BundleError, match=match):
        bundle.verify(*args, **kwargs)


def test_pack_then_verify_round_trip(env):
    path = env.make()
    assert sorted(os.listdir(path)) == sorted(bundle.MEMBERS)
    v = bundle.verify(path, env.trust, env.base)
    raw = (path / bundle.MANIFEST).read_bytes()
    assert v.revision == hashlib.sha256(raw).hexdigest()
    assert v.base_checked is True
    m = v.manifest
    assert (m["id"], m["creator"], m["version"], m["base"]["architecture"]) == ("alpha", "tester", 2, "qwen35")
    assert m["base"]["sha256"] == bundle.sha256_file(env.base)
    assert m["files"]["adapter.gguf"] == {"bytes": env.adapter.stat().st_size,
                                          "sha256": bundle.sha256_file(env.adapter)}
    assert m["license"]["rights_sha256"] == m["files"]["NOTICE.txt"]["sha256"]
    assert len((path / bundle.SIGNATURE).read_bytes()) == 64
    assert bundle.verify(path, env.trust).base_checked is False


def test_modified_adapter_byte_is_rejected(env):
    path = env.make()
    data = bytearray((path / "adapter.gguf").read_bytes())
    data[-1] ^= 1
    (path / "adapter.gguf").write_bytes(bytes(data))
    fails("adapter.gguf does not match its signed size and SHA-256", path, env.trust)


def test_modified_notice_is_rejected(env):
    path = env.make()
    (path / "NOTICE.txt").write_text("Trained on something else.\n")
    fails("NOTICE.txt does not match", path, env.trust)


def test_signature_from_another_key_is_rejected(env):
    path = env.make()
    raw = (path / bundle.MANIFEST).read_bytes()
    (path / bundle.SIGNATURE).write_bytes(Ed25519PrivateKey.generate().sign(raw))
    fails("bad signature", path, env.trust)


def test_manifest_edit_without_resigning_is_rejected(env):
    path = env.make()
    raw = (path / bundle.MANIFEST).read_bytes()
    (path / bundle.MANIFEST).write_bytes(raw.replace(b'"release":"0.1.0"', b'"release":"9.9.9"'))
    fails("bad signature", path, env.trust)


def test_untrusted_creator_is_rejected(env):
    path = env.make()
    other = env.tmp / "other.pub"
    other.write_text("someone-else " + "ab" * 32 + "\n")
    fails("no trusted key for creator 'tester'", path, bundle.load_trust(other))


@pytest.mark.parametrize("member", sorted(bundle.MEMBERS))
def test_missing_member_is_rejected(env, member):
    path = env.make()
    (path / member).unlink()
    fails(f"missing=\\['{member}'\\]", path, env.trust)


def test_extra_member_such_as_a_training_script_is_rejected(env):
    path = env.make()
    (path / "train.py").write_text("print('closed recipe')\n")
    fails(r"unexpected=\['train.py'\]", path, env.trust)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinked_member_is_rejected(env):
    path = env.make()
    (path / "NOTICE.txt").unlink()
    (path / "NOTICE.txt").symlink_to(env.base)
    fails("NOTICE.txt must be a regular file", path, env.trust)


def test_path_traversal_in_signed_manifest_is_rejected(env):
    path = env.make()
    env.resign(path, lambda m: m["files"].__setitem__("../NOTICE.txt", m["files"].pop("NOTICE.txt")))
    fails("expected exactly these fields: adapter.gguf LICENSE.txt NOTICE.txt", path, env.trust)


def test_duplicate_manifest_key_is_rejected(env):
    path = env.make()
    raw = (path / bundle.MANIFEST).read_bytes().replace(b'{"base"', b'{"id":"evil","base"', 1)
    (path / bundle.MANIFEST).write_bytes(raw)
    (path / bundle.SIGNATURE).write_bytes(env.key.sign(raw))
    fails("duplicate JSON key", path, env.trust)


def test_base_model_mismatch_is_rejected(env):
    path = env.make()
    other = write_gguf(env.tmp / "other-base.gguf", [(TARGET, (5, 7))], strings=[("general.name", "other")])
    fails("base model mismatch", path, env.trust, other)
    with pytest.raises(bundle.BundleError) as unnamed:
        bundle.verify(path, env.trust, other)
    assert f"SHA-256 {bundle.sha256_file(env.base)[:16]}" in str(unnamed.value)
    assert bundle.PINNED_BASE_NAME not in str(unnamed.value)
    env.resign(path, lambda m: m["base"].update(sha256=bundle.PINNED_BASE_SHA256))
    with pytest.raises(bundle.BundleError, match="base model mismatch.*Qwen3.5-9B-Q4_K_M.gguf, SHA-256 03b74727a860a563"):
        bundle.verify(path, env.trust, env.base)


def test_adapter_shape_that_differs_from_base_is_rejected(env):
    wrong = write_gguf(env.tmp / "wrong.gguf", lora(a=(6, 2)), adapter=True)
    fails("adapter shape differs from base", env.make(adapter_path=wrong), env.trust, env.base)


def test_adapter_targeting_missing_tensor_is_rejected(env):
    wrong = write_gguf(env.tmp / "wrong.gguf", lora(target="blk.9.ffn_up.weight"), adapter=True)
    fails("adapter targets a tensor the base lacks", env.make(adapter_path=wrong), env.trust, env.base)


def test_adapter_architecture_must_match_base(env):
    llama = write_gguf(env.tmp / "llama.gguf", lora(), adapter=True, arch="llama")
    path = env.make(adapter_path=llama)
    fails("adapter architecture differs from the base model", path, env.trust, env.base)


@pytest.mark.parametrize("notice, why", [
    (f"Data from {Path('/home') / 'example' / 'notes.txt'}", "local absolute path"),
    (r"Data from D:\vault\set", "Windows absolute path"),
    *((f"Mirror at {first}.{second}.7.7", "private IP address")
      for first, second in [(10, 1), (100, 64), (100, 100), (100, 127)]),
    *((f"Mirror at example.{suffix}", "internal hostname") for suffix in ["internal", "ts.net"]),
])
def test_pack_refuses_private_paths_and_hosts(env, notice, why):
    out = env.tmp / "bundles" / "alpha.cold"
    with pytest.raises(bundle.BundleError, match=why):
        env.make(notice=notice, out=out)
    assert not out.exists() and not out.with_name("alpha.cold.partial").exists()


def test_pack_refuses_operator_deny_pattern(env):
    with pytest.raises(bundle.BundleError, match="denied pattern"):
        env.make(notice="Project embargoed-widget.\n", deny=[r"embargoed-\w+"])


def test_pack_allows_public_urls(env):
    path = env.make(notice="Base: https://huggingface.co/Qwen/Qwen3.5-9B (Apache-2.0)\n")
    assert bundle.verify(path, env.trust).manifest["id"] == "alpha"


def test_adapter_metadata_with_private_path_needs_strip(env):
    leaky = write_gguf(env.tmp / "leaky.gguf", lora(), adapter=True,
                       strings=[("general.base_model.0.name", "D:\\models\\cache\\snapshot")])
    with pytest.raises(bundle.BundleError, match="(?s)adapter metadata general.base_model.0.name.*--strip-metadata"):
        env.make(adapter_path=leaky)
    path = env.make(adapter_path=leaky, strip_metadata=True)
    v = bundle.verify(path, env.trust, env.base)
    with open(leaky, "rb") as a, open(v.adapter, "rb") as b:
        old, new = read_index(a, adapter=True), read_index(b, adapter=True)
        a.seek(old.data_start)
        b.seek(new.data_start)
        assert a.read() == b.read()
    assert "general.base_model.0.name" not in new.fields
    assert {k: new.fields[k] for k in ("general.architecture", "adapter.type")} == {
        "general.architecture": "qwen35", "adapter.type": "lora"}
    assert abs(new.fields["adapter.lora.alpha"] - 8.0) < 1e-6
    assert [t.shape for t in new.tensors.values()] == [t.shape for t in old.tensors.values()]


def test_pack_refuses_a_full_model_as_adapter(env):
    with pytest.raises(bundle.BundleError, match="not a GGUF LoRA adapter"):
        env.make(adapter_path=env.base)


def test_pack_refuses_unknown_card_fields(env):
    with pytest.raises(bundle.BundleError, match="card needs"):
        env.make(card=env.card(training_script="train.py"))


def test_pack_refuses_existing_output(env):
    path = env.make()
    with pytest.raises(bundle.BundleError, match="already exists"):
        env.make(out=path)


def test_verify_requires_cold_directory(env):
    path = env.make()
    renamed = path.with_name("alpha.zip")
    shutil.move(path, renamed)
    fails("expected a .cold bundle directory", renamed, env.trust)


def test_trust_file_rejects_malformed_lines(env):
    bad = env.tmp / "bad.pub"
    bad.write_text("tester not-hex\n")
    with pytest.raises(bundle.BundleError, match="bad.pub:1"):
        bundle.load_trust(bad)


def test_manifest_matches_published_schema_fields(env):
    m = bundle.verify(env.make(), env.trust).manifest
    schema = json.loads((Path(__file__).parent.parent / "manifest.v2.schema.json").read_text())
    assert set(m) == set(schema["required"])
    assert set(schema["required"]) <= set(schema["properties"])
    assert set(schema["properties"]) - set(schema["required"]) == {"eval_receipt", "pipeline"}
    assert set(m["files"]) == set(schema["properties"]["files"]["required"])


def test_adapter_changed_after_hashing_never_reaches_the_runtime(env, monkeypatch):
    path = env.make()
    evil = write_gguf(env.tmp / "evil.gguf", lora(), adapter=True, alpha=99.0)
    real = bundle.read_index

    def swap_then_read(stream, **kwargs):
        shutil.copyfile(evil, path / "adapter.gguf")
        return real(stream, **kwargs)

    monkeypatch.setattr(bundle, "read_index", swap_then_read)
    v = bundle.verify(path, env.trust, env.base, env.tmp / "snapshot")
    assert v.path == env.tmp / "snapshot" and v.source == path
    assert bundle.sha256_file(v.adapter) == v.manifest["files"]["adapter.gguf"]["sha256"]
    assert read_index(open(v.adapter, "rb"), adapter=True).fields["adapter.lora.alpha"] == 8.0


@pytest.mark.skipif(os.name == "nt", reason="hard links and modes")
def test_in_place_edit_through_a_hard_link_does_not_change_the_snapshot(env):
    path = env.make()
    alias = env.tmp / "alias.gguf"
    os.link(path / "adapter.gguf", alias)
    v = bundle.verify(path, env.trust, env.base, env.tmp / "snapshot")
    with open(alias, "r+b") as f:
        f.seek(-1, os.SEEK_END)
        f.write(b"\xff")
    assert bundle.sha256_file(v.adapter) == v.manifest["files"]["adapter.gguf"]["sha256"]
    assert stat.S_IMODE(os.stat(v.path).st_mode) == 0o700


def test_staged_base_is_a_private_copy(env):
    (env.tmp / "work").mkdir()
    staged = bundle.stage_base(env.base, env.tmp / "work")
    original = staged.read_bytes()
    env.base.write_bytes(b"changed")
    assert staged.read_bytes() == original != env.base.read_bytes()


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership checks")
def test_base_in_place_needs_a_trusted_read_only_store(env):
    store = env.tmp / "store"
    store.mkdir(mode=0o755)
    base = store / "base.gguf"
    shutil.copyfile(env.base, base)
    with pytest.raises(bundle.BundleError, match="not a trusted immutable base"):
        bundle.stage_base(base, env.tmp, in_place=True)
    base.chmod(0o444)
    assert bundle.stage_base(base, env.tmp, in_place=True) == base
    os.link(base, store / "alias.gguf")
    with pytest.raises(bundle.BundleError, match="not a trusted immutable base"):
        bundle.stage_base(base, env.tmp, in_place=True)
    (store / "alias.gguf").unlink()
    store.chmod(0o777)
    with pytest.raises(bundle.BundleError, match="can be changed by other users"):
        bundle.stage_base(base, env.tmp, in_place=True)
    store.chmod(0o755)


def test_pack_leaves_an_unrelated_partial_directory_alone(env):
    unrelated = env.tmp / "bundles" / "alpha.cold.partial"
    unrelated.mkdir(parents=True)
    (unrelated / "keep.txt").write_text("someone else's work")
    path = env.make()
    assert (unrelated / "keep.txt").read_text() == "someone else's work"
    assert bundle.verify(path, env.trust).manifest["id"] == "alpha"
    assert sorted(p.name for p in path.parent.iterdir()) == ["alpha.cold", "alpha.cold.partial"]


def test_concurrent_packs_to_one_output_publish_exactly_once(env):
    out = env.tmp / "bundles" / "alpha.cold"
    out.parent.mkdir()
    results = []

    def one():
        try:
            env.make(out=out)
            results.append("ok")
        except (bundle.BundleError, OSError) as exc:
            results.append(type(exc).__name__)

    threads = [threading.Thread(target=one) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert bundle.verify(out, env.trust, env.base).manifest["id"] == "alpha"
    assert [p.name for p in out.parent.iterdir()] == ["alpha.cold"]


def test_pack_signs_the_adapter_bytes_it_scanned(env, monkeypatch):
    live = env.tmp / "live.gguf"
    shutil.copyfile(env.adapter, live)
    leaky = write_gguf(env.tmp / "leaky.gguf", lora(), adapter=True,
                       strings=[("general.source.url", "file://corpus/pairs.jsonl")])
    real = bundle.read_index

    def read_then_swap(stream, **kwargs):
        index = real(stream, **kwargs)
        shutil.copyfile(leaky, live)
        return index

    monkeypatch.setattr(bundle, "read_index", read_then_swap)
    path = env.make(adapter_path=live)
    assert (path / "adapter.gguf").read_bytes() == env.adapter.read_bytes()


def test_adapter_metadata_must_be_valid_utf8(env):
    bad = write_gguf(env.tmp / "bad.gguf", lora(), adapter=True, strings=[("general.name", b"caf\xe9")])
    with pytest.raises(bundle.BundleError, match="not valid UTF-8"):
        env.make(adapter_path=bad, strip_metadata=True)


def test_adapter_tensor_names_must_be_canonical(env):
    odd = write_gguf(env.tmp / "odd.gguf", lora(target="blk.0.Attn Q.weight"), adapter=True)
    with pytest.raises(bundle.BundleError, match="non-canonical tensor name"):
        env.make(adapter_path=odd)


@pytest.mark.parametrize("kind, payload", [(8, b"\x01\x00\x00\x00\x00\x00\x00\x00x"), (4, struct.pack("<I", 7))])
def test_retained_quantization_version_is_type_and_value_checked(env, kind, payload):
    odd = write_gguf(env.tmp / "odd.gguf", lora(), adapter=True,
                     fields=[("general.quantization_version", kind, payload)])
    with pytest.raises(bundle.BundleError, match="quantization_version"):
        env.make(adapter_path=odd, strip_metadata=True)


def test_metadata_keys_are_scanned_without_strip(env):
    leaky = write_gguf(env.tmp / "leaky.gguf", lora(), adapter=True, strings=[("file://corpus", "x")])
    with pytest.raises(bundle.BundleError, match="(?s)adapter metadata key: file URL.*--strip-metadata"):
        env.make(adapter_path=leaky)
    stripped = bundle.verify(env.make(adapter_path=leaky, strip_metadata=True), env.trust, env.base)
    assert "file://corpus" not in read_index(open(stripped.adapter, "rb"), adapter=True).fields


def test_strip_rewrites_padding_as_zeros_and_keeps_tensor_bytes(env):
    dirty = write_gguf(env.tmp / "dirty.gguf", lora(), adapter=True, pad=b"\xaa")
    path = env.make(adapter_path=dirty, strip_metadata=True)
    with open(dirty, "rb") as a, open(path / "adapter.gguf", "rb") as b:
        old, new = read_index(a, adapter=True), read_index(b, adapter=True)
        a.seek(old.data_start)
        b.seek(new.data_start)
        old_data, new_data = a.read(), b.read()
    assert b"\xaa" in old_data and b"\xaa" not in new_data
    for tensor in old.tensors.values():
        length = 2 * tensor.shape[0] * tensor.shape[1]
        assert new_data[tensor.offset:tensor.offset + length] == old_data[tensor.offset:tensor.offset + length]
        assert new_data[tensor.offset + length:tensor.offset + length + (-length % 32)].strip(b"\0") == b""


def test_rights_digest_must_match_the_signed_notice(env):
    path = env.make()
    env.resign(path, lambda m: m["license"].__setitem__("rights_sha256", "ab" * 32))
    fails("rights_sha256 must equal the SHA-256 of NOTICE.txt", path, env.trust)


def test_failed_keygen_leaves_no_orphan_secret(env):
    (env.tmp / "taken.pub").write_text("already here\n")
    with pytest.raises(FileExistsError):
        bundle.generate_key("tester", env.tmp / "taken.key", env.tmp / "taken.pub")
    assert not (env.tmp / "taken.key").exists()
    assert (env.tmp / "taken.pub").read_text() == "already here\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks and ownership checks")
def test_base_in_place_rejects_parent_traversal_across_symlink(env):
    trusted = env.tmp / "trusted"
    trusted.mkdir(mode=0o755)
    safe = trusted / "base.gguf"
    shutil.copyfile(env.base, safe)
    safe.chmod(0o444)
    evil_parent = env.tmp / "evil"
    evil_sub = evil_parent / "sub"
    evil_sub.mkdir(parents=True)
    evil_base = evil_parent / "base.gguf"
    evil_base.write_bytes(b"writable-untrusted-base")
    (trusted / "link").symlink_to(evil_sub)
    traversal = trusted / "link" / ".." / "base.gguf"
    assert traversal.read_bytes() == b"writable-untrusted-base"
    with pytest.raises(bundle.BundleError, match="traversal"):
        bundle.stage_base(traversal, env.tmp, in_place=True)
    assert bundle.stage_base(safe, env.tmp, in_place=True) == safe.resolve()


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFOs")
@pytest.mark.parametrize("member", [bundle.MANIFEST, "adapter.gguf"])
def test_verify_rejects_fifo_member_without_blocking(env, member):
    path = env.make()
    (path / member).unlink()
    os.mkfifo(path / member)
    outcome = []

    def run():
        try:
            bundle.verify(path, env.trust)
        except BaseException as exc:
            outcome.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=2.0)
    assert not thread.is_alive(), f"verify blocked opening FIFO {member}"
    assert outcome and isinstance(outcome[0], bundle.BundleError)
    assert "must be a regular file" in str(outcome[0])


def test_verify_authenticates_signature_before_copying_payloads(env):
    path = env.make()
    raw = (path / bundle.MANIFEST).read_bytes()
    (path / bundle.SIGNATURE).write_bytes(Ed25519PrivateKey.generate().sign(raw))
    snap = env.tmp / "snap-bad-sig"
    with pytest.raises(bundle.BundleError, match="bad signature"):
        bundle.verify(path, env.trust, into=snap)
    for name in bundle.PAYLOAD:
        assert not (snap / name).exists()


def test_verify_bounds_payload_copy_to_signed_size(env):
    path = env.make()
    signed_size = (path / "NOTICE.txt").stat().st_size
    (path / "NOTICE.txt").write_bytes(b"x" * (2 << 20))
    snap = env.tmp / "snap-over-size"
    with pytest.raises(bundle.BundleError, match="NOTICE.txt does not match"):
        bundle.verify(path, env.trust, into=snap)
    assert (snap / "NOTICE.txt").stat().st_size <= signed_size


def test_verify_enforces_payload_storage_policy(env, monkeypatch):
    path = env.make()
    monkeypatch.setitem(bundle.PAYLOAD_LIMITS, "adapter.gguf", 64)
    snap = env.tmp / "snap-policy"
    with pytest.raises(bundle.BundleError, match="exceeds the maximum allowed size"):
        bundle.verify(path, env.trust, into=snap)
    assert not (snap / "adapter.gguf").exists()


def test_pack_rejects_adapter_missing_architecture(env):
    no_arch = env.tmp / "no-arch.gguf"
    from conftest import ALIGN, _string
    fields = [
        ("general.type", 8, _string("adapter")),
        ("adapter.type", 8, _string("lora")),
        ("adapter.lora.alpha", 6, struct.pack("<f", 8.0)),
    ]
    tensors = lora()
    out = bytearray(struct.pack("<4sIQQ", b"GGUF", 3, len(tensors), len(fields)))
    for key, kind, payload in fields:
        out += _string(key) + struct.pack("<I", kind) + payload
    offset, blobs = 0, []
    for n, (name, shape) in enumerate(tensors):
        out += _string(name) + struct.pack("<I", len(shape)) + struct.pack(f"<{len(shape)}Q", *shape)
        out += struct.pack("<IQ", 1, offset)
        length = 2 * shape[0] * shape[1]
        blob = bytes((n + i) % 251 for i in range(length)) + b"\0" * (-length % ALIGN)
        blobs.append(blob)
        offset += len(blob)
    out += b"\0" * (-len(out) % ALIGN)
    for blob in blobs:
        out += blob
    no_arch.write_bytes(bytes(out))
    with pytest.raises(bundle.BundleError, match="general.architecture"):
        env.make(adapter_path=no_arch)


def test_pack_enforces_shared_payload_and_manifest_limits(env, monkeypatch):
    exact_text = ("public notice line\n" * (bundle.TEXT_LIMIT // 19 + 1))[:bundle.TEXT_LIMIT]
    assert len(exact_text.encode("utf-8")) == bundle.TEXT_LIMIT

    ok_notice = env.make("exact-notice", notice=exact_text, out=env.tmp / "bundles" / "exact-notice.cold")
    assert bundle.verify(ok_notice, env.trust, env.base).manifest["files"]["NOTICE.txt"]["bytes"] == bundle.TEXT_LIMIT

    over_notice_out = env.tmp / "bundles" / "over-notice.cold"
    with pytest.raises(bundle.BundleError, match=f"NOTICE.txt exceeds the maximum allowed size of {bundle.TEXT_LIMIT}"):
        env.make("over-notice", notice=exact_text + "x", out=over_notice_out)
    assert not over_notice_out.exists()

    orig_license = env.license.read_text()
    try:
        env.license.write_text(exact_text)
        ok_license = env.make("exact-license", out=env.tmp / "bundles" / "exact-license.cold")
        assert bundle.verify(ok_license, env.trust, env.base).manifest["files"]["LICENSE.txt"]["bytes"] == bundle.TEXT_LIMIT

        env.license.write_text(exact_text + "x")
        over_license_out = env.tmp / "bundles" / "over-license.cold"
        with pytest.raises(bundle.BundleError, match=f"LICENSE.txt exceeds the maximum allowed size of {bundle.TEXT_LIMIT}"):
            env.make("over-license", out=over_license_out)
        assert not over_license_out.exists()
    finally:
        env.license.write_text(orig_license)

    adapter_size = env.adapter.stat().st_size
    monkeypatch.setitem(bundle.PAYLOAD_LIMITS, "adapter.gguf", adapter_size)
    ok_adapter = env.make("exact-adapter", out=env.tmp / "bundles" / "exact-adapter.cold")
    assert bundle.verify(ok_adapter, env.trust, env.base).manifest["files"]["adapter.gguf"]["bytes"] == adapter_size

    monkeypatch.setitem(bundle.PAYLOAD_LIMITS, "adapter.gguf", adapter_size - 1)
    over_adapter_out = env.tmp / "bundles" / "over-adapter.cold"
    with pytest.raises(bundle.BundleError, match=f"adapter.gguf exceeds the maximum allowed size of {adapter_size - 1}"):
        env.make("over-adapter", out=over_adapter_out)
    assert not over_adapter_out.exists()

    monkeypatch.setitem(bundle.PAYLOAD_LIMITS, "adapter.gguf", bundle.ADAPTER_LIMIT)
    manifest_size = (ok_adapter / bundle.MANIFEST).stat().st_size
    monkeypatch.setattr(bundle, "META_LIMIT", manifest_size)
    ok_manifest = env.make("exact-adapter", out=env.tmp / "bundles" / "exact-manifest.cold")
    assert bundle.verify(ok_manifest, env.trust, env.base).manifest["id"] == "exact-adapter"

    monkeypatch.setattr(bundle, "META_LIMIT", manifest_size - 1)
    over_manifest_out = env.tmp / "bundles" / "over-manifest.cold"
    with pytest.raises(bundle.BundleError, match=f"manifest.v2.json exceeds the maximum allowed size of {manifest_size - 1}"):
        env.make("exact-adapter", out=over_manifest_out)
    assert not over_manifest_out.exists()
