"""Adversarial tamper, corruption, path-escape and concurrency tests for every trust boundary."""

import base64
import hashlib
import io
import json
import os
import random
import struct
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cold_cartridge import bundle, cli, gguf, receipt, scan, serve
from conftest import _string, lora, write_gguf

SEED = 20261216
HANG_SECONDS = 10


def read(data, adapter):
    return gguf.read_index(io.BytesIO(data), adapter=adapter)


def adapter_bytes(tmp_path):
    return write_gguf(tmp_path / "fuzz-adapter.gguf", lora(), adapter=True).read_bytes()


def header(n_tensors, n_fields, body=b""):
    return struct.pack("<4sIQQ", b"GGUF", 3, n_tensors, n_fields) + body


def finishes(fn, *args, **kwargs):
    """Run fn in a thread; fail instead of hanging the suite. Returns ('ok', value) or ('raised', exc)."""
    box = {}

    def target():
        try:
            box["result"] = ("ok", fn(*args, **kwargs))
        except BaseException as exc:
            box["result"] = ("raised", exc)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(HANG_SECONDS)
    assert not t.is_alive(), f"{getattr(fn, '__name__', fn)} hung for {HANG_SECONDS}s"
    return box["result"]


def fifo(path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs POSIX FIFOs")
    os.mkfifo(path)
    return path


def unblock(path):
    """Release a reader stuck on a FIFO so a failing test cannot leave a thread blocked."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
    except OSError:
        pass


# --- GGUF header: truncation, overflow and OOM traps -------------------------------------------

@pytest.mark.parametrize("adapter", [False, True])
def test_every_truncated_prefix_fails_closed(tmp_path, adapter):
    data = adapter_bytes(tmp_path)
    read(data, adapter)
    for cut in range(len(data)):
        with pytest.raises(ValueError):
            read(data[:cut], adapter)


@pytest.mark.parametrize("data", [
    b"", b"G", b"GGUF", b"GGUF\x03\x00\x00\x00", header(1, 0)[:20],
    b"FUGG" + b"\0" * 60, struct.pack("<4sI", b"GGUF", 2) + b"\0" * 40,
    struct.pack(">4sIQQ", b"GGUF", 3, 1, 0),
])
def test_tiny_and_wrong_headers_fail_closed(data):
    for adapter in (False, True):
        with pytest.raises(ValueError):
            read(data, adapter)


TOO_BIG = (1 << 64) - 1


@pytest.mark.parametrize("data", [
    header(TOO_BIG, 0),
    header(1, TOO_BIG),
    header(0, 0),
    header(65537, 0),
    header(1, 1, _string("k") + struct.pack("<IQ", 8, TOO_BIG)),
    header(1, 1, struct.pack("<Q", TOO_BIG)),
    header(1, 1, struct.pack("<Q", 1 << 40)),
    header(1, 1, _string("k") + struct.pack("<IIQ", 9, 8, TOO_BIG)),
    header(1, 1, _string("k") + struct.pack("<IIQ", 9, 8, 1_999_999)),
    header(1, 1, _string("k") + struct.pack("<IIQ", 9, 0, TOO_BIG)),
    header(1, 1, _string("k") + struct.pack("<IIQ", 9, 10, 64_000_000)),
    header(1, 1, _string("k") + struct.pack("<IIQ", 9, 9, 1)),
    header(1, 1, _string("k") + struct.pack("<I", 13)),
    header(1, 0, _string("t") + struct.pack("<I", TOO_BIG & 0xFFFFFFFF)),
    header(1, 0, _string("t") + struct.pack("<I", 0)),
    header(1, 0, _string("t") + struct.pack("<I2QIQ", 2, 1 << 62, 1 << 62, 0, 0)),
    header(1, 0, _string("t") + struct.pack("<I2QIQ", 2, 0, 4, 0, 0)),
    header(1, 0, _string("t") + struct.pack("<I2QIQ", 2, 4, 4, 0, TOO_BIG)),
    header(1, 1, _string("general.alignment") + struct.pack("<II", 4, 0)),
    header(1, 1, _string("general.alignment") + struct.pack("<II", 4, 3)),
    header(1, 1, _string("general.alignment") + struct.pack("<II", 4, 1 << 31)),
    header(1, 1, _string("general.alignment") + struct.pack("<IQ", 10, 32)),
    header(1, 1, _string("split.count") + struct.pack("<IH", 2, 2)),
])
def test_oversized_counts_and_lengths_fail_without_allocating(data):
    for adapter in (False, True):
        kind, value = finishes(read, data + b"\0" * 256, adapter)
        assert kind == "raised" and type(value) is ValueError, value


def test_declared_tensor_size_overflow_is_rejected(tmp_path):
    data = bytearray(adapter_bytes(tmp_path))
    first_dim = data.index(b"lora_a") + len("lora_a") + 4
    data[first_dim:first_dim + 8] = struct.pack("<Q", 1 << 62)
    for adapter in (False, True):
        with pytest.raises(ValueError):
            read(bytes(data), adapter)
    path = tmp_path / "overflow.gguf"
    path.write_bytes(bytes(data))
    with pytest.raises(ValueError):
        scan.scan_gguf(path)


# --- Bit flips and random mutations ------------------------------------------------------------

def test_every_bit_flip_in_adapter_never_crashes_the_parser(tmp_path):
    data = adapter_bytes(tmp_path)
    for pos in range(len(data)):
        for bit in range(8):
            mutated = bytearray(data)
            mutated[pos] ^= 1 << bit
            for adapter in (False, True):
                try:
                    read(bytes(mutated), adapter)
                except ValueError:
                    pass


def test_magic_and_version_flips_are_rejected(tmp_path):
    data = adapter_bytes(tmp_path)
    for pos in range(8):
        for bit in range(8):
            mutated = bytearray(data)
            mutated[pos] ^= 1 << bit
            with pytest.raises(ValueError, match="GGUF v3"):
                read(bytes(mutated), True)


def test_seeded_random_mutations_only_raise_value_errors(tmp_path):
    rng = random.Random(SEED)
    data = adapter_bytes(tmp_path)
    path = tmp_path / "mutant.gguf"
    for n in range(400):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            op, pos = rng.randrange(4), rng.randrange(len(mutated))
            if op == 0:
                mutated[pos] = rng.randrange(256)
            elif op == 1:
                del mutated[pos:pos + rng.randint(1, 16)]
            elif op == 2:
                mutated[pos:pos] = rng.randbytes(rng.randint(1, 16))
            else:
                mutated[pos:pos + 8] = struct.pack("<Q", rng.choice([0, 1, 1 << 31, 1 << 63, TOO_BIG]))
        for adapter in (False, True):
            try:
                read(bytes(mutated), adapter)
            except ValueError:
                pass
        if n % 4 == 0:
            path.write_bytes(bytes(mutated))
            try:
                scan.scan_gguf(path, compute_sha256=False)
            except ValueError:
                pass


def test_payload_bit_flip_is_caught_by_signed_sha256(env):
    good = env.make()
    data = (good / "adapter.gguf").read_bytes()
    index = read(data, True)
    for pos in range(index.data_start, len(data), 7):
        mutated = bytearray(data)
        mutated[pos] ^= 0x01
        (good / "adapter.gguf").write_bytes(bytes(mutated))
        with pytest.raises(bundle.BundleError, match="signed size and SHA-256"):
            bundle.verify(good, env.trust)
    (good / "adapter.gguf").write_bytes(data)
    bundle.verify(good, env.trust)


@pytest.mark.parametrize("member", sorted(bundle.MEMBERS))
def test_every_byte_flip_in_every_member_is_rejected(env, member):
    good = env.make()
    path = good / member
    original = path.read_bytes()
    for pos in range(len(original)):
        mutated = bytearray(original)
        mutated[pos] ^= 1 << (pos % 8)
        path.write_bytes(bytes(mutated))
        with pytest.raises(bundle.BundleError):
            bundle.verify(good, env.trust)
    path.write_bytes(original)
    assert bundle.verify(good, env.trust).manifest["id"] == "alpha"


@pytest.mark.parametrize("member", sorted(bundle.MEMBERS))
def test_truncated_or_extended_members_are_rejected(env, member):
    good = env.make()
    path = good / member
    original = path.read_bytes()
    for data in (b"", original[:1], original[:-1], original + b"\0", original + original):
        path.write_bytes(data)
        with pytest.raises(bundle.BundleError):
            bundle.verify(good, env.trust)
    path.write_bytes(original)


# --- Forged or mismatched manifests -----------------------------------------------------------

def _set(*keys_and_value):
    *path, value = keys_and_value

    def mutate(m):
        target = m
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return mutate


@pytest.mark.parametrize("mutate", [
    _set("registers", ["voice"]),
    _set("kind", "voice"),
    _set("id", "beta"),
    _set("creator", "mallory"),
    _set("files", "adapter.gguf", "sha256", "0" * 64),
    _set("files", "NOTICE.txt", "bytes", 1),
    _set("base", "sha256", "f" * 64),
])
def test_unsigned_manifest_edits_fail_signature(env, mutate):
    good = env.make()
    manifest = json.loads((good / bundle.MANIFEST).read_bytes())
    mutate(manifest)
    (good / bundle.MANIFEST).write_bytes(bundle.encode(manifest))
    with pytest.raises(bundle.BundleError, match="bad signature|no trusted key"):
        bundle.verify(good, env.trust)


def test_creator_swap_to_another_trusted_creator_is_rejected(env):
    good = env.make()
    other = Ed25519PrivateKey.generate()
    env.trust["mallory"] = [other.public_key()]
    env.resign(good, _set("creator", "mallory"))
    with pytest.raises(bundle.BundleError, match="bad signature"):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("mutate,message", [
    (_set("files", "adapter.gguf", "sha256", "0" * 64), "signed size and SHA-256"),
    (_set("files", "adapter.gguf", "bytes", 1), "signed size and SHA-256"),
    (_set("files", "adapter.gguf", "bytes", 10 ** 30), "maximum allowed size"),
    (_set("files", "adapter.gguf", "bytes", -1), "invalid member descriptor"),
    (_set("files", "adapter.gguf", "bytes", True), "invalid member descriptor"),
    (_set("files", "adapter.gguf", "bytes", 1.5), "invalid member descriptor"),
    (_set("files", "adapter.gguf", "sha256", "A" * 64), "invalid member descriptor"),
    (_set("files", "adapter.gguf", "sha256", None), "invalid member descriptor"),
    (_set("files", "extra.bin", {"bytes": 1, "sha256": "0" * 64}), "expected exactly these fields"),
    (lambda m: m["files"].pop("NOTICE.txt"), "expected exactly these fields"),
    (lambda m: m.pop("base"), "expected exactly these fields"),
    (_set("license", "rights_sha256", "0" * 64), "rights_sha256"),
    (_set("base", "architecture", "llama"), "architecture differs"),
    (_set("version", True), "identity"),
    (_set("version", 3), "identity"),
    (_set("type", "coldvoice-cartridge "), "identity"),
    (_set("plugins", [{"id": "p", "version": "1.0.0", "sha256": "0" * 64}] * 2), "plugin"),
    (_set("registers", []), "registers"),
    (_set("registers", ["a", "a"]), "registers"),
])
def test_signed_but_inconsistent_manifests_are_rejected(env, mutate, message):
    good = env.make()
    env.resign(good, mutate)
    with pytest.raises(bundle.BundleError, match=message):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("raw", [
    b'{"type":"a","type":"b"}',
    b'{"x":NaN}',
    b'{"x":Infinity}',
    b"[" * 100_000 + b"]" * 100_000,
    b'{"x":' + b"9" * 5000 + b"}",
    b"\xff\xfe{}",
    b"\xef\xbb\xbf{}",
    b"",
    b"null",
    b"[]",
])
def test_malformed_signed_manifest_json_fails_closed(env, raw):
    good = env.make()
    (good / bundle.MANIFEST).write_bytes(raw)
    (good / bundle.SIGNATURE).write_bytes(env.key.sign(raw))
    with pytest.raises(bundle.BundleError):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("sig", [b"", b"\0" * 63, b"\0" * 64, b"\0" * 65, b"\xff" * 64])
def test_missing_short_or_forged_signature_is_rejected(env, sig):
    good = env.make()
    (good / bundle.SIGNATURE).write_bytes(sig)
    with pytest.raises(bundle.BundleError, match="64 bytes|bad signature"):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("change", ["delete-signature", "delete-manifest", "extra-file", "extra-dir", "hidden-file"])
def test_missing_or_unexpected_members_are_rejected(env, change):
    good = env.make()
    if change == "delete-signature":
        (good / bundle.SIGNATURE).unlink()
    elif change == "delete-manifest":
        (good / bundle.MANIFEST).unlink()
    elif change == "extra-file":
        (good / "payload.sh").write_text("#!/bin/sh\n")
    elif change == "extra-dir":
        (good / "cache").mkdir()
    else:
        (good / ".adapter.gguf").write_bytes(b"x")
    with pytest.raises(bundle.BundleError, match="missing or unexpected member"):
        bundle.verify(good, env.trust)


def test_swapping_manifests_between_cartridges_is_caught(env):
    other = write_gguf(env.tmp / "other.gguf", lora(a=(5, 3), b=(3, 7)), adapter=True)
    alpha, beta = env.make("alpha"), env.make("beta", adapter_path=other)
    for name in (bundle.MANIFEST, bundle.SIGNATURE):
        (beta / name).write_bytes((alpha / name).read_bytes())
    with pytest.raises(bundle.BundleError, match="adapter.gguf does not match"):
        bundle.verify(beta, env.trust)


# --- Path traversal and symlink escape ---------------------------------------------------------

TRAVERSAL = ["../../etc/passwd", "..", ".", "a/b", "a\\b", "..\\..\\x", "a\x00b", "C:\\x", "/etc/passwd",
             "a/../b", "A", "-a", "a" * 65, "", " alpha", "alpha\n", "ａ"]


@pytest.mark.parametrize("value", TRAVERSAL)
@pytest.mark.parametrize("field", ["id", "creator"])
def test_traversal_in_signed_identity_is_rejected(env, field, value):
    good = env.make()
    env.trust[value] = env.trust["tester"]
    env.resign(good, _set(field, value))
    with pytest.raises(bundle.BundleError, match="identity"):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("value", TRAVERSAL)
def test_traversal_in_plugin_and_architecture_is_rejected(env, value):
    good = env.make()
    env.resign(good, _set("plugins", [{"id": value, "version": "1.0.0", "sha256": "0" * 64}]))
    with pytest.raises(bundle.BundleError, match="plugin"):
        bundle.verify(good, env.trust)
    env.resign(good, _set("plugins", []))
    env.resign(good, _set("base", "architecture", value))
    with pytest.raises(bundle.BundleError, match="base/runtime pin"):
        bundle.verify(good, env.trust)


@pytest.mark.parametrize("value", TRAVERSAL)
@pytest.mark.parametrize("field", ["id", "creator"])
def test_traversal_in_pack_card_is_rejected(env, field, value):
    out = env.tmp / "bundles" / "x.cold"
    with pytest.raises(bundle.BundleError):
        env.make(out=out, card=dict(env.card(), **{field: value}))
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize("member", sorted(bundle.MEMBERS))
def test_member_symlink_to_identical_outside_file_is_rejected(env, member):
    good = env.make()
    outside = env.tmp / f"outside-{member}"
    outside.write_bytes((good / member).read_bytes())
    (good / member).unlink()
    (good / member).symlink_to(outside)
    with pytest.raises(bundle.BundleError, match="regular file"):
        bundle.verify(good, env.trust)


def test_member_symlink_to_etc_passwd_is_rejected(env):
    good = env.make()
    (good / "NOTICE.txt").unlink()
    (good / "NOTICE.txt").symlink_to("../../../../../../../../etc/passwd")
    with pytest.raises(bundle.BundleError, match="regular file"):
        bundle.verify(good, env.trust)


def test_bundle_directory_symlink_is_rejected(env):
    good = env.make()
    link = env.tmp / "link.cold"
    link.symlink_to(good, target_is_directory=True)
    with pytest.raises(bundle.BundleError, match="expected a .cold bundle directory"):
        bundle.verify(link, env.trust)


@pytest.mark.parametrize("name", ["alpha", "alpha.cold/..", "alpha.cold\x00", "alpha.gguf"])
def test_bad_bundle_paths_are_rejected(env, name):
    env.make()
    with pytest.raises(bundle.BundleError):
        bundle.verify(env.tmp / "bundles" / name, env.trust)


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_special_file_members_fail_fast(env, kind):
    good = env.make()
    (good / "LICENSE.txt").unlink()
    if kind == "fifo":
        fifo(good / "LICENSE.txt")
    else:
        (good / "LICENSE.txt").mkdir()
    try:
        status, value = finishes(bundle.verify, good, env.trust)
    finally:
        unblock(good / "LICENSE.txt")
    assert status == "raised" and isinstance(value, bundle.BundleError), value


@pytest.mark.parametrize("kind", ["fifo", "directory", "missing"])
def test_special_base_fails_fast_with_a_typed_error(env, kind):
    good = env.make()
    base = env.tmp / "special-base.gguf"
    if kind == "fifo":
        fifo(base)
    elif kind == "directory":
        base.mkdir()
    try:
        status, value = finishes(bundle.verify, good, env.trust, base)
    finally:
        unblock(base)
    assert status == "raised" and isinstance(value, bundle.BundleError), value


def test_special_base_fails_fast_in_the_verify_cli(env, capsys):
    good = env.make()
    base = fifo(env.tmp / "pipe.gguf")
    timer = threading.Timer(HANG_SECONDS, unblock, [base])
    timer.start()
    try:
        code = cli.verify([str(good), "--trust", str(env.trust_file), "--base", str(base)])
    finally:
        timer.cancel()
    assert code == 1
    assert "regular file" in capsys.readouterr().err


@pytest.mark.parametrize("raw", ["../base.gguf", "x/../../base.gguf", ""])
def test_trusted_store_rejects_traversal(raw):
    with pytest.raises(bundle.BundleError):
        bundle.check_trusted_store(raw)


def test_staged_base_symlink_to_fifo_fails_fast(env):
    target = fifo(env.tmp / "pipe")
    link = env.tmp / "base-link.gguf"
    link.symlink_to(target)
    work = env.tmp / "work"
    work.mkdir()
    try:
        status, value = finishes(bundle.stage_base, link, work)
    finally:
        unblock(target)
    assert status == "raised" and isinstance(value, bundle.BundleError), value


# --- Receipts: artifact path escapes and special files -----------------------------------------

def _signed_receipt(tmp_path, files):
    key = Ed25519PrivateKey.generate()
    payload = {
        "schema_version": receipt.SCHEMA_VERSION,
        "issued_at": "2026-12-16T00:00:00Z",
        "adapter": {"id": "a", "tier": "9b", "base_model": "base", "files": files},
        "attestation": {"issuer": "self", "certification_level": "self-attested",
                        "key_id": receipt.compute_key_id(key.public_key()), "revocation_url": None},
        "metrics": {},
    }
    envelope = {"payload": payload, "signature": {
        "algorithm": "ed25519",
        "public_key_b64": base64.b64encode(receipt.pubkey_raw_bytes(key.public_key())).decode(),
        "signature_b64": base64.b64encode(key.sign(receipt.canonical_json_bytes(payload))).decode()}}
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path


SECRET = b"secret outside the artifacts dir\n"
SECRET_META = {"bytes": len(SECRET), "sha256": hashlib.sha256(SECRET).hexdigest()}


@pytest.mark.parametrize("rel", ["../secret.txt", "../../secret.txt", "/etc/passwd", "a/../../secret.txt",
                                 "..\\secret.txt", "a\\..\\..\\secret.txt", "secret.txt\x00.gguf",
                                 "./secret.txt", "a//b", ""])
def test_receipt_artifact_traversal_is_rejected(tmp_path, rel):
    (tmp_path / "secret.txt").write_bytes(SECRET)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    res = receipt.verify_receipt(_signed_receipt(tmp_path, {rel: SECRET_META}), artifacts_dir=artifacts)
    assert res["status"] == "FAIL" and res["files_verified"] == 0
    assert any(e.startswith("UNSAFE_ARTIFACT_PATH") for e in res["errors"]), res["errors"]


@pytest.mark.parametrize("link", ["leaf", "dir"])
def test_receipt_artifact_symlink_escape_is_rejected(tmp_path, link):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(SECRET)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    if link == "leaf":
        (artifacts / "secret.txt").symlink_to(outside / "secret.txt")
        rel = "secret.txt"
    else:
        (artifacts / "sub").symlink_to(outside, target_is_directory=True)
        rel = "sub/secret.txt"
    res = receipt.verify_receipt(_signed_receipt(tmp_path, {rel: SECRET_META}), artifacts_dir=artifacts)
    assert res["status"] == "FAIL" and res["files_verified"] == 0
    assert any(e.startswith("UNSAFE_OR_UNREADABLE_ARTIFACT") for e in res["errors"]), res["errors"]


def test_receipt_artifact_fifo_fails_fast(tmp_path):
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    fifo(artifacts / "adapter.gguf")
    path = _signed_receipt(tmp_path, {"adapter.gguf": SECRET_META})
    try:
        status, res = finishes(receipt.verify_receipt, path, artifacts_dir=artifacts)
    finally:
        unblock(artifacts / "adapter.gguf")
    assert status == "ok" and res["status"] == "FAIL"
    assert any(e.startswith("UNSAFE_ARTIFACT_FILE") for e in res["errors"]), res["errors"]


@pytest.mark.parametrize("which", ["receipt", "revocation_list"])
def test_receipt_inputs_that_are_fifos_fail_fast(tmp_path, which):
    path = _signed_receipt(tmp_path, {"adapter.gguf": SECRET_META})
    pipe = fifo(tmp_path / "pipe.json")
    kwargs = {"revocation_list_path": pipe} if which == "revocation_list" else {}
    try:
        status, res = finishes(receipt.verify_receipt, pipe if which == "receipt" else path, **kwargs)
    finally:
        unblock(pipe)
    assert status == "ok" and res["status"] == "FAIL", res


def test_oversized_receipt_is_rejected_without_reading_it_all(tmp_path):
    path = tmp_path / "huge.json"
    with open(path, "wb") as f:
        f.truncate(64 << 20)
    res = receipt.verify_receipt(path)
    assert res["status"] == "FAIL" and "too large" in " ".join(res["errors"])


def test_seeded_receipt_byte_flips_never_crash(tmp_path):
    rng = random.Random(SEED)
    path = _signed_receipt(tmp_path, {"adapter.gguf": SECRET_META})
    original = path.read_bytes()
    for _ in range(300):
        mutated = bytearray(original)
        mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        path.write_bytes(bytes(mutated))
        res = receipt.verify_receipt(path)
        if bytes(mutated) != original:
            assert res["status"] in ("PASS", "FAIL")


# --- Concurrency -------------------------------------------------------------------------------

def run_threads(n, fn):
    results, barrier = [None] * n, threading.Barrier(n)

    def worker(i):
        barrier.wait()
        try:
            results[i] = ("ok", fn(i))
        except BaseException as exc:
            results[i] = ("raised", exc)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
        assert not t.is_alive(), "worker thread hung"
    return results


def test_concurrent_verify_of_one_bundle_agrees_and_leaves_no_temp(env, monkeypatch):
    scratch = env.tmp / "scratch"
    scratch.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(scratch))
    good = env.make()
    expected = bundle.verify(good, env.trust, env.base).revision
    results = run_threads(16, lambda i: [bundle.verify(good, env.trust, env.base).revision for _ in range(4)])
    assert all(kind == "ok" and set(value) == {expected} for kind, value in results), results
    assert list(scratch.iterdir()) == []


def test_concurrent_verify_while_adapter_is_tampered_never_passes_bad_bytes(env):
    good = env.make()
    path = good / "adapter.gguf"
    original = path.read_bytes()
    signed = bundle.parse((good / bundle.MANIFEST).read_bytes())["files"]["adapter.gguf"]["sha256"]
    bad = bytearray(original)
    bad[-1] ^= 0xFF
    stop = threading.Event()

    def tamper():
        rng = random.Random(SEED)
        while not stop.is_set():
            choice = rng.randrange(3)
            if choice == 0:
                tmp = env.tmp / ".swap"
                tmp.write_bytes(bytes(bad))
                os.replace(tmp, path)
            elif choice == 1:
                with open(path, "r+b") as f:
                    f.seek(rng.randrange(len(original)))
                    f.write(b"\xAA")
                    f.truncate(rng.randrange(len(original)))
            else:
                tmp = env.tmp / ".swap"
                tmp.write_bytes(original)
                os.replace(tmp, path)

    writer = threading.Thread(target=tamper, daemon=True)
    writer.start()

    def check(i):
        outcomes = []
        for n in range(15):
            into = env.tmp / "into" / f"{i}-{n}"
            into.parent.mkdir(exist_ok=True)
            try:
                v = bundle.verify(good, env.trust, into=into)
            except bundle.BundleError:
                outcomes.append("rejected")
                continue
            assert bundle.sha256_file(v.adapter) == signed
            outcomes.append("passed")
        return outcomes

    try:
        results = run_threads(8, check)
    finally:
        stop.set()
        writer.join(10)
    assert all(kind == "ok" for kind, _ in results), [v for k, v in results if k != "ok"]


def test_concurrent_pack_to_one_output_has_one_winner_and_no_partials(env):
    out = env.tmp / "bundles" / "alpha.cold"
    out.parent.mkdir()
    results = run_threads(12, lambda i: env.make(out=out))
    winners = [v for kind, v in results if kind == "ok"]
    losers = [v for kind, v in results if kind == "raised"]
    assert len(winners) == 1, results
    assert all(isinstance(e, bundle.BundleError) and "already exists" in str(e) for e in losers), losers
    assert sorted(p.name for p in out.parent.iterdir()) == ["alpha.cold"]
    assert bundle.verify(out, env.trust, env.base).manifest["id"] == "alpha"


def test_concurrent_pack_of_distinct_cartridges(env):
    results = run_threads(8, lambda i: env.make(f"c{i}"))
    assert all(kind == "ok" for kind, _ in results), results
    for i in range(8):
        bundle.verify(env.tmp / "bundles" / f"c{i}.cold", env.trust, env.base)
    assert not list((env.tmp / "bundles").glob(".*"))


def test_failed_pack_leaves_no_partial_stage(env):
    bad = env.tmp / "bad.gguf"
    bad.write_bytes(adapter_bytes(env.tmp)[:-1])
    results = run_threads(6, lambda i: env.make(f"bad{i}", adapter_path=bad))
    assert all(kind == "raised" and isinstance(v, bundle.BundleError) for kind, v in results), results
    assert list((env.tmp / "bundles").iterdir()) == []


def test_concurrent_verify_and_serve_plans(env):
    a, b = env.make("alpha"), env.make("beta")
    trust = str(env.trust_file)

    def call(i):
        verified = cli._verify_all([a, b], trust, env.base)
        return sorted(serve.routes(verified)), serve.server_command("llama-server", env.base, verified, "127.0.0.1", 0)[:3]

    expected = call(0)
    assert run_threads(10, call) == [("ok", expected)] * 10


def test_concurrent_scan_and_index_of_one_file(tmp_path):
    path = write_gguf(tmp_path / "shared.gguf", lora(), adapter=True)
    expected = scan.scan_gguf(path)["sha256"]

    def work(i):
        with open(path, "rb") as f:
            gguf.read_index(f, adapter=True)
        return scan.scan_gguf(path)["sha256"]

    results = run_threads(12, work)
    assert results == [("ok", expected)] * 12
