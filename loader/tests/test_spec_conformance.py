import hashlib
import io
import json
import os
import shutil
import struct
import tarfile

import pytest

from cold_cartridge import bundle, cli, conformance, receipt
from conftest import TARGET, lora, write_gguf
from test_eval_receipt import _sample_receipt

IDS = [f"COLD-{n:03d}" for n in range(1, 20)]


def certify(env, path, **kw):
    return conformance.certify(path, trust=env.trust, **kw)


def statuses(rep):
    return {r["id"]: r["status"] for r in rep["clauses"]}


def failed(rep):
    return {r["id"] for r in rep["clauses"] if r["status"] == "FAIL"}


def details(rep, cid):
    return " ".join(next(r for r in rep["clauses"] if r["id"] == cid)["details"])


def rewrite(env, path, name, data):
    (path / name).write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()

    def mutate(m):
        m["files"][name] = {"bytes": len(data), "sha256": digest}
        if name == "NOTICE.txt":
            m["license"]["rights_sha256"] = digest
    env.resign(path, mutate)


def resign_raw(env, path, raw):
    (path / bundle.MANIFEST).write_bytes(raw)
    (path / bundle.SIGNATURE).write_bytes(env.key.sign(raw))


def make_tar(src, out, extra=()):
    with tarfile.open(out, "w:gz") as tf:
        tf.add(src, arcname=src.name, recursive=False)
        for name in sorted(os.listdir(src)):
            tf.add(src / name, arcname=f"{src.name}/{name}")
        for info, data in extra:
            tf.addfile(info, io.BytesIO(data) if data is not None else None)
    return out


def entry(name, data=b"x", kind=tarfile.REGTYPE, **attrs):
    info = tarfile.TarInfo(name)
    info.type, info.size, info.mode = kind, len(data) if kind == tarfile.REGTYPE else 0, 0o644
    for key, value in attrs.items():
        setattr(info, key, value)
    return info, data if kind == tarfile.REGTYPE else None


@pytest.fixture
def good(env):
    return env.make()


def test_registry_has_nineteen_numbered_clauses():
    assert [c[0] for c in conformance.CLAUSES] == IDS
    assert all(c[2] for c in conformance.CLAUSES)


def test_clean_bundle_passes_every_clause(env, good):
    rep = certify(env, good)
    assert rep["status"] == "CONFORMANT"
    assert rep["passed"] == rep["total"] == 19
    assert set(statuses(rep).values()) == {"PASS"}


def test_clean_bundle_passes_strict_with_revocation_list(env, good):
    rep = certify(env, good, strict=True, revoked=set())
    assert rep["status"] == "CONFORMANT", failed(rep)


def test_clean_tarball_passes_every_clause(env, good):
    rep = certify(env, make_tar(good, env.tmp / "alpha.cold.tar.gz"))
    assert rep["status"] == "CONFORMANT", [(r["id"], r["details"]) for r in rep["clauses"] if r["details"]]


def test_001_directory_name_must_match_manifest_id(env, good):
    moved = good.rename(good.with_name("beta.cold"))
    rep = certify(env, moved)
    assert "COLD-001" in failed(rep)
    assert "does not match manifest id" in details(rep, "COLD-001")


def test_001_directory_must_end_in_cold(env, good):
    moved = good.rename(good.with_name("alpha"))
    assert "COLD-001" in failed(certify(env, moved))


def test_001_symlinked_bundle_is_rejected(env, good):
    link = env.tmp / "links" / "alpha.cold"
    link.parent.mkdir()
    link.symlink_to(good)
    assert "COLD-001" in failed(certify(env, link))


def test_001_tar_path_traversal(env, good):
    tar = make_tar(good, env.tmp / "alpha.cold.tar.gz", [entry("../evil.txt")])
    rep = certify(env, tar)
    assert "COLD-001" in failed(rep)
    assert "unsafe entry path" in details(rep, "COLD-001")
    assert not (env.tmp / "evil.txt").exists()


def test_001_tar_absolute_and_backslash_paths(env, good):
    tar = make_tar(good, env.tmp / "alpha.cold.tar.gz",
                   [entry("/etc/evil"), entry("alpha.cold\\NOTICE.txt")])
    rep = certify(env, tar)
    assert details(rep, "COLD-001").count("unsafe entry path") == 2


def test_001_tar_symlink_and_device_entries(env, good):
    tar = make_tar(good, env.tmp / "alpha.cold.tar.gz", [
        entry("alpha.cold/link", kind=tarfile.SYMTYPE, linkname="/etc/passwd"),
        entry("alpha.cold/fifo", kind=tarfile.FIFOTYPE)])
    rep = certify(env, tar)
    assert details(rep, "COLD-001").count("link, device or FIFO") == 2


def test_001_tar_nested_directory_and_duplicates(env, good):
    tar = make_tar(good, env.tmp / "alpha.cold.tar.gz", [
        entry("alpha.cold/sub", kind=tarfile.DIRTYPE), entry("alpha.cold/NOTICE.txt", b"dup")])
    text = details(certify(env, tar), "COLD-001")
    assert "nested directory" in text and "duplicate entry" in text


def test_001_tar_oversized_entry_is_bounded(env, good):
    big = tarfile.TarInfo("alpha.cold/NOTICE.txt")
    big.size = bundle.TEXT_LIMIT + 1
    with tarfile.open(env.tmp / "alpha.cold.tar.gz", "w:gz") as tf:
        tf.addfile(big, io.BytesIO(b"a" * big.size))
    rep = certify(env, env.tmp / "alpha.cold.tar.gz")
    assert "exceeds its size limit" in details(rep, "COLD-001")


def test_001_tar_not_gzip(env):
    bad = env.tmp / "alpha.cold.tar.gz"
    bad.write_bytes(b"not a gzip file")
    rep = certify(env, bad)
    assert "unreadable archive" in details(rep, "COLD-001")
    assert rep["status"] == "NON_CONFORMANT"


def test_002_stray_file(env, good):
    (good / ".DS_Store").write_bytes(b"junk")
    rep = certify(env, good)
    assert failed(rep) == {"COLD-002"}
    assert "unexpected member: .DS_Store" in details(rep, "COLD-002")


def test_002_missing_member(env, good):
    (good / "NOTICE.txt").unlink()
    rep = certify(env, good)
    assert "missing member: NOTICE.txt" in details(rep, "COLD-002")


def test_002_tar_unknown_member(env, good):
    tar = make_tar(good, env.tmp / "alpha.cold.tar.gz", [entry("alpha.cold/payload.sh", b"#!/bin/sh\n")])
    rep = certify(env, tar)
    assert {"COLD-001", "COLD-002"} <= failed(rep)


def test_003_symlinked_member(env, good):
    copy = env.tmp / "outside-license.txt"
    shutil.copy(good / "LICENSE.txt", copy)
    (good / "LICENSE.txt").unlink()
    (good / "LICENSE.txt").symlink_to(copy)
    rep = certify(env, good)
    assert "COLD-003" in failed(rep)
    assert "LICENSE.txt is not a regular file" in details(rep, "COLD-003")


def test_003_hard_linked_member(env, good):
    os.link(good / "NOTICE.txt", env.tmp / "notice-link")
    rep = certify(env, good)
    assert failed(rep) == {"COLD-003"}


def test_003_fifo_member(env, good):
    (good / "NOTICE.txt").unlink()
    os.mkfifo(good / "NOTICE.txt")
    assert "COLD-003" in failed(certify(env, good))


def test_004_world_writable_member(env, good):
    os.chmod(good / "NOTICE.txt", 0o666)
    rep = certify(env, good)
    assert failed(rep) == {"COLD-004"}
    assert "world-writable" in details(rep, "COLD-004")


def test_004_executable_and_setuid_member(env, good):
    os.chmod(good / "LICENSE.txt", 0o4755)
    text = details(certify(env, good), "COLD-004")
    assert "executable" in text and "setuid" in text


def test_004_tar_header_modes(env, good):
    os.chmod(good / "adapter.gguf", 0o777)
    rep = certify(env, make_tar(good, env.tmp / "alpha.cold.tar.gz"))
    assert failed(rep) == {"COLD-004"}


def test_005_duplicate_json_key(env, good):
    raw = (good / bundle.MANIFEST).read_bytes()
    resign_raw(env, good, b'{"kind":"voice",' + raw[1:])
    rep = certify(env, good)
    assert "COLD-005" in failed(rep)
    assert "duplicate JSON key" in details(rep, "COLD-005")


def test_005_non_finite_number(env, good):
    raw = (good / bundle.MANIFEST).read_bytes()
    resign_raw(env, good, b'{"nan":NaN,' + raw[1:])
    assert "COLD-005" in failed(certify(env, good))


def test_005_not_utf8(env, good):
    resign_raw(env, good, b"\xff\xfe{}")
    assert "COLD-005" in failed(certify(env, good))


def test_006_unknown_field(env, good):
    env.resign(good, lambda m: m.update(extra=1))
    rep = certify(env, good)
    assert failed(rep) == {"COLD-006"}


def test_006_wrong_version(env, good):
    env.resign(good, lambda m: m.update(version=3))
    assert failed(certify(env, good)) == {"COLD-006"}


@pytest.mark.parametrize("release", ["1.0", "01.2.3", "1.2.3-beta", 1])
def test_007_invalid_semver(env, good, release):
    env.resign(good, lambda m: m.update(release=release))
    rep = certify(env, good)
    assert "COLD-007" in failed(rep)
    assert failed(rep) <= {"COLD-006", "COLD-007"}


def test_008_license_not_utf8(env, good):
    rewrite(env, good, "LICENSE.txt", b"\xff\xfe license")
    rep = certify(env, good)
    assert failed(rep) == {"COLD-008"}
    assert "LICENSE.txt is not UTF-8 text" in details(rep, "COLD-008")


def test_008_disallowed_license(env, good):
    env.resign(good, lambda m: m["license"].update(adapter="GPL-3.0"))
    rep = certify(env, good)
    assert "COLD-008" in failed(rep)
    assert "GPL-3.0" in details(rep, "COLD-008")


def test_008_blank_notice(env, good):
    rewrite(env, good, "NOTICE.txt", b"   \n")
    assert failed(certify(env, good)) == {"COLD-008"}


def test_009_tampered_payload(env, good):
    data = bytearray((good / "LICENSE.txt").read_bytes())
    data[0] ^= 1
    (good / "LICENSE.txt").write_bytes(bytes(data))
    rep = certify(env, good)
    assert failed(rep) == {"COLD-009"}


def test_009_truncated_adapter(env, good):
    data = (good / "adapter.gguf").read_bytes()
    (good / "adapter.gguf").write_bytes(data[:-32])
    assert "COLD-009" in failed(certify(env, good))


def test_010_corrupted_signature(env, good):
    sig = bytearray((good / bundle.SIGNATURE).read_bytes())
    sig[0] ^= 1
    (good / bundle.SIGNATURE).write_bytes(bytes(sig))
    rep = certify(env, good)
    assert failed(rep) == {"COLD-010", "COLD-011"}


def test_010_wrong_length_signature(env, good):
    (good / bundle.SIGNATURE).write_bytes(b"\0" * 63)
    assert "63 bytes" in details(certify(env, good), "COLD-010")


def test_010_untrusted_signer(env, good):
    bundle.generate_key("tester", env.tmp / "other.key", env.tmp / "other.pub")
    rep = conformance.certify(good, trust=bundle.load_trust(env.tmp / "other.pub"))
    assert "COLD-010" in failed(rep)


def test_011_revoked_signer(env, good):
    key_id = receipt.compute_key_id(env.key.public_key())
    rep = certify(env, good, revoked={key_id})
    assert failed(rep) == {"COLD-011"}
    assert key_id in details(rep, "COLD-011")


def test_011_strict_requires_revocation_list(env, good):
    rep = certify(env, good, strict=True)
    assert failed(rep) == {"COLD-011"}


def test_012_not_gguf(env, good):
    rewrite(env, good, "adapter.gguf", b"NOTGGUF" + b"\0" * 64)
    rep = certify(env, good)
    assert "COLD-012" in failed(rep)
    assert "GGUF v3" in details(rep, "COLD-012")


def test_012_header_over_bounds(env, good):
    data = bytearray((good / "adapter.gguf").read_bytes())
    data[8:16] = struct.pack("<Q", 1 << 40)
    rewrite(env, good, "adapter.gguf", bytes(data))
    assert "invalid GGUF table size" in details(certify(env, good), "COLD-012")


def test_012_not_a_lora(env, good):
    model = write_gguf(env.tmp / "model.gguf", lora(), arch="qwen35")
    rewrite(env, good, "adapter.gguf", model.read_bytes())
    assert "COLD-012" in failed(certify(env, good))


def test_013_chat_template_in_lora(env, good):
    adapter = write_gguf(env.tmp / "tpl.gguf", lora(), adapter=True,
                         strings=[("tokenizer.chat_template", "{{ messages }}")])
    rewrite(env, good, "adapter.gguf", adapter.read_bytes())
    rep = certify(env, good)
    assert failed(rep) == {"COLD-013"}
    assert "lora_contains_chat_template" in details(rep, "COLD-013")


def test_013_strict_fails_on_medium_findings(env, good):
    adapter = write_gguf(env.tmp / "meta.gguf", lora(), adapter=True, strings=[("custom.note", "hello")])
    rewrite(env, good, "adapter.gguf", adapter.read_bytes())
    assert "COLD-013" not in failed(certify(env, good))
    assert "COLD-013" in failed(certify(env, good, strict=True, revoked=set()))


def test_014_incomplete_lora_pair(env, good):
    adapter = write_gguf(env.tmp / "half.gguf", [(TARGET + ".lora_a", (5, 2))], adapter=True)
    rewrite(env, good, "adapter.gguf", adapter.read_bytes())
    rep = certify(env, good)
    assert failed(rep) == {"COLD-014"}
    assert "incomplete LoRA pair" in details(rep, "COLD-014")


def test_014_rank_mismatch(env, good):
    adapter = write_gguf(env.tmp / "rank.gguf", lora(a=(5, 2), b=(3, 7)), adapter=True)
    rewrite(env, good, "adapter.gguf", adapter.read_bytes())
    assert "rank differs" in details(certify(env, good), "COLD-014")


@pytest.mark.parametrize("leak", ["data from /home/alice/corpus", "C:\\Users\\bob\\data", "file:///srv/x"])
def test_015_absolute_path_in_notice(env, good, leak):
    rewrite(env, good, "NOTICE.txt", f"Trained on {leak}.\n".encode())
    rep = certify(env, good)
    assert failed(rep) == {"COLD-015"}


def test_015_absolute_path_in_adapter_metadata(env, good):
    adapter = write_gguf(env.tmp / "p.gguf", lora(), adapter=True, strings=[("general.name", "/home/alice/run")])
    rewrite(env, good, "adapter.gguf", adapter.read_bytes())
    assert "COLD-015" in failed(certify(env, good))


@pytest.mark.parametrize("leak", ["contact alice@example.com", "key sk-" + "ant-abcdefghijklmnopqrstuv0123",
                                  "token ghp_" + "a" * 36, "AKIA" + "ABCDEFGHIJKLMNOP",
                                  "-----BEGIN OPENSSH " + "PRIVATE KEY-----"])
def test_016_secret_in_notice(env, good, leak):
    rewrite(env, good, "NOTICE.txt", f"Notice: {leak}\n".encode())
    rep = certify(env, good)
    assert failed(rep) == {"COLD-016"}
    assert leak not in details(rep, "COLD-016") or len(leak) <= 12


@pytest.mark.parametrize("leak", ["built on gpu01.internal", "mirror at 192.168.1.20", "node box.tail1234.ts.net"])
def test_017_internal_host_in_notice(env, good, leak):
    rewrite(env, good, "NOTICE.txt", f"{leak}\n".encode())
    rep = certify(env, good)
    assert failed(rep) == {"COLD-017"}


def test_018_placeholder_base_hash(env, good):
    env.resign(good, lambda m: m["base"].update(sha256="0" * 64))
    rep = certify(env, good)
    assert failed(rep) == {"COLD-018"}


def test_018_base_equals_runtime(env, good):
    env.resign(good, lambda m: m["base"].update(runtime_sha256=m["base"]["sha256"]))
    assert failed(certify(env, good)) == {"COLD-018"}


def test_018_parent_is_own_file(env, good):
    env.resign(good, lambda m: m.update(parent_sha256=m["files"]["adapter.gguf"]["sha256"]))
    assert failed(certify(env, good)) == {"COLD-018"}


def test_019_architecture_mismatch(env, good):
    env.resign(good, lambda m: m["base"].update(architecture="llama"))
    rep = certify(env, good)
    assert failed(rep) == {"COLD-019"}
    assert "llama" in details(rep, "COLD-019")


def test_every_clause_has_a_targeted_violation_test():
    names = " ".join(n for n in globals() if n.startswith("test_"))
    for n in range(1, 20):
        assert f"test_{n:03d}_" in names


def test_cli_exit_codes_and_formats(env, good, capsys):
    trust = str(env.trust_file)
    assert cli.main(["certify", str(good), "--trust", trust]) == 0
    assert "CONFORMANT (19/19 clauses)" in capsys.readouterr().out
    assert cli.main(["certify", str(good), "--trust", trust, "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == "CONFORMANT" and len(rep["clauses"]) == 19
    assert cli.main(["certify", str(good), "--trust", trust, "--format", "markdown"]) == 0
    md = capsys.readouterr().out
    assert "| COLD-019 |" in md and "img.shields.io/badge/.cold%20v2-CONFORMANT" in md
    (good / "stray").write_text("x")
    assert cli.main(["certify", str(good), "--trust", trust, "--markdown"]) == 1
    assert "❌ FAIL: unexpected member: stray" in capsys.readouterr().out


def test_cli_bad_usage_exits_2(env, good, capsys):
    assert cli.main(["certify", str(env.tmp / "nope.cold"), "--trust", str(env.trust_file)]) == 2
    bad = env.tmp / "bad.pub"
    bad.write_text("not a trust line\n")
    assert cli.main(["certify", str(good), "--trust", str(bad)]) == 2
    revoked = env.tmp / "revoked.json"
    revoked.write_text("[]")
    assert cli.main(["certify", str(good), "--trust", str(env.trust_file), "--revoked", str(revoked)]) == 2
    assert cli.main(["certify", str(good), "--trust", str(env.trust_file), "--json", "--markdown"]) == 2


def test_cli_revoked_file(env, good, capsys):
    revoked = env.tmp / "revoked.json"
    revoked.write_text(json.dumps({"revoked_key_ids": [receipt.compute_key_id(env.key.public_key())]}))
    assert cli.main(["certify", str(good), "--trust", str(env.trust_file), "--revoked", str(revoked)]) == 1


def test_text_report_escapes_terminal_controls(env, good):
    (good / "evil\x1b[2Jname").write_text("x")
    text = conformance.format_text(certify(env, good))
    assert "\x1b" not in text


def test_markdown_escapes_table_pipes(env, good):
    (good / "a|b").write_text("x")
    md = conformance.format_markdown(certify(env, good))
    assert "a\\|b" in md


def test_certify_uses_the_bundled_keys_by_default(good, capsys):
    assert cli.main(["certify", str(good)]) == 1
    assert "no trusted key for creator 'tester'" in capsys.readouterr().out


def test_010_embedded_receipt_must_be_certified_by_a_pinned_key(env):
    good = env.make()
    env.resign(good, lambda m: m.update(eval_receipt=_sample_receipt(
        env.key.public_key(), issuer="coldstack.dev", certification_level="coldstack-certified",
        revocation_url="https://coldstack.dev/revocations.json")))
    assert "not in certified_key_ids" in details(certify(env, good), "COLD-010")
    pinned = certify(env, good, certified_key_ids={bundle.public_key_id(env.key.public_key())})
    assert pinned["status"] == "CONFORMANT", [r for r in pinned["clauses"] if r["details"]]


def test_cli_revoked_fifo_does_not_hang(env, good, capsys):
    os.mkfifo(env.tmp / "revoked.pipe")
    assert cli.main(["certify", str(good), "--trust", str(env.trust_file),
                     "--revoked", str(env.tmp / "revoked.pipe")]) == 2
    assert "is not a regular file" in capsys.readouterr().err
