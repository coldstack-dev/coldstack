import base64
import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cold_cartridge import cli, receipt

FIXTURE = Path(__file__).parent / "fixtures" / "chesterton_receipt.v1.json"
CHESTERTON_KEY_ID = "55a842e53188d32c4bceec751f4e93c16aae511eb0bd2af70c6d95c55cd773fe"
ADAPTER_BYTES = b"cold adapter bytes\n"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(receipt.socket, "getaddrinfo", refuse)
    monkeypatch.setattr(receipt, "_fetch_online_revocations", refuse)


def _sign(payload, key):
    pub = key.public_key()
    return {
        "payload": payload,
        "signature": {
            "algorithm": "ed25519",
            "public_key_b64": base64.b64encode(receipt.pubkey_raw_bytes(pub)).decode(),
            "signature_b64": base64.b64encode(key.sign(receipt.canonical_json_bytes(payload))).decode(),
        },
    }


def _payload(key, *, level="self-attested", issuer="self", revocation_url=None, files=None):
    return {
        "schema_version": receipt.SCHEMA_VERSION,
        "issued_at": "2026-12-10T00:00:00Z",
        "adapter": {
            "id": "test-adapter",
            "tier": "9b",
            "base_model": "base",
            "files": files if files is not None else {
                "adapter.gguf": {"bytes": len(ADAPTER_BYTES), "sha256": hashlib.sha256(ADAPTER_BYTES).hexdigest()}},
        },
        "attestation": {
            "issuer": issuer,
            "certification_level": level,
            "key_id": receipt.compute_key_id(key.public_key()),
            "revocation_url": revocation_url,
        },
        "metrics": {},
    }


def _write(tmp_path, envelope, name="r.json"):
    path = tmp_path / name
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def signed(tmp_path, key):
    return _write(tmp_path, _sign(_payload(key), key))


@pytest.fixture
def artifacts(tmp_path):
    d = tmp_path / "artifacts"
    d.mkdir()
    (d / "adapter.gguf").write_bytes(ADAPTER_BYTES)
    return d


def _fails_with(res, code):
    assert res["status"] == "FAIL"
    assert any(e.startswith(code) for e in res["errors"]), res["errors"]


def test_chesterton_fixture_passes_offline():
    res = receipt.verify_receipt(FIXTURE)
    assert res["status"] == "PASS", res["errors"]
    assert res["key_id"] == CHESTERTON_KEY_ID
    assert res["adapter_id"] == "chesterton-heretics-public-9b"
    assert res["offline"] is True


def test_valid_receipt_passes(signed):
    assert receipt.verify_receipt(signed)["status"] == "PASS"


def test_tampered_payload_fails(tmp_path):
    env = json.loads(FIXTURE.read_text())
    env["payload"]["adapter"]["tier"] = "4b"
    _fails_with(receipt.verify_receipt(_write(tmp_path, env)), "INVALID_SIGNATURE")


def test_tampered_signature_fails(tmp_path):
    env = json.loads(FIXTURE.read_text())
    sig = bytearray(base64.b64decode(env["signature"]["signature_b64"]))
    sig[0] ^= 1
    env["signature"]["signature_b64"] = base64.b64encode(bytes(sig)).decode()
    _fails_with(receipt.verify_receipt(_write(tmp_path, env)), "INVALID_SIGNATURE")


def test_duplicate_json_key_fails(tmp_path):
    text = FIXTURE.read_text()
    dup = text.replace('"payload": {', '"payload": {\n    "issued_at": "2000-01-01T00:00:00Z",', 1)
    path = tmp_path / "dup.json"
    path.write_text(dup)
    _fails_with(receipt.verify_receipt(path), "INVALID_JSON")


def test_key_id_mismatch_fails(tmp_path, key):
    payload = _payload(key)
    payload["attestation"]["key_id"] = "0" * 64
    _fails_with(receipt.verify_receipt(_write(tmp_path, _sign(payload, key))), "KEY_ID_MISMATCH")


def test_spoofed_certified_issuer_fails_closed(tmp_path, key):
    payload = _payload(key, issuer="coldstack.dev", level="coldstack-certified",
                       revocation_url="https://coldstack.dev/.well-known/coldstack-revocations.json")
    path = _write(tmp_path, _sign(payload, key))
    _fails_with(receipt.verify_receipt(path), "SPOOFED_CERTIFIED_ISSUER")
    key_id = receipt.compute_key_id(key.public_key())
    assert receipt.verify_receipt(path, certified_key_ids=frozenset({key_id}))["status"] == "PASS"


def test_revoked_key_fails(tmp_path, signed, key):
    rev = tmp_path / "revoked.json"
    rev.write_text(json.dumps({"revoked_key_ids": [receipt.compute_key_id(key.public_key())]}))
    _fails_with(receipt.verify_receipt(signed, revocation_list_path=rev), "KEY_REVOKED")


def test_artifacts_match_passes(signed, artifacts):
    res = receipt.verify_receipt(signed, artifacts_dir=artifacts)
    assert res["status"] == "PASS", res["errors"]
    assert res["files_verified"] == 1


def test_modified_artifact_byte_fails(signed, artifacts):
    data = bytearray(ADAPTER_BYTES)
    data[0] ^= 1
    (artifacts / "adapter.gguf").write_bytes(bytes(data))
    _fails_with(receipt.verify_receipt(signed, artifacts_dir=artifacts), "ARTIFACT_HASH_MISMATCH")


def test_missing_artifact_fails(signed, artifacts):
    (artifacts / "adapter.gguf").unlink()
    _fails_with(receipt.verify_receipt(signed, artifacts_dir=artifacts), "MISSING_ARTIFACT_FILE")


def test_path_traversal_fails(tmp_path, key, artifacts):
    payload = _payload(key, files={"../adapter.gguf": {"bytes": 1, "sha256": "0" * 64}})
    path = _write(tmp_path, _sign(payload, key))
    _fails_with(receipt.verify_receipt(path, artifacts_dir=artifacts), "UNSAFE_ARTIFACT_PATH")


def test_symlink_artifact_fails(tmp_path, signed, artifacts):
    real = tmp_path / "real.gguf"
    real.write_bytes(ADAPTER_BYTES)
    (artifacts / "adapter.gguf").unlink()
    os.symlink(real, artifacts / "adapter.gguf")
    _fails_with(receipt.verify_receipt(signed, artifacts_dir=artifacts), "UNSAFE_OR_UNREADABLE_ARTIFACT")


def test_check_revocations_without_url_fails_offline(signed):
    res = receipt.verify_receipt(signed, check_revocations_online=True)
    _fails_with(res, "MISSING_REVOCATION_URL")


def test_check_revocations_after_bad_signature_skips_network(tmp_path, key):
    payload = _payload(key, revocation_url="https://coldstack.dev/revocations.json")
    env = _sign(payload, key)
    env = copy.deepcopy(env)
    env["payload"]["metrics"] = {"tampered": True}
    res = receipt.verify_receipt(_write(tmp_path, env), check_revocations_online=True)
    _fails_with(res, "INVALID_SIGNATURE")
    _fails_with(res, "ONLINE_REVOCATION_SKIPPED_UNAUTHENTICATED")


def test_cli_pass_exit_0(capsys):
    assert cli.main(["verify-receipt", str(FIXTURE)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "PASS"


def test_cli_fail_exit_1(tmp_path, key, capsys):
    payload = _payload(key, issuer="coldstack.dev", level="coldstack-certified",
                       revocation_url="https://coldstack.dev/.well-known/coldstack-revocations.json")
    path = _write(tmp_path, _sign(payload, key))
    assert cli.main(["verify-receipt", str(path)]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "FAIL"
    keys = tmp_path / "certified.json"
    keys.write_text(json.dumps([receipt.compute_key_id(key.public_key())]))
    assert cli.main(["verify-receipt", str(path), "--certified-keys", str(keys)]) == 0


def test_cli_artifacts_and_revocation_list(tmp_path, signed, artifacts, key):
    assert cli.main(["verify-receipt", str(signed), "--artifacts-dir", str(artifacts)]) == 0
    rev = tmp_path / "rev.json"
    rev.write_text(json.dumps({"revoked": [{"key_id": receipt.compute_key_id(key.public_key())}]}))
    assert cli.main(["verify-receipt", str(signed), "--revocation-list", str(rev)]) == 1


def test_cli_check_revocations_without_url_exit_1(signed):
    assert cli.main(["verify-receipt", str(signed), "--check-revocations"]) == 1


@pytest.mark.parametrize("content", [None, "not json", '{"other": []}', '["xyz"]'])
def test_cli_invalid_certified_keys_exit_2(tmp_path, content, capsys):
    keys = tmp_path / "certified.json"
    if content is not None:
        keys.write_text(content)
    assert cli.main(["verify-receipt", str(FIXTURE), "--certified-keys", str(keys)]) == 2
    assert "invalid --certified-keys" in capsys.readouterr().err


def test_cli_autodetects_coldvoice_envelope_without_schema(tmp_path, key, capsys):
    payload = _payload(key)
    payload["schema_version"] = "other/v1"
    path = _write(tmp_path, _sign(payload, key))
    assert cli.main(["verify-receipt", str(path)]) == 1
    _fails_with(json.loads(capsys.readouterr().out), "UNSUPPORTED_SCHEMA")


def test_cli_flag_forces_coldvoice_verifier(tmp_path, capsys):
    path = tmp_path / "x.eval-receipt.json"
    path.write_text('{"schema": "coldcartridge-eval/v1"}')
    assert cli.main(["verify-receipt", str(path), "--revocation-list", str(tmp_path / "none.json")]) == 1
    _fails_with(json.loads(capsys.readouterr().out), "MALFORMED_ENVELOPE")


def test_cli_certified_key_id_flag_trusts_coldvoice_key(tmp_path, key):
    payload = _payload(key, issuer="coldstack.dev", level="coldstack-certified",
                       revocation_url="https://coldstack.dev/.well-known/coldstack-revocations.json")
    path = _write(tmp_path, _sign(payload, key))
    key_id = receipt.compute_key_id(key.public_key())
    assert cli.main(["verify-receipt", str(path), "--certified-key-id", key_id]) == 0
