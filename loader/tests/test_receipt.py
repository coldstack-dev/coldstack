import base64
import copy
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cold_cartridge import cli, receipt

_REAL_FETCH_ONLINE_REVOCATIONS = receipt._fetch_online_revocations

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


@pytest.mark.parametrize("edit", [str.upper, lambda s: " " + s, lambda s: s + "\n"],
                         ids=["uppercase", "space", "newline"])
def test_signed_key_id_must_be_canonical(tmp_path, key, edit):
    payload = _payload(key)
    att = payload["attestation"]
    att["key_id"] = edit(att["key_id"])
    path = _write(tmp_path, _sign(payload, key))
    _fails_with(receipt.verify_receipt(path), "INVALID_KEY_ID")


@pytest.mark.parametrize("field,size", [("public_key_b64", 31), ("signature_b64", 63), ("signature_b64", 65)])
def test_cli_rejects_wrong_length_receipt_fields(tmp_path, key, field, size, capsys):
    envelope = _sign(_payload(key), key)
    envelope["signature"][field] = base64.b64encode(bytes(size)).decode("ascii")
    path = _write(tmp_path, envelope)
    assert cli.main(["verify-receipt", str(path)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "FAIL" and result["offline"] is True
    assert result["errors"][0].startswith(("INVALID_SIGNATURE", "SIGNATURE_PARSE_ERROR"))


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


def test_symlink_artifact_root_fails(tmp_path, signed, artifacts):
    link = tmp_path / "linked"
    link.symlink_to(artifacts, target_is_directory=True)
    result = receipt.verify_receipt(signed, artifacts_dir=link)
    _fails_with(result, "UNSAFE_OR_UNREADABLE_ARTIFACT")
    assert result["files_verified"] == 0


@pytest.mark.parametrize("local_error", ["KEY_REVOKED", "ARTIFACT_HASH_MISMATCH", None])
def test_online_revocation_follows_all_local_checks(tmp_path, key, artifacts, monkeypatch, local_error):
    url = "https://coldstack.dev/revocations.json"
    payload = _payload(key, revocation_url=url)
    path = _write(tmp_path, _sign(payload, key))
    revoked = [payload["attestation"]["key_id"]] if local_error == "KEY_REVOKED" else []
    rev = _write(tmp_path, {"revoked": revoked}, "rev.json")
    if local_error == "ARTIFACT_HASH_MISMATCH":
        (artifacts / "adapter.gguf").write_bytes(b"different")
    calls = []

    def fetch(target, *, allowed_hosts):
        calls.append(target)
        return set()

    monkeypatch.setattr(receipt, "_fetch_online_revocations", fetch)
    result = receipt.verify_receipt(path, artifacts_dir=artifacts, revocation_list_path=rev,
                                    check_revocations_online=True)
    if local_error:
        _fails_with(result, local_error)
        assert calls == []
    else:
        assert result["status"] == "PASS" and result["files_verified"] == 1
        assert calls == [url]


def test_check_revocations_without_url_fails_offline(signed):
    res = receipt.verify_receipt(signed, check_revocations_online=True)
    _fails_with(res, "MISSING_REVOCATION_URL")


def test_online_revocation_rejects_listed_key(tmp_path, key, monkeypatch):
    payload = _payload(key, revocation_url="https://coldstack.dev/revocations.json")
    path = _write(tmp_path, _sign(payload, key))
    monkeypatch.setattr(receipt, "_fetch_online_revocations",
                        lambda url, *, allowed_hosts: {payload["attestation"]["key_id"]})
    _fails_with(receipt.verify_receipt(path, check_revocations_online=True), "KEY_REVOKED")


def test_cli_receipt_tamper_stops_before_artifacts(tmp_path, key, artifacts, capsys):
    envelope = _sign(_payload(key), key)
    envelope["payload"]["metrics"]["score"] = 1
    path = _write(tmp_path, envelope)
    assert cli.main(["verify-receipt", str(path), "--artifacts-dir", str(artifacts)]) == 1
    result = json.loads(capsys.readouterr().out)
    _fails_with(result, "INVALID_SIGNATURE")
    assert result["files_verified"] == 0


def test_check_revocations_after_bad_signature_skips_network(tmp_path, key):
    payload = _payload(
        key,
        revocation_url="https://coldstack.dev/revocations.json",
    )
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


@pytest.mark.parametrize("const_val", ["NaN", "Infinity", "-Infinity"])
def test_signed_non_finite_json_constants_rejected(tmp_path, key, const_val):
    payload = _payload(key)
    payload["metrics"] = {"bad": 1}
    raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).replace('"bad":1', f'"bad":{const_val}')
    sig = base64.b64encode(key.sign(raw_payload.encode("utf-8"))).decode("ascii")
    pub = base64.b64encode(receipt.pubkey_raw_bytes(key.public_key())).decode("ascii")
    raw_env = f'{{"payload":{raw_payload},"signature":{{"algorithm":"ed25519","public_key_b64":"{pub}","signature_b64":"{sig}"}}}}'
    p = tmp_path / f"const_{const_val}.json"
    p.write_text(raw_env, encoding="utf-8")
    res = receipt.verify_receipt(p)
    _fails_with(res, "INVALID_JSON")
    with pytest.raises(ValueError):
        receipt.canonical_json_bytes({"bad": float(const_val)})


@pytest.mark.parametrize("bad_rel", ["./adapter.gguf", "sub/./adapter.gguf", "sub//adapter.gguf", "adapter.gguf/"])
def test_raw_dot_or_empty_artifact_segments_rejected(tmp_path, key, artifacts, bad_rel):
    files = {bad_rel: {"bytes": len(ADAPTER_BYTES), "sha256": hashlib.sha256(ADAPTER_BYTES).hexdigest()}}
    path = _write(tmp_path, _sign(_payload(key, files=files), key))
    res = receipt.verify_receipt(path, artifacts_dir=artifacts)
    _fails_with(res, "UNSAFE_ARTIFACT_PATH")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO test requires POSIX mkfifo")
def test_fifo_artifact_fails_immediately_without_blocking(tmp_path, key):
    art_dir = tmp_path / "fifo_art"
    art_dir.mkdir()
    fifo_path = art_dir / "pipe.gguf"
    os.mkfifo(fifo_path)
    files = {"pipe.gguf": {"bytes": 1, "sha256": "0" * 64}}
    rpath = _write(tmp_path, _sign(_payload(key, files=files), key))
    # Run in a bounded subprocess so any blocking open fails fast instead of hanging pytest
    env = os.environ.copy()
    src_root = str(Path(receipt.__file__).resolve().parents[1])
    env["PYTHONPATH"] = src_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-c",
         f"import json, sys; from pathlib import Path; from cold_cartridge import receipt; "
         f"print(json.dumps(receipt.verify_receipt(Path({str(rpath)!r}), artifacts_dir=Path({str(art_dir)!r}))))"],
        env=env, capture_output=True, text=True, timeout=5, check=True,
    )
    res = json.loads(proc.stdout)
    _fails_with(res, "UNSAFE_ARTIFACT_FILE")


def test_missing_nofollow_fails_explicitly(tmp_path, monkeypatch, artifacts):
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    with pytest.raises(OSError, match="O_NOFOLLOW"):
        receipt._open_regular_under_root(artifacts.resolve(), Path("adapter.gguf"))


def test_fetch_online_revocations_pins_validated_ip_and_blocks_rebinding(monkeypatch):
    calls = {"getaddrinfo": 0, "connect_addr": None, "sni_host": None}

    def fake_getaddrinfo(host, port, type=0):
        calls["getaddrinfo"] += 1
        if calls["getaddrinfo"] == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    class FakeResp:
        status = 200
        def getheader(self, _k, default=""):
            return default
        def read(self, _n=-1):
            return b'{"revoked_key_ids":[]}'

    class FakeSock:
        def close(self):
            pass

    class FakeCtx:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock, server_hostname=None):
            calls["sni_host"] = server_hostname
            return sock

    def fake_create_connection(addr, timeout=None, source_address=None):
        calls["connect_addr"] = addr
        return FakeSock()

    monkeypatch.setattr(receipt.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(receipt.socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(receipt.ssl, "create_default_context", lambda: FakeCtx())
    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "request", lambda self, *a, **k: self.connect())
    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "getresponse", lambda self: FakeResp())
    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "close", lambda self: None)

    out = _REAL_FETCH_ONLINE_REVOCATIONS(
        "https://coldstack.dev/.well-known/coldstack-revocations.json",
        allowed_hosts=receipt.TRUSTED_REVOCATION_HOSTS,
    )
    assert out == set()
    assert calls["getaddrinfo"] == 1
    assert calls["connect_addr"] == ("93.184.216.34", 443)
    assert calls["sni_host"] == "coldstack.dev"


def test_fetch_online_revocations_rejects_nonglobal_redirect_and_oversize(monkeypatch):
    # 1. Non-global IP rejected before connecting
    monkeypatch.setattr(
        receipt.socket,
        "getaddrinfo",
        lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(ValueError, match="non-global IP"):
        _REAL_FETCH_ONLINE_REVOCATIONS(
            "https://coldstack.dev/.well-known/coldstack-revocations.json",
            allowed_hosts=receipt.TRUSTED_REVOCATION_HOSTS,
        )

    # Global IP for redirect + oversize checks
    monkeypatch.setattr(
        receipt.socket,
        "getaddrinfo",
        lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "request", lambda self, *a, **k: None)
    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "close", lambda self: None)

    # 2. Redirect rejected
    class RedirectResp:
        status = 302
        def getheader(self, _k, default=""):
            return "https://evil.example/rev.json"
        def read(self, _n=-1):
            return b""

    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "getresponse", lambda self: RedirectResp())
    with pytest.raises(ValueError, match="Redirects are disabled"):
        _REAL_FETCH_ONLINE_REVOCATIONS(
            "https://coldstack.dev/.well-known/coldstack-revocations.json",
            allowed_hosts=receipt.TRUSTED_REVOCATION_HOSTS,
        )

    # 3. Oversized body (> 2 MiB) rejected
    class HugeResp:
        status = 200
        def getheader(self, _k, default=""):
            return default
        def read(self, n=-1):
            return b"x" * (receipt.MAX_REVOCATION_BYTES + 1)

    monkeypatch.setattr(receipt._PinnedHTTPSConnection, "getresponse", lambda self: HugeResp())
    with pytest.raises(ValueError, match="byte limit"):
        _REAL_FETCH_ONLINE_REVOCATIONS(
            "https://coldstack.dev/.well-known/coldstack-revocations.json",
            allowed_hosts=receipt.TRUSTED_REVOCATION_HOSTS,
        )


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


def test_cli_invalid_certified_key_id_exit_2(capsys):
    assert cli.main(["verify-receipt", str(FIXTURE), "--certified-key-id", "not-hex"]) == 2
    assert "invalid --certified-key-id" in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--trust", "DOES-NOT-EXIST"],
        ["--creator", "coldstack"],
        ["--sig", "DOES-NOT-EXIST"],
        ["--bundle", "DOES-NOT-EXIST"],
        ["--revision", "0" * 64],
        ["--adapter-sha256", "0" * 64],
        ["--base-sha256", "0" * 64],
        ["--require-safety-eval"],
        ["--max-refusal-drop", "0"],
        ["--max-false-refusal-increase", "0.05"],
        ["--max-off-task-drop", "0.10"],
        ["--trust", "DOES-NOT-EXIST", "--artifacts-dir", "."],
    ],
)
def test_cli_rejects_eval_only_constraints_on_coldvoice_receipt(extra_args, capsys):
    rc = cli.main(["verify-receipt", str(FIXTURE), *extra_args])
    assert rc == 2
    err = capsys.readouterr().err
    assert "coldcartridge-eval/v1" in err


def test_coldvoice_receipt_output_formats(capsys):
    args = ["verify-receipt", str(FIXTURE)]
    assert cli.main(args) == 0
    original = capsys.readouterr().out
    assert cli.main([*args, "--format", "json"]) == 0
    assert capsys.readouterr().out == original
    assert cli.main([*args, "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert text.startswith("PASS ") and json.loads(original)["adapter_id"] in text


def test_coldvoice_receipt_text_includes_failure_reason(tmp_path, key, capsys):
    path = _write(tmp_path, _sign(dict(_payload(key), schema_version="other/v1"), key))
    assert cli.main(["verify-receipt", str(path), "--format", "text"]) == 1
    text = capsys.readouterr().out
    assert text.startswith("FAIL ") and "UNSUPPORTED_SCHEMA" in text
