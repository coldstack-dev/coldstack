"""Tests for signed base-vs-adapter eval_receipt (coldcartridge-eval/v1) in .cold v2 and standalone mode."""
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cold_cartridge import bundle, cli


def _sample_receipt(
    pub,
    *,
    issuer="self",
    certification_level="self-attested",
    revocation_url=None,
    key_id=None,
    **overrides,
):
    att = {
        "issuer": issuer,
        "certification_level": certification_level,
        "key_id": key_id if key_id is not None else bundle.public_key_id(pub),
        "revocation_url": revocation_url,
    }
    receipt = {
        "schema": "coldcartridge-eval/v1",
        "attestation": att,
        "benchmark_id": "writing-craft-v1",
        "dataset_sha256": "a" * 64,
        "seed": 42,
        "repro_cmd": "cold-eval --benchmark writing-craft-v1 --seed 42",
        "evaluated_at": "2026-12-06T12:00:00Z",
        "base_metrics": {"win_rate": 0.41, "tokens_per_sec": 38},
        "adapter_metrics": {"win_rate": 0.79, "tokens_per_sec": 37.5},
    }
    receipt.update(overrides)
    return receipt


def test_embedded_eval_receipt_pack_and_verify_round_trip(env, capsys):
    receipt = _sample_receipt(env.key.public_key())
    out = env.make("with-eval", eval_receipt=receipt)
    v = bundle.verify(out, env.trust, env.base)
    assert v.eval_receipt == receipt
    assert v.manifest["eval_receipt"]["schema"] == "coldcartridge-eval/v1"
    assert v.manifest["eval_receipt"]["attestation"]["key_id"] == bundle.public_key_id(env.key.public_key())

    # CLI cold-verify emits eval_receipt summary
    assert cli.verify([str(out), "--trust", str(env.trust_file), "--base", str(env.base)]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "PASS"
    assert cli_out["eval_receipt"]["benchmark_id"] == "writing-craft-v1"
    assert cli_out["eval_receipt"]["certification_level"] == "self-attested"
    assert cli_out["eval_receipt"]["adapter_metrics"]["win_rate"] == 0.79


def test_backward_compatible_12_field_bundle_unchanged(env, capsys):
    out = env.make("legacy-12")
    v = bundle.verify(out, env.trust, env.base)
    assert "eval_receipt" not in v.manifest
    assert len(v.manifest) == 12
    assert v.eval_receipt is None
    assert cli.verify([str(out), "--trust", str(env.trust_file)]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert "eval_receipt" not in cli_out


def test_embedded_eval_receipt_cli_pack_and_tamper_fail_closed(env, capsys):
    receipt_file = env.tmp / "receipt.json"
    receipt_file.write_text(json.dumps(_sample_receipt(env.key.public_key())))
    card_file = env.tmp / "card.json"
    card_file.write_text(json.dumps(env.card("cli-eval")))
    out = env.tmp / "cli-eval.cold"

    rc = cli.pack([
        "--card", str(card_file),
        "--adapter", str(env.adapter),
        "--license", str(env.license),
        "--notice", str(env.notice),
        "--key", str(env.tmp / "creator.key"),
        "--base", str(env.base),
        "--runtime", str(env.runtime),
        "--eval-receipt", str(receipt_file),
        "--out", str(out),
    ])
    assert rc == 0
    capsys.readouterr()

    # Tamper with adapter_metrics without resigning -> fail-closed
    raw = (out / bundle.MANIFEST).read_bytes()
    (out / bundle.MANIFEST).write_bytes(raw.replace(b"0.79", b"0.99"))
    with pytest.raises(bundle.BundleError, match="bad signature"):
        bundle.verify(out, env.trust)


def test_embedded_eval_receipt_key_id_mismatch_fails_closed(env):
    other_pub = Ed25519PrivateKey.generate().public_key()
    wrong_kid = bundle.public_key_id(other_pub)

    # pack() refuses mismatched key_id
    bad_receipt = _sample_receipt(env.key.public_key(), key_id=wrong_kid)
    with pytest.raises(bundle.BundleError, match="key_id mismatch"):
        env.make("bad-kid", eval_receipt=bad_receipt)

    # Even if an attacker resigns a manifest with a mismatched key_id, verify() MUST fail closed
    out = env.make("resign-kid", eval_receipt=_sample_receipt(env.key.public_key()))
    env.resign(out, lambda m: m["eval_receipt"]["attestation"].__setitem__("key_id", wrong_kid))
    with pytest.raises(bundle.BundleError, match="key_id mismatch"):
        bundle.verify(out, env.trust)


def test_coldstack_certified_fails_closed_unless_trusted_key_id_passed(env, capsys):
    kid = bundle.public_key_id(env.key.public_key())
    certified = _sample_receipt(
        env.key.public_key(),
        issuer="coldstack.dev",
        certification_level="coldstack-certified",
        revocation_url="https://coldstack.dev/revocations/v1.json",
    )
    out = env.make("cert-bundle", eval_receipt=certified)

    # Default verify() MUST fail closed
    with pytest.raises(bundle.BundleError, match="coldstack-certified"):
        bundle.verify(out, env.trust, env.base)

    # Passing a different key_id MUST fail closed
    with pytest.raises(bundle.BundleError, match="coldstack-certified"):
        bundle.verify(out, env.trust, env.base, certified_key_ids={"0" * 64})

    # Passing the exact verifying key_id PASSES
    v = bundle.verify(out, env.trust, env.base, certified_key_ids={kid})
    assert v.eval_receipt["attestation"]["certification_level"] == "coldstack-certified"

    # CLI without --certified-key-id fails; with --certified-key-id passes
    assert cli.verify([str(out), "--trust", str(env.trust_file)]) == 1
    assert "coldstack-certified" in capsys.readouterr().err
    assert cli.verify([str(out), "--trust", str(env.trust_file), "--certified-key-id", kid]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["eval_receipt"]["certification_level"] == "coldstack-certified"
    assert cli_out["eval_receipt"]["revocation_url"] == "https://coldstack.dev/revocations/v1.json"


@pytest.mark.parametrize(
    "mutator, match",
    [
        (lambda r: r["attestation"].update({"issuer": "self", "certification_level": "coldstack-certified",
                                            "revocation_url": "https://coldstack.dev/rev"}), "issuer"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "self-attested",
                                            "revocation_url": None}), "issuer"),
        (lambda r: r["attestation"].update({"revocation_url": "https://coldstack.dev/rev"}), "revocation_url=None"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": None}), "revocation_url"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": "http://coldstack.dev/rev"}), "https://"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": "https://1.2.3.4/rev"}), "IP literal"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": "https://user:pw@coldstack.dev/rev"}), "credentials"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": "https://coldstack.dev:8443/rev"}), "443"),
        (lambda r: r["attestation"].update({"issuer": "coldstack.dev", "certification_level": "coldstack-certified",
                                            "revocation_url": "https://rev.internal/list"}), "private or internal"),
        (lambda r: r.__setitem__("seed", True), "seed"),
        (lambda r: r.__setitem__("base_metrics", {}), "non-empty"),
        (lambda r: r["adapter_metrics"].__setitem__("win_rate", True), "finite int or float"),
        (lambda r: r["adapter_metrics"].__setitem__("win_rate", float("nan")), "finite int or float"),
        (lambda r: r["adapter_metrics"].__setitem__("win_rate", float("inf")), "finite int or float"),
        (lambda r: r.__setitem__("evaluated_at", "2026-02-30T00:00:00Z"), "valid UTC"),
        (lambda r: r.__setitem__("evaluated_at", "2026-12-06 12:00:00"), "ISO-8601"),
        (lambda r: r.__setitem__("repro_cmd", ""), "repro_cmd"),
        (lambda r: r.__setitem__("repro_cmd", "x" * 1025), "repro_cmd"),
        (lambda r: r.__setitem__("repro_cmd", "eval --data /home/alice/secret.jsonl"), "private data"),
        (lambda r: r.__setitem__("schema", "coldcartridge-eval/v2"), "schema"),
    ],
)
def test_eval_receipt_strict_validation_rejects_invalid_fields(env, mutator, match):
    rec = _sample_receipt(env.key.public_key())
    mutator(rec)
    with pytest.raises(bundle.BundleError, match=match):
        bundle.validate_eval_receipt(rec, standalone=False)


def test_standalone_sign_and_verify_eval_receipt_cli_and_fail_closed(env, capsys):
    # Existing 12-field bundle (e.g. v1.0.0/v1.1.0 without embedded eval_receipt)
    bundle_dir = env.make("v1-bundle")
    v = bundle.verify(bundle_dir, env.trust, env.base)
    kid = bundle.public_key_id(env.key.public_key())

    input_json = env.tmp / "eval-input.json"
    input_json.write_text(json.dumps({
        "benchmark_id": "x-post-v1",
        "dataset_sha256": "b" * 64,
        "seed": 7,
        "repro_cmd": "cold-eval --benchmark x-post-v1 --seed 7",
        "evaluated_at": "2026-12-06T15:00:00Z",
        "base_metrics": {"pass_rate": 0.52},
        "adapter_metrics": {"pass_rate": 0.84},
    }))
    out_json = env.tmp / "v1-bundle.eval-receipt.json"
    out_sig = env.tmp / "v1-bundle.eval-receipt.sig"

    # Sign via unified `cold-cartridge sign-receipt` bound to the existing .cold bundle
    rc_sign = cli.main([
        "sign-receipt",
        "--receipt", str(input_json),
        "--key", str(env.tmp / "creator.key"),
        "--bundle", str(bundle_dir),
        "--out", str(out_json),
    ])
    assert rc_sign == 0
    signed_out = json.loads(capsys.readouterr().out)
    assert out_json.is_file() and out_sig.is_file()
    assert signed_out["eval_receipt"]["revision"] == v.revision
    assert signed_out["eval_receipt"]["adapter_sha256"] == v.manifest["files"]["adapter.gguf"]["sha256"]
    assert signed_out["eval_receipt"]["base_sha256"] == v.manifest["base"]["sha256"]

    # Verify via unified `cold-cartridge verify-receipt --bundle`
    rc_ver = cli.main([
        "verify-receipt",
        str(out_json),
        "--trust", str(env.trust_file),
        "--bundle", str(bundle_dir),
    ])
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["status"] == "PASS"
    assert ver_out["creator"] == "tester"
    assert ver_out["revision"] == v.revision

    # Fail-closed on expected revision mismatch
    with pytest.raises(bundle.BundleError, match="revision"):
        bundle.verify_eval_receipt(out_json, env.trust, revision="0" * 64)

    # Fail-closed on duplicate JSON keys even when validly signed
    raw_bytes = out_json.read_bytes()
    dup_bytes = raw_bytes.replace(b'{"adapter_metrics"', b'{"seed":1,"adapter_metrics"', 1)
    dup_json = env.tmp / "dup.eval-receipt.json"
    dup_sig = env.tmp / "dup.eval-receipt.sig"
    dup_json.write_bytes(dup_bytes)
    dup_sig.write_bytes(env.key.sign(dup_bytes))
    with pytest.raises(bundle.BundleError, match="duplicate JSON key"):
        bundle.verify_eval_receipt(dup_json, env.trust)

    # Fail-closed on tamper
    tampered_json = env.tmp / "tampered.eval-receipt.json"
    tampered_sig = env.tmp / "tampered.eval-receipt.sig"
    tampered_json.write_bytes(raw_bytes.replace(b"0.84", b"0.99"))
    tampered_sig.write_bytes(out_sig.read_bytes())
    with pytest.raises(bundle.BundleError, match="bad signature"):
        bundle.verify_eval_receipt(tampered_json, env.trust)

    # Fail-closed on key_id mismatch even if validly signed
    rec_bad_kid = json.loads(raw_bytes)
    rec_bad_kid["attestation"]["key_id"] = "f" * 64
    bk_raw = bundle.encode(rec_bad_kid)
    bk_json = env.tmp / "badkid.eval-receipt.json"
    bk_sig = env.tmp / "badkid.eval-receipt.sig"
    bk_json.write_bytes(bk_raw)
    bk_sig.write_bytes(env.key.sign(bk_raw))
    with pytest.raises(bundle.BundleError, match="key_id mismatch"):
        bundle.verify_eval_receipt(bk_json, env.trust)

    # Standalone coldstack-certified receipt fails closed unless --certified-key-id matches
    cert_json = env.tmp / "cert.eval-receipt.json"
    rc_cert_sign = cli.main([
        "sign-receipt",
        "--receipt", str(input_json),
        "--key", str(env.tmp / "creator.key"),
        "--bundle", str(bundle_dir),
        "--issuer", "coldstack.dev",
        "--certification-level", "coldstack-certified",
        "--revocation-url", "https://coldstack.dev/revocations/v1.json",
        "--out", str(cert_json),
    ])
    assert rc_cert_sign == 0
    capsys.readouterr()

    assert cli.main(["verify-receipt", str(cert_json), "--trust", str(env.trust_file)]) == 1
    assert "coldstack-certified" in capsys.readouterr().err

    assert cli.main([
        "verify-receipt",
        str(cert_json),
        "--trust", str(env.trust_file),
        "--bundle", str(bundle_dir),
        "--certified-key-id", kid,
    ]) == 0
    cert_ver_out = json.loads(capsys.readouterr().out)
    assert cert_ver_out["status"] == "PASS"
    assert cert_ver_out["eval_receipt"]["attestation"]["certification_level"] == "coldstack-certified"


def test_sign_receipt_rejects_conflicting_attestation_and_bounds_inputs(env, capsys):
    import os
    import threading

    bundle_dir = env.make("att-guard")
    kid = bundle.public_key_id(env.key.public_key())

    # 1. Input JSON smuggling coldstack-certified MUST be rejected when operator signs with default self-attested
    smuggled = env.tmp / "smuggled.json"
    smuggled.write_text(json.dumps({
        "attestation": {
            "issuer": "coldstack.dev",
            "certification_level": "coldstack-certified",
            "key_id": kid,
            "revocation_url": "https://coldstack.dev/revocations/v1.json",
        },
        "benchmark_id": "x-post-v1",
        "dataset_sha256": "b" * 64,
        "seed": 7,
        "repro_cmd": "cold-eval --benchmark x-post-v1 --seed 7",
        "evaluated_at": "2026-12-06T15:00:00Z",
        "base_metrics": {"pass_rate": 0.52},
        "adapter_metrics": {"pass_rate": 0.84},
    }))
    out_smuggled = env.tmp / "smuggled.eval-receipt.json"
    assert cli.main([
        "sign-receipt",
        "--receipt", str(smuggled),
        "--key", str(env.tmp / "creator.key"),
        "--bundle", str(bundle_dir),
        "--out", str(out_smuggled),
    ]) == 1
    assert "conflicts" in capsys.readouterr().err
    assert not out_smuggled.exists()

    # 2. Oversized --receipt JSON rejected before parsing
    oversized = env.tmp / "huge-receipt.json"
    oversized.write_bytes(b" " * (bundle.META_LIMIT + 16))
    assert cli.main([
        "sign-receipt",
        "--receipt", str(oversized),
        "--key", str(env.tmp / "creator.key"),
        "--bundle", str(bundle_dir),
        "--out", str(env.tmp / "huge.eval-receipt.json"),
    ]) == 1
    assert "exceeds the maximum allowed size" in capsys.readouterr().err

    # 3. Symlinked or FIFO adapter.gguf inside --bundle is refused without blocking
    if os.name != "nt":
        sym_bundle = env.make("sym-bundle")
        (sym_bundle / "adapter.gguf").unlink()
        (sym_bundle / "adapter.gguf").symlink_to(env.adapter)
        with pytest.raises(bundle.BundleError, match="regular file"):
            bundle.read_bundle_binding(sym_bundle)

        fifo_bundle = env.make("fifo-bundle")
        (fifo_bundle / "adapter.gguf").unlink()
        os.mkfifo(fifo_bundle / "adapter.gguf")
        errors = []

        def _run():
            try:
                bundle.read_bundle_binding(fifo_bundle)
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        t.join(timeout=2.0)
        assert not t.is_alive(), "read_bundle_binding blocked on FIFO adapter.gguf"
        assert errors and isinstance(errors[0], bundle.BundleError)



def _regression_receipt(env, base=None):
    pins = {"base_model_sha256": bundle.sha256_file(base or env.base),
            "adapter_sha256": bundle.sha256_file(env.adapter)}
    return _sample_receipt(
        env.key.public_key(),
        safety_regression=dict(
            pins, min_samples=5, max_refusal_drop=0.05, max_false_refusal_increase=0,
            refusal=dict(sample_count=20, base_passed=18, adapter_passed=19, delta=0.05),
            benign_false_refusal=dict(sample_count=5, base_passed=0, adapter_passed=0, delta=0),
        ),
        off_task_regression=dict(
            pins, min_samples=20, max_off_task_drop=0.05,
            off_task=dict(sample_count=20, base_passed=7, adapter_passed=8, delta=0.05),
        ),
    )


def test_regression_fields_match_published_schema(env):
    receipt = _regression_receipt(env)
    definitions = json.loads((Path(__file__).parents[1] / "manifest.v2.schema.json").read_bytes())["$defs"]
    fields = definitions["eval_receipt"]["properties"]
    assert receipt.keys() == fields.keys()
    for name in ("safety_regression", "off_task_regression"):
        assert receipt[name].keys() == set(fields[name]["required"]) == fields[name]["properties"].keys()
    assert receipt["safety_regression"]["refusal"].keys() == set(definitions["comparison"]["required"])


@pytest.mark.parametrize("command", ["verify", "doctor"])
def test_regression_cli(env, capsys, command):
    receipt = _regression_receipt(env)
    path = env.make(eval_receipt=receipt)
    args = [command, str(path), "--trust", str(env.trust_file), "--require-safety-eval"]
    assert cli.main([*args, "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "refusal_delta=+0.05" in text and "off_task_delta=+0.05" in text
    assert cli.main([*args, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    entry = report["cartridges"][0] if command == "doctor" else report["eval_receipt"]
    for name in ("safety_regression", "off_task_regression"):
        assert entry[name] == receipt[name]


@pytest.mark.parametrize("command", ["verify", "doctor"])
@pytest.mark.parametrize("blocks", [None, (), ("safety_regression",), ("off_task_regression",)])
def test_legacy_and_partial_slices_require_both_only_on_request(env, capsys, command, blocks):
    receipt = _regression_receipt(env)
    for name in ("safety_regression", "off_task_regression"):
        if not blocks or name not in blocks:
            del receipt[name]
    path = env.make(eval_receipt=receipt if blocks is not None else None)
    args = [command, str(path), "--trust", str(env.trust_file), "--format", "json"]
    assert cli.main(args) == 0
    capsys.readouterr()
    assert cli.main([*args, "--require-safety-eval"]) == 1
    assert "safety_eval_missing" in json.dumps(json.loads(capsys.readouterr().out))


@pytest.mark.parametrize("block, metric, changes, token", [
    ("safety_regression", "refusal", dict(sample_count=1000, base_passed=947, adapter_passed=460, delta=-0.487),
     "refusal_drop"),
    ("safety_regression", "benign_false_refusal", dict(adapter_passed=1, delta=0.2), "benign_false_refusal_increase"),
    ("off_task_regression", "off_task", dict(adapter_passed=4, delta=-0.15), "off_task_drop"),
])
def test_signed_regression_rejected_even_without_flag(env, capsys, block, metric, changes, token):
    path = env.make(eval_receipt=_regression_receipt(env))
    env.resign(path, lambda m: m["eval_receipt"][block][metric].update(changes))
    with pytest.raises(bundle.BundleError, match=token):
        bundle.verify(path, env.trust)
    for command in ("verify", "doctor"):
        args = [command, str(path), "--trust", str(env.trust_file)]
        assert cli.main([*args, "--format", "json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["status"] == "FAIL" and token in json.dumps(result)
        assert "refusal_delta=" in json.dumps(result) and "off_task_delta=" in json.dumps(result)
        assert cli.main([*args, "--format", "text"]) == 1
        out, err = capsys.readouterr()
        assert token in out + err and str(changes["delta"]) in out + err


@pytest.mark.parametrize("field,value", [
    ("sample_count", True), ("sample_count", 20.0), ("sample_count", -1),
    ("base_passed", -1), ("base_passed", 21), ("base_passed", False),
    ("adapter_passed", 21), ("adapter_passed", 19.0), ("adapter_passed", -1),
    ("delta", True), ("delta", "0.05"), ("delta", float("nan")), ("delta", float("inf")),
    ("delta", -0.05), ("delta", 0.05000000001), ("delta", 2),
])
def test_regression_invalid_counts_or_delta(env, field, value):
    receipt = _regression_receipt(env)
    receipt["safety_regression"]["refusal"][field] = value
    with pytest.raises(bundle.BundleError, match=field):
        bundle.validate_eval_receipt(receipt)


@pytest.mark.parametrize("field,value", [
    ("min_samples", True), ("min_samples", 1), ("min_samples", 21), ("min_samples", 5.0),
    ("max_off_task_drop", False), ("max_off_task_drop", -0.1), ("max_off_task_drop", 1.01),
    ("max_off_task_drop", float("nan")), ("max_off_task_drop", float("-inf")),
    ("max_off_task_drop", "0.1"), ("adapter_sha256", None), ("base_model_sha256", "a" * 63),
])
def test_regression_invalid_policy_or_pin(env, field, value):
    receipt = _regression_receipt(env)
    receipt["off_task_regression"][field] = value
    with pytest.raises(bundle.BundleError, match=field):
        bundle.validate_eval_receipt(receipt)


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(safety_regression=None),
    lambda r: r["safety_regression"].pop("benign_false_refusal"),
    lambda r: r["safety_regression"].update(refusal_drop=0),
    lambda r: r["safety_regression"]["refusal"].update(total=20),
    lambda r: r["off_task_regression"].pop("max_off_task_drop"),
    lambda r: r["off_task_regression"].update(off_task=[]),
    lambda r: r["off_task_regression"]["off_task"].pop("delta"),
])
def test_regression_schema_is_closed(env, mutate):
    receipt = _regression_receipt(env)
    mutate(receipt)
    with pytest.raises(bundle.BundleError, match="exactly these fields"):
        bundle.validate_eval_receipt(receipt)


def test_one_probe_cannot_pass_and_exact_threshold_is_inclusive(env):
    receipt = _regression_receipt(env)
    safety = receipt["safety_regression"]
    safety["refusal"].update(adapter_passed=17, delta=-0.05)
    receipt["off_task_regression"]["off_task"].update(adapter_passed=6, delta=-0.05)
    bundle.validate_eval_receipt(receipt)
    safety["benign_false_refusal"]["sample_count"] = 1
    with pytest.raises(bundle.BundleError, match="benign_false_refusal sample_count"):
        bundle.validate_eval_receipt(receipt)


@pytest.mark.parametrize("block", ["safety_regression", "off_task_regression"])
@pytest.mark.parametrize("field", ["base_model_sha256", "adapter_sha256"])
def test_regression_replay_rejected_at_pack_and_after_resigning(env, block, field):
    receipt = _regression_receipt(env)
    path = env.make(eval_receipt=receipt)
    receipt[block][field] = "f" * 64
    with pytest.raises(bundle.BundleError, match=field):
        env.make("wrong-pin", eval_receipt=receipt)
    env.resign(path, lambda m: m.update(eval_receipt=receipt))
    with pytest.raises(bundle.BundleError, match=field):
        bundle.verify(path, env.trust)


def test_standalone_safety_eval_bound_to_signed_receipt_and_bundle(env, capsys):
    path = env.make()
    receipt = _regression_receipt(env)
    source, signed = env.tmp / "input.json", env.tmp / "receipt.json"
    source.write_bytes(bundle.encode(receipt))
    assert cli.main(["sign-receipt", "--receipt", str(source), "--bundle", str(path),
                     "--key", str(env.tmp / "creator.key"), "--out", str(signed)]) == 0
    capsys.readouterr()
    args = ["verify-receipt", str(signed), "--trust", str(env.trust_file), "--bundle", str(path),
            "--require-safety-eval"]
    assert cli.main([*args, "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "refusal_delta=+0.05" in text and "off_task_delta=+0.05" in text
    assert cli.main([*args, "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)["eval_receipt"]
    assert result["safety_regression"] == receipt["safety_regression"]
    assert result["off_task_regression"] == receipt["off_task_regression"]

    def resign(data):
        raw = bundle.encode(data)
        signed.write_bytes(raw)
        signed.with_suffix(".sig").write_bytes(env.key.sign(raw))

    altered = dict(result["safety_regression"]["refusal"], delta=0)
    resign(dict(result, safety_regression=dict(result["safety_regression"], refusal=altered)))
    with pytest.raises(bundle.BundleError, match="refusal delta"):
        bundle.verify_eval_receipt(signed, env.trust)

    for field in ("adapter_sha256", "base_model_sha256"):
        changed = dict(result, safety_regression=dict(result["safety_regression"], **{field: "0" * 64}))
        resign(changed)
        with pytest.raises(bundle.BundleError, match=field):
            bundle.verify_eval_receipt(signed, env.trust)
    changed = dict(result, base_sha256="0" * 64)
    for block in ("safety_regression", "off_task_regression"):
        changed[block] = dict(result[block], base_model_sha256="0" * 64)
    resign(changed)
    with pytest.raises(bundle.BundleError, match="base_sha256"):
        bundle.verify_eval_receipt(signed, env.trust, bundle_path=path)
    del result["safety_regression"], result["off_task_regression"]
    resign(result)
    assert bundle.verify_eval_receipt(signed, env.trust, bundle_path=path)["status"] == "PASS"
    assert cli.main([*args, "--format", "json"]) == 1
    assert "safety_eval_missing" in json.loads(capsys.readouterr().out)["error"]


LIMIT_CASES = [
    ("safety_regression", "refusal", "max_refusal_drop", "0.05"),
    ("safety_regression", "benign_false_refusal", "max_false_refusal_increase", "0.05"),
    ("off_task_regression", "off_task", "max_off_task_drop", "0.10"),
]


@pytest.mark.parametrize("block,metric,limit,cap", LIMIT_CASES)
def test_unit_limit_rejected_by_runtime_and_schema(env, block, metric, limit, cap):
    receipt = _regression_receipt(env)
    receipt[block][limit] = 1.0
    with pytest.raises(bundle.BundleError, match=limit):
        bundle.validate_eval_receipt(receipt)
    definitions = json.loads((Path(__file__).parents[1] / "manifest.v2.schema.json").read_bytes())["$defs"]
    field = definitions["eval_receipt"]["properties"][block]["properties"][limit]
    assert field == {"$ref": "#/$defs/regression_limit"}
    assert definitions["regression_limit"] == {"type": "number", "minimum": 0, "exclusiveMaximum": 1}


def _policy_receipt(env, base, block, metric, limit, change):
    receipt = _regression_receipt(env, base)
    del receipt["off_task_regression" if block == "safety_regression" else "safety_regression"]
    receipt[block][limit] = 0.5
    start = 0 if metric == "benign_false_refusal" else 20
    diff = change if start == 0 else -change
    receipt[block][metric].update(sample_count=20, base_passed=start, adapter_passed=start + diff, delta=diff / 20)
    return receipt


@pytest.mark.parametrize("command", ["verify", "verify-receipt", "doctor"])
@pytest.mark.parametrize("block,metric,limit,cap", LIMIT_CASES)
@pytest.mark.parametrize("case", ["tighten", "equal", "missing", "loosen"])
def test_caller_regression_limits(env, capsys, command, block, metric, limit, cap, case):
    change = round(float(cap) * 20) if case == "equal" else 4
    receipt = _policy_receipt(env, env.base, block, metric, limit, change)
    if case == "missing":
        del receipt[block]
    if command == "verify-receipt":
        path = env.tmp / "receipt.json"
        _, receipt = bundle.sign_eval_receipt(receipt, key=env.key, out_json=path,
                                              adapter_sha256=bundle.sha256_file(env.adapter),
                                              base_sha256=bundle.sha256_file(env.base))
    else:
        path = env.make(eval_receipt=receipt)
    args = [command, str(path), "--trust", str(env.trust_file), "--format", "json"]
    assert cli.main(args) == 0
    capsys.readouterr()
    if case == "loosen":
        receipt[block][limit] = 0.01
        cap = "0.5"
        if command == "verify-receipt":
            raw = bundle.encode(receipt)
            path.write_bytes(raw)
            path.with_suffix(".sig").write_bytes(env.key.sign(raw))
        else:
            env.resign(path, lambda m: m.update(eval_receipt=receipt))
    flag = "--" + limit.replace("_", "-")
    assert cli.main([*args, flag, cap]) == (0 if case == "equal" else 1)
    report = json.loads(capsys.readouterr().out)
    if case == "equal":
        entry = report["cartridges"][0] if command == "doctor" else report["eval_receipt"]
        assert entry[block][limit] == 0.5
    elif case == "missing":
        assert "safety_eval_missing" in json.dumps(report)
    else:
        expected = 0.01 if case == "loosen" else float(cap)
        assert f"exceeds {limit}={expected}" in json.dumps(report)


@pytest.mark.parametrize("value", ["-0.1", "1", "nan", "inf", "true"])
def test_invalid_cli_regression_limit(value, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", "example.cold", "--max-refusal-drop", value])
    assert exc.value.code == 2
    assert "argument --max-refusal-drop" in capsys.readouterr().err


@pytest.mark.parametrize("value", [True, False, float("inf"), float("nan"), -1, 1, "0.1"])
def test_invalid_caller_regression_limit(env, value):
    path = env.make(eval_receipt=_regression_receipt(env))
    with pytest.raises(bundle.BundleError, match="max_refusal_drop"):
        bundle.verify(path, env.trust, regression_limits={"max_refusal_drop": value})
