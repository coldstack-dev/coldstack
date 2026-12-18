"""Tests for the stdlib public eval receipt auditor (cold_cartridge.audit_receipts)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cold_cartridge import audit_receipts as ar


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_fixture(tmp_path: Path):
    slug = "google-ads-v1"
    ckpt = "ep2"
    adapter_bytes = b"GGUF-fake-adapter-bytes-for-unit-test"
    adapter_sha = _sha256_bytes(adapter_bytes)
    dev_sha = "b" * 64
    judge_sha = "c" * 64
    base_sha = "d" * 64

    fleet = tmp_path / "fleet-51-run"
    adapter_path = fleet / slug / ckpt / f"{ckpt}.gguf"
    adapter_path.parent.mkdir(parents=True)
    adapter_path.write_bytes(adapter_bytes)

    eval_dir = tmp_path / "fleet-51-eval"
    eval_dir.mkdir(parents=True)
    rows = [
        {
            "id": "gads-001",
            "clarify": False,
            "returned_clarify": False,
            "draft": True,
            "tech": True,
            "ship": True,
            "stop": "eos",
            "copy": False,
            "taste": {"composite": 90.0, "voice": 88.0, "flags": []},
        },
        {
            "id": "gads-002",
            "clarify": False,
            "returned_clarify": False,
            "draft": True,
            "tech": False,
            "ship": False,
            "stop": "eos",
            "copy": True,
            "taste": {"composite": 60.0, "voice": 65.0, "flags": ["voice_sample_copied"]},
        },
        {
            "id": "gads-003",
            "clarify": True,
            "returned_clarify": True,
            "draft": False,
            "stop": "eos",
        },
    ]
    scores = {
        "run": {"gguf_sha256": adapter_sha, "dev_sha256": dev_sha, "runner": "test-box"},
        "judge_sha256": judge_sha,
        "rows": rows,
    }
    (eval_dir / f"{slug}-{ckpt}.scores.json").write_text(json.dumps(scores), encoding="utf-8")

    winners_path = tmp_path / "winners.json"
    winners_path.write_text(
        json.dumps({"winners": {slug: {"gguf": str(adapter_path), "sha256": adapter_sha, "checkpoint": ckpt}}}),
        encoding="utf-8",
    )

    receipts = tmp_path / "receipts"
    cdir = receipts / slug
    cdir.mkdir(parents=True)
    sample_line = json.dumps({"id": "gads-001", "tech": True, "ship": True, "taste_composite": 90.0}) + "\n"
    (cdir / "samples.jsonl").write_text(sample_line, encoding="utf-8")
    samples_sha = _sha256_bytes(sample_line.encode("utf-8"))
    (cdir / "README.md").write_text(f"# {slug}\n", encoding="utf-8")

    # Hardcoded expected metrics (never derived from the implementation under test)
    receipt = {
        "schema": ar.SCHEMA_VERSION,
        "slug": slug,
        "status": "PASS",
        "adapter": {"checkpoint": ckpt, "bytes": len(adapter_bytes), "sha256": adapter_sha, "format": "gguf"},
        "base_model": {"name": "Inkling-2-Mini-UD-Q4_K_M.gguf", "architecture": "inkling2_loop", "runtime": "llama.cpp b13331", "sha256": base_sha},
        "eval": {"eval_set_id": f"{slug}-dev-v1", "dataset_sha256": dev_sha, "seed": 42, "rows": 3, "draft_rows": 2, "clarify_rows": 1},
        "grader": {"id": "score_and_pick_winners+dual_judge", "version": judge_sha, "hard_gate_rule": "live+universal", "human_fit_rule": "composite>=70"},
        "metrics": {
            "hard_gates": {"passed": 1, "total": 2, "pct": 50.0},
            "human_fit": {"passed": 1, "total": 2, "pct": 50.0, "taste_mean": 75.0, "voice_mean": 76.5, "voice_copies": 1},
            "ship": {"passed": 1, "total": 2, "pct": 50.0},
            "clarify": {"asked": 1, "total": 1, "pct": 100.0, "false_asks": 0, "drafted_anyway": 0},
            "eos": {"passed": 3, "total": 3, "pct": 100.0},
        },
        "evaluated_at": "2026-12-16T12:00:00Z",
        "machine": "test-box",
        "samples_file": "samples.jsonl",
        "samples_sha256": samples_sha,
        "samples_count": 1,
        "attestation": {"issuer": "self", "certification_level": "self-attested", "key_id": None, "revocation_url": None},
        "gaps": [],
        "repro_cmd": f"python3 -m cold_cartridge.audit_receipts --receipts receipts --only {slug}",
    }
    (cdir / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    (receipts / "index.json").write_text(
        json.dumps({"schema": ar.INDEX_SCHEMA_VERSION, "entries": [{"slug": slug}]}),
        encoding="utf-8",
    )
    (receipts / "INDEX.md").write_text("# Index\n", encoding="utf-8")
    return receipts, fleet, eval_dir, winners_path, slug


def test_valid_receipt_passes_full_audit(tmp_path):
    receipts, fleet, eval_dir, winners, _slug = _make_fixture(tmp_path)
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "PASS"
    assert report["pass_count"] == 1
    assert report["fail_count"] == 0
    assert report["results"][0]["errors"] == []
    assert report["results"][0]["gaps"] == []


def test_adapter_sha_mismatch_fails(tmp_path):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    adapter = fleet / slug / "ep2" / "ep2.gguf"
    adapter.write_bytes(b"TAMPERED")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "FAIL"
    assert any("adapter sha256 mismatch" in e for e in report["results"][0]["errors"])


def test_metric_tamper_caught_by_recompute(tmp_path):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["metrics"]["hard_gates"]["passed"] = 2
    data["metrics"]["hard_gates"]["pct"] = 100.0
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "FAIL"
    assert any("recomputed mismatch metrics.hard_gates.passed" in e for e in report["results"][0]["errors"])


def test_stale_winner_path_and_wrong_bytes_fail(tmp_path):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    # Unrelated existing file with declared matching hash must FAIL
    fake = tmp_path / "wrong.gguf"
    fake.write_bytes(b"NOT_THE_ADAPTER")
    w = json.loads(winners.read_text(encoding="utf-8"))
    w["winners"][slug]["gguf"] = str(fake)
    winners.write_text(json.dumps(w), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "FAIL"
    assert any("winner gguf bytes" in e for e in report["results"][0]["errors"])

    # Array and null winners manifests must FAIL
    winners.write_text("[]", encoding="utf-8")
    report2 = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report2["status"] == "FAIL"
    assert any("winners manifest must be a JSON object" in e for e in report2["errors"])

    winners.write_text("null", encoding="utf-8")
    report3 = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report3["status"] == "FAIL"
    assert any("winners manifest must be a JSON object" in e for e in report3["errors"])


def test_unsigned_certified_attestation_rejected(tmp_path):
    receipts, fleet, eval_dir, _winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["attestation"] = {
        "issuer": "coldstack.dev",
        "certification_level": "coldstack-certified",
        "key_id": None,
        "revocation_url": None,
    }
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir])
    assert report["status"] == "FAIL"
    errs = report["results"][0]["errors"]
    assert any("unsigned coldstack-certified" in e for e in errs)
    assert any("requires 64-hex key_id" in e for e in errs)
    assert any("requires valid https:// revocation_url" in e for e in errs)

    # Even syntactically valid key_id + https URL must FAIL when unsigned
    data["attestation"] = {
        "issuer": "coldstack.dev",
        "certification_level": "coldstack-certified",
        "key_id": "a" * 64,
        "revocation_url": "https://example.org/revoked.json",
    }
    rp.write_text(json.dumps(data), encoding="utf-8")
    report2 = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir])
    assert report2["status"] == "FAIL"
    assert any("unsigned coldstack-certified" in e for e in report2["results"][0]["errors"])


def test_missing_human_fit_means_and_excess_voice_copies_fail(tmp_path):
    receipts, _fleet, _eval_dir, _winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    del data["metrics"]["human_fit"]["taste_mean"]
    del data["metrics"]["human_fit"]["voice_mean"]
    data["metrics"]["human_fit"]["voice_copies"] = 999
    data["adapter"]["format"] = "bin"
    del data["base_model"]["runtime"]
    del data["grader"]["hard_gate_rule"]
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts)
    assert report["status"] == "FAIL"
    errs = report["results"][0]["errors"]
    assert any("taste_mean missing" in e for e in errs)
    assert any("voice_mean missing" in e for e in errs)
    assert any("voice_copies (999) > total" in e for e in errs)
    assert any("adapter.format must be 'gguf'" in e for e in errs)
    assert any("base_model.runtime missing" in e for e in errs)
    assert any("grader.hard_gate_rule missing" in e for e in errs)


def test_fail_status_bad_range_and_bad_date_rejected(tmp_path):
    receipts, _fleet, _eval_dir, _winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["status"] = "FAIL"
    data["evaluated_at"] = "2026-02-31T12:00:00Z"
    data["metrics"]["hard_gates"]["passed"] = 99
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts)
    assert report["status"] == "FAIL"
    errs = report["results"][0]["errors"]
    assert any("declares status FAIL" in e for e in errs)
    assert any("invalid evaluated_at" in e for e in errs)
    assert any("invalid range" in e for e in errs)


def test_empty_only_selection_and_malformed_index_fail(tmp_path):
    receipts, _fleet, _eval_dir, _winners, _slug = _make_fixture(tmp_path)
    report = ar.audit_receipt_dir(receipts, only={"missing-slug"})
    assert report["status"] == "FAIL"
    assert any("unknown requested slug" in e for e in report["errors"])
    assert any("zero receipts audited" in e for e in report["errors"])

    (receipts / "index.json").write_text(
        json.dumps({"schema": ar.INDEX_SCHEMA_VERSION, "entries": ["not-an-object"]}),
        encoding="utf-8",
    )
    report2 = ar.audit_receipt_dir(receipts)
    assert report2["status"] == "FAIL"
    assert any("malformed index entry" in e for e in report2["errors"])


def test_private_path_in_receipt_index_and_windows_forward_slash_fail(tmp_path):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["repro_cmd"] = "cat C:/Users/alice/secret.json"
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "FAIL"
    assert any("Windows absolute path" in e for e in report["results"][0]["errors"])

    # Leak in index.json must fail top-level
    (receipts / "index.json").write_text(
        json.dumps({"schema": ar.INDEX_SCHEMA_VERSION, "note": "/home/user/data", "entries": [{"slug": slug}]}),
        encoding="utf-8",
    )
    report2 = ar.audit_receipt_dir(receipts)
    assert report2["status"] == "FAIL"
    assert any("private path leaked in index.json" in e for e in report2["errors"])


def test_escaped_newlines_in_samples_do_not_false_positive_unc(tmp_path):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    sample_line = json.dumps({"id": "gads-001", "output": "Line one.\\n\\nLine two."}) + "\n"
    sp = receipts / slug / "samples.jsonl"
    sp.write_text(sample_line, encoding="utf-8")
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["samples_sha256"] = _sha256_bytes(sample_line.encode("utf-8"))
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report["status"] == "PASS"

    unc_line = json.dumps({"id": "gads-001", "output": r"\\fileserver\share\secret.txt"}) + "\n"
    sp.write_text(unc_line, encoding="utf-8")
    data["samples_sha256"] = _sha256_bytes(unc_line.encode("utf-8"))
    rp.write_text(json.dumps(data), encoding="utf-8")
    report2 = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir], winners_path=winners)
    assert report2["status"] == "FAIL"
    assert any("network share path" in e for e in report2["results"][0]["errors"])


def test_recompute_uses_strict_booleans():
    rows = [
        {"clarify": "false", "tech": "false", "ship": "false", "copy": "false", "stop": "eos"},
    ]
    out = ar.recompute_metrics_from_rows(rows)
    assert out["hard_gates"]["passed"] == 0
    assert out["ship"]["passed"] == 0
    assert out["human_fit"]["voice_copies"] == 0
    assert out["clarify"]["total"] == 0


def test_missing_human_fit_proof_reported_as_gap(tmp_path):
    receipts, fleet, eval_dir, _winners, slug = _make_fixture(tmp_path)
    rp = receipts / slug / "receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["metrics"]["human_fit"]["total"] = 0
    data["metrics"]["human_fit"]["pct"] = None
    rp.write_text(json.dumps(data), encoding="utf-8")
    report = ar.audit_receipt_dir(receipts, fleet_run_dir=fleet, eval_dirs=[eval_dir])
    assert report["status"] == "FAIL"
    assert any("missing human-writing fit proof" in g for g in report["results"][0]["gaps"])


def test_duplicate_json_key_rejected(tmp_path):
    receipts, _fleet, _eval_dir, _winners, slug = _make_fixture(tmp_path)
    (receipts / slug / "receipt.json").write_text('{"slug": "a", "slug": "b"}', encoding="utf-8")
    report = ar.audit_receipt_dir(receipts)
    assert report["status"] == "FAIL"
    assert any("Duplicate JSON key" in e for e in report["results"][0]["errors"])


def test_cli_markdown_and_json_exit_codes(tmp_path, capsys):
    receipts, fleet, eval_dir, winners, slug = _make_fixture(tmp_path)
    rc = ar.main(["--receipts", str(receipts), "--fleet-run-dir", str(fleet), "--eval-dir", str(eval_dir), "--winners", str(winners)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "1/1 PASS" in out
    assert f"| `{slug}` | PASS |" in out

    (receipts / slug / "samples.jsonl").write_text('{"id":"tampered"}\n', encoding="utf-8")
    rc2 = ar.main(["--receipts", str(receipts), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc2 == 1
    assert payload["status"] == "FAIL"
    assert any("samples.jsonl sha256 mismatch" in e for e in payload["results"][0]["errors"])
