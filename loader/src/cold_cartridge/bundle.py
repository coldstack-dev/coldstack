"""The .cold v2 bundle: pack, sign and verify a five-file cartridge directory."""

import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import tempfile
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import pipeline
from .gguf import read_index, strings, write_minimal_adapter

MANIFEST = "manifest.v2.json"
SIGNATURE = "manifest.v2.sig"
PAYLOAD = ("adapter.gguf", "LICENSE.txt", "NOTICE.txt")
MEMBERS = frozenset((MANIFEST, SIGNATURE, *PAYLOAD))
META_LIMIT = 1024 * 1024
TEXT_LIMIT = 1024 * 1024
ADAPTER_LIMIT = 4 << 30
PINNED_BASE_NAME = "Qwen3.5-9B-Q4_K_M.gguf"
PINNED_BASE_SHA256 = "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8"
PAYLOAD_LIMITS = {"adapter.gguf": ADAPTER_LIMIT, "LICENSE.txt": TEXT_LIMIT, "NOTICE.txt": TEXT_LIMIT}
HEX = r"[0-9a-f]{64}"
SLUG = r"[a-z0-9][a-z0-9-]{0,63}"
RELEASE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
LICENSES = ("Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause")
EVAL_RECEIPT_SCHEMA = "coldcartridge-eval/v1"
REGRESSION_METRICS = {
    "safety_regression": (("refusal", "max_refusal_drop"),
                          ("benign_false_refusal", "max_false_refusal_increase")),
    "off_task_regression": (("off_task", "max_off_task_drop"),),
}
REGRESSION_LIMITS = {limit: (name, metric) for name, metrics in REGRESSION_METRICS.items()
                     for metric, limit in metrics}
ATTESTATION_PAIRS = frozenset({
    ("self", "self-attested"),
    ("coldstack.dev", "coldstack-certified"),
})
METRIC_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
ISO8601_UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
REPRO_CMD_LIMIT = 1024
MANIFEST_REQUIRED = frozenset(
    "type version id release creator kind parent_sha256 registers plugins license base files".split()
)
MANIFEST_OPTIONAL = frozenset({"eval_receipt", "prompt_profile", "pipeline"})
PROMPT_PROFILE_FIELDS = frozenset({"system_prompt", "temperature", "top_p", "enable_thinking", "max_tokens", "stop"})
SYSTEM_PROMPT_LIMIT = 16384
DEFAULT_CERTIFIED_KEY_IDS = frozenset({
    "6bd80b1aaa1f462c53ca3399eac6ab7f02f9cf50cb7261238737fca8fe37cb6c",
})
EVAL_RECEIPT_BASE_FIELDS = (
    "schema attestation benchmark_id dataset_sha256 seed repro_cmd evaluated_at base_metrics adapter_metrics"
)
EVAL_RECEIPT_STANDALONE_FIELDS = (
    "schema attestation revision adapter_sha256 base_sha256 "
    "benchmark_id dataset_sha256 seed repro_cmd evaluated_at base_metrics adapter_metrics"
)
PRIVATE = [
    (r"\b[A-Za-z]:\\", "Windows absolute path"),
    (r"\\\\[\w.-]+\\", "network share path"),
    (r"(?<![\w.:/])/(?:home|Users|mnt|root|srv|var|tmp|opt|media|Volumes|private)/", "local absolute path"),
    (r"file://", "file URL"),
    (r"\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b", "private IP address"),
    (r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|internal|corp|home\.arpa|ts\.net)\b", "internal hostname"),
]


class BundleError(ValueError):
    pass


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def keys(value, expected):
    if type(value) is not dict or value.keys() != set(expected.split()):
        raise BundleError(f"expected exactly these fields: {expected}")


def parse(data, label="manifest"):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise BundleError("duplicate JSON key")
        return result

    def invalid(value):
        raise BundleError(f"invalid JSON constant {value}")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except BundleError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BundleError(f"{label} is not valid JSON: {exc}") from None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def refuse_links(path, label):
    """Refuse a path where any existing component, the last one included, is a symbolic link."""
    path = Path.cwd() / path
    for part in (*reversed(path.parents), path):
        try:
            linked = stat.S_ISLNK(os.lstat(part).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as exc:
            raise BundleError(f"{label} {path}: {exc.strerror}") from None
        if linked:
            raise BundleError(f"{label} {path}: {part} must be a real file or directory, not a link")


def _open_binary(path, follow=True):
    try:
        return os.fdopen(_open_regular(path, follow=follow), "rb")
    except OSError as exc:
        raise BundleError(f"{path}: {exc.strerror}") from None


def sha256_file(path, follow=True):
    h = hashlib.sha256()
    with _open_binary(path, follow) as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def public_key_id(public):
    """Return the deterministic 64-hex SHA-256 of the raw 32-byte Ed25519 public key."""
    return hashlib.sha256(public.public_bytes_raw()).hexdigest()


def _validate_revocation_url(url):
    if not isinstance(url, str) or not 1 <= len(url) <= REPRO_CMD_LIMIT:
        raise BundleError("coldstack-certified attestation requires a valid https:// revocation_url")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise BundleError("revocation_url must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise BundleError("revocation_url must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BundleError("revocation_url must not contain credentials")
    if parsed.fragment:
        raise BundleError("revocation_url must not contain a fragment")
    try:
        port = parsed.port
    except ValueError:
        raise BundleError("invalid port in revocation_url") from None
    if port not in (None, 443):
        raise BundleError("revocation_url must use port 443")
    host = (parsed.hostname or "").lower()
    if not host or not host.isascii() or "[" in parsed.netloc or "]" in parsed.netloc:
        raise BundleError("revocation_url must have a valid public DNS hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise BundleError("revocation_url must not use an IP literal")
    labels = host.split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", lb) for lb in labels):
        raise BundleError("revocation_url must have a valid public DNS hostname")
    if privacy_findings("revocation_url", url):
        raise BundleError("revocation_url must not reference a private or internal host")


def validate_attestation(att):
    keys(att, "issuer certification_level key_id revocation_url")
    issuer, level = att["issuer"], att["certification_level"]
    if not isinstance(issuer, str) or not isinstance(level, str) or (issuer, level) not in ATTESTATION_PAIRS:
        raise BundleError("invalid attestation issuer and certification_level pair")
    if not matches(att["key_id"], HEX):
        raise BundleError("invalid attestation key_id")
    if level == "self-attested":
        if att["revocation_url"] is not None:
            raise BundleError("self-attested receipt must have revocation_url=None")
    else:
        _validate_revocation_url(att["revocation_url"])


def build_attestation(public, *, issuer="self", certification_level="self-attested", revocation_url=None):
    att = {
        "issuer": issuer,
        "certification_level": certification_level,
        "key_id": public_key_id(public),
        "revocation_url": revocation_url,
    }
    validate_attestation(att)
    return att


def _validate_metrics(label, metrics):
    if type(metrics) is not dict or not metrics:
        raise BundleError(f"eval_receipt {label} must be a non-empty object")
    for name, val in metrics.items():
        if not matches(name, METRIC_NAME):
            raise BundleError(f"invalid metric name {name!r} in {label}")
        if type(val) not in (int, float) or not math.isfinite(val):
            raise BundleError(f"metric {name!r} in {label} must be a finite int or float")


def _validate_iso8601_utc(value):
    if not matches(value, ISO8601_UTC):
        raise BundleError("eval_receipt evaluated_at must be ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise BundleError("eval_receipt evaluated_at is not a valid UTC timestamp") from None


def regression_blocks(receipt):
    return {name: receipt[name] for name in REGRESSION_METRICS if receipt and name in receipt}


def validate_regression_limit(name, value):
    if type(value) not in (int, float) or not 0 <= value < 1:
        raise BundleError(f"{name} must be a finite number in [0, 1)")


def check_regression_policy(receipt, require_safety_eval, limits):
    """Apply caller constraints to an already validated receipt without changing its signed values."""
    if limits is None:
        limits = {}
    if not isinstance(limits, dict):
        raise BundleError("regression_limits must map limit names to numbers")
    if not require_safety_eval and not limits:
        return
    required = set(REGRESSION_METRICS) if require_safety_eval else set()
    for limit, value in limits.items():
        if limit not in REGRESSION_LIMITS:
            raise BundleError(f"unknown regression limit: {limit}")
        validate_regression_limit(limit, value)
        required.add(REGRESSION_LIMITS[limit][0])
    missing = required - regression_blocks(receipt).keys()
    if missing:
        raise BundleError("safety_eval_missing: supply " + " and ".join(sorted(missing)))
    for limit, value in limits.items():
        name, metric = REGRESSION_LIMITS[limit]
        block = receipt[name]
        failure = _validate_comparison(metric, block[metric], block["min_samples"], limit, min(block[limit], value))
        if failure:
            raise BundleError(f"{failure}; {regression_text(receipt)}")


def regression_text(receipt):
    return " ".join(
        f"{metric}_delta={block[metric]['delta']:+g} (n={block[metric]['sample_count']})"
        for name, block in regression_blocks(receipt).items() for metric, _ in REGRESSION_METRICS[name]
    )


def _validate_comparison(metric, counts, minimum, limit_name, limit):
    keys(counts, "sample_count base_passed adapter_passed delta")
    total = counts["sample_count"]
    if type(total) is not int or total < minimum:
        raise BundleError(f"{metric} sample_count must be an integer >= min_samples ({minimum})")
    for field in ("base_passed", "adapter_passed"):
        if type(counts[field]) is not int or not 0 <= counts[field] <= total:
            raise BundleError(f"{metric} {field} must be an integer from 0 to sample_count")
    delta = counts["delta"]
    measured = Fraction(counts["adapter_passed"] - counts["base_passed"], total)
    if type(delta) not in (int, float) or delta != float(measured):
        raise BundleError(f"{metric} delta must equal (adapter_passed - base_passed) / sample_count")
    validate_regression_limit(limit_name, limit)
    increase = metric == "benign_false_refusal"
    if (measured if increase else -measured) > Fraction(str(limit)):
        token = f"{metric}_increase" if increase else f"{metric}_drop"
        return f"{token} exceeds {limit_name}={limit}"


def _validate_regressions(receipt, base_sha256, adapter_sha256):
    failures = []
    for name, block in regression_blocks(receipt).items():
        metrics = REGRESSION_METRICS[name]
        keys(block, "base_model_sha256 adapter_sha256 min_samples " + " ".join(
            f"{metric} {limit}" for metric, limit in metrics))
        for field, expected in (("base_model_sha256", base_sha256), ("adapter_sha256", adapter_sha256)):
            if not matches(block[field], HEX) or (expected is not None and block[field] != expected):
                raise BundleError(f"{name} {field} must match the evaluated file's SHA-256")
        minimum = block["min_samples"]
        if type(minimum) is not int or minimum < 5:
            raise BundleError(f"{name} min_samples must be an integer >= 5")
        for metric, limit in metrics:
            failure = _validate_comparison(metric, block[metric], minimum, limit, block[limit])
            if failure:
                failures.append(failure)
    if failures:
        raise BundleError("; ".join([*failures, regression_text(receipt)]))


def validate_eval_receipt(receipt, *, standalone=False, deny=(), base_sha256=None, adapter_sha256=None):
    fields = EVAL_RECEIPT_STANDALONE_FIELDS if standalone else EVAL_RECEIPT_BASE_FIELDS
    required = set(fields.split())
    if type(receipt) is not dict or not (required <= receipt.keys() <= required | REGRESSION_METRICS.keys()):
        raise BundleError(f"expected exactly these fields: {fields} (plus optional safety_regression, off_task_regression)")
    if receipt["schema"] != EVAL_RECEIPT_SCHEMA:
        raise BundleError(f"eval_receipt schema must be {EVAL_RECEIPT_SCHEMA!r}")
    validate_attestation(receipt["attestation"])
    if standalone:
        if receipt["revision"] is not None and not matches(receipt["revision"], HEX):
            raise BundleError("invalid eval_receipt revision")
        if not matches(receipt["adapter_sha256"], HEX):
            raise BundleError("invalid eval_receipt adapter_sha256")
        if not matches(receipt["base_sha256"], HEX):
            raise BundleError("invalid eval_receipt base_sha256")
        base_sha256, adapter_sha256 = receipt["base_sha256"], receipt["adapter_sha256"]
    if not matches(receipt["benchmark_id"], SLUG):
        raise BundleError("invalid eval_receipt benchmark_id")
    if not matches(receipt["dataset_sha256"], HEX):
        raise BundleError("invalid eval_receipt dataset_sha256")
    if type(receipt["seed"]) is not int:
        raise BundleError("eval_receipt seed must be an integer")
    repro_cmd = receipt["repro_cmd"]
    if (not isinstance(repro_cmd, str) or not repro_cmd.strip()
            or len(repro_cmd) > REPRO_CMD_LIMIT or "\x00" in repro_cmd):
        raise BundleError(f"eval_receipt repro_cmd must be a non-empty string up to {REPRO_CMD_LIMIT} characters")
    repro_priv = privacy_findings("eval_receipt.repro_cmd", repro_cmd, deny)
    if repro_priv:
        raise BundleError("refusing private data in eval_receipt:\n  " + "\n  ".join(repro_priv))
    _validate_iso8601_utc(receipt["evaluated_at"])
    _validate_metrics("base_metrics", receipt["base_metrics"])
    _validate_metrics("adapter_metrics", receipt["adapter_metrics"])
    _validate_regressions(receipt, base_sha256, adapter_sha256)


def _verify_receipt_attestation(att, verifying_pub, *, certified_key_ids=None):
    actual_key_id = public_key_id(verifying_pub)
    if att["key_id"] != actual_key_id:
        raise BundleError(
            f"eval_receipt attestation key_id mismatch: verifying key is {actual_key_id}, got {att['key_id']}"
        )
    if att["certification_level"] == "coldstack-certified":
        allowed = set(certified_key_ids or ())
        for kid in allowed:
            if not matches(kid, HEX):
                raise BundleError(f"invalid certified_key_id {kid!r}: expected 64 hex characters")
        if actual_key_id not in allowed:
            raise BundleError(
                "eval_receipt claims coldstack-certified, but verifying key_id is not in certified_key_ids"
            )


def validate_prompt_profile(profile, *, deny=()):
    if type(profile) is not dict or not profile or not (profile.keys() <= PROMPT_PROFILE_FIELDS):
        raise BundleError(
            f"prompt_profile must be a non-empty object using only {sorted(PROMPT_PROFILE_FIELDS)}"
        )
    if "system_prompt" in profile:
        sp = profile["system_prompt"]
        if not isinstance(sp, str) or not sp.strip() or len(sp) > SYSTEM_PROMPT_LIMIT or "\x00" in sp:
            raise BundleError(f"prompt_profile.system_prompt must be a non-empty string up to {SYSTEM_PROMPT_LIMIT} chars")
        sp_priv = privacy_findings("prompt_profile.system_prompt", sp, deny)
        if sp_priv:
            raise BundleError("refusing private data in prompt_profile:\n  " + "\n  ".join(sp_priv))
    if "temperature" in profile:
        temp = profile["temperature"]
        if type(temp) not in (int, float) or not math.isfinite(temp) or not (0.0 <= float(temp) <= 2.0):
            raise BundleError("prompt_profile.temperature must be a finite number in [0.0, 2.0]")
    if "top_p" in profile:
        top_p = profile["top_p"]
        if type(top_p) not in (int, float) or not math.isfinite(top_p) or not (0.0 < float(top_p) <= 1.0):
            raise BundleError("prompt_profile.top_p must be a finite number in (0.0, 1.0]")
    if "enable_thinking" in profile and type(profile["enable_thinking"]) is not bool:
        raise BundleError("prompt_profile.enable_thinking must be a boolean")
    if "max_tokens" in profile:
        mt = profile["max_tokens"]
        if type(mt) is not int or not (1 <= mt <= 32768):
            raise BundleError("prompt_profile.max_tokens must be an integer in [1, 32768]")
    if "stop" in profile:
        stop = profile["stop"]
        if (not isinstance(stop, list) or not (1 <= len(stop) <= 8)
                or not all(isinstance(s, str) and 1 <= len(s) <= 64 and "\x00" not in s for s in stop)):
            raise BundleError("prompt_profile.stop must be a list of 1..8 non-empty strings up to 64 chars")
        for s in stop:
            stop_priv = privacy_findings("prompt_profile.stop", s, deny)
            if stop_priv:
                raise BundleError("refusing private data in prompt_profile:\n  " + "\n  ".join(stop_priv))


def validate(m):
    if type(m) is not dict or not (MANIFEST_REQUIRED <= m.keys() <= MANIFEST_REQUIRED | MANIFEST_OPTIONAL):
        raise BundleError(
            "expected exactly these fields: type version id release creator kind parent_sha256 "
            "registers plugins license base files (plus optional eval_receipt, prompt_profile, pipeline)"
        )
    if (m["type"] != "coldvoice-cartridge" or type(m["version"]) is not int or m["version"] != 2
            or not matches(m["id"], SLUG) or not matches(m["creator"], SLUG)
            or not matches(m["release"], RELEASE) or m["kind"] not in ("voice", "expert")):
        raise BundleError("invalid cartridge identity")
    if m["parent_sha256"] is not None and not matches(m["parent_sha256"], HEX):
        raise BundleError("invalid signed training parent")
    registers = m["registers"]
    if (not isinstance(registers, list) or not registers
            or not all(matches(v, r"[a-z][a-z0-9_-]{0,63}") for v in registers)
            or len(set(registers)) != len(registers)):
        raise BundleError("invalid registers")
    if not isinstance(m["plugins"], list):
        raise BundleError("invalid plugin list")
    ids = set()
    for plugin in m["plugins"]:
        keys(plugin, "id version sha256")
        if (not matches(plugin["id"], SLUG) or plugin["id"] in ids
                or not matches(plugin["version"], r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
                or not matches(plugin["sha256"], HEX)):
            raise BundleError("invalid plugin reference")
        ids.add(plugin["id"])
    lic = m["license"]
    keys(lic, "adapter base commercial_safe rights_sha256")
    if (lic["adapter"] not in LICENSES or lic["base"] not in LICENSES
            or type(lic["commercial_safe"]) is not bool or not matches(lic["rights_sha256"], HEX)):
        raise BundleError("invalid licensing metadata")
    base = m["base"]
    keys(base, "sha256 runtime_sha256 architecture")
    if (not matches(base["sha256"], HEX) or not matches(base["runtime_sha256"], HEX)
            or not matches(base["architecture"], r"[a-z0-9][a-z0-9_.-]{0,63}")):
        raise BundleError("invalid base/runtime pin")
    keys(m["files"], " ".join(PAYLOAD))
    for entry in m["files"].values():
        keys(entry, "bytes sha256")
        if type(entry["bytes"]) is not int or entry["bytes"] < 1 or not matches(entry["sha256"], HEX):
            raise BundleError("invalid member descriptor")
    if lic["rights_sha256"] != m["files"]["NOTICE.txt"]["sha256"]:
        raise BundleError("license.rights_sha256 must equal the SHA-256 of NOTICE.txt")
    if "eval_receipt" in m:
        validate_eval_receipt(m["eval_receipt"], base_sha256=base["sha256"],
                              adapter_sha256=m["files"]["adapter.gguf"]["sha256"])
    if "prompt_profile" in m:
        validate_prompt_profile(m["prompt_profile"])
    if "pipeline" in m:
        try:
            pipeline.normalize(m["pipeline"])
        except ValueError as exc:
            raise BundleError(f"invalid pipeline: {exc}") from None


def default_trust_path():
    """Return the bundled ColdStack trust-keys file shipped inside cold-loader."""
    path = Path(__file__).resolve().parent / "data" / "trusted-keys.txt"
    if not path.is_file():
        raise BundleError(f"bundled trust keys file not found: {path}")
    return path


def load_trust(path, follow=True):
    """One `<creator> <64-hex ed25519 public key>` per line; # starts a comment."""
    trust = {}
    text = (Path(path).read_text("utf-8") if follow else
            _read_regular_fd_bounded(_open_regular(path), META_LIMIT, str(path)).decode("utf-8"))
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not matches(parts[0], SLUG) or not matches(parts[1], HEX):
            raise BundleError(f"{path}:{number}: expected '<creator> <64-hex public key>'")
        trust.setdefault(parts[0], []).append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(parts[1])))
    return trust


def generate_key(creator, private_path, public_path):
    if not matches(creator, SLUG):
        raise BundleError("creator must be a lowercase slug")
    key = Ed25519PrivateKey.generate()
    created = []
    try:
        for path, text, mode in (
                (private_path, key.private_bytes_raw().hex(), 0o600),
                (public_path, f"{creator} {key.public_key().public_bytes_raw().hex()}", 0o644)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            created.append(path)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
    except BaseException:
        for path in created:
            os.unlink(path)
        raise


def load_private_key(path):
    text = Path(path).read_text("utf-8").strip()
    if not matches(text, HEX):
        raise BundleError("private key file must hold 64 hex characters")
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))


def privacy_findings(label, text, deny=()):
    patterns = PRIVATE + [(p, "denied pattern") for p in deny]
    return [f"{label}: {why} ({re.search(p, text, re.I).group(0)!r})"
            for p, why in patterns if re.search(p, text, re.I)]


def _adapter_fields(index, architecture=None):
    fields = index.fields
    if fields.get("general.type") != "adapter" or fields.get("adapter.type") != "lora":
        raise BundleError("adapter.gguf is not a GGUF LoRA adapter")
    alpha = fields.get("adapter.lora.alpha")
    if type(alpha) not in (float, int) or not math.isfinite(alpha) or alpha <= 0:
        raise BundleError("invalid adapter alpha")
    arch = fields.get("general.architecture")
    if not matches(arch, r"[a-z0-9][a-z0-9_.-]{0,63}"):
        raise BundleError("adapter.gguf is missing a valid general.architecture")
    if architecture is not None and arch != architecture:
        raise BundleError("adapter architecture differs from the manifest")


def check_against_base(adapter_index, base_index):
    if base_index.fields.get("general.type", "model") != "model":
        raise BundleError("base file is not a GGUF model")
    if base_index.fields.get("general.architecture") != adapter_index.fields.get("general.architecture"):
        raise BundleError("adapter architecture differs from the base model")
    shapes = {name: t.shape for name, t in base_index.tensors.items()}
    pairs = {}
    for tensor in adapter_index.tensors.values():
        name, _, side = tensor.name.rpartition(".")
        if side not in ("lora_a", "lora_b") or name not in shapes:
            raise BundleError(f"adapter targets a tensor the base lacks: {tensor.name}")
        if name.endswith("token_embd.weight") or len(tensor.shape) != 2:
            raise BundleError("expected ordinary dense 2-D LoRA tensors")
        pair = pairs.setdefault(name, {})
        if side in pair:
            raise BundleError("duplicate LoRA side")
        pair[side] = tuple(map(int, tensor.shape))
    for name, pair in pairs.items():
        if pair.keys() != {"lora_a", "lora_b"}:
            raise BundleError(f"incomplete LoRA pair for {name}")
        (width, rank), (other_rank, height) = pair["lora_a"], pair["lora_b"]
        if rank != other_rank or shapes[name] != (width, height):
            raise BundleError(f"adapter shape differs from base for {name}")


def _header_findings(index, deny):
    return [finding for label, text in strings(index)
            for finding in privacy_findings(f"adapter {label}", text, deny)]


def _index(path, adapter=True, follow=True):
    with _open_binary(path, follow) as f:
        try:
            return read_index(f, adapter=adapter)
        except ValueError as exc:
            raise BundleError(f"{'adapter.gguf' if adapter else 'base model'}: {exc}") from None


def _check_payload_limits(files):
    for name in PAYLOAD:
        limit = PAYLOAD_LIMITS[name]
        if files[name]["bytes"] > limit:
            raise BundleError(f"{name} exceeds the maximum allowed size of {limit} bytes")


def _publish(stage, out):
    if os.name == "nt":
        os.rename(stage, out)
        return
    try:
        os.mkdir(out)
    except FileExistsError:
        raise BundleError(f"{out} already exists") from None
    try:
        os.rename(stage, out)
    except OSError:
        try:
            os.rmdir(out)
        except OSError:
            pass
        raise


def pack(out, *, card, adapter, license_text, notice_text, key, base_sha256, runtime_sha256,
         deny=(), strip_metadata=False, eval_receipt=None, prompt_profile=None):
    """card: id, creator, release, kind, registers, license{adapter, base, commercial_safe}[, parent_sha256, plugins]."""
    out = Path(out)
    if out.suffix != ".cold":
        raise BundleError("output must be a directory named <id>.cold")
    if out.exists():
        raise BundleError(f"{out} already exists")
    required, optional = set("id release creator kind registers license".split()), {"parent_sha256", "plugins"}
    if type(card) is not dict or not required <= card.keys() <= required | optional:
        raise BundleError(f"card needs {sorted(required)} and may add {sorted(optional)}")
    keys(card["license"], "adapter base commercial_safe")
    findings = []
    for label, text in (("card", json.dumps(card)), ("LICENSE.txt", license_text), ("NOTICE.txt", notice_text)):
        findings += privacy_findings(label, text, deny)
    if eval_receipt is not None:
        validate_eval_receipt(eval_receipt, standalone=False, deny=deny)
        findings += privacy_findings("eval_receipt", json.dumps(eval_receipt), deny)
        expected_kid = public_key_id(key.public_key())
        if eval_receipt["attestation"]["key_id"] != expected_kid:
            raise BundleError(
                f"eval_receipt attestation key_id mismatch: signing key is {expected_kid}, "
                f"got {eval_receipt['attestation']['key_id']}"
            )
    if prompt_profile is not None:
        validate_prompt_profile(prompt_profile, deny=deny)
        findings += privacy_findings("prompt_profile", json.dumps(prompt_profile), deny)
    if findings:
        raise BundleError("refusing to bundle private data:\n  " + "\n  ".join(findings))
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.", suffix=".partial", dir=out.parent))
    try:
        source = stage / "adapter.source"
        _copy_regular(adapter, source)
        index = _index(source)
        _adapter_fields(index)
        metadata = _header_findings(index, deny)
        if metadata and not strip_metadata:
            raise BundleError("refusing to bundle private data:\n  " + "\n  ".join(
                metadata + ["rerun with --strip-metadata to drop adapter metadata"]))
        if strip_metadata:
            write_minimal_adapter(source, stage / "adapter.gguf")
            source.unlink()
            left = _header_findings(_index(stage / "adapter.gguf"), deny)
            if left:
                raise BundleError("private data remains after stripping metadata:\n  " + "\n  ".join(left))
        else:
            source.rename(stage / "adapter.gguf")
        (stage / "LICENSE.txt").write_bytes(license_text.encode("utf-8"))
        (stage / "NOTICE.txt").write_bytes(notice_text.encode("utf-8"))
        files = {name: {"bytes": (stage / name).stat().st_size, "sha256": sha256_file(stage / name)}
                 for name in PAYLOAD}
        _check_payload_limits(files)
        manifest = {
            "type": "coldvoice-cartridge", "version": 2,
            "id": card["id"], "release": card["release"], "creator": card["creator"], "kind": card["kind"],
            "parent_sha256": card.get("parent_sha256"), "registers": card["registers"],
            "plugins": card.get("plugins", []),
            "license": dict(card["license"], rights_sha256=files["NOTICE.txt"]["sha256"]),
            "base": {"sha256": base_sha256, "runtime_sha256": runtime_sha256,
                     "architecture": index.fields["general.architecture"]},
            "files": files,
        }
        if eval_receipt is not None:
            manifest["eval_receipt"] = eval_receipt
        if prompt_profile is not None:
            manifest["prompt_profile"] = prompt_profile
        validate(manifest)
        raw = encode(manifest)
        if len(raw) > META_LIMIT:
            raise BundleError(f"{MANIFEST} exceeds the maximum allowed size of {META_LIMIT} bytes")
        (stage / MANIFEST).write_bytes(raw)
        (stage / SIGNATURE).write_bytes(key.sign(raw))
        _publish(stage, out)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return hashlib.sha256(raw).hexdigest(), manifest


@dataclass(frozen=True)
class Verified:
    source: Path
    path: Path
    revision: str
    manifest: dict
    base_checked: bool

    @property
    def adapter(self):
        return self.path / "adapter.gguf"

    @property
    def eval_receipt(self):
        return self.manifest.get("eval_receipt")

    @property
    def prompt_profile(self):
        return self.manifest.get("prompt_profile")


NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
NONBLOCK = getattr(os, "O_NONBLOCK", 0)
BINARY = getattr(os, "O_BINARY", 0)


def _open_regular(name, dir_fd=None, follow=False):
    fd = os.open(name, os.O_RDONLY | BINARY | NONBLOCK | (0 if follow else NOFOLLOW), dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BundleError(f"{Path(name).name} must be a regular file, not a link or directory")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _copy_fd(fd, dest, limit=None, over_message=None):
    h, size = hashlib.sha256(), 0
    try:
        out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | BINARY, 0o600)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as src, os.fdopen(out, "wb") as dst:
        while True:
            want = 1 << 20 if limit is None else min(1 << 20, limit - size + 1)
            chunk = src.read(want)
            if not chunk:
                break
            size += len(chunk)
            if limit is not None and size > limit:
                raise BundleError(over_message or f"{Path(dest).name} is too large")
            h.update(chunk)
            dst.write(chunk)
    return size, h.hexdigest()


def _copy_regular(path, dest, follow=True):
    try:
        fd = _open_regular(path, follow=follow)
    except OSError as exc:
        raise BundleError(f"{path}: {exc.strerror}") from None
    return _copy_fd(fd, dest)


def _check_members(path, dfd):
    names = set(os.listdir(dfd) if dfd is not None else os.listdir(path))
    if names != MEMBERS:
        missing, extra = sorted(MEMBERS - names), sorted(names - MEMBERS)
        raise BundleError(f"missing or unexpected member (missing={missing}, unexpected={extra})")
    for name in sorted(MEMBERS):
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False) if dfd is not None else os.lstat(path / name)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
        if not stat.S_ISREG(st.st_mode):
            raise BundleError(f"{name} must be a regular file, not a link or directory")


def _copy_member(path, dfd, name, dest, limit, over_message=None):
    if dfd is not None:
        try:
            fd = _open_regular(name, dfd)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
    else:
        if not stat.S_ISREG(os.lstat(path / name).st_mode):
            raise BundleError(f"{name} must be a regular file, not a link or directory")
        try:
            fd = _open_regular(path / name)
        except OSError as exc:
            raise BundleError(f"{name} must be a regular file, not a link or directory ({exc.strerror})") from None
    return _copy_fd(fd, dest, limit=limit, over_message=over_message)


def stage_base(base, into, in_place=False):
    if in_place:
        return check_trusted_store(base)
    dest = Path(into) / "base.gguf"
    _copy_regular(base, dest)
    return dest


def check_trusted_store(path):
    if os.name == "nt":
        raise BundleError("--base-in-place needs POSIX ownership checks; copy the base instead")
    raw = os.fspath(path)
    if not raw or ".." in raw.split("/"):
        raise BundleError(f"{path} must not contain '..' traversal with --base-in-place")
    candidate = Path(raw) if os.path.isabs(raw) else Path(os.getcwd()) / raw
    trusted = (0, os.getuid())
    for parent in candidate.parents:
        st = os.lstat(parent)
        if (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid not in trusted
                or st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise BundleError(f"{parent} can be changed by other users; the base is not in a trusted store")
    st = os.lstat(candidate)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o222 or st.st_uid not in trusted:
        raise BundleError(f"{candidate} is not a trusted immutable base: it must be a regular, read-only, "
                          "single-link file owned by you or root")
    if os.path.realpath(candidate) != str(candidate):
        raise BundleError(f"{path} resolves through a link; the base is not in a trusted store")
    return candidate


def verify(path, trust, base=None, into=None, *, certified_key_ids=None, require_safety_eval=False,
           regression_limits=None):
    """Check members, signature, hashes and the adapter header; with base, also the base pin and shapes."""
    if into is None:
        with tempfile.TemporaryDirectory(prefix="cold-verify-") as tmp:
            verified = verify(path, trust, base, Path(tmp) / "bundle", certified_key_ids=certified_key_ids,
                              require_safety_eval=require_safety_eval, regression_limits=regression_limits)
        return Verified(Path(path), Path(path), verified.revision, verified.manifest, verified.base_checked)
    path, into = Path(path), Path(into)
    if not os.path.lexists(path):
        raise BundleError(f"{path} not found; expected a .cold bundle directory")
    if path.suffix != ".cold" or path.is_symlink() or not path.is_dir():
        raise BundleError(f"{path}: expected a .cold bundle directory")
    into.mkdir(mode=0o700)
    dfd = None
    if os.open in os.supports_dir_fd:
        try:
            dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | NOFOLLOW)
        except OSError as exc:
            raise BundleError(f"expected a .cold bundle directory ({exc.strerror})") from None
    try:
        _check_members(path, dfd)
        _copy_member(path, dfd, MANIFEST, into / MANIFEST, META_LIMIT)
        _copy_member(path, dfd, SIGNATURE, into / SIGNATURE, META_LIMIT)
        raw = (into / MANIFEST).read_bytes()
        manifest = parse(raw)
        validate(manifest)
        signature = (into / SIGNATURE).read_bytes()
        if len(signature) != 64:
            raise BundleError("manifest.v2.sig must be 64 bytes")
        candidates = trust.get(manifest["creator"], [])
        if not candidates:
            raise BundleError(f"no trusted key for creator {manifest['creator']!r}")
        verifying_pub = None
        for public in candidates:
            try:
                public.verify(signature, raw)
                verifying_pub = public
                break
            except InvalidSignature:
                continue
        if verifying_pub is None:
            raise BundleError("bad signature")
        check_regression_policy(manifest.get("eval_receipt"), require_safety_eval, regression_limits)
        if "eval_receipt" in manifest:
            _verify_receipt_attestation(
                manifest["eval_receipt"]["attestation"],
                verifying_pub,
                certified_key_ids=certified_key_ids,
            )
        _check_payload_limits(manifest["files"])
        for name in PAYLOAD:
            entry = manifest["files"][name]
            got = _copy_member(
                path, dfd, name, into / name, limit=entry["bytes"],
                over_message=f"{name} does not match its signed size and SHA-256",
            )
            if got != (entry["bytes"], entry["sha256"]):
                raise BundleError(f"{name} does not match its signed size and SHA-256")
    finally:
        if dfd is not None:
            os.close(dfd)
    adapter_index = _index(into / "adapter.gguf")
    _adapter_fields(adapter_index, manifest["base"]["architecture"])
    if base is not None:
        expected = manifest["base"]["sha256"]
        if sha256_file(base) != expected:
            named = f"{PINNED_BASE_NAME}, " if expected == PINNED_BASE_SHA256 else ""
            raise BundleError("base model mismatch: this cartridge was built for another base file "
                              f"(it needs {named}SHA-256 {expected[:16]}...)")
        check_against_base(adapter_index, _index(base, adapter=False))
    return Verified(path, into, hashlib.sha256(raw).hexdigest(), manifest, base is not None)


def _read_regular_fd_bounded(fd, limit, label):
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise BundleError(f"{label} exceeds the maximum allowed size of {limit} bytes")
    return data


def _read_regular_bounded(path, limit, label):
    try:
        fd = _open_regular(path, follow=True)
    except OSError as exc:
        raise BundleError(f"cannot open {label} as a regular file: {exc.strerror}") from None
    return _read_regular_fd_bounded(fd, limit, label)


def read_bundle_binding(bundle_path):
    """Safely read (no-follow, nonblocking, bounded) revision, adapter_sha256, and base_sha256 from a .cold bundle."""
    path = Path(bundle_path)
    if path.suffix != ".cold" or path.is_symlink() or not path.is_dir():
        raise BundleError("expected a .cold bundle directory")
    dfd = None
    if os.open in os.supports_dir_fd:
        try:
            dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | NOFOLLOW)
        except OSError as exc:
            raise BundleError(f"expected a .cold bundle directory ({exc.strerror})") from None
    try:
        try:
            m_fd = _open_regular(MANIFEST, dfd) if dfd is not None else _open_regular(path / MANIFEST)
        except OSError as exc:
            raise BundleError(f"{MANIFEST} must be a regular file ({exc.strerror})") from None
        raw_manifest = _read_regular_fd_bounded(m_fd, META_LIMIT, MANIFEST)
        manifest = parse(raw_manifest)
        validate(manifest)
        _check_payload_limits(manifest["files"])
        entry = manifest["files"]["adapter.gguf"]
        try:
            a_fd = _open_regular("adapter.gguf", dfd) if dfd is not None else _open_regular(path / "adapter.gguf")
        except OSError as exc:
            raise BundleError(f"adapter.gguf must be a regular file ({exc.strerror})") from None
        h, size, limit = hashlib.sha256(), 0, entry["bytes"]
        with os.fdopen(a_fd, "rb") as fh:
            while True:
                want = min(1 << 20, limit - size + 1)
                chunk = fh.read(want)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise BundleError("bundle adapter.gguf does not match its manifest size and SHA-256")
                h.update(chunk)
        if (size, h.hexdigest()) != (entry["bytes"], entry["sha256"]):
            raise BundleError("bundle adapter.gguf does not match its manifest size and SHA-256")
        return hashlib.sha256(raw_manifest).hexdigest(), entry["sha256"], manifest["base"]["sha256"]
    finally:
        if dfd is not None:
            os.close(dfd)


def _default_sig_path(receipt_path):
    p = Path(receipt_path)
    sig = p.with_suffix(".sig")
    if sig == p:
        raise BundleError("signature path must differ from receipt JSON path; pass out_sig / --sig explicitly")
    return sig


def _resolve_binding_field(name, explicit, from_data, *, required):
    if explicit is not None and from_data is not None and explicit != from_data:
        raise BundleError(f"conflicting {name} values between argument and receipt input")
    val = explicit if explicit is not None else from_data
    if required and val is None:
        raise BundleError(f"standalone eval_receipt requires {name}")
    return val


def sign_eval_receipt(
    receipt_data,
    *,
    key,
    out_json,
    out_sig=None,
    revision=None,
    adapter_sha256=None,
    base_sha256=None,
    issuer="self",
    certification_level="self-attested",
    revocation_url=None,
    deny=(),
):
    """Sign a standalone `<name>.eval-receipt.json` + `<name>.eval-receipt.sig` bound to a cartridge."""
    if type(receipt_data) is not dict:
        raise BundleError("receipt input must be a JSON object")
    allowed_input = set(EVAL_RECEIPT_STANDALONE_FIELDS.split()) | REGRESSION_METRICS.keys()
    extra = set(receipt_data) - allowed_input
    if extra:
        raise BundleError(f"unexpected fields in receipt input: {sorted(extra)}")
    pub = key.public_key()
    att = build_attestation(
        pub,
        issuer=issuer,
        certification_level=certification_level,
        revocation_url=revocation_url,
    )
    if "attestation" in receipt_data:
        supplied = receipt_data["attestation"]
        validate_attestation(supplied)
        if supplied != att:
            raise BundleError(
                "receipt input attestation conflicts with signing key or operator attestation options"
            )
    receipt = {
        "schema": receipt_data.get("schema", EVAL_RECEIPT_SCHEMA),
        "attestation": att,
        "revision": _resolve_binding_field("revision", revision, receipt_data.get("revision"), required=False),
        "adapter_sha256": _resolve_binding_field(
            "adapter_sha256", adapter_sha256, receipt_data.get("adapter_sha256"), required=True
        ),
        "base_sha256": _resolve_binding_field(
            "base_sha256", base_sha256, receipt_data.get("base_sha256"), required=True
        ),
        "benchmark_id": receipt_data.get("benchmark_id"),
        "dataset_sha256": receipt_data.get("dataset_sha256"),
        "seed": receipt_data.get("seed"),
        "repro_cmd": receipt_data.get("repro_cmd"),
        "evaluated_at": receipt_data.get("evaluated_at"),
        "base_metrics": receipt_data.get("base_metrics"),
        "adapter_metrics": receipt_data.get("adapter_metrics"),
        **regression_blocks(receipt_data),
    }
    validate_eval_receipt(receipt, standalone=True, deny=deny)
    priv = privacy_findings("eval_receipt", json.dumps(receipt), deny)
    if priv:
        raise BundleError("refusing private data in eval_receipt:\n  " + "\n  ".join(priv))
    raw = encode(receipt)
    if len(raw) > META_LIMIT:
        raise BundleError(f"eval_receipt exceeds the maximum allowed size of {META_LIMIT} bytes")
    sig = key.sign(raw)
    out_json = Path(out_json)
    out_sig = _default_sig_path(out_json) if out_sig is None else Path(out_sig)
    if out_json == out_sig:
        raise BundleError("out_sig must differ from out_json")
    for p in (out_json, out_sig):
        if p.exists():
            raise BundleError(f"{p} already exists")
    created = []
    try:
        for path, payload in ((out_json, raw), (out_sig, sig)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | BINARY, 0o644)
            created.append(path)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
    except BaseException:
        for path in created:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    return hashlib.sha256(raw).hexdigest(), receipt


def verify_eval_receipt(
    receipt_path,
    trust,
    *,
    sig_path=None,
    creator=None,
    certified_key_ids=None,
    revision=None,
    adapter_sha256=None,
    base_sha256=None,
    bundle_path=None,
    require_safety_eval=False,
    regression_limits=None,
):
    """Verify a standalone signed `<name>.eval-receipt.json` + `.sig`, fail-closed on every check."""
    receipt_path = Path(receipt_path)
    sig_path = _default_sig_path(receipt_path) if sig_path is None else Path(sig_path)
    raw = _read_regular_bounded(receipt_path, META_LIMIT, str(receipt_path))
    signature = _read_regular_bounded(sig_path, META_LIMIT, str(sig_path))
    receipt = parse(raw)
    validate_eval_receipt(receipt, standalone=True)
    if len(signature) != 64:
        raise BundleError("eval_receipt signature must be 64 bytes")
    if creator is not None:
        if not matches(creator, SLUG):
            raise BundleError(f"invalid creator slug {creator!r}")
        candidates = [(creator, pub) for pub in trust.get(creator, [])]
        if not candidates:
            raise BundleError(f"no trusted key for creator {creator!r}")
    else:
        candidates = [(c, pub) for c, pubs in trust.items() for pub in pubs]
        if not candidates:
            raise BundleError("no trusted keys loaded")
    matched_creator = None
    verifying_pub = None
    for cand_creator, public in candidates:
        try:
            public.verify(signature, raw)
            matched_creator = cand_creator
            verifying_pub = public
            break
        except InvalidSignature:
            continue
    if verifying_pub is None:
        raise BundleError("bad signature")
    _verify_receipt_attestation(
        receipt["attestation"],
        verifying_pub,
        certified_key_ids=certified_key_ids,
    )
    if bundle_path is not None:
        verified_bundle = verify(bundle_path, trust, certified_key_ids=certified_key_ids)
        b_rev = verified_bundle.revision
        b_adapter = verified_bundle.manifest["files"]["adapter.gguf"]["sha256"]
        b_base = verified_bundle.manifest["base"]["sha256"]
        if revision is not None and revision != b_rev:
            raise BundleError("expected revision does not match the verified bundle")
        if adapter_sha256 is not None and adapter_sha256 != b_adapter:
            raise BundleError("expected adapter_sha256 does not match the verified bundle")
        if base_sha256 is not None and base_sha256 != b_base:
            raise BundleError("expected base_sha256 does not match the verified bundle")
        revision, adapter_sha256, base_sha256 = b_rev, b_adapter, b_base
    if revision is not None and receipt["revision"] != revision:
        raise BundleError("eval_receipt revision does not match expected cartridge revision")
    if adapter_sha256 is not None and receipt["adapter_sha256"] != adapter_sha256:
        raise BundleError("eval_receipt adapter_sha256 does not match expected adapter")
    if base_sha256 is not None and receipt["base_sha256"] != base_sha256:
        raise BundleError("eval_receipt base_sha256 does not match expected base")
    check_regression_policy(receipt, require_safety_eval, regression_limits)
    return {
        "status": "PASS",
        "receipt_sha256": hashlib.sha256(raw).hexdigest(),
        "creator": matched_creator,
        "revision": receipt["revision"],
        "adapter_sha256": receipt["adapter_sha256"],
        "base_sha256": receipt["base_sha256"],
        "eval_receipt": receipt,
    }


def runtime_warning(verified, runtime):
    if runtime is None or not Path(runtime).is_file():
        return None
    if sha256_file(runtime) != verified.manifest["base"]["runtime_sha256"]:
        return (f"note: {verified.manifest['id']} was tested with a different llama.cpp build; "
                "continuing because builds differ per platform")
    return None
