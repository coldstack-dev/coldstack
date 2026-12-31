"""Offline, fail-closed verifier for coldvoice-receipt/v1 Ed25519 signed receipts.

Verification only: this module never creates keys or signs anything. It makes no network
request unless check_revocations_online=True and the receipt has already authenticated.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import urllib.parse
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA_VERSION = "coldvoice-receipt/v1"

DEFAULT_COLDSTACK_CERTIFIED_KEY_IDS: frozenset[str] = frozenset()

TRUSTED_REVOCATION_HOSTS: frozenset[str] = frozenset({"coldstack.dev"})

ALLOWED_ISSUER_LEVELS: frozenset[tuple[str, str]] = frozenset({
    ("self", "self-attested"),
    ("coldstack.dev", "coldstack-certified"),
})

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_REVOCATION_BYTES = 2 * 1024 * 1024


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {val!r}")


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)


def _normalize_key_id(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"key_id must be a 64-char hex string, got {type(raw).__name__}")
    if not HEX64_RE.fullmatch(raw):
        raise ValueError(f"Invalid key_id format (expected 64 lowercase hex chars): {raw!r}")
    return raw


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to an already-validated IP while preserving TLS SNI and cert hostname checks."""

    def __init__(self, host: str, pinned_ip: str, *, port: int = 443, timeout: float = 10.0, context: ssl.SSLContext | None = None):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def _validate_revocation_url(url: Any, *, allowed_hosts: frozenset[str] | None = None) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"revocation_url must be a non-empty https:// URL (got {url!r})")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"revocation_url must use https:// with a valid hostname (got {url!r})")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("revocation_url must not contain embedded credentials")
    if parsed.port not in (None, 443):
        raise ValueError(f"revocation_url must use default HTTPS port 443 (got {parsed.port})")
    host = parsed.hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        raise ValueError(f"IP literal hosts are not allowed in revocation_url: {host!r}")
    except ValueError as exc:
        if "IP literal hosts" in str(exc):
            raise
    if allowed_hosts is not None and host not in {h.lower().rstrip(".") for h in allowed_hosts}:
        raise ValueError(f"Untrusted revocation_url host {host!r}; allowed: {sorted(allowed_hosts)}")
    return url


def _resolve_global_ips(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"Unable to resolve revocation host: {hostname!r}")
    ips: list[str] = []
    for _fam, _stype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise ValueError(f"Refusing to connect to non-global IP {ip} for host {hostname!r}")
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _assert_host_resolves_globally(hostname: str) -> None:
    _resolve_global_ips(hostname)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def pubkey_raw_bytes(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def compute_key_id(pub: Ed25519PublicKey) -> str:
    return hashlib.sha256(pubkey_raw_bytes(pub)).hexdigest()


def _hash_fd(fd: int) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def _open_regular_under_root(root: Path, safe_rel: Path) -> tuple[int, str]:
    """Open and hash a regular file relative to a directory without following links."""
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NONBLOCK")):
        raise OSError("Platform lacks required O_NOFOLLOW/O_DIRECTORY/O_NONBLOCK flags for safe artifact verification")
    o_nofollow = os.O_NOFOLLOW
    o_directory = os.O_DIRECTORY
    o_nonblock = os.O_NONBLOCK
    dir_fd = os.open(root, os.O_RDONLY | o_directory | o_nofollow)
    try:
        parts = safe_rel.parts
        for seg in parts[:-1]:
            next_fd = os.open(seg, os.O_RDONLY | o_directory | o_nofollow, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        leaf_fd = os.open(parts[-1], os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Artifact is not a regular file: {safe_rel.as_posix()}")
    except Exception:
        try:
            os.close(leaf_fd)
        except OSError:
            pass
        raise
    return _hash_fd(leaf_fd)



def _read_small_text(path: Path, limit: int = MAX_REVOCATION_BYTES) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError(f"{path} is not a regular file")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} is too large (limit {limit} bytes)")
    return data.decode("utf-8")


def load_public_key_from_b64(b64_raw: str) -> Ed25519PublicKey:
    if not isinstance(b64_raw, str) or not b64_raw:
        raise ValueError("Missing Ed25519 public_key_b64")
    raw = base64.b64decode(b64_raw.encode("ascii"), validate=True)
    if len(raw) != 32:
        raise ValueError(f"Invalid Ed25519 raw public key length: {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def _validate_safe_relpath(rel: Any) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        raise ValueError(f"Unsafe artifact path: {rel!r}")
    raw_parts = rel.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise ValueError(f"Path traversal or dot segment not allowed in artifact path: {rel!r}")
    p = Path(rel)
    if p.is_absolute() or not p.parts or any(part in ("", ".", "..") for part in p.parts):
        raise ValueError(f"Path traversal not allowed in artifact path: {rel!r}")
    return p




def _parse_revocation_payload(raw_text: str) -> set[str]:
    data = _loads_strict_json(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Revocation payload must be a JSON object")
    has_ids = "revoked_key_ids" in data
    has_rev = "revoked" in data
    if not has_ids and not has_rev:
        raise ValueError("Revocation payload missing required 'revoked_key_ids' or 'revoked' list")

    revoked: set[str] = set()
    if has_ids:
        items = data["revoked_key_ids"]
        if not isinstance(items, list):
            raise ValueError("'revoked_key_ids' must be a JSON list")
        for item in items:
            revoked.add(_normalize_key_id(item))
    if has_rev:
        items = data["revoked"]
        if not isinstance(items, list):
            raise ValueError("'revoked' must be a JSON list")
        for item in items:
            if isinstance(item, dict):
                if "key_id" not in item:
                    raise ValueError("Object entry in 'revoked' is missing 'key_id'")
                revoked.add(_normalize_key_id(item["key_id"]))
            else:
                revoked.add(_normalize_key_id(item))
    return revoked


def load_certified_key_ids(path: Path) -> frozenset[str]:
    data = _loads_strict_json(_read_small_text(path))
    keys: set[str] = set()
    if isinstance(data, list):
        for x in data:
            keys.add(_normalize_key_id(x))
        return frozenset(keys)
    if isinstance(data, dict):
        matched_field = False
        for field in ("certified_key_ids", "trusted_key_ids", "keys"):
            if field in data:
                matched_field = True
                vals = data[field]
                if not isinstance(vals, list):
                    raise ValueError(f"Field {field!r} in certified keys file must be a list")
                for x in vals:
                    if isinstance(x, dict):
                        keys.add(_normalize_key_id(x.get("key_id")))
                    else:
                        keys.add(_normalize_key_id(x))
        if not matched_field:
            raise ValueError("Certified keys JSON object must contain 'certified_key_ids', 'trusted_key_ids', or 'keys'")
        return frozenset(keys)
    raise ValueError("Certified keys file must be a JSON list or object")


def _fetch_online_revocations(url: str, *, allowed_hosts: frozenset[str]) -> set[str]:
    validated = _validate_revocation_url(url, allowed_hosts=allowed_hosts)
    parsed = urllib.parse.urlparse(validated)
    assert parsed.hostname is not None
    host = parsed.hostname
    global_ips = _resolve_global_ips(host)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    ctx = ssl.create_default_context()
    last_exc: Exception | None = None
    for ip_str in global_ips:
        conn = _PinnedHTTPSConnection(host, ip_str, port=443, timeout=10.0, context=ctx)
        try:
            conn.request("GET", target, headers={"Host": host, "User-Agent": "cold-cartridge-verifier/0.1", "Connection": "close"})
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                loc = resp.getheader("Location", "")
                raise ValueError(f"Redirects are disabled ({resp.status} -> {loc})")
            if resp.status != 200:
                raise ValueError(f"Expected HTTP 200 from revocation endpoint, got {resp.status!r}")
            raw = resp.read(MAX_REVOCATION_BYTES + 1)
            if len(raw) > MAX_REVOCATION_BYTES:
                raise ValueError(f"Revocation response exceeded {MAX_REVOCATION_BYTES} byte limit")
            return _parse_revocation_payload(raw.decode("utf-8"))
        except OSError as exc:
            last_exc = exc
        finally:
            conn.close()
    assert last_exc is not None
    raise last_exc


def verify_receipt(
    receipt_path: Path,
    *,
    artifacts_dir: Path | None = None,
    certified_key_ids: frozenset[str] | None = None,
    revocation_list_path: Path | None = None,
    check_revocations_online: bool = False,
    allowed_revocation_hosts: frozenset[str] = TRUSTED_REVOCATION_HOSTS,
) -> dict[str, Any]:
    """Fail-closed offline verifier for ColdVoice v1 signed receipts.

    Never makes network requests unless `check_revocations_online=True` is explicitly passed,
    and even then ONLY after cryptographic signature & issuer validation succeed.
    """
    errors: list[str] = []
    try:
        envelope = _loads_strict_json(_read_small_text(receipt_path))
    except OSError as exc:
        return {"status": "FAIL", "errors": [f"UNREADABLE_RECEIPT: {receipt_path}: {exc.strerror or exc}"]}
    except Exception as exc:
        return {"status": "FAIL", "errors": [f"INVALID_JSON: {exc}"]}

    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict) or not isinstance(envelope.get("signature"), dict):
        return {"status": "FAIL", "errors": ["MALFORMED_ENVELOPE: expected top-level 'payload' and 'signature' objects"]}

    payload = envelope["payload"]
    sig_obj = envelope["signature"]

    adapter_obj = payload.get("adapter")
    adapter_id = adapter_obj.get("id") if isinstance(adapter_obj, dict) and isinstance(adapter_obj.get("id"), str) else None
    if not isinstance(adapter_obj, dict):
        errors.append("MALFORMED_ADAPTER: expected object")

    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"UNSUPPORTED_SCHEMA: got {payload.get('schema_version')!r}, expected {SCHEMA_VERSION!r}")

    att = payload.get("attestation")
    if not isinstance(att, dict):
        return {"status": "FAIL", "errors": errors + ["MISSING_ATTESTATION"]}

    issuer = att.get("issuer")
    cert_level = att.get("certification_level")
    raw_key_id = att.get("key_id")
    revocation_url = att.get("revocation_url")

    claimed_key_id = ""
    try:
        claimed_key_id = _normalize_key_id(raw_key_id)
    except ValueError as exc:
        errors.append(f"INVALID_KEY_ID: {exc}")

    if not isinstance(issuer, str) or not isinstance(cert_level, str) or (issuer, cert_level) not in ALLOWED_ISSUER_LEVELS:
        errors.append(f"INVALID_ATTESTATION_PAIR: issuer={issuer!r}, certification_level={cert_level!r}")

    if revocation_url is not None and not isinstance(revocation_url, str):
        errors.append(f"INVALID_REVOCATION_URL_TYPE: expected str or null, got {type(revocation_url).__name__}")

    if sig_obj.get("algorithm") != "ed25519":
        errors.append(f"UNSUPPORTED_SIGNATURE_ALGO: {sig_obj.get('algorithm')!r}")

    actual_key_id = ""
    try:
        pub_b64 = sig_obj.get("public_key_b64")
        sig_b64 = sig_obj.get("signature_b64")
        if not isinstance(pub_b64, str) or not isinstance(sig_b64, str):
            raise ValueError("public_key_b64 and signature_b64 must be base64 strings")
        pub = load_public_key_from_b64(pub_b64)
        actual_key_id = compute_key_id(pub)
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        pub.verify(sig_bytes, canonical_json_bytes(payload))
    except InvalidSignature:
        errors.append("INVALID_SIGNATURE: Ed25519 signature verification failed")
    except Exception as exc:
        errors.append(f"SIGNATURE_PARSE_ERROR: {exc}")

    if claimed_key_id and actual_key_id and claimed_key_id != actual_key_id:
        errors.append(f"KEY_ID_MISMATCH: claimed={claimed_key_id!r} actual={actual_key_id!r}")

    trusted_certified = DEFAULT_COLDSTACK_CERTIFIED_KEY_IDS if certified_key_ids is None else certified_key_ids
    if cert_level == "coldstack-certified":
        if not actual_key_id or actual_key_id not in {k.lower() for k in trusted_certified}:
            errors.append(
                f"SPOOFED_CERTIFIED_ISSUER: key_id {actual_key_id or claimed_key_id!r} is NOT in the trusted ColdStack certified issuer keyset"
            )
        try:
            _validate_revocation_url(revocation_url, allowed_hosts=allowed_revocation_hosts)
        except ValueError as exc:
            errors.append(f"INVALID_CERTIFIED_REVOCATION_URL: {exc}")
    elif revocation_url is not None and isinstance(revocation_url, str):
        try:
            _validate_revocation_url(revocation_url, allowed_hosts=None)
        except ValueError as exc:
            errors.append(f"INVALID_REVOCATION_URL: {exc}")

    revoked_ids: set[str] = set()
    if revocation_list_path is not None:
        if not revocation_list_path.exists():
            errors.append(f"REVOCATION_LIST_NOT_FOUND: {revocation_list_path}")
        else:
            try:
                revoked_ids |= _parse_revocation_payload(_read_small_text(revocation_list_path))
            except Exception as exc:
                errors.append(f"REVOCATION_LIST_PARSE_ERROR: {exc}")

    check_id = actual_key_id or claimed_key_id
    if check_id and check_id in revoked_ids:
        errors.append(f"KEY_REVOKED: signing key_id {check_id} is revoked")

    checked_files = 0
    if artifacts_dir is not None and not errors:
        files_map = adapter_obj.get("files") if isinstance(adapter_obj, dict) else None
        if not isinstance(files_map, dict) or not files_map:
            errors.append("MISSING_ADAPTER_FILES")
        elif artifacts_dir.is_symlink():
            errors.append(f"UNSAFE_OR_UNREADABLE_ARTIFACT: symlinked root {artifacts_dir}")
        elif not artifacts_dir.is_dir():
            errors.append(f"ARTIFACTS_DIR_NOT_FOUND: {artifacts_dir}")
        else:
            for rel, meta in files_map.items():
                try:
                    safe_rel = _validate_safe_relpath(rel)
                except ValueError as exc:
                    errors.append(f"UNSAFE_ARTIFACT_PATH: {exc}")
                    continue
                if not isinstance(meta, dict):
                    errors.append(f"MALFORMED_ARTIFACT_META: {rel}")
                    continue
                exp_bytes = meta.get("bytes")
                exp_sha = meta.get("sha256")
                if not isinstance(exp_bytes, int) or isinstance(exp_bytes, bool) or exp_bytes < 0 or not isinstance(exp_sha, str) or not HEX64_RE.match(exp_sha.lower()):
                    errors.append(f"MALFORMED_ARTIFACT_META: {rel}")
                    continue
                try:
                    got_bytes, got_sha = _open_regular_under_root(artifacts_dir, safe_rel)
                except FileNotFoundError:
                    errors.append(f"MISSING_ARTIFACT_FILE: {rel}")
                    continue
                except OSError as exc:
                    errors.append(f"UNSAFE_OR_UNREADABLE_ARTIFACT: {rel} ({exc})")
                    continue
                except ValueError as exc:
                    errors.append(f"UNSAFE_ARTIFACT_FILE: {exc}")
                    continue
                if got_bytes != exp_bytes or got_sha != exp_sha.lower():
                    errors.append(f"ARTIFACT_HASH_MISMATCH: {rel}")
                else:
                    checked_files += 1

    if check_revocations_online:
        if not isinstance(revocation_url, str) or not revocation_url.strip():
            errors.append("MISSING_REVOCATION_URL: --check-revocations requested but receipt has no revocation_url")
        elif errors:
            errors.append("ONLINE_REVOCATION_SKIPPED_UNAUTHENTICATED: refusing network fetch before local checks pass")
        else:
            try:
                if check_id in _fetch_online_revocations(revocation_url, allowed_hosts=allowed_revocation_hosts):
                    errors.append(f"KEY_REVOKED: signing key_id {check_id} is revoked")
            except Exception as exc:
                errors.append(f"ONLINE_REVOCATION_CHECK_FAILED: {exc}")

    return {
        "status": "PASS" if not errors else "FAIL",
        "schema_version": payload.get("schema_version") if isinstance(payload.get("schema_version"), str) else None,
        "adapter_id": adapter_id,
        "issuer": issuer if isinstance(issuer, str) else None,
        "certification_level": cert_level if isinstance(cert_level, str) else None,
        "key_id": actual_key_id or claimed_key_id,
        "revocation_url": revocation_url if isinstance(revocation_url, str) else None,
        "files_verified": checked_files,
        "offline": not check_revocations_online,
        "errors": errors,
    }
