"""Scope-specific Ed25519 signatures using the OpenSSL command-line tools."""

import json
import re
from pathlib import Path

SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _openssl(*args, data=b""):
    import subprocess

    result = subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True)
    if result.returncode:
        raise ValueError("Ed25519 key or signature check failed")
    return result.stdout


def public_der(key, *, private=False, data=None):
    options = [] if private else ["-pubin"]
    source = ["-in", key] if data is None else []
    der = _openssl("pkey", *options, *source, "-pubout", "-outform", "DER", data=data or b"")
    if len(der) != len(SPKI_PREFIX) + 32 or not der.startswith(SPKI_PREFIX):
        raise ValueError("scope keys must be Ed25519")
    return der


def anchors(bindings, scopes, data=None):
    """Parse each scope's trust key; data, when given, holds the key bytes already read from each path."""
    trusted = {}
    for binding, pem in zip(bindings, data or [None] * len(bindings)):
        scope, sep, path = binding.partition("=")
        if not sep or not path or scope not in scopes or scope in trusted:
            raise ValueError("expected one --trust-key scope=path per active scope")
        key = public_der(path, data=pem)
        if key in trusted.values():
            raise ValueError("each scope requires a distinct Ed25519 key")
        trusted[scope] = key
    if trusted.keys() != set(scopes):
        raise ValueError("every active scope requires a --trust-key")
    return trusted


def _payload(manifest):
    unsigned = {k: v for k, v in manifest.items() if k != "scope_signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return b"coldmemory-scope-v1\x00" + canonical.encode()


def sign(manifest, key):
    import tempfile

    public_der(key, private=True)
    with tempfile.TemporaryDirectory() as temp:
        message = Path(temp) / "payload"
        message.write_bytes(_payload(manifest))
        return _openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message).hex()


def verify(manifest, trusted):
    import tempfile

    scope = manifest.get("scope")
    signature = manifest.get("scope_signature")
    if scope not in trusted or not isinstance(signature, str) or not re.fullmatch("[0-9a-f]{128}", signature):
        raise ValueError("bundle lacks an authorized scope signature")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "payload").write_bytes(_payload(manifest))
        (root / "signature").write_bytes(bytes.fromhex(signature))
        (root / "anchor").write_bytes(trusted[scope])
        _openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", root / "anchor",
                 "-in", root / "payload", "-sigfile", root / "signature")


def generate(directory, scope):
    from .cartridge_spec import slug

    folder = Path(directory) / slug(scope)
    folder.mkdir(mode=0o700)
    try:
        _openssl("genpkey", "-algorithm", "Ed25519", "-out", folder / "sign.pem")
        _openssl("pkey", "-in", folder / "sign.pem", "-pubout", "-out", folder / "trust.pem")
    except BaseException:
        for name in ("sign.pem", "trust.pem"):
            (folder / name).unlink(missing_ok=True)
        folder.rmdir()
        raise
    return folder


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("scope", nargs="+")
    args = parser.parse_args()
    for name in args.scope:
        generate(args.directory, name)
