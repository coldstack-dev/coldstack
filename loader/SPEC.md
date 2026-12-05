# .cold v2 cartridge and verification receipt

## Cartridge

A cartridge is a directory with exactly five files:

| File | Contents |
|---|---|
| `manifest.v2.json` | Metadata, base-model pin and file digests. Schema: [manifest.v2.schema.json](manifest.v2.schema.json) |
| `manifest.v2.sig` | 64-byte Ed25519 signature over the manifest by the creator's key |
| `adapter.gguf` | The adapter weights |
| `LICENSE.txt` | The cartridge's license |
| `NOTICE.txt` | Attribution |

`trusted-keys.txt` lists the creator keys you trust, one `<creator> <hex public key>` per line. A cartridge signed by any other key is rejected.

## Verification receipt

`cold-verify <bundle>... --trust trusted-keys.txt [--base base.gguf]` prints one JSON line per bundle when every check passes:

```json
{"bundle": "sample.cold", "id": "...", "creator": "...", "release": "...", "revision": "...",
 "architecture": "...", "base_sha256": "...", "base_checked": true, "status": "PASS"}
```

- `status` is `PASS` when the base GGUF was also checked, and `PASS (base not checked; pass --base)` otherwise.
- With `--base`, the base file's SHA-256 must equal the manifest pin and every adapter tensor shape must fit that base.
- On any failure it prints `FAIL: <reason>` to stderr and exits 1. A changed byte in any member, a missing or extra file, an unknown key or a wrong base all fail.
- Exit codes: `0` pass, `1` fail, `130` interrupted.
