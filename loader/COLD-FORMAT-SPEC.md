# Cold format specification

This document specifies the `.cold` v2 cartridge format and the two signed objects a verifier checks offline:

1. the cartridge itself (`manifest.v2.json` signed by `manifest.v2.sig`), and
2. a standalone training or audit receipt (`coldvoice-receipt/v1`).

The words MUST, MUST NOT and SHOULD are used as in RFC 2119. Every rule below fails closed: a verifier that
cannot prove a rule holds rejects the input.

## 1. Container layout

A cartridge is a directory named `<id>.cold` holding exactly these five regular files and nothing else:

| File | Contents |
| --- | --- |
| `manifest.v2.json` | Identity, licensing, base pin and the size and SHA-256 of the three payload files |
| `manifest.v2.sig` | 64-byte raw Ed25519 signature over the exact bytes of `manifest.v2.json` |
| `adapter.gguf` | Little-endian, single-file GGUF v3 LoRA adapter (F32 or F16), `general.type=adapter`, `adapter.type=lora` |
| `LICENSE.txt` | The adapter's license text |
| `NOTICE.txt` | Data sources and rights statement; its SHA-256 is `license.rights_sha256` |

Extra members, missing members, subdirectories, symlinks, hard links and device files are errors. Public keys
never travel inside a cartridge.

The cartridge revision is the SHA-256 of the `manifest.v2.json` bytes. The signature covers those bytes and the
manifest covers every payload byte, so the revision names the whole cartridge.

### Transport: `.cold.tar.gz`

For download, a cartridge travels as `<id>.cold.tar.gz`: a gzip-compressed tar whose only entries are the directory
`<id>.cold/` and its five regular files. Readers MUST reject absolute paths, `..`, backslashes, links, devices,
FIFOs, nested directories, duplicate entries, unknown members and entries over their size limits, and MUST bound
decompressed bytes. Writers SHOULD make the archive deterministic (entries sorted by name, `mtime` 0, `uid`/`gid` 0,
empty owner names, fixed modes, no gzip file name or timestamp) so the same cartridge always yields the same archive
bytes. The archive is transport only: trust comes from the manifest signature after extraction, never from the
archive itself.

## 2. `manifest.v2.json`

The authoritative schema is [`manifest.v2.schema.json`](manifest.v2.schema.json). The manifest MUST be a JSON object
with no unknown fields. Duplicate JSON keys and non-finite numbers are errors.

Shared definitions:

| Name | Constraint |
| --- | --- |
| `slug` | string, `^(?:[a-z0-9][a-z0-9-]{0,63})$` |
| `sha256` | string, exactly 64 chars, `^[0-9a-f]{64}$` |
| `license` | one of `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause` |
| `file` | object, exactly `bytes` (integer, minimum 1) and `sha256` (`sha256`) |

Required fields:

| Field | Type and constraint |
| --- | --- |
| `type` | const `"coldvoice-cartridge"` |
| `version` | integer const `2` |
| `id` | `slug` |
| `creator` | `slug`; selects which trusted keys may sign |
| `release` | string, `^(?:(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*))$` (semver `x.y.z`, no leading zeros) |
| `kind` | `"voice"` or `"expert"` |
| `parent_sha256` | `sha256` or `null` |
| `registers` | array, at least 1 item, unique items, each `^(?:[a-z][a-z0-9_-]{0,63})$` |
| `plugins` | array of objects with exactly `id` (`slug`), `version` (`^(?:[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})$`), `sha256` (`sha256`); plugin IDs unique |
| `license` | object with exactly `base` (`license`), `adapter` (`license`), `commercial_safe` (boolean), `rights_sha256` (`sha256`) |
| `base` | object with exactly `sha256` (`sha256`), `runtime_sha256` (`sha256`), `architecture` (`^(?:[a-z0-9][a-z0-9_.-]{0,63})$`) |
| `files` | object with exactly `adapter.gguf`, `LICENSE.txt`, `NOTICE.txt`, each a `file` |

### Forward-compatible optional fields

The `coldstack/loader` distribution also accepts two optional top-level fields. Verifiers that do not know them
(including the standalone `cold-cartridge-kit`) reject a manifest that contains them, which is the fail-closed outcome.

| Field | Type and constraint |
| --- | --- |
| `eval_receipt` | object with exactly `schema` (const `"coldcartridge-eval/v1"`), `attestation` (see section 5.2), `benchmark_id` (`slug`), `dataset_sha256` (`sha256`), `seed` (integer), `repro_cmd` (string, 1 to 1024 chars), `evaluated_at` (`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`), `base_metrics` and `adapter_metrics` (objects with at least 1 property; keys `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`, values numbers) |
| `pipeline` | `null`, `"none"`, `"two_pass_beat_rewrite"`, or an object with required `type` (const `"two_pass_beat_rewrite"`) and optional booleans `fact_lock`, `disable_thinking`, `auto_rerank` |

## 3. Base-model pinning

- `base.sha256` pins the exact base GGUF bytes. With `--base <file>` (always passed by `cold-run` and
  `cold-serve`), the base file's SHA-256 MUST equal `base.sha256`.
- `base.architecture` MUST match the adapter's architecture. With `--base`, every adapter tensor MUST be an ordinary
  dense 2-D `lora_a`/`lora_b` pair that targets a tensor present in the base, with equal rank on both sides and a
  product shape equal to the base tensor's shape. `cold-verify --base base.gguf` runs these checks.
- `base.runtime_sha256` records the llama.cpp binary the creator tested with. Builds differ per platform, so a
  different binary produces a note, not a refusal.
- `cold-cartridge scan <file.gguf>` performs a static GGUF safety check without loading the model: it parses the
  header and metadata, flags unsafe or suspicious content, and exits `0` clean, `1` unreadable, `2` flagged
  (`--strict` also flags MEDIUM findings).

## 4. Cartridge signature verification

`cold-cartridge verify <bundle>... --trust trusted-keys.txt [--base base.gguf]` runs these steps in order and stops
at the first failure:

1. The directory holds exactly the five members, all regular files.
2. `manifest.v2.json` is valid against the schema.
3. `manifest.v2.sig` is exactly 64 bytes and verifies as Ed25519 over the exact raw `manifest.v2.json` bytes under
   a key trusted for the manifest's `creator`. `trusted-keys.txt` holds one `<creator> <64-hex public key>` per
   line; `#` starts a comment.
4. Each payload file has its signed size and SHA-256.
5. `adapter.gguf` is a well-formed LoRA for `base.architecture`.
6. With `--base`, the base pin and tensor-shape fit from section 3 hold.

On success it prints one JSON line per bundle with `status` `PASS` (or `PASS (base not checked; pass --base)`).

## 5. Standalone receipt verification (`coldvoice-receipt/v1`)

A receipt is a signed record of how an adapter was trained or audited. It is checked offline with
`cold-cartridge verify-receipt` (also installed as `cold-verify-receipt`).

### 5.1 Envelope

```json
{
  "payload": {
    "schema_version": "coldvoice-receipt/v1",
    "issued_at": "2026-12-06T15:45:08Z",
    "adapter": {"id": "...", "tier": "...", "base_model": "...",
                "files": {"<relpath>": {"bytes": 123, "sha256": "<64 hex>"}}},
    "attestation": {"issuer": "self", "certification_level": "self-attested",
                    "key_id": "<64 hex>", "revocation_url": null},
    "metrics": {}
  },
  "signature": {"algorithm": "ed25519", "public_key_b64": "<32 raw bytes>", "signature_b64": "<64 raw bytes>"}
}
```

The signed message is the canonical JSON of `payload`: keys sorted, separators `,` and `:` with no whitespace,
non-ASCII characters kept as UTF-8, encoded as UTF-8.

### 5.2 Attestation block

| Field | Rule |
| --- | --- |
| `issuer`, `certification_level` | The pair MUST be `("self", "self-attested")` or `("coldstack.dev", "coldstack-certified")` |
| `key_id` | lowercase hex SHA-256 of the raw 32-byte Ed25519 public key; MUST equal the key in `signature.public_key_b64` |
| `revocation_url` | `null` or an `https://` URL on port 443 with a hostname, no credentials and no IP literal. For `coldstack-certified` it is required and its host MUST be `coldstack.dev` |

`self-attested` means only "this key signed it". `coldstack-certified` is rejected unless the signing `key_id` is in
the verifier's certified keyset. That keyset is empty by default, so a self-made key claiming to be certified fails
closed; pass `--certified-keys <file.json>` to trust specific key IDs.

### 5.3 Verification rules

`cold-cartridge verify-receipt receipt.json [--artifacts-dir DIR] [--certified-keys FILE] [--revocation-list FILE]
[--check-revocations]` reports `FAIL` if any of these hold:

- The file is not JSON, or any object in it repeats a key.
- `payload` or `signature` is missing or not an object; `schema_version` is not `coldvoice-receipt/v1`; `attestation`
  is missing.
- `signature.algorithm` is not `ed25519`, the public key is not 32 bytes, base64 is invalid, or the signature does
  not verify over the canonical payload.
- `attestation.key_id` is malformed or differs from the signing key's ID.
- The issuer pair or `revocation_url` breaks section 5.2, or a `coldstack-certified` key is not in the keyset.
- `--revocation-list` is missing, malformed, or lists the signing `key_id`. The file is a JSON object with
  `revoked_key_ids` (list of key IDs) and/or `revoked` (list of key IDs or `{"key_id": ...}` objects).
- With `--artifacts-dir`, any listed file path is absolute, contains `..`, `.`, a backslash or a NUL, or any file is
  missing, not a regular file, reached through a symlink, or differs in size or SHA-256. Files are opened relative
  to the directory one path segment at a time with `O_NOFOLLOW` and hashed from the open descriptor, so a swapped
  link cannot redirect the read.

`--certified-keys` is a JSON list of key IDs, or an object with a `certified_key_ids`, `trusted_key_ids` or `keys`
list (entries may be `{"key_id": ...}` objects).

### 5.4 Network policy

Verification is offline by default and never contacts the network. `--check-revocations` is opt-in and:

- fails without any request if the receipt has no `revocation_url`;
- fails without any request if any other check already failed;
- otherwise fetches only from a trusted host (`coldstack.dev`) whose every resolved address is global, with
  redirects disabled, a 10 second timeout, HTTP 200 required and a 2 MiB body limit, and parses the body with the
  revocation-list rules above.

## 6. CLI exit codes

| Command | `0` | `1` | `2` | `130` |
| --- | --- | --- | --- | --- |
| `cold-cartridge verify` | all bundles pass | any failure | usage error | interrupted |
| `cold-cartridge verify-receipt` | `status: PASS` | `status: FAIL` | invalid or missing `--certified-keys`, or usage error | |
| `cold-cartridge scan` | clean | unreadable input | flagged | |

`verify-receipt` always prints its full JSON result (`status`, `schema_version`, `adapter_id`, `issuer`,
`certification_level`, `key_id`, `revocation_url`, `files_verified`, `offline`, `errors`).

## 7. Security invariants

- A verifier never trusts a key carried inside the object it verifies; trust comes from `trusted-keys.txt` or an
  explicit certified keyset.
- Anything unknown, duplicated, malformed or unprovable is a failure, never a warning.
- Signatures are checked over exact bytes (cartridge) or canonical JSON (receipt), never over a re-serialized view.
- File reads never follow symlinks and never leave the given root.
- No network access happens unless explicitly requested, and never before the signature authenticates.
- A valid signature proves who signed and that bytes are unchanged. It does not prove an adapter is safe or useful.
