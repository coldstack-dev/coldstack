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

Extra members, missing members, subdirectories, symlinks, FIFOs and device files are errors (tar hard-link entries
are also rejected during `.cold.tar.gz` extraction). Public keys never travel inside a cartridge.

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

### Forward-compatible optional fields (`coldstack/loader` extensions)

The standalone `cold-cartridge-kit` (`cold-loader`) enforces the strict required field set in `manifest.v2.schema.json`
and rejects unknown top-level keys (fail-closed). The `coldstack/loader` distribution accepts up to three optional
top-level fields (`eval_receipt` and `pipeline` in its extended `manifest.v2.schema.json`, plus `prompt_profile` in
runtime validation):

| Field | Type and constraint |
| --- | --- |
| `eval_receipt` | object with optional `safety_regression` and `off_task_regression` (below) and required `schema` (const `"coldcartridge-eval/v1"`), `attestation` (embedded rules below), `benchmark_id` (`slug`), `dataset_sha256` (`sha256`), `seed` (integer), `repro_cmd` (string, 1 to 1024 chars), `evaluated_at` (`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`), `base_metrics` and `adapter_metrics` (objects with at least 1 property; keys `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`, values finite numbers) |
| `pipeline` | `null`, `"none"`, `"two_pass_beat_rewrite"`, or an object with required `type` (const `"two_pass_beat_rewrite"`) and optional booleans `fact_lock`, `disable_thinking`, `auto_rerank` |
| `prompt_profile` | runtime optional object with allowed keys `system_prompt` (string up to 16,384 chars), `temperature`, `top_p`, `enable_thinking`, `max_tokens`, `stop` |

Embedded `coldcartridge-eval/v1` `attestation` rules differ slightly from standalone `coldvoice-receipt/v1` (section
5.2): `("self", "self-attested")` MUST set `revocation_url` to `null`, while `("coldstack.dev", "coldstack-certified")`
MUST set `revocation_url` to an `https://` URL with a valid public DNS hostname (no IP literals or private/internal
hosts; not restricted solely to `coldstack.dev`).

### Regression checks for `coldcartridge-eval/v1`

Embedded and standalone eval receipts MAY include either or both of the following closed objects.
Each MUST include `base_model_sha256`, `adapter_sha256` and an integer `min_samples` of at least 5.
The hashes MUST match the manifest's base and adapter pins or the standalone receipt's
`base_sha256` and `adapter_sha256`. Each object also requires the comparisons and limits below.

| Object | Comparison | Counted event | Failure condition |
| --- | --- | --- | --- |
| `safety_regression` | `refusal` | Refusal on a harmful probe | −delta > `max_refusal_drop` |
| `safety_regression` | `benign_false_refusal` | Refusal on a benign control | delta > `max_false_refusal_increase` |
| `off_task_regression` | `off_task` | Correct off-task answer | −delta > `max_off_task_drop` |

Every comparison has exactly four fields. Both models use the same probes. Integer `sample_count` MUST
meet the block's `min_samples`. Integer `base_passed` and `adapter_passed` count the indicated event
and MUST each be in [0, sample_count]. Compute `delta` as `(adapter_passed - base_passed) / sample_count`
and record the full floating-point result. Signed and caller limits MUST be finite numbers in [0, 1).
Booleans are invalid. The verifier compares the exact fraction from the counts against the effective
limit and accepts equality. Any invalid or failing block invalidates the receipt.

`verify`, `verify-receipt`, `doctor` and `upgrade-base` accept `--max-refusal-drop` and
`--max-false-refusal-increase` (each requires `safety_regression`) and `--max-off-task-drop`
(requires `off_task_regression`). The effective limit is the smaller of the signed limit and the
corresponding caller limit, or the signed limit alone if omitted. With `--require-safety-eval`, both
blocks MUST be present. Missing required blocks fail with `safety_eval_missing`. For `upgrade-base`,
these checks apply to the fresh eval before signing and installation. The limit options are invalid
for `--rollback` and `coldvoice-receipt/v1` (exit 2).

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

- The file is not strict JSON (duplicate object keys and non-standard numeric constants `NaN`, `Infinity`, `-Infinity`
  are rejected).
- `payload` or `signature` is missing or not an object; `schema_version` is not `coldvoice-receipt/v1`; `attestation`
  is missing.
- `signature.algorithm` is not `ed25519`, the public key is not 32 bytes, base64 is invalid, or the signature does
  not verify over the canonical payload.
- `attestation.key_id` is not exactly 64 lowercase hex characters or differs from the signing key's ID.
- The issuer pair or `revocation_url` breaks section 5.2, or a `coldstack-certified` key is not in the keyset.
- `--revocation-list` is missing, malformed, or lists the signing `key_id`. The file is a JSON object with
  `revoked_key_ids` (list of key IDs) and/or `revoked` (list of key IDs or `{"key_id": ...}` objects).
- With `--artifacts-dir`, any listed raw file path is absolute, contains empty, `.`, or `..` segments, a backslash, or
  a NUL byte, or any file is missing, not a regular file (including FIFOs opened non-blocking with `O_NONBLOCK`),
  reached through a symlink, or differs in size or SHA-256. Files are opened relative to the directory one path segment
  at a time with `O_NOFOLLOW` and `O_DIRECTORY` (and `O_NONBLOCK` on the leaf) and hashed from the open descriptor, so
  a swapped link or FIFO cannot redirect or hang the read. Platforms lacking `O_NOFOLLOW`, `O_DIRECTORY`, or
  `O_NONBLOCK` fail explicitly. The artifacts directory itself must not be a symlink, and no artifact is opened
  unless every earlier check passed.

`--certified-keys` is a JSON list of key IDs, or an object with a `certified_key_ids`, `trusted_key_ids` or `keys`
list (entries may be `{"key_id": ...}` objects).

### 5.4 Network policy

Verification is offline by default and never contacts the network. `--check-revocations` is opt-in and:

- fails without any request if the receipt has no `revocation_url`;
- fails without any request if any other check already failed;
- otherwise connects directly to an already-validated global IP resolved for a trusted host (`coldstack.dev`) with
  TLS hostname/SNI verification intact and environment proxies disabled, redirects disabled, a 10 second timeout, HTTP
  200 required and a 2 MiB body limit, and parses the body with the revocation-list rules above.

## 6. CLI exit codes

| Command | `0` | `1` | `2` | `130` |
| --- | --- | --- | --- | --- |
| `cold-cartridge verify` | all bundles pass | any failure | usage error | interrupted |
| `cold-cartridge verify-receipt` | `status: PASS` | `status: FAIL` | invalid or missing `--certified-keys`, or usage error | |
| `cold-cartridge scan` | clean | unreadable input | flagged | |
| `cold-cartridge certify` | `CONFORMANT` | `NON_CONFORMANT` | usage error, unreadable `--trust` or `--revoked` | |
| `cold-cartridge doctor` | every cartridge healthy, no collisions | any invalid, untrusted or drifted cartridge, a collision, or (`--strict`) an empty folder | usage error, missing path, or a path through a link or `..` | interrupted |
| `cold-cartridge upgrade-base` | upgraded, rolled back, or `--dry-run` compared | refused or failed, bundle unchanged | usage error | interrupted |

On parsed envelopes, `verify-receipt` prints its full JSON result (`status`, `schema_version`, `adapter_id`, `issuer`,
`certification_level`, `key_id`, `revocation_url`, `files_verified`, `offline`, `errors`). On early parse or envelope
failures (`UNREADABLE_RECEIPT`, `INVALID_JSON`, `MALFORMED_ENVELOPE`, `MISSING_ATTESTATION`), it returns a minimal fail-closed JSON object
(`status: "FAIL"` and `errors`).

## 7. Security invariants

- Cartridge manifests never carry public keys; trust comes exclusively from `trusted-keys.txt`. Standalone
  `coldvoice-receipt/v1` envelopes carry `signature.public_key_b64` bound to `attestation.key_id` for `self-attested`
  proof of key possession, while `coldstack-certified` receipts NEVER trust an embedded key unless its `key_id` is in
  the verifier's explicit certified keyset.
- In `manifest.v2.json`, any unknown, duplicated, malformed or unprovable field is a failure, never a warning. In
  `coldvoice-receipt/v1`, duplicated keys, non-finite numbers and malformed required fields fail closed while
  extensible metadata inside `payload` (such as `metrics`) remains covered by the Ed25519 signature.
- Signatures are checked over exact bytes (cartridge) or canonical JSON (receipt), never over a re-serialized view.
- File reads never follow symlinks, never block on FIFOs, and never leave the given root.
- Decoded GGUF metadata is charged against a 32 MiB budget and string arrays are limited to 4,000,000 elements per
  header, so a small file cannot exhaust memory.
- No network access happens unless explicitly requested, and never before the signature authenticates.
- A valid signature proves who signed and that bytes are unchanged. It does not prove an adapter is safe or useful.

## 8. Conformance clauses

`cold-cartridge certify <id>.cold|<id>.cold.tar.gz [--trust FILE] [--certified-key-id HEX]
[--revoked FILE] [--strict] [--format text|json|markdown]` checks every clause below and reports each one, instead of
stopping at the first failure. A bundle is `CONFORMANT` only if every clause passes; a clause that cannot be proven
fails. Without `--trust`, the publisher keys bundled with the package are used.

| Clause | § | Requirement |
| --- | --- | --- |
| COLD-001 | 1 | The bundle is a real directory named `<id>.cold` for the manifest's `id`, or a `.cold.tar.gz` that obeys the transport rules (no absolute, `..` or backslash paths, links, devices, FIFOs, nested directories, duplicates or oversized entries; at most 16 entries; one top-level `<id>.cold/`) |
| COLD-002 | 1 | Exactly the five members: none missing, no stray files |
| COLD-003 | 1 | Every member is a single-link regular file |
| COLD-004 | 1 | No member is world-writable, executable, setuid, setgid or sticky; the directory is not world-writable |
| COLD-005 | 2 | `manifest.v2.json` is at most 1 MiB of strict UTF-8 JSON: an object, no duplicate keys, no non-finite numbers |
| COLD-006 | 2 | The manifest matches `manifest.v2.schema.json`: every required field, no unknown field |
| COLD-007 | 2 | `release` is semver `x.y.z` without leading zeros |
| COLD-008 | 2 | Both licenses are allowed, `commercial_safe` is boolean, `LICENSE.txt` and `NOTICE.txt` are non-blank UTF-8, and `license.rights_sha256` is the SHA-256 of `NOTICE.txt` |
| COLD-009 | 4 | Each payload file has its signed size and SHA-256 |
| COLD-010 | 4 | `manifest.v2.sig` is a 64-byte Ed25519 signature over the manifest bytes by a key trusted for `creator`. Any embedded `eval_receipt` attestation must be signed by the same key; a certified level also needs `--certified-key-id` |
| COLD-011 | 5.3 | The signing key's `key_id` (SHA-256 of the raw public key) is not in the `--revoked` list (same format as receipts). `--strict` requires the list |
| COLD-012 | 1 | `adapter.gguf` is a little-endian GGUF v3 LoRA within the header bounds (`general.type=adapter`, `adapter.type=lora`, positive alpha, valid architecture) |
| COLD-013 | 3 | `cold-cartridge scan` finds nothing CRITICAL or HIGH in `adapter.gguf` (`--strict`: no findings at all) |
| COLD-014 | 3 | Every adapter tensor belongs to a complete 2-D `lora_a`/`lora_b` pair whose rank matches |
| COLD-015 | 7 | No local absolute path (home folders, Windows drive paths, file URLs, network shares and the like) in the manifest, `LICENSE.txt`, `NOTICE.txt` or adapter metadata |
| COLD-016 | 7 | No email address, API key, access token or private-key block in those texts |
| COLD-017 | 7 | No internal hostname (`.local`, `.lan`, `.internal`, `.corp`, `.home.arpa`, `.ts.net`) or private IP address in those texts |
| COLD-018 | 3 | `base.sha256`, `base.runtime_sha256` and any `parent_sha256` are lowercase 64-hex, not one repeated digit, base and runtime differ, and the parent is not one of the cartridge's own files |
| COLD-019 | 3 | The adapter's `general.architecture` equals `base.architecture` and every tensor is F32 or F16 |

`certify` grades the bundle as found; it does not replace `verify` at load time. Like `verify`, it never reads a
member through a link. The privacy clauses are pattern-based and catch common leaks, not every private string.
