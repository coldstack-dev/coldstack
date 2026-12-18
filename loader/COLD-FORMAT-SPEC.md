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
| `eval_receipt` | object with exactly `schema` (const `"coldcartridge-eval/v1"`), `attestation` (embedded rules below), `benchmark_id` (`slug`), `dataset_sha256` (`sha256`), `seed` (integer), `repro_cmd` (string, 1 to 1024 chars), `evaluated_at` (`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`), `base_metrics` and `adapter_metrics` (objects with at least 1 property; keys `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`, values finite numbers) |
| `pipeline` | `null`, `"none"`, `"two_pass_beat_rewrite"`, or an object with required `type` (const `"two_pass_beat_rewrite"`) and optional booleans `fact_lock`, `disable_thinking`, `auto_rerank` |
| `prompt_profile` | runtime optional object with allowed keys `system_prompt` (string up to 16,384 chars), `temperature`, `top_p`, `enable_thinking`, `max_tokens`, `stop` |

Embedded `coldcartridge-eval/v1` `attestation` rules differ slightly from standalone `coldvoice-receipt/v1` (section
5.2): `("self", "self-attested")` MUST set `revocation_url` to `null`, while `("coldstack.dev", "coldstack-certified")`
MUST set `revocation_url` to an `https://` URL with a valid public DNS hostname (no IP literals or private/internal
hosts; not restricted solely to `coldstack.dev`).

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
- `attestation.key_id` is malformed or differs from the signing key's ID.
- The issuer pair or `revocation_url` breaks section 5.2, or a `coldstack-certified` key is not in the keyset.
- `--revocation-list` is missing, malformed, or lists the signing `key_id`. The file is a JSON object with
  `revoked_key_ids` (list of key IDs) and/or `revoked` (list of key IDs or `{"key_id": ...}` objects).
- With `--artifacts-dir`, any listed raw file path is absolute, contains empty, `.`, or `..` segments, a backslash, or
  a NUL byte, or any file is missing, not a regular file (including FIFOs opened non-blocking with `O_NONBLOCK`),
  reached through a symlink, or differs in size or SHA-256. Files are opened relative to the directory one path segment
  at a time with `O_NOFOLLOW` and `O_DIRECTORY` (and `O_NONBLOCK` on the leaf) and hashed from the open descriptor, so
  a swapped link or FIFO cannot redirect or hang the read. Platforms lacking `O_NOFOLLOW`, `O_DIRECTORY`, or
  `O_NONBLOCK` fail explicitly.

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

On parsed envelopes, `verify-receipt` prints its full JSON result (`status`, `schema_version`, `adapter_id`, `issuer`,
`certification_level`, `key_id`, `revocation_url`, `files_verified`, `offline`, `errors`). On early parse or envelope
failures (`INVALID_JSON`, `MALFORMED_ENVELOPE`, `MISSING_ATTESTATION`), it returns a minimal fail-closed JSON object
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
- No network access happens unless explicitly requested, and never before the signature authenticates.
- A valid signature proves who signed and that bytes are unchanged. It does not prove an adapter is safe or useful.

## 8. Public per-cartridge eval receipt directory (`receipts/`)

Public evaluation receipts follow a one-folder-per-cartridge layout (`sandflow-evals` style) so any reviewer can audit claims offline without access to commercial adapter weights or private training data:

```text
receipts/
  index.json              # Machine-readable catalog of all evaluated cartridges
  INDEX.md                # Top-level Markdown table sortable by column (never cards)
  <slug>/
    receipt.json          # Per-cartridge receipt (reuses coldcartridge-eval/v1 concepts)
    samples.jsonl         # Public-safe, fictional-only graded output samples
    README.md             # Single-row summary table for this cartridge
```

### 8.1 `receipts/<slug>/receipt.json`

Each `receipt.json` MUST be strict JSON (no duplicate keys, no `NaN`/`Infinity`) and MUST contain:

| Field | Description |
| --- | --- |
| `schema` | `"coldcartridge-eval-dir/v1"` (public directory receipt format; maps into signed `coldcartridge-eval/v1` in section 2 or `coldvoice-receipt/v1` in section 5 when signed) |
| `slug` | Cartridge slug (`^(?:[a-z0-9][a-z0-9-]{0,63})$`) |
| `status` | `"PASS"` or `"FAIL"` |
| `adapter` | `checkpoint`, `bytes` (integer >= 1), `sha256` (64 lowercase hex), `format` (`"gguf"`), and optional `rank`, `alpha`, `tensors` |
| `base_model` | `name`, `architecture`, `sha256` (64 lowercase hex), `runtime` |
| `eval` | `eval_set_id`, `dataset_sha256` (64 lowercase hex), `seed` (int), `rows`, `draft_rows`, `clarify_rows` |
| `grader` | `id`, `version` (SHA-256 of grader/judge code), `hard_gate_rule`, `human_fit_rule` |
| `metrics` | `hard_gates` (`passed`, `total`, `pct`), `human_fit` (`passed`, `total`, `pct`, `taste_mean`, `voice_mean`, `voice_copies`), `ship` (`passed`, `total`, `pct`), `clarify` (`asked`, `total`, `pct`, `false_asks`, `drafted_anyway`), `eos` (`passed`, `total`, `pct`) |
| `evaluated_at` | ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) |
| `machine` | Evaluation runner identifier (e.g. `ecohash-rtx-pro-6000`) |
| `samples_file` | Relative filename (`"samples.jsonl"`) |
| `samples_sha256` | SHA-256 of `samples.jsonl` bytes (64 lowercase hex) |
| `samples_count` | Number of JSONL rows in `samples.jsonl` |
| `attestation` | Same issuer/level/revocation rules as section 5.2; `key_id` is `null` only when `self-attested` (unsigned). `coldstack-certified` MUST supply a 64-hex `key_id` and valid `https://` `revocation_url` |
| `gaps` | List of explicit audit gaps (empty when clean) |
| `repro_cmd` | Offline verification command (no local absolute paths) |

When a cartridge is packed into a signed `.cold` v2 bundle (section 2) or receives a standalone Ed25519 signature (section 5), these metrics map directly into the signed `eval_receipt` / `coldvoice-receipt/v1` envelope.

### 8.2 Privacy & safety rules

- Public receipts and `samples.jsonl` MUST NOT contain absolute local paths (`/home/`, `/mnt/`, `/root/`, `/tmp/`, Windows paths, `file://`), private IPs, internal hostnames, client names, or real personal contacts.
- Every sample in `samples.jsonl` MUST be fictional/synthetic. Samples are selected from passing (`ship=true`) synthetic rows when available to illustrate clean behavior; check `metrics` for full pass/fail rates. When in doubt, omit the sample and record it in `gaps` if needed.
- Commercial cartridge weights stay closed; only specs, schemas, audit tools, and scrubbed public receipts are published.

### 8.3 Offline audit tool

Run the stdlib auditor (no third-party dependencies):

```sh
python3 -m cold_cartridge.audit_receipts --receipts receipts \
  [--fleet-run-dir <dir>] [--eval-dir <dir>] [--fallback-eval-dir <dir>] \
  [--winners <file.json>] [--json]
```

It checks required files, strict JSON, required fields, privacy patterns, `samples.jsonl` integrity, and (when local fleet paths are supplied) adapter existence, size, SHA-256, winners manifest consistency, and exact metric recomputation from stored graded rows. It exits `0` only if every cartridge passes with no gaps, and `1` otherwise.
