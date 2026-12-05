# cold-loader

Pack, sign, verify and run `.cold` v2 cartridges. A cartridge is a signed LoRA adapter for a pinned base model.
The kit checks every byte before anything loads, then runs the cartridge on [llama.cpp](https://github.com/ggml-org/llama.cpp).
`cold-serve` puts several cartridges behind one OpenAI-compatible endpoint. Pick a cartridge per request with `model: "cold/<id>"`.

ColdCartridge adds a writing craft: X posts or landing-page copy. Stacking a craft
on your voice is in testing. Hooks, emails, newsletters and ad scripts are examples
of future writing uses, not cartridges included in this repository.

The commands below use illustrative cartridge names. Obtain signed cartridges and
their matching base model and creator trust line separately.

It works on macOS, Linux and Windows with Python 3.10+ and one dependency, `cryptography`. It contains no training code.

## Install

From this `loader/` folder:

```sh
python -m pip install .
cold-verify --help
```

You also need llama.cpp's `llama-server` (and `llama-cli` for `cold-run`). Install it from a
[release](https://github.com/ggml-org/llama.cpp/releases), with `brew install llama.cpp`, or build it yourself.
Then put it on your `PATH` or pass `--llama-server PATH`.

## Run a cartridge

1. Download the base model the cartridge pins. For the Qwen3.5-9B cartridges that is
   `Qwen3.5-9B-Q4_K_M.gguf` from [unsloth/Qwen3.5-9B-GGUF](https://huggingface.co/unsloth/Qwen3.5-9B-GGUF).
2. Save the creator's trust line (`<creator> <public key hex>`) to a file, for example `trusted-keys.txt`.
3. Verify. This checks the signature, every SHA-256, the base file and the adapter's tensor shapes:

   ```sh
   cold-verify landing-page-copy.cold --trust trusted-keys.txt --base Qwen3.5-9B-Q4_K_M.gguf
   ```

4. Serve one or more cartridges:

   ```sh
   cold-serve landing-page-copy.cold x-post.cold \
     --base Qwen3.5-9B-Q4_K_M.gguf --trust trusted-keys.txt -- -c 8192
   ```

   Only supported inference options after `--` are forwarded to `llama-server` (for example `-c`, `-ngl`, `-t`, `-np`,
   `--jinja`, `--reasoning`, and for `cold-run`, `-p` and `-n`). Model, adapter, network, file-loading, override and
   unknown options are refused, and `LLAMA_ARG_*` environment variables are not passed on, so forwarded CLI arguments
   and environment overrides cannot add or replace verified files. `llama.cpp` still reads its own system and user
   `config.ini` files before parsing CLI arguments (and its LoRA options append entries), so those local `llama.cpp`
   config files must be trusted and free of extra model or adapter entries; `cold-serve` checks `/lora-adapters` after
   launch, while `cold-run` has no post-launch adapter inventory check.
   It listens on `http://127.0.0.1:8740/v1`. `GET /v1/models` lists `cold/<id>` for each cartridge.

5. Point any OpenAI-compatible client at it, such as T3 Code, Cursor, Continue or the `openai` SDK:
   base URL `http://127.0.0.1:8740/v1`, any API key, model `cold/landing-page-copy`.

   ```sh
   curl http://127.0.0.1:8740/v1/chat/completions -H 'Content-Type: application/json' \
     -d '{"model": "cold/landing-page-copy", "messages": [{"role": "user", "content": "Write a landing-page headline for a local-first notes app."}]}'
   ```

Every adapter loads once, unapplied. Each request carries its own adapter scales and turns on only the adapter its
`model` names, so concurrent requests never share an adapter. Unknown models get a 404.

The endpoint accepts at most 32 open connections (more get a 503), bodies up to 32 MiB with an exact
`Content-Length` (chunked bodies get a 411), and request headers and body must arrive within 30 seconds total (else 408).
`GET /health` returns 200 only while the backend answers. It listens on 127.0.0.1 unless you pass `--host`.

Other ways to run:

- `cold-run landing-page-copy.cold --base BASE.gguf --trust trusted-keys.txt -- -p "Write a landing-page headline for a local-first notes app." -n 256`
  verifies the bundle, then runs `llama-cli` with it.
- `cold-try landing-page-copy.cold --base BASE.gguf --trust trusted-keys.txt --brief "Write a landing-page headline."`
  verifies the bundle, then prints the stock model's completion and the cartridge's side by side.
- `--backend-url http://127.0.0.1:8080` uses a `llama-server` you already started with
  `--lora-init-without-apply` and the same `--lora` files, in the same order. The kit checks its adapter list
  first, but it cannot prove which bytes that server loaded, so only use a backend you control.
- `--dry-run` on `cold-run` and `cold-serve` verifies everything and prints the exact command without starting anything.

## Make a cartridge

```sh
mkdir -p ~/.cold-keys
cold-keygen my-name ~/.cold-keys/my-key
cold-pack --card card.json --adapter adapter.gguf --license LICENSE.txt --notice NOTICE.txt \
  --key ~/.cold-keys/my-key.key --base Qwen3.5-9B-Q4_K_M.gguf --runtime "$(command -v llama-server)" \
  --out my-cartridge.cold
```

`cold-keygen` writes `my-key.key` (secret, mode 0600) and `my-key.pub` (the trust line to share).
Keep keys outside any checkout. `cold-pack` builds the bundle in a private temporary directory beside `--out` and
refuses to replace an existing output.

`card.json` holds the identity fields:

```json
{"id": "my-cartridge", "creator": "my-name", "release": "0.1.0", "kind": "expert",
 "registers": ["landing-page"],
 "license": {"adapter": "Apache-2.0", "base": "Apache-2.0", "commercial_safe": false}}
```

`cold-pack` runs a best-effort, pattern-based privacy check. It scans the card, `LICENSE.txt`, `NOTICE.txt`
and the adapter's GGUF metadata keys, string values and tensor names. It refuses local absolute paths, Windows and
network-share paths, `file://` URLs, private and tailnet IP addresses, and `.local`, `.lan`, `.internal`, `.corp`
and `.ts.net` host names. It cannot recognize every private name, so add your own patterns with `--deny REGEX`
(repeatable), such as your machine names or user name.
Training tools often write the local base-model path into the adapter. `--strip-metadata` keeps only the
metadata llama.cpp needs, checks the retained fields' types and values, rewrites padding as zeros and copies the
tensor bytes unchanged. Adapter tensor names must be canonical LoRA names, and header text must be valid UTF-8.

## The `.cold` v2 format

A cartridge is a directory named `<id>.cold` with exactly five regular files. It can't hold anything else,
so there is no place for scripts, links or extra data.

| File | Contents |
| --- | --- |
| `manifest.v2.json` | Identity, licensing, base pin and the size and SHA-256 of the three payload files |
| `manifest.v2.sig` | 64-byte Ed25519 signature over the exact bytes of `manifest.v2.json` |
| `adapter.gguf` | GGUF v3 LoRA adapter, F32 or F16, with `general.type=adapter` and `adapter.type=lora` |
| `LICENSE.txt` | The adapter's license |
| `NOTICE.txt` | Data sources and rights statement; `license.rights_sha256` is its SHA-256 |

The manifest's full schema is [`manifest.v2.schema.json`](manifest.v2.schema.json). The fields are
`type` (`coldvoice-cartridge`), `version` (`2`), `id`, `creator`, `release` (`x.y.z`), `kind` (`voice` or `expert`),
`parent_sha256`, `registers`, `plugins`, `license` (`adapter`, `base`, `commercial_safe`, `rights_sha256`),
`base` (`sha256`, `runtime_sha256`, `architecture`) and `files`. Licenses come from Apache-2.0, MIT,
BSD-2-Clause and BSD-3-Clause. Duplicate JSON keys, unknown fields and non-finite numbers are errors.

A cartridge's revision is the SHA-256 of its manifest bytes. The signature covers those bytes, and the manifest
covers every payload byte, so the revision names the whole cartridge.

Verification runs in this order and stops at the first failure:

1. The directory has exactly the five members, all regular files.
2. The manifest is valid against the schema.
3. A key trusted for the manifest's `creator` verifies the signature. Trust files hold one
   `<creator> <64-hex public key>` per line, and `#` starts a comment. Keys never travel inside a bundle.
4. Each payload file has its signed size and SHA-256.
5. The adapter is a well-formed LoRA for the manifest's architecture.
6. With `--base`, which `cold-run` and `cold-serve` always pass: the base file's SHA-256 equals `base.sha256`.
   Every adapter tensor must also pair with a base tensor of matching shape.

`base.runtime_sha256` records the llama.cpp binary the creator tested with. llama.cpp builds differ per platform,
so a different binary prints a note and does not refuse.

`cold-run` and `cold-serve` never load the paths you pass. They copy each bundle member, without following links,
into a private temporary directory, verify that copy and give llama.cpp the copy. The base is copied there too
(into `TMPDIR`, so it needs free space for the base). `--base-in-place` loads the base where it is instead, but only
from an unambiguous path (no `..` traversal or links) to a read-only file whose directories other users cannot change.

## Limitations

- The privacy check is pattern-based. It catches common paths, addresses and host names, not every private string.
- A cartridge proves who signed it and that its bytes are unchanged. It does not prove the adapter is safe or useful.
- The kit filters forwarded CLI options and scrubs `LLAMA_ARG_*` environment variables, but `llama.cpp` still reads its
  own system and user `config.ini` files before CLI parsing; keep the host `llama.cpp` configuration trusted (especially
  for `cold-run`, which has no post-launch adapter inventory check).
- `--backend-url` trusts the server you point it at.
- `base.runtime_sha256` is a note, not a check, because llama.cpp builds differ per platform.
- The kit reads little-endian, single-file GGUF v3 only.

## Tests

```sh
python -m pip install --no-compile -r requirements-test.txt
python -m pytest -q
```

The tests build small synthetic GGUF files and run a fake `llama-server`, so they need no model or GPU.

## License

Apache-2.0. See [LICENSE](LICENSE).
