# ColdMemory + OpenBot Proof Pack (2026-12-08)

This folder holds a 100% synthetic proof pack for **ColdMemory** wired into OpenBot's pre-turn context hook (`PreTurn` / `UserPromptSubmit`). Everything runs on CPU using only the Python 3.11+ standard library, with zero external Python runtime dependencies, zero API keys, and `$0.00` inference spend.

All token counts below are **estimated tokens** computed by `coldmemory.push.tokens` (character/word heuristic) or `ceil(chars / 4)`.

## Pinned revisions and what runs where

To keep verification boundaries explicit, this proof pack separates what runs directly in this public repository today from what was captured on the Stage-2 ColdMemory and OpenBot fork branches:

| Layer | Revision | How it is verified |
|---|---|---|
| **Public repo (`ColdStack-dev/coldstack` `v0.6.0`)** | Current checkout | Run `COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh`. Exercises 50-note synthetic Obsidian vault `coldmemory init` (asserts 50 indexed notes), OpenBot `PreTurn` JSON contract, live `file:line` citation, controlled instant `rm` forget (verifies deleted decision disappears while a control decision remains in parsed JSON), 3,520-thread single-file ledger estimated token baseline, and timed `50 ms` / `100 ms` cold CLI hook budgets. |
| **Stage-2 ColdMemory (slated for `v0.7.0`)** | `coldmemory-private main@a410c9c` | Automatically exercised by `bash memory/docs/openbot-proof-2026-12-08/reproduce.sh` when Stage-2 modules are installed. Adds `.obsidian/` auto-detect assertions, 3,520 distinct agent threads (`SELECT count(DISTINCT thread_id) == 3520`), `0o600` SQLite FTS5 cold archive checks, 182-day `Aurora Billing` dusty wake past 20 hot `"billing"` decoys, 500 real write/materialize/reload compaction cycles, and timed `50 ms` / `100 ms` `fast_hook.py -> WatchSocket` vs cold CLI subprocess benchmarks. |
| **OpenBot `AgentService` + `preTurnContext` fork** | `local-demo/coldmemory-preturn-hook@942cc8e28` (base `nightly-labs/openbot@7c3a9f4f6`) | Executed via OpenBot's TypeScript harness `scripts/stage3-coldmemory-openbot-proof.ts` against a fake Codex app-server (zero network). Its sanitized live outputs are preserved in [`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt), proving untrusted `<openbot_preturn_context>` framing and raw user prompt preservation. |

## Verified numbers from the captured Stage-3 OpenBot + Stage-2 ColdMemory run

All figures below match [`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt) verbatim:

| Check | Measured Result | Budget / Assertion |
|---|---|---|
| 1-step Obsidian vault onboarding (`coldmemory init`, 50 notes, 49 wikilinks) | **`372.18 ms`** wall (`ColdMemory ready in 0.25s`), `50` notes verified indexed, `.obsidian/` detected | Asserted `50` notes + `.obsidian/` |
| 3,520-thread SQLite FTS5 cold archive (`archive.sqlite`, `351` streams, `19` archived) | **`41.47 ms`** build (`2,363,392` bytes, mode `0o600`), `3,520` distinct `thread_id`s verified via SQL | Mode `0600`, `3,520` distinct threads |
| Turn-1 prompt size vs giant single `.md` ledger (same 3,520 threads) | **`236` est. tok** vs **`142,272` est. tok** (**`602.8x`** smaller) | `<= 480` est. tok |
| 182-day dusty project wake (`Aurora Billing` past 20 hot `"billing"` decoys) | **`2.981 ms`** median (`2.720` to `6.008 ms`, `468` est. tok, `Aurora Billing.md:6` verified `5/5`) | Card #1 = `aurora-billing`, live `file:line` |
| 500 real compaction cycles (per-cycle checkpoint + materialize + reload + `post_compact`) | **`500 / 500` (`100%`)** owner rules kept, **`500 / 500`** active decisions kept (`max = 472` est. tok) | `100%`, `<= 480` est. tok |
| OpenBot `preTurnContext` @ `50 ms` default timeout (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, median **`20.16 ms`**, p95 **`33.90 ms`** (`14.29` to `50.71 ms`) | `<= 50 ms` default budget |
| OpenBot `preTurnContext` @ `100 ms` max timeout (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, median **`18.57 ms`**, p95 **`22.64 ms`** (`15.06` to `25.02 ms`) | `<= 100 ms` max budget |
| OpenBot `preTurnContext` cold CLI baseline (`python -m coldmemory hook`, no `WatchSocket`) | **`0 / 20` (`0%`)** at `50 ms` (median **`51.83 ms`**), **`0 / 20` (`0%`)** at `100 ms` (median **`55.76 ms`**) | Measured in same run; shows why `WatchSocket` is required |
| OpenBot `AgentService` live turn framing | `<openbot_preturn_context>` untrusted block injected with `Aurora Billing.md:6`; raw user prompt unchanged | Verified against `turn/start` payload |

Standalone `reproduce.sh` measurements on the same host (without OpenBot's TypeScript harness):

- **Fresh-clone `v0.6.0` mode (`COLDMEMORY_FORCE_REPO=1`):** `coldmemory init` in `182.26 ms` wall (`ColdMemory ready in 0.07s`, `50` notes verified), controlled instant `rm` forget verified (`aurora-billing.md` removed, control `billing-control.md` returned in parsed JSON), `166` est. tok hook vs `142,272` est. tok single-file ledger, cold CLI baseline `0 / 20` at `50 ms` and `19 / 20` at `100 ms` (median `65.53 ms`).
- **Stage-2 mode (`a410c9c` installed):** `3,520` distinct threads, `52.35 ms` archive build (`0o600`), `1.977 ms` median dusty wake, `500 / 500` real compaction cycles (`max = 473` est. tok), `fast_hook.py -> WatchSocket` `20 / 20` at `50 ms` (median `15.92 ms`, p95 `23.19 ms`) and `20 / 20` at `100 ms` (median `19.40 ms`), vs cold CLI `0 / 20` at `50 ms` and `0 / 20` at `100 ms`.

## Architectural comparison (public source traits)

ColdMemory measurements below come from this proof pack. Third-party columns list architectural traits inspected from their public open-source repositories (no head-to-head cloud latency benchmark was run here):

- Supermemory plugin: `https://github.com/supermemoryai/supermemory` (commit `90b536a`)
- Hindsight: `https://github.com/vectorize-io/hindsight` (commit `75a7b99`)

| Dimension | ColdMemory (Stage-2 / upcoming `v0.7.0`) | Supermemory Plugin (`90b536a`) | Hindsight (`75a7b99`) | Giant Single `.md` Ledger |
|---|---|---|---|---|
| **Runtime dependencies** | **0** (Python 3.11+ stdlib) | Cloud API (`api.supermemory.ai`) | Embedded Postgres (`pg0`) + daemon | None |
| **Extra LLM calls on write** | **0** | Server-side extraction | LLM extraction and consolidation | Manual edits |
| **Recall & hook transport** | In-process (`2.98 ms` median) / AF_UNIX `WatchSocket` (`20.16 ms` median in OpenBot) | HTTPS requests to cloud API | Daemon + Postgres / cloud API | Full file prefill every turn |
| **Per-turn token ceiling** | **`236` est. tok Turn-1 / `<= 480` est. tok hard cap** | Configured profile + search chunks per prompt | Configured recall budget + reflect | Grows linearly (`142,272` est. tok at 3,520 threads) |
| **Live file check & delete** | **Live disk-checked `file:line`**; instant `rm` forget verified with control | Soft delete (`isForgotten`), cloud copy | Derived observations stored in DB | Stale until hand-edited |
| **Deployment model** | **Self-hosted on your machine or multi-device via Tailscale/HTTP Hub** | Cloud API required | Cloud default or self-hosted Postgres daemon | Single file |
| **Built-in telemetry** | **0** (none) | Optional PostHog on MCP if configured | Optional OpenTelemetry | None |

## Reproduce it yourself in one command

Requirements: `bash` and `python3` (Python 3.11+). Zero pip installs, zero API keys, zero network calls. Temporary files live in `mktemp -d` and are deleted automatically on exit.

```bash
git clone https://github.com/ColdStack-dev/coldstack.git
cd coldstack
bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
```

To force running directly against this repository's `memory/` source tree (`v0.6.0`) even if another `coldmemory` binary is on `PATH`:

```bash
COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
```

## Files in this proof pack

- [`README.md`](./README.md): plain-English walkthrough, pinned revisions, measured numbers, and architectural comparison.
- [`reproduce.sh`](./reproduce.sh): self-contained synthetic verification script (pure `bash` + Python 3.11+ stdlib).
- [`results.json`](./results.json): live captured JSON receipt from the Stage-3 OpenBot + Stage-2 ColdMemory proof run (`schema_version: 2`).
- [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt): live captured OpenBot `preTurnContext` stdin, ColdMemory `WatchSocket` stdout, `<openbot_preturn_context>` provider framing block, and WatchSocket vs cold CLI latency summary (100% synthetic data).
