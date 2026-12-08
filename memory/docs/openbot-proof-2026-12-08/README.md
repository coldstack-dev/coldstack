# ColdMemory Hook Check & Captured OpenBot Stage-3 Receipts (2026-12-08)

This folder provides:

1. A **reproducible, zero-dependency ColdMemory check script** ([`reproduce.sh`](./reproduce.sh)) that runs on Python 3.11+ with 100% synthetic data (`Aurora Billing`) and keeps all files and hook state (`XDG_STATE_HOME`) inside a temporary directory deleted on exit.
2. **Captured live receipts** ([`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt)) from running Stage-2 ColdMemory (`coldmemory-private main@a410c9c`) inside an OpenBot pre-turn hook fork (`local-demo/coldmemory-preturn-hook@97b5ff32e`, based on `nightly-labs/openbot@7c3a9f4f6`).

All token figures below are **estimated tokens** computed by `coldmemory.push.tokens` (character/word heuristic) or `ceil(chars / 4)`.

## Pinned revisions and verification scope

| Layer | Revision | What it verifies |
|---|---|---|
| **Public repo (`ColdStack-dev/coldstack` `v0.6.0`)** | Current checkout | `COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh` runs 50-note synthetic Obsidian vault `coldmemory init` (asserts 50 indexed notes), OpenBot `PreTurn` / `UserPromptSubmit` JSON contract, live `file:line` citation, controlled instant `rm` forget (deleted `aurora-billing.md` disappears while control `billing-control.md` stays present in parsed JSON), 3,520-thread single-file ledger estimated token baseline, and timed `50 ms` / `100 ms` cold CLI hook budgets. |
| **Stage-2 ColdMemory (slated for `v0.7.0`)** | `coldmemory-private main@a410c9c` | `bash memory/docs/openbot-proof-2026-12-08/reproduce.sh` (when Stage-2 modules are installed, or via `COLDMEMORY_PYTHON=/path/to/python`) additionally verifies `.obsidian/` auto-detect, `3,520` SQL-verified distinct agent `thread_id`s, `0o600` SQLite `archive_fts` (FTS5 virtual table) cold archive, all 30/30 dusty wake runs ranking `aurora-billing` first with `Aurora Billing.md:6`, a 500-cycle post-compaction routing soak (per-cycle `EventStore.checkpoint` + native `materialize_views` with no manual owner-card rewrite + `load_views` + `post_compact` route), and `50 ms` / `100 ms` `fast_hook.py -> WatchSocket` vs `--local-unsigned` cold CLI subprocess benchmarks (after a 5 s cold CLI sanity recall). |
| **OpenBot `AgentService` + `preTurnContext` fork** | `local-demo/coldmemory-preturn-hook@97b5ff32e` (base `nightly-labs/openbot@7c3a9f4f6`) | Executed via OpenBot's TypeScript harness `scripts/stage3-coldmemory-openbot-proof.ts` against a fake Codex app-server (zero network). Its sanitized outputs are captured in [`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt), proving untrusted `<openbot_preturn_context>` framing and raw user prompt preservation. |

## Captured Stage-3 OpenBot + Stage-2 ColdMemory results

Every figure below matches [`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt) verbatim:

| Check | Measured Result | Assertion / Note |
|---|---|---|
| 1-step Obsidian vault onboarding (`coldmemory init`, 50 notes, 49 wikilinks) | **`355.20 ms`** wall (`ColdMemory ready in 0.25s`), `50` notes verified indexed, `.obsidian/` detected | Asserted `50` notes + `.obsidian/` |
| 3,520-thread SQLite FTS5 cold archive (`archive.sqlite`, `352` streams, `19` archived) | **`42.02 ms`** build (`2,363,392` bytes, mode `0o600`, FTS5 table `archive_fts`), `3,520` distinct `thread_id`s | Verified via `sqlite_master` + SQL `COUNT(DISTINCT thread_id)` |
| Turn-1 prompt size vs giant single `.md` ledger (same 3,520 threads) | **`236` est. tok** vs **`142,272` est. tok** (**`602.8x`** smaller) | `<= 480` est. tok |
| 182-day dusty project wake (`Aurora Billing` past 20 hot `"billing"` decoys) | **`2.077 ms`** median (`1.978` to `2.801 ms`, `468` est. tok, `Aurora Billing.md:6` verified `5/5`) | All `30 / 30` runs ranked `aurora-billing` #1 with citation |
| 500-cycle post-compaction routing soak (per-cycle checkpoint + native `materialize_views` + `load_views` + `post_compact` route) | **`500 / 500` (`100%`)** owner rules kept, **`500 / 500`** active decisions kept (`max = 474` est. tok) | Zero manual rewrites of `owner-card-global.txt`; `<= 480` est. tok |
| OpenBot `preTurnContext` @ `50 ms` default (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, **`20 / 20` (`100%`)** wall `<= 50 ms`; median **`20.27 ms`**, p95 **`35.51 ms`**, max **`37.60 ms`** | Verified live `Aurora Billing.md:6` citation |
| OpenBot `preTurnContext` @ `100 ms` max (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, **`20 / 20` (`100%`)** wall `<= 100 ms`; median **`17.43 ms`**, p95 **`20.27 ms`**, max **`20.87 ms`** | Verified live `Aurora Billing.md:6` citation |
| OpenBot `preTurnContext` cold CLI baseline (`python -m coldmemory hook --local-unsigned`, no `WatchSocket`) | **`0 / 20` (`0%`)** at `50 ms` (median **`52.93 ms`**); **`11 / 20` (`55%`)** injected / **`10 / 20` (`50%`)** wall `<= 100 ms` at `100 ms` (median **`101.41 ms`**) | Same 3,520-thread store; cold Python startup exceeds `50 ms` and straddles `100 ms` |
| OpenBot `AgentService` live turn framing | `<openbot_preturn_context>` untrusted block injected with `Aurora Billing.md:6`; raw user prompt unchanged | Verified against `turn/start` payload |

## Measured transport & storage comparison (all numbers from this proof run)

| Mode (on the same 3,520-thread synthetic workspace) | Runtime Dependencies | In-Process Turn-1 / Hook Payload Est. Tokens | Warm Recall / Hook Median | `50 ms` Budget (`injected` / `wall<=50ms`) | `100 ms` Budget (`injected` / `wall<=100ms`) | Live Disk `file:line` & Instant `rm` Forget |
|---|---|---|---|---|---|---|
| **ColdMemory Stage-2 (`fast_hook.py -> WatchSocket`)** | **0** (Python 3.11+ stdlib) | **`236`** (`session_start` router) / **`352`** (`1,408` B hook payload) | **`2.077 ms`** in-proc / **`20.27 ms`** hook | **`20/20`** / **`20/20`** (`100%`) | **`20/20`** / **`20/20`** (`100%`) | Live `file:line` verified (`Aurora Billing.md:6`); controlled instant `rm` forget verified via standard CLI hook in `reproduce.sh` |
| **ColdMemory Cold CLI (`python -m coldmemory hook --local-unsigned`)** | **0** (Python 3.11+ stdlib) | **`236`** (`session_start` router) / **`352`** (`1,408` B when injected) | **`52.93 ms`** (`50 ms` cap) / **`101.41 ms`** (`100 ms` cap) | `0/20` / `0/20` (`0%`) | `11/20` (`55%`) / `10/20` (`50%`) | Live `file:line` verified (`Aurora Billing.md:6`); controlled instant `rm` forget verified via standard CLI hook in `reproduce.sh` |
| **Giant Single `.md` Ledger (same 3,520 threads)** | None | **`142,272`** (`602.8x` larger than Turn-1 router) | Full context prefill every turn | N/A (not a hook) | N/A (not a hook) | Manual hand-editing required |

## Reproduce the ColdMemory checks yourself

Requirements: `bash` and `python3` (Python 3.11+). Zero pip installs, zero API keys, zero network calls. Python bytecode writes are disabled (`-B` / `PYTHONDONTWRITEBYTECODE=1`), and all files and hook state (`XDG_STATE_HOME`) are isolated inside `mktemp -d` and deleted automatically on exit.

```bash
git clone https://github.com/ColdStack-dev/coldstack.git
cd coldstack
bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
```

Environment overrides:

- Force running directly against this repository's `memory/` source tree (`v0.6.0`), even if another `coldmemory` installation is on `PATH`:
  ```bash
  COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
  ```
- Point explicitly at a Python interpreter that has Stage-2 ColdMemory installed:
  ```bash
  COLDMEMORY_PYTHON=/path/to/python3 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
  ```

## Files in this proof pack

- [`README.md`](./README.md): plain-English walkthrough, pinned revisions, verification scope, and measured numbers.
- [`reproduce.sh`](./reproduce.sh): self-contained synthetic ColdMemory verification script (pure `bash` + Python 3.11+ stdlib, isolated `XDG_STATE_HOME`).
- [`results.json`](./results.json): captured JSON receipt from the Stage-3 OpenBot + Stage-2 ColdMemory run (`schema_version: 2`).
- [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt): captured OpenBot `preTurnContext` stdin, ColdMemory `WatchSocket` stdout, `<openbot_preturn_context>` provider framing block, and WatchSocket vs cold CLI latency summary (100% synthetic data).
