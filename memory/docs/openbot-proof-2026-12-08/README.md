# ColdMemory + OpenBot Live Proof Pack (2026-12-08)

This folder holds a 100% synthetic, reproducible proof run of **ColdMemory** wired into OpenBot's pre-turn context hook (`PreTurn` / `UserPromptSubmit`). Every number below comes from real code running on CPU with only the Python 3.11+ standard library, zero external runtime dependencies, zero API keys, and `$0.00` inference spend.

## What this proves in plain English

1. **One-step Obsidian vault setup:** Point `coldmemory init` at a 50-note synthetic Obsidian vault (`.obsidian/`, YAML frontmatter, `[[wikilinks]]`, `#tags`). It auto-detects the vault and indexes all 50 notes in **`0.13s`** (`246.41 ms` total CLI wall time).
2. **Tiny Turn-1 memory size:** Across a synthetic workspace with 3,500 settled threads, 20 active `"billing"` sprint decoys, and 50 Obsidian notes, ColdMemory starts Turn 1 at **`236` tokens** (compared to **`141,752` tokens** for a single giant `.md` ledger holding the same 3,500 threads, **`600.6x` smaller**).
3. **Waking a 182-day-old forgotten project:** Asking `"What did we decide on Aurora Billing?"` wakes the 182-day-old `aurora-billing` card ahead of 20 active hot `"billing"` sprint decoys in **`2.155 ms`** median (`2.068` to `2.940 ms`) with the verbatim decision verified live against disk (`Aurora Billing.md:6`, `verified 5/5`, `468` tokens).
4. **500 back-to-back compactions:** Running 500 consecutive post-compaction turns keeps **`500 / 500` (`100%`)** of standing owner rules while staying well under the `480`-token ceiling (`max_tokens = 145` on the compaction soak).
5. **Live OpenBot pre-turn hook under OpenBot's default `50 ms` timeout:** Using ColdMemory's Stage-2 warm Unix socket (`fast_hook.py -> WatchSocket`), OpenBot's `preTurnContext` injects the verified `Aurora Billing.md:6` decision on **`20 / 20` (`100%`)** calls at the default **`50 ms`** budget (median **`20.43 ms`**, p95 **`29.78 ms`**, max **`37.68 ms`**) and **`20 / 20` (`100%`)** at **`100 ms`** (median **`20.17 ms`**, p95 **`29.23 ms`**). Live `AgentService` turns deliver the untrusted `<openbot_preturn_context>` block before inference while leaving the raw user prompt untouched.

## Verified numbers

All figures are recorded verbatim in [`results.json`](./results.json) and [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt).

| Check | Measured Result | Budget / Target |
|---|---|---|
| 1-step Obsidian vault onboarding (`coldmemory init`, 50 notes, 49 wikilinks) | **`246.41 ms`** wall (`ColdMemory ready in 0.13s`) | Under 1 s |
| 3,520-thread SQLite FTS5 cold archive build (`archive.sqlite`, mode `0o600`) | **`43.32 ms`** (`2.36 MB`) | Mode `0600` |
| Turn-1 prompt size vs giant single `.md` ledger (same 3,500 threads) | **`236` tok** vs **`141,752` tok** (**`600.6x`** smaller) | `<= 480` tok |
| 182-day dusty project wake (`Aurora Billing` past 20 hot `"billing"` decoys) | **`2.155 ms`** median (`2.068-2.940 ms`, `468` tok, `verified 5/5`) | `<= 150 ms`, live `file:line` |
| 500 back-to-back compactions soak | **`500 / 500` (`100%`)** owner rules kept (`max_tokens = 145`) | `100%`, `<= 480` tok |
| OpenBot `preTurnContext` at default `50 ms` timeout (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, median **`20.43 ms`**, p95 **`29.78 ms`** | `<= 50 ms` |
| OpenBot `preTurnContext` at `100 ms` timeout (`fast_hook.py -> WatchSocket`) | **`20 / 20` (`100%`)** injected, median **`20.17 ms`**, p95 **`29.23 ms`** | `<= 100 ms` |
| Cold CLI `coldmemory hook` baseline (no warm socket) | `0 / 20` at `50 ms`, `3 / 20` at `100 ms` (median `102 ms`) | Shows why `WatchSocket` matters |

## Side-by-side architectural comparison

Comparison against pinned open-source commits of Supermemory (`90b536a`), Hindsight (`75a7b99`), and a single giant Markdown ledger:

| Dimension | ColdMemory (Stage-2 / upcoming `v0.7.0`) | Supermemory Plugin (`90b536a`) | Hindsight (`75a7b99`) | Giant Single `.md` Ledger |
|---|---|---|---|---|
| **Runtime dependencies** | **0** (Python 3.11+ stdlib) | Cloud API (`api.supermemory.ai`) | Embedded Postgres (`pg0`) + daemon | None |
| **Extra LLM calls to save** | **0** | Server-side extraction | 1+ LLM call/chunk + consolidation | Manual handoffs every 2-3 days |
| **Warm recall latency** | **`2.16 ms`** in-proc / **`20.43 ms`** OpenBot hook | Network RTT to cloud | Daemon cold start tens of seconds | Context prefill lag every turn |
| **Turn-1 / per-turn token cap** | **`236` tok Turn-1 / `<= 480` tok ceiling** | Profile + up to 15x300 chars/prompt | Up to 2,000 tok/prompt + reflect | **50-75% of context** (`141,752` tok at 3,500 threads) |
| **Live file check & delete** | **100% live disk-checked**; instant `rm` forget | Soft delete (`isForgotten`), cloud copy | Derived observations | Stale text until hand-edited |
| **3,500-thread dusty wake** | **`2.155 ms`** (`468` tok, verified `Aurora Billing.md:6`) | Cloud vector search | Cloud/Postgres reflect | Drowned in context or lost |
| **Deployment model** | **Self-hosted on your machine or multi-device via Tailscale/HTTP Hub** | Cloud API required | Cloud default | Single file |
| **Telemetry** | **0** (none) | PostHog on MCP if keyed | OpenTelemetry optional | None |

## Reproduce it yourself in one command

Requirements: `bash` and `python3` (Python 3.11+). Zero pip installs, zero API keys, zero network calls. Temporary files are created inside `mktemp -d` and removed automatically on exit.

```bash
git clone https://github.com/ColdStack-dev/coldstack.git
cd coldstack
bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
```

What [`reproduce.sh`](./reproduce.sh) runs:

- **On a fresh clone of `ColdStack-dev/coldstack` (`v0.6.0`):** builds the 50-note synthetic `Aurora Billing` Obsidian vault, runs real `coldmemory init`, tests OpenBot's exact `PreTurn` / `UserPromptSubmit` stdin/stdout JSON contract with live `file:line` citations, computes the 3,500-thread single-file ledger token baseline, and verifies instant delete (`rm` removes the decision on the very next query).
- **When Stage-2 modules (slated for `v0.7.0`) are installed:** automatically runs the full Stage-2 suite as well, including `.obsidian/` auto-detect, 3,520-thread `0o600` SQLite FTS5 archive build, 182-day `Aurora Billing` dusty wake past 20 hot `"billing"` decoys, 500-compaction soak (`500 / 500`), and 20 live `fast_hook.py -> WatchSocket` OpenBot hook calls.

To force running directly against this repository's `memory/` source tree even if another `coldmemory` binary is on `PATH`:

```bash
COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
```

## Files in this proof pack

- [`README.md`](./README.md): plain-English walkthrough, measured numbers, and architectural comparison.
- [`reproduce.sh`](./reproduce.sh): self-contained synthetic verification script (pure `bash` + Python 3.11+ stdlib).
- [`results.json`](./results.json): live captured JSON receipt from the Stage-3 OpenBot + Stage-2 ColdMemory proof run.
- [`openbot_hook_transcript.txt`](./openbot_hook_transcript.txt): live captured OpenBot `preTurnContext` stdin, ColdMemory `WatchSocket` stdout, and `<openbot_preturn_context>` provider framing block (100% synthetic data).
