# Memory Arena v1 leaderboard

Measured on this machine on 2026-12-09T01:22:04+00:00 (Python 3.14.4, Linux x86_64, 8 CPUs). Every number below came from running the systems here. No model was called and no money was spent.

## 1. Past chat and note recall

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- |
| Facts found (%) | 100 | 100 | 100 |
| Current rule kept after a context compaction (%) | 23.48 | 24.35 | 24.35 |
| All after-compaction rule questions passed (%) | 29.6 | 22.4 | 22.4 |

## 2. Decisions and dropped rules

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- |
| Current rule shown, warm (%) | 95 | 100 | 100 |
| Any old or dropped rule shown, warm (%) | 0 | 100 | 100 |
| Any old or dropped rule shown after a compaction (%) | 0 | 77.6 | 77.6 |
| Dropped rule kept out after a compaction (%) | 100 | 0 | 0 |

## 3. Source trail and zero made-up sources

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- |
| file:line sources that match the disk (%) | 100 | n/a | 99.71 |
| Deleted file gone on the next turn (%) | 100 | 100 | 0 |
| No look-alike fact from another project (%) | 80 | 0 | 0 |
| Made-up sources for never-written facts | 0 | 0 | 0 |

## 4. Speed, size and cost

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- |
| Tool list tokens loaded once | 692 | 0 | 0 |
| Tokens added per turn, mean | 298.6 | 17,417 | 3,748.9 |
| Tokens added per turn, max | 574 | 30,285 | 4,010 |
| Token growth, last 50 compactions vs first 50 | 1.06 | 18.8 | 2.59 |
| Warm answer time p50 (ms) | 22.56 | 53.65 | 1.62 |
| Warm answer time p95 (ms) | 32.79 | 55.44 | 2.25 |
| Warm answer time p99 (ms) | 121.85 | 59.59 | 3.24 |
| Cold answer time p50 (ms) | 229.85 | 109.15 | 214.03 |
| Cold answer time p95 (ms) | 276.9 | 120.8 | 275.51 |
| Cold answer time p99 (ms) | 330.27 | 127.96 | 327.24 |
| After-compaction answer time drift, last 50 vs first 50 | 0.98 | 17.5 | 9.11 |
| New rule findable after (ms), p50 | 67.26 | 61.95 | 86.15 |
| New rule findable after (ms), max | 1,033.79 | 62.63 | 86.4 |
| Money spent on this run ($) | 0 | 0 | 0 |
| Model input cost of added tokens per 10,000 turns ($) | 11.95 | 696.68 | 149.96 |

## Run notes

- ColdMemory: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 32/50 cold runs.
- Plain Markdown full dump: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- Naive BM25 RAG: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.

## How it works

- The test is the `memory-arena-v1` spec: 484 events over 180 days. 25 rules (18 replacements, 5 dropped), 436 Markdown note writes across 432 files, including stale pages that still quote old rules and look-alike facts from other projects, and 500 context compactions.
- Each probe is scored on the text a memory system puts in front of the model. A probe passes when the current fact is there and no old, dropped, deleted or look-alike fact is. For rule questions, showing any rule that was replaced or dropped by then counts, not only the one asked about.
- Warm rule questions go to a system already loaded. After-compaction questions get what the model would see on its first question after a context compaction.
- ColdMemory runs live: rules go into its decision ledger, its watcher pass builds live cards and the cold archive, and its card router answers rule questions. Note questions get its memory_ask tool answer, which reads the disk on every call and includes the rule packet. Each compaction is one session run through the real hooks, each its own `coldmemory hook` process sharing one session state: an earlier prompt, then PreCompact, PostCompact and SessionStart(compact), then the probe prompt. The answer is what the last three inject. Capture is off, so no prompt or transcript is saved and PreCompact has nothing to keep; there is no real chat transcript. Cold answers run the real hook too.
- After-compaction rule questions are reported three ways: current rule kept (the probes whose rule is still live), dropped rule kept out (the probes whose rule was dropped), and all questions passed. Cold and warm answers are scored with the same list of old and dropped rules.
- Plain Markdown full dump keeps rules in an append-only `decisions.md` and puts every Markdown file into every turn.
- Naive BM25 RAG is the bench v1 baseline: 1,024-character chunks, best matches packed to 4,000 tokens. It re-indexes once per simulated day and does not re-check the disk when it answers.
- Warm time is one answer from a system already loaded. Cold time is one answer from a new process. After-compaction time drift times only the system's answer, not the scoring.
- New rule findable time counts the write, any sync or index step and the first query that finds it. ColdMemory's background watcher checks for changes every 5 seconds in normal use; that wait is not included here.
- Cost per 10,000 turns uses an example input price of $4 per million tokens. Change it with `--input-price`.
- Systems whose adapter says `requires_external_llm_api` are never run or scored here.

## Reproduce

```sh
python3 benchmarks/memory-arena/run_arena.py --out arena-results
```

## Checksums (SHA-256)

- corpus.json: `6a61bf48862c0239f8a5dc86c7553d93c9f4f107ca468f0cd8179d26c0b5e0bb`
- tasks.json: `5c8e0dce812aa27171c972c64cfbb1f42095ba93f8684895cf6cb13ea7ac325a`
- runner code: `a296ad20171130167fdd50059eecd96c238a5dbf81ea6bfaf7780aa68fcf199d`
- results: `882e61c92914edab5cd35b587a571426dd2ac725fecb41e4100739928bc52db5`

The results checksum covers every field of leaderboard.json except itself, including the environment, the time it was made and the example input price.
