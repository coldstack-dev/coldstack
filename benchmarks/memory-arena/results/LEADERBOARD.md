# Memory Arena v1 leaderboard

Measured on this machine on 2026-12-15T04:03:28+00:00 (Python 3.12.16, Linux x86_64, 9 CPUs). Every number below came from running the systems here. No model was called and no money was spent.

## 1. Past chat and note recall

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG | AI-Memory-Book |
| --- | --- | --- | --- | --- |
| Facts found (%) | 100 | 100 | 100 | 100 |
| Current rule kept after a context compaction (%) | 89.78 | 24.35 | 24.35 | 100 |
| All after-compaction rule questions passed (%) | 90.6 | 22.4 | 22.4 | 100 |

## 2. Decisions and dropped rules

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG | AI-Memory-Book |
| --- | --- | --- | --- | --- |
| Current rule shown, warm (%) | 100 | 100 | 100 | 100 |
| Any old or dropped rule shown, warm (%) | 0 | 100 | 100 | 0 |
| Any old or dropped rule shown after a compaction (%) | 0 | 77.6 | 77.6 | 0 |
| Dropped rule kept out after a compaction (%) | 100 | 0 | 0 | 100 |

## 3. Source trail and zero made-up sources

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG | AI-Memory-Book |
| --- | --- | --- | --- | --- |
| file:line sources that match the disk (%) | 100 | n/a | 99.71 | 100 |
| Deleted file gone on the next turn (%) | 100 | 100 | 0 | 100 |
| No look-alike fact from another project (%) | 20 | 0 | 0 | 100 |
| Made-up sources for never-written facts | 0 | 0 | 0 | 0 |

## 4. Speed, size and cost

| Measure | ColdMemory | Plain Markdown full dump | Naive BM25 RAG | AI-Memory-Book |
| --- | --- | --- | --- | --- |
| Tool list tokens loaded once | 692 | 0 | 0 | 0 |
| Tokens added per turn, mean | 477.2 | 17,417 | 3,748.9 | 16.6 |
| Tokens added per turn, max | 578 | 30,285 | 4,010 | 73 |
| Token growth, last 50 compactions vs first 50 | 1.04 | 18.8 | 2.59 | 0.95 |
| Warm answer time p50 (ms) | 7 | 18.75 | 0.56 | 2.08 |
| Warm answer time p95 (ms) | 11.29 | 22.44 | 0.91 | 2.85 |
| Warm answer time p99 (ms) | 44.22 | 49.91 | 3.29 | 3.56 |
| Cold answer time p50 (ms) | 90.93 | 43.08 | 90.83 | 73.99 |
| Cold answer time p95 (ms) | 112.51 | 75.64 | 129.71 | 92.24 |
| Cold answer time p99 (ms) | 170.43 | 94.41 | 195.25 | 134.42 |
| After-compaction answer time drift, last 50 vs first 50 | 1.02 | 13.75 | 9.63 | 1.14 |
| New rule findable after (ms), p50 | 34.39 | 22.2 | 30.17 | 1.79 |
| New rule findable after (ms), max | 652.68 | 31.7 | 32.35 | 1.87 |
| Money spent on this run ($) | 0 | 0 | 0 | 0 |
| Model input cost of added tokens per 10,000 turns ($) | 19.09 | 696.68 | 149.96 | 0.67 |

## Run notes

- ColdMemory: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- Plain Markdown full dump: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- Naive BM25 RAG: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- AI-Memory-Book: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.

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
- runner code: `c805a48bd6edb410e3908cba713b383fe17b52b5252159ba89c2c60a043fb83e`
- results: `254d011b24328f5c3b709e357f6cbab897a870ccbeaab689f4f101785aedda89`

The results checksum covers every field of leaderboard.json except itself, including the environment, the time it was made and the example input price.
