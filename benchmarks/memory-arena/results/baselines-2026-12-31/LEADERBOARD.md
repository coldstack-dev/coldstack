# Memory Arena v1 leaderboard

Measured on this machine on 2026-12-31T14:55:30+00:00 (Python 3.14.4, Linux x86_64, 8 CPUs). Every number below came from running the systems here. No model was called and no money was spent.

## 1. Past chat and note recall

| Measure | ColdMemory | memory-off | flat-auto-memory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- | --- | --- |
| Facts found (%) | 100 | 0 | 0 | 100 | 100 |
| Current rule kept after a context compaction (%) | 100 | 0 | 24.35 | 24.35 | 24.35 |
| All after-compaction rule questions passed (%) | 100 | 8 | 22.4 | 22.4 | 22.4 |

## 2. Decisions and dropped rules

| Measure | ColdMemory | memory-off | flat-auto-memory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- | --- | --- |
| Current rule shown, warm (%) | 100 | 0 | 10 | 100 | 100 |
| Any old or dropped rule shown, warm (%) | 0 | 0 | 100 | 100 | 100 |
| Any old or dropped rule shown after a compaction (%) | 0 | 0 | 77.6 | 77.6 | 77.6 |
| Dropped rule kept out after a compaction (%) | 100 | 100 | 0 | 0 | 0 |

## 3. Source trail and zero made-up sources

| Measure | ColdMemory | memory-off | flat-auto-memory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- | --- | --- |
| file:line sources that match the disk (%) | 100 | n/a | n/a | n/a | 99.71 |
| Deleted file gone on the next turn (%) | 100 | 0 | 0 | 100 | 0 |
| No look-alike fact from another project (%) | 100 | 100 | 100 | 0 | 0 |
| Made-up sources for never-written facts | 0 | 0 | 0 | 0 | 0 |

## 4. Speed, size and cost

| Measure | ColdMemory | memory-off | flat-auto-memory | Plain Markdown full dump | Naive BM25 RAG |
| --- | --- | --- | --- | --- | --- |
| Tool list tokens loaded once | 692 | 0 | 0 | 0 | 0 |
| Tokens added per turn, mean | 405.9 | 0 | 5,675.1 | 17,417 | 3,748.9 |
| Tokens added per turn, max | 586 | 0 | 6,250 | 30,285 | 4,010 |
| Token growth, last 50 compactions vs first 50 | 1.27 | n/a | 4.23 | 18.8 | 2.59 |
| Warm answer time p50 (ms) | 41.28 | 0 | 0.13 | 61.46 | 1.81 |
| Warm answer time p95 (ms) | 98.16 | 0 | 0.19 | 70.89 | 2.44 |
| Warm answer time p99 (ms) | 900.23 | 0 | 2.18 | 140.95 | 3.44 |
| Cold answer time p50 (ms) | 280.51 | 62.86 | 70.63 | 134.91 | 298.59 |
| Cold answer time p95 (ms) | 371.01 | 79.13 | 86.48 | 176.49 | 411.02 |
| Cold answer time p99 (ms) | 411.45 | 127.48 | 110.54 | 178.81 | 417.66 |
| After-compaction answer time drift, last 50 vs first 50 | 1.11 | 1 | 3.12 | 21.24 | 9.92 |
| New rule findable after (ms), p50 | 78.31 | n/a | 1.66 | 73.38 | 94.79 |
| New rule findable after (ms), max | 1,007.78 | n/a | 1.76 | 81.09 | 100.76 |
| Money spent on this run ($) | 0 | 0 | 0 | 0 | 0 |
| Model input cost of added tokens per 10,000 turns ($) | 16.24 | 0 | 227 | 696.68 | 149.96 |

## Run notes

- ColdMemory: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- memory-off: new rules never found within 20 tries: 10. Cold and warm answers scored the same on 50/50 cold runs.
- flat-auto-memory: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- Plain Markdown full dump: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.
- Naive BM25 RAG: new rules never found within 20 tries: 0. Cold and warm answers scored the same on 50/50 cold runs.

## How it works

- The test is the `memory-arena-v1` spec: 484 events over 180 days. 25 rules (18 replacements, 5 dropped), 436 Markdown note writes across 432 files, including stale pages that still quote old rules and look-alike facts from other projects, and 500 context compactions.
- Each probe is scored on the text a memory system puts in front of the model. A probe passes when the current fact is there and no old, dropped, deleted or look-alike fact is. For rule questions, showing any rule that was replaced or dropped by then counts, not only the one asked about.
- Warm rule questions go to a system already loaded. After-compaction questions get what the model would see on its first question after a context compaction.
- ColdMemory runs live: rules go into its decision ledger, its watcher pass builds live cards and the cold archive, and its card router answers rule questions. Note questions get its memory_ask tool answer, which reads the disk on every call and includes the rule packet. Each compaction is one session run through the real hooks, each its own `coldmemory hook` process sharing one session state: an earlier prompt, then PreCompact, PostCompact and SessionStart(compact), then the probe prompt. The answer is what the last three inject. Capture is off, so no prompt or transcript is saved and PreCompact has nothing to keep; there is no real chat transcript. Cold answers run the real hook too.
- After-compaction rule questions are reported three ways: current rule kept (the probes whose rule is still live), dropped rule kept out (the probes whose rule was dropped), and all questions passed. Cold and warm answers are scored with the same list of old and dropped rules.
- memory-off injects nothing. It passes questions about dropped rules by staying silent. Look-alike resistance counts answers with no forbidden sentence, even if the requested fact is missing. Read it alongside fact recall. These probes measure injected text, not model answer quality.
- flat-auto-memory is a deterministic harness model. It appends every note write, rule and retraction to one Markdown log. Replacements and file deletions leave earlier entries intact. Every turn gets the last 25 KB (25,000 UTF-8 bytes, skipping any partial leading character). Neither control runs Claude Code or Codex.
- ColdMemory can distinguish parallel notes when a folder name appears in the query and note title. It keeps explicit cross-references. This is a relevance filter, not a boundary between clients.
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
- runner code: `c8f4c00bf7d65e8119b5e81d79bcda7ed28fd0dd6d70cefa576995e365cb59e6`
- results: `83dd80f7b6b7f0f04295e8358e2d5ede58abbb494494b832f61f39d9c4ced509`

The results checksum covers every field of leaderboard.json except itself, including the environment, the time it was made and the example input price.
