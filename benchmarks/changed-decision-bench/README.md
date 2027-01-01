# Changed-Decision Bench

When a team changes its mind, does its memory answer with the new decision, or still hand over the old one?

This bench saves 42 memories, 24 decisions that later change and 8 pairs of look-alikes into a real ColdMemory
store, then asks questions through the real MCP server and the real `coldmemory hook` process. It calls no model,
needs no API key or network, and runs on plain Python 3.11 or newer.

## Run it

From the repository root:

```sh
python3 benchmarks/changed-decision-bench/run_bench.py --out changed-decision-results
```

Read `changed-decision-results/RECEIPT.md`. The raw rows and SHA-256 checksums are in `results.json` beside it.

## What is in it

| Part | Count | What it checks |
| --- | --- | --- |
| Memories | 42 | One-sentence team facts. 36 are asked about, 6 are never asked. |
| Recall questions | 36 | Is the right memory in the first five distinct memories the answer cites? Is it first? |
| Changed decisions | 24 | Does the new decision come first? Is the old one still shown as current? |
| Look-alike pairs | 8 | Two similar facts, such as two warehouses. Both must be kept, and each question must find its own. |

Every old decision is also quoted in a Markdown meeting note that nobody updated. 11 of the 24 new decisions
mention the old value ("moved off Postmark"), so a stale leak is counted only when the old decision's own sentence
appears.

The 24 changes are measured twice, because the two cases are very different:

- **Updated**: the new decision is saved under the same key, as ColdMemory documents. The memory knows what it replaces.
- **Saved again**: the new decision is saved under its own key, and nothing says what it replaces. This is what
  happens when an agent does not remember that there was an older decision.

## Results

ColdMemory 0.7.5 plus the forgetting fixes that ship with this bench, measured 2026-12-31. The full receipt is
[results/RECEIPT.md](results/RECEIPT.md) and the raw rows are in [results/results.json](results/results.json).

| Changed decisions | Updated (same key) | Saved again (new key, no link) |
| --- | --- | --- |
| New decision ranked first | 24 of 24 | 22 of 24 |
| Stale leak: `memory_ask` shows the old decision as current | 0 of 24 | 24 of 24 |
| `memory_ask` shows the old decision labelled as history | 24 of 24 | 24 of 24 |
| Stale leak: the prompt hook shows the old decision | 0 of 24 | 24 of 24 |

| Everything else | Result |
| --- | --- |
| `memory_ask` cites the right memory in its top 5 | 22 of 36 |
| `memory_ask` cites the right memory first | 22 of 36 |
| The prompt hook shows the right memory | 34 of 36 |
| Look-alike pairs both kept, and each question finds its own first | 8 of 8 |
| `memory_ask` time, p50 / p95 | 119.0 / 141.9 ms |
| Prompt hook time, a new process each time, p50 / p95 | 285.3 / 334.3 ms |
| MCP server resident memory | 31.2 MB |

What to take from it:

- **Reuse the key when you change a decision.** Then the new one always came first and the old one was never shown as
  current. `memory_ask` still quoted it in all 24 answers, labelled as history.
- **Without the key, ColdMemory keeps both.** It cannot tell that one replaces the other, so all 24 old decisions were
  still shown as current next to the new one. The same 24 answers also cited an older copy labelled as history, so each
  one contradicts itself.
- **`memory_ask` misses questions asked in other words.** It missed 14 of 36, such as "Can I add a GPL library?" for
  "New dependencies must be MIT, BSD or Apache licensed." The receipt lists every miss.
- The times come from a busy shared machine (load 8.9). The hook times include starting Python.

A second run on another machine gave the same result on every row. Only the times and memory differed.

## What these numbers do not say

- They measure which text reaches the model, not what a model then answers.
- We wrote the dataset, and it is small and in English. It was written before the first run and not changed after it.
- There is one system here. This is not a comparison with other tools. The shape (42, 36, 24 and 8, and the two ways
  of changing a decision) follows the [Etch benchmark](https://github.com/francogalfre/etch/tree/main/benchmark), but
  the facts, questions and scoring code are our own, so do not put these numbers beside the ones published there.
- Times depend on the machine and its load, which the receipt records.

## Scoring

- The answer's `file:line` citations are read in order. A decision and the chat message that made it count as one
  memory. Anything else cited keeps its place in the ranking.
- **Shown as current**: a citation ColdMemory marks as current or in force.
- **Shown as history**: a citation of the old decision whose own label says so: archive, stale, historical only, replaced
  by a newer message, or listed under Stale notes. One answer can count on both rows. Text without a label counts on
  neither.
- **Prompt hook**: one new `coldmemory hook` process per question, with a 500-token limit. It shows the new or the
  old decision when that sentence is anywhere in the text it injects.
- **memory_ask time**: one call to a running MCP server, two rounds over every question after one warm-up call.
- **Resident memory**: `VmRSS`, `VmHWM` and `Pss` of the MCP server process after the last question (Linux only).
