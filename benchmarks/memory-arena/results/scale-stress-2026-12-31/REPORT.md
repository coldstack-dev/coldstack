# Scale and look-alike collision stress test

**No LLM was run.** Scores measure the text supplied to a model. They say nothing about answer quality.

ColdMemory 0.7.6 · Python 3.14.4 · Linux x86_64 · seed 20261231 · 125 turns per system

50 sibling projects × 200 facts = 10,000 facts (1,000 notes). Each project has a similar name, matching folders and titles, an API port and an upload limit. The other facts describe worker memory reservations. The 100 fact probes ask for ports or limits. The test applies 10 successive changes to each restart rule (25 total). All queries follow the final change.

| System | Recalled | Isolated | Mixed | Latest | Clean rules | Distinct stale rules leaked |
|---|---:|---:|---:|---:|---:|---:|
| coldmemory | 100/100 | 100/100 | 0/100 | 25/25 | 25/25 | 0/250 |
| flat-auto-memory | 4/100 | 0/100 | 100/100 | 25/25 | 25/25 | 0/250 |
| bm25 | 100/100 | 0/100 | 100/100 | 25/25 | 0/25 | 250/250 |
| memory-off | 0/100 | 0/100 | 0/100 | 0/25 | 0/25 | 0/250 |

Recalled and latest require the full sentence, ignoring case and whitespace. Mixed counts fact turns that mention any other project, including in citations. Isolated requires recall with no mixing. Clean rules require the latest rule with no superseded sentence from any chain. Leaks count distinct superseded sentences across **all** turns. Silence earns no recall or isolation.

ColdMemory's sibling-path filter uses the `notes/<project>/<filename>.md` layout and project names in note titles to isolate projects. This single-store test covers neither unstructured notes nor separate clients. ColdMemory's 100/100 isolation score applies only to the published workload. A smaller two-project development trial had two retrieval misses.

BM25 packs ranked windows up to its 4,000-token budget per turn. Any mention of a sibling project anywhere in the returned text counts as a leak, so the published 0/100 isolation score does not measure top-1 ranking accuracy.

## Retrieval cost per turn

| System | Wall p50 / p95 / p99 (ms) | CPU p50 / p95 / p99 (ms) | Mean estimated tokens |
|---|---:|---:|---:|
| coldmemory | 120.492855 / 262.871739 / 553.594947 | 115.834209 / 261.861734 / 545.116424 | 161.088 |
| flat-auto-memory | 0.133233 / 0.177451 / 0.297811 | 0.130043 / 0.170836 / 0.289108 | 6250.000 |
| bm25 | 2.413352 / 3.081812 / 3.234711 | 2.399447 / 2.982855 / 3.230064 | 3930.920 |
| memory-off | 0.003016 / 0.003600 / 0.004157 | 0.001616 / 0.002219 / 0.002684 | 0.000 |

One pass in shuffled order, including the first query. Nearest-rank percentiles pool fact and rule turns. Wall and process CPU clocks use nanoseconds. Setup, ingestion, explicit indexing and scoring are excluded. Lazy work during a query is included. Host load, caches, timer overhead and Python version affect timings. Tokens use the arena estimate of one per four characters, rounded up per turn. ColdMemory's token count includes citation file paths, so it varies slightly with the length of the temporary directory path.

As specified by Memory Arena, ColdMemory receives each probe's query type (`rule` or `note`) and uses it to route the query. Flat and BM25 ignore this label. ColdMemory uses the disk MCP memory_ask handler in process (180 words) and the first-turn rule router (495 tokens). Each rule revision goes through the ledger and watcher. Flat auto-memory reads the last 25,000 UTF-8 bytes of an append-only log. Each round ends with rule writes, so the tail favors current rules. Memory-off returns nothing. Budgets differ.

Run from the repository root with Python 3.11 or newer.

```sh
python3 benchmarks/memory-arena/stress_scale.py --seed 20261231 --out scale-results
```
