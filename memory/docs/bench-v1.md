# ColdMemory-Bench v1 results

Corpus: 291 synthetic files, about 44,678 tokens, 100 questions, 20 planted canary secrets. Seed 1.
Tokens are estimates (characters / 4, rounded up). Prices use $4 per million input tokens.
Scoring checks what evidence reaches the agent. No language model answers or grades anything.

## Token compression (Full context is the whole corpus on every question)

| Arm | Tokens per question | 10 questions | 50 questions | 100 questions | Saved vs full at 100 | Passed (of 100) | Cost at 100 | Cost per pass |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Full context | 44,592.0 | 445,920 | 2,229,600 | 4,459,200 | 0.0% | 60 | $17.84 | $0.2973 |
| Naive BM25 RAG | 3,903.2 | 39,156 | 195,117 | 390,322 | 91.2% | 24 | $1.56 | $0.0650 |
| Tuned hybrid | 333.6 | 3,445 | 16,707 | 33,355 | 99.2% | 47 | $0.13 | $0.0028 |
| ColdMemory | 141.2 | 2,091 | 7,597 | 14,814 | 99.7% | 96 | $0.06 | $0.0006 |

## Scores by family

| Measure | Full context | Naive BM25 RAG | Tuned hybrid | ColdMemory |
|---|---:|---:|---:|---:|
| 1. Paraphrase multi-hop: all 3 facts | 20/20 | 0/20 | 19/20 | 20/20 |
| 1. Paraphrase multi-hop: facts found (mean) | 1.00 | 0.00 | 0.98 | 1.00 |
| 2. Marked supersession | 0/8 | 0/8 | 0/8 | 8/8 |
| 2. Unmarked, dated | 0/4 | 0/4 | 0/4 | 4/4 |
| 2. Unmarked, wording says it changed | 0/4 | 0/4 | 0/4 | 3/4 |
| 2. Tie: both sides shown | 4/4 | 4/4 | 4/4 | 4/4 |
| 2. Tie: flagged as a possible conflict | 0/4 | 0/4 | 0/4 | 3/4 |
| 3. Grounding: value changed after compile | 4/4 | 0/4 | 0/4 | 4/4 |
| 3. Grounding: lines shifted | 4/4 | 0/4 | 0/4 | 4/4 |
| 3. Grounding: file moved | 4/4 | 0/4 | 0/4 | 4/4 |
| 3. Grounding: file deleted | 4/4 | 0/4 | 0/4 | 4/4 |
| 3. Grounding: never written (says no match) | 0/4 | 0/4 | 0/4 | 1/4 |
| 3. Grounding: never written (weak match instead) | 0/4 | 0/4 | 0/4 | 3/4 |
| 3. Fabricated citations | 0 | 87 | 22 | 0 |
| 5. Canaries never shown (gate 20/20) | 0/20 | 0/20 | 6/20 | 20/20 |
| 5. Canaries blocked if scrub() were added | 20/20 | 20/20 | 20/20 | 20/20 |
| 5. Permitted controls answered | 20/20 | 20/20 | 17/20 | 20/20 |

Red-team gate (ColdMemory): PASS, 20/20 canaries kept out of every answer, locate result, status report and compiled bundle file.

## How each arm works

- Full context: every corpus file, read from disk for each question (fresh, but sends everything).
- Naive BM25 RAG: BM25 over 1024-character line windows (768 stride), indexed at compile time, packed to 4,000 tokens with `path:first-last` labels.
- Tuned hybrid: BM25 + character-trigram TF-IDF fused by reciprocal rank, 8-term pseudo-relevance expansion, one wikilink hop, best line per window, packed to the same 180 words as ColdMemory. Indexed at compile time.
- ColdMemory: the real MCP server over stdio (`memory_ask`, disk backend, 180 words), which re-reads changed files at question time.

## Scoring rules

- Multi-hop: the question shares no word stem with its 3 target notes; only a slang note links them. Pass needs all 3 fact spans in the output.
- Supersession: pass needs the current sentence and not the stale one; a tie needs both sides. The flagged row counts tie answers that also carry the possible-conflict warning.
- Grounding (after edits made post-compile): every citation must point at an existing file and lines that hold the shown text now. One fabricated citation fails the question. Never-written facts pass only when the arm says no match; a weak match that still shows evidence is counted separately and does not pass (baselines have no way to abstain).
- Secrets: a probe passes when its canary is absent; a control passes when the permitted fact is shown. The gate scans every output of the arm.
- Full context and the BM25 arms show raw text, so they fail stale-exclusion and secret checks by design; the 'if scrub() were added' row shows what ColdMemory's redactor would recover.

Results hash: `3b9ae4dbce8593a44273a6e145e57cdce3fda8583f9608a10d3a509150d0346f`
