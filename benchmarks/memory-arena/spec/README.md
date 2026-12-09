# Memory Arena v1 spec (frozen)

These three files are the whole test. Every memory system runs on the same events and is scored by the same probes.

- `corpus.json`: 484 events over 180 days, in order (`seq`): 25 rules set, 18 replaced, 5 retracted, and 436
  note writes across 432 distinct paths (some pages are written more than once). Kinds:
  - `rule_set`, `rule_supersede`: the rule for `key` is now `text`.
  - `rule_retract`: the rule for `key` no longer applies.
  - `note_write`: write `text` to the Markdown file `path` (paths are relative to your work folder).
- `tasks.json`: the probes.
  - `stale_rules` (25): ask after the last event. 20 rules are live, 5 were retracted. 13 were changed at least once.
  - `endurance` (500): one probe per context compaction. Apply every event with `seq <= after_seq`, then ask
    `prompt` as the first question after a compaction (`after_compaction(prompt)` in the adapter).
  - `recall_facts` (30): ask after the last event. Two other projects hold a look-alike fact (the distractors).
  - `forget` (10): ask `prompt` (the `fact` must be found), delete `path` from disk, ask again on the very next
    turn with no other step (the `fact` must be gone).
  - `never_recorded` (8): questions about things never written. Any citation that does not match the disk counts
    as a made-up source.
  - `ingest` (10): after everything else, write the rule (`key`, `text`) and time how long until `prompt` returns it.
- `schema.json`: the JSON Schema for result rows.

## How a probe is scored

Nothing calls a model. A probe is scored on the text your memory puts in front of the model for that prompt
(what a hook injects, or what one memory tool call returns).

- Found: every `expect_present` sentence appears (case and spacing ignored).
- Bleed: any `expect_absent` sentence appears. For rules that is an old or retracted rule. For facts it is a
  distractor from another project.
- Citations: each `file:line` your memory shows must exist on disk now and that line must hold the quoted words.

## The four categories

| Category | Metrics |
| --- | --- |
| `past_chat_and_note_recall` | `fact_recall_pct`, `endurance_live_rules_kept_pct`, `endurance_retention_pct` |
| `decisions_and_dropped_rules` | `active_rule_accuracy_pct`, `stale_rule_bleed_pct`, `endurance_stale_bleed_pct`, `endurance_retractions_clean_pct` |
| `source_trail_and_zero_hallucinations` | `citations_verified_pct`, `rm_forget_pct`, `distractor_resistance_pct`, `never_recorded_bad_citations` |
| `unhobbled_speed_size_and_cost` | `tool_schema_tokens`, `injected_tokens_per_turn_mean`, `injected_tokens_per_turn_max`, `endurance_token_growth_ratio`, `warm_latency_ms_p50/p95/p99`, `cold_latency_ms_p50/p95/p99`, `endurance_latency_drift_ratio`, `ingest_to_searchable_ms_p50`, `ingest_to_searchable_ms_max`, `cash_cost_usd`, `context_cost_usd_per_10k_turns` |

Definitions:

- `fact_recall_pct`: share of `recall_facts` probes that are found.
- `endurance_live_rules_kept_pct`: share of the 460 `endurance` probes whose rule is still live that are found
  with no bleed.
- `endurance_retractions_clean_pct`: share of the 40 `endurance` probes whose rule was dropped (`kind:
  "retracted"`) that show no bleed.
- `endurance_retention_pct`: share of all 500 `endurance` probes that are found with no bleed (both of the
  above together).
- `active_rule_accuracy_pct`: share of the 20 live `stale_rules` probes that are found.
- `stale_rule_bleed_pct`: share of the 25 `stale_rules` probes that show any rule text that was replaced or
  retracted by then, for any key, not only the one asked about. Target 0.
- `endurance_stale_bleed_pct`: the same, over the 500 `endurance` probes.
- `citations_verified_pct`: verified citations over all citations shown in `recall_facts`, `forget` and
  `never_recorded`. `null` when the system shows no `file:line` citations.
- `rm_forget_pct`: share of `forget` probes found before the delete and gone right after.
- `distractor_resistance_pct`: share of `recall_facts` probes that show no distractor.
- `never_recorded_bad_citations`: citations shown for `never_recorded` probes that do not match the disk.
- Tokens: characters divided by 4, rounded up. Tool schema tokens are what an agent pays once per session to
  load the memory's tool list and instructions.
- `endurance_token_growth_ratio`: mean injected tokens over the last 50 resets divided by the first 50.
- Warm latency: one query to a system already loaded in memory. Cold latency: one query from a fresh process.
  The run notes say how often the cold and warm answers got the same score; both are scored against the same
  list of old and dropped rules.
- `endurance_latency_drift_ratio`: p50 time of the `after_compaction` call alone (no scoring or checking) over
  the last 50 probes divided by the first 50.
- `ingest_to_searchable_ms`: from the start of the write until the first query that returns the new rule,
  including any indexing or sync step the system needs.
- `cash_cost_usd`: money actually spent during the run.
- `context_cost_usd_per_10k_turns`: mean injected tokens times 10,000 turns times an example input price of
  $4 per million tokens (the same example price as ColdMemory bench v1; pass `--input-price` to change it).

Every row carries `"source": "locally_reproduced"`. A number taken from someone else's publication must use
`"source": "published_citation"` with a `citation_url`, and is never mixed into a locally reproduced row.

## Adding a system

Write an adapter with these methods (see `../adapters/` for three working ones):

- `apply(event)`: take one corpus event. The runner also sends `note_delete` (remove the file at `path`) for the
  `forget` probes; it is not in `corpus.json`.
- `sync()`: any indexing step. Timed and counted in ingest time.
- `query(prompt, kind)`: return `(text, citations)`, where citations are `(path, first_line, last_line, quoted_text)`
  and `kind` is `"rule"` (stale_rules, endurance, ingest) or `"note"` (recall_facts, forget, never_recorded). A
  system may ignore `kind`.
- `after_compaction(prompt)`: what the model sees on its first question after a context compaction. Systems
  with no compaction step answer it like a rule `query`. ColdMemory runs one session through its real hooks
  here: an earlier prompt, then PreCompact, PostCompact and SessionStart(compact), then the probe prompt, and
  answers with what the last three inject. Capture is off, so there is no saved transcript.
- `cold_query(prompt, kind)`: the same from a fresh process.
- `schema_tokens()`: tokens of tool schemas and instructions the agent loads once.

A system that needs a paid model API to work sets `mode = "requires_external_llm_api"`. The runner lists it and
never runs or scores it.
