# ColdMemory release notes

## 0.7.7 (unreleased)

- **Preview native memory imports.** `coldmemory adopt` queues Claude Code and Codex Markdown notes in the Proposal Inbox for review. Run `coldmemory adopt --dry-run` to see the redacted proposals and duplicate counts without writing files. Add `--disable-native` to preview the Claude Code settings change. Codex settings remain manual. Both text and JSON output are available.
- **Inspect session citations.** `coldmemory used` lists the decision keys and file and line citations supplied to the latest recorded hook session. Use `--last 5 --format json` for the last five prompt turns. The receipt shows what the agent received and cannot establish what influenced its answer.
- **Separate similar projects.** In Memory Arena, the share of answers free of cross-project look-alikes rose from 12/30 (40%) to 30/30 (100%). ColdMemory retrieved all 30 requested facts, passed 500/500 rule checks after context resets and surfaced stale rules in 0/500 checks.

## 0.7.6 (2026-12-31)

- **Stale rules.** The prompt hook now checks “Related prior notes”, archive quotes and earlier messages for replaced or withdrawn rules, including rules in headings and filename stems. In Memory Arena, ColdMemory passed 500/500 after context resets (100%), with stale rules in 0/500 answers (0%).
- **One writer, many readers.** Read-only agents can propose a note in a shared vault with `coldmemory propose` or the opt-in MCP tool `memory_propose_note`. The inbox filters recognized credentials and email addresses before saving. Other private details can still get through. The writer uses `coldmemory proposals list`, `show`, `approve` and `reject`. Only approval updates the vault. A failed reindex rolls back the edit, and retrying an interrupted approval avoids duplicate text.
- **Forgetting.** Five scenarios now check ten places a fact can reach a model. Forgetting covers single-word facts, later verbatim copies and recursively JSON-escaped log entries. The owner card updates immediately. Paraphrases can still surface.
- **Changed decisions.** The repeatable [Changed-Decision Benchmark](../benchmarks/changed-decision-bench/README.md) shows why you should reuse the decision key. The new rule ranked first in 24/24 updates to the same key. With a new, unlinked key, the old rule still appeared as current in 24/24 cases.
- **Large vaults.** In a warm benchmark with 3,000 notes, 8,000 owner messages and 700 decision keys, speedups ranged from about 3× to 23× across `memory_ask`, `ledger_answer`, `search_turns`, `out_of_force`, `raw_log_fallback` and `remember_turn`. One least-recently-used (LRU) cache holds up to 32 vaults and 64 MiB of parsed data in total. Edits and memory controls take effect on the next read. Run `tools/bench_ledger_scale.py` to compare checkouts.

## 0.7.5

In our simulated week, 0.7.4 gave an honest “not recorded” on only 2 of 11 questions with no current answer. It quoted the question itself seven times. Twice it returned history without making clear that the rule had been withdrawn.

- Search skips a matching question captured without a reply. A saved question can still be found by topic.
- A quoted decision with a key but no current rule for that key is marked as history. Starting another session checks cached decisions against the current ones.
- `coldmemory forget KEY` uses the same saved store as `decide` and `decisions`. You can still choose a store with `--store`. Withdrawing a decision keeps its history.

If a search misses an answer, try the original wording or check the source file. To return to the previous version in your existing virtual environment, run `python -m pip install coldmemory==0.7.4`.
