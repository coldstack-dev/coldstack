# ColdMemory release notes

## Unreleased

- Read-only agents can suggest a note with `memory_propose_note` (served only when named in `--tools`) or `coldmemory propose`. Suggestions wait in an inbox apart from the notes, with recognized credentials and email addresses removed.
- A writer reviews them with `coldmemory proposals list`, `show`, `approve` and `reject`. Only an approval changes the notes and the index.
- Recall stays quick over a large ledger. Unchanged decision files and owner messages are no longer parsed again for every question, and a check for replaced or forgotten words compares a text only with phrases it could contain. An edit, a `forget` or a memory control still takes effect on the next read. `tools/bench_ledger_scale.py` measures it.

## 0.7.5

In our simulated week, 0.7.4 gave an honest “not recorded” on only 2 of 11 questions with no current answer. It quoted the question itself seven times. Twice it returned history without making clear that the rule had been withdrawn.

- Search skips a matching question captured without a reply. A saved question can still be found by topic.
- A quoted decision with a key but no current rule for that key is marked as history. Starting another session checks cached decisions against the current ones.
- `coldmemory forget KEY` uses the same saved store as `decide` and `decisions`. You can still choose a store with `--store`. Withdrawing a decision keeps its history.

If a search misses an answer, try the original wording or check the source file. To return to the previous version in your existing virtual environment, run `python -m pip install coldmemory==0.7.4`.
