# Memory Arena

An open, repeatable test for AI coding memory. It replays the same 180 days of rules and notes into every
memory system and checks what each one puts in front of the model: the right facts, no old or dropped rules,
real sources, and how many tokens, milliseconds and dollars that costs.

Nothing here calls a model, needs an API key or costs money. It runs on plain Python 3.11 or newer.

Latest results: [results/LEADERBOARD.md](results/LEADERBOARD.md)

## Run it in 2 steps

1. From the repository root, run the open suite:

   ```sh
   python3 benchmarks/memory-arena/run_arena.py --out arena-results
   ```

2. Read `arena-results/LEADERBOARD.md`. The raw numbers and SHA-256 checksums are in
   `arena-results/leaderboard.json`.

Add `--systems coldmemory,bm25` to run only some systems. The open test is in [spec/](spec/); its
[README](spec/README.md) explains every probe and measure.

## Add your memory tool in 2 steps

1. Copy [adapters/markdown_dump.py](adapters/markdown_dump.py) to `adapters/<your_tool>.py` and fill in the
   methods: `rule` (save or drop a rule), `sync` (any indexing step), `query` (what your tool would show the
   model, plus any `file:line` sources) and `cold_query` (the same from a new process). Add your tool to
   `system_class()` and `SYSTEMS` in [adapters/\_\_init\_\_.py](adapters/__init__.py). If your tool has its own
   step after a context compaction, also fill in `after_compaction`.

2. Run `python3 benchmarks/memory-arena/run_arena.py --systems <your_tool> --out arena-results` and open a pull
   request with your adapter and the `LEADERBOARD.md` it printed. Your tool must run locally. If it needs a paid
   model API, set `mode = "requires_external_llm_api"`: the runner lists it but never runs or scores it.

## Rules for numbers

- Every number on the leaderboard comes from running the code here. Rows say `"source": "locally_reproduced"`.
- A number copied from someone else's paper or site must say `"source": "published_citation"` with a
  `citation_url`, and is never mixed into a measured row.

## Open and sealed splits

The open spec in `spec/` is 40% of the test. A sealed holdout, 1.5 times bigger with completely different
projects, rules and facts, is the other 60%. It is made by `scenarios.py --split holdout` from a private seed
and is never committed. Its SHA-256 commitment, published before anyone runs it, is:

`8fd6b658884ec85dca75d4d5ddaccfa4c30c55343686cb00d70e730db1983d4a`

The commitment is the SHA-256 of the sorted JSON of its file checksums (`scenarios.commitment`), so anyone
handed the sealed files later can check they were not changed.

## Optional AI-Memory-Book adapter

This adapter uses the Python API with a current-state index. It replaces
decisions by key and returns a single matching decision or a short verified
Markdown note. No external model is required. For the measured native build
use Python 3.12, setuptools, a C compiler and SQLite FTS5. From the repository
root with the memory package available under memory/ run

```sh
git clone https://github.com/Afloat16/AI-Memory-Book.git ../arena-book
git -C ../arena-book checkout 87bca6af9e5b8b43f9c9b78ca6498bd873847298
(cd ../arena-book && MEMORY_BOOK_BUILD_NATIVE=1 python setup.py build_ext --inplace)
# On Linux, make coldmemory importable from the repo root for BM25's
# isolated child interpreter. An installed package works as well.
test -e coldmemory || ln -s memory/coldmemory coldmemory
export PYTHONPATH="$PWD/memory:$PWD/../arena-book:$PWD/../arena-book/src"
python benchmarks/memory-arena/run_arena.py --systems ai-memory-book --out arena-book-results
```

Omit the build step to use the Python fallback. With this checkout on the
path, the default run includes the new adapter alongside the original three.

The [four-system run](results/ai-memory-book/LEADERBOARD.md) and its
[raw results](results/ai-memory-book/leaderboard.json) were generated
together on 2026-12-15 with the adapter revision in [7a617ee7](https://github.com/Afloat16/coldstack/commit/7a617ee7dfae717e95e8b40e458a11c9976996fb).
Compare systems within that run. The main leaderboard uses a different
runner revision and machine.
