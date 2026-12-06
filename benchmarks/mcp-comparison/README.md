# Reproducible Local MCP Memory Server Comparison

Run this benchmark yourself in ~30 seconds (Apache-2.0, zero API keys, fresh isolated installs from live PyPI and npm):

```bash
python3 benchmarks/mcp-comparison/compare_mcp_servers.py
# Or emit raw JSON:
python3 benchmarks/mcp-comparison/compare_mcp_servers.py --json
```

Raw JSON output from our verified run (`2026-12-06T15:12:07Z`, Linux `x86_64`, Python `3.12`, `tiktoken 0.14.0`): [results.json](./results.json).

## 1. MCP Schema Tax, Footprint & Cold Startup

Each server is installed fresh into an isolated virtual environment (`uv venv --python 3.12`, zero seed packages) or isolated npm prefix (`npm install --no-audit --no-fund`). Runtime dependencies equal total installed packages minus 1 (excluding the server package itself). `Wire Bytes` is the exact UTF-8 byte length of compact JSON `result.tools` returned over live stdio JSON-RPC (`initialize` -> `notifications/initialized` -> `tools/list`).

| Server | Version | Ecosystem | Runtime Deps | Tools | Wire Bytes | Tokens (`o200k`) | Tokens (`cl100k`) | vs CM 1-tool | Cold Startup (ms) | Live RSS (MB) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ColdMemory (`--tools memory_ask`) | `0.3.9` | pypi | 0 | 1 | 859 | 196 | 191 | 1.0x | 66.6 | 24.4 |
| ColdMemory (default 5-tool) | `0.3.9` | pypi | 0 | 5 | 2,324 | 536 | 521 | 2.7x | 69.7 | 24.5 |
| Basic Memory (default) | `1.0.0` | pypi | 159 | 12 | 30,996 | 7,481 | 7,245 | 38.2x | 4,180.3 | 224.7 |
| Anthropic `server-memory` | `2.2.3` | npm | 6 | 9 | 15,474 | 3,406 | 3,305 | 17.4x | 134.1 | 76.3 |
| MemPalace (`mempalace-light-mcp`) | `3.12.0` | pypi | 84 | 3 | 9,826 | 2,311 | 2,236 | 11.8x | 607.4 | 87.6 |
| MemPalace (`mempalace-mcp`) | `3.12.0` | pypi | 84 | 47 | 35,567 | 8,082 | 7,905 | 41.2x | 580.1 | 88.0 |
| `mcp-memory-keeper` | `0.14.1` | npm | 136 | 38 | 24,913 | 5,284 | 5,057 | 27.0x | 197.1 | 45.9 |

## 2. Live 10-File Markdown Vault Query Latency & `rm` Instant-Forget Test

Fixture: 10 Markdown files including `legacy-note.md` containing a unique canary (`kestrel-canary-7741`). Each Markdown-backed server indexes its own fresh copy via its documented CLI, answers 5 live MCP search queries, then `legacy-note.md` is deleted (`rm` / `unlink`) with no manual re-index and queried immediately (`0 ms`). If a server leaks at `0 ms`, a follow-up query runs `2.0 s` later to check async background watchers.

| Server | Canary Found Before `rm` | 5 Live Queries (ms) | Median Query (ms) | Immediate `rm` (0 ms) | Follow-up Check (2.0 s) |
| --- | --- | --- | ---: | --- | --- |
| ColdMemory (`--tools memory_ask`) | YES | `[9.96, 1.20, 1.16, 1.22, 1.16]` | 1.20 | **PASS** (0 ghost quotes) | N/A (already 0) |
| ColdMemory (default 5-tool) | YES | `[10.88, 1.28, 1.21, 1.20, 1.25]` | 1.25 | **PASS** (0 ghost quotes) | N/A (already 0) |
| Basic Memory (default) | YES | `[949.85, 32.31, 30.70, 30.57, 29.97]` | 30.70 | **FAIL** (leaked deleted canary) | Cleared after 2.0s (async watcher) |
| MemPalace (`mempalace-mcp`) | YES | `[246.22, 24.74, 22.42, 22.19, 22.10]` | 22.42 | **FAIL** (leaked deleted canary) | **STILL LEAKS** after 2.0s (needs manual `mempalace sync`) |

Non-Markdown servers (`@modelcontextprotocol/server-memory` and `mcp-memory-keeper`) are marked `N/A` for the Markdown `rm` test because they store state in a JSONL knowledge graph or SQLite session database rather than indexing a local Markdown vault.

## 3. Honest Tradeoffs & Scope

- **Basic Memory (`1.0.0`)** is a rich PKM system with bidirectional Obsidian wikilinks, typed observations/relations, full CRUD authoring, and hybrid vector search. Its `FAIL` at `0 ms` reflects its SQLite index; its background filesystem watcher cleared the deleted file within `2.0 s` while running.
- **`@modelcontextprotocol/server-memory` (`2.2.3`)** is Anthropic's lightweight (`6` npm deps, `~134 ms` startup) reference JSONL entity/relation graph with no Markdown vault required.
- **MemPalace (`3.12.0`)** offers ChromaDB vector retrieval, a temporal knowledge graph, and a `mempalace-light-mcp` wrapper (`2,311` `o200k` tokens vs `8,082` full); deleted Markdown files require manual `mempalace sync`.
- **`mcp-memory-keeper` (`0.14.1`)** focuses on SQLite coding-session checkpoints, git correlation, and branching/merging (`~46 MB` RSS).
- **ColdMemory (`0.3.9`)** intentionally trades off dense vector embeddings (kept opt-in via `coldmemory[hybrid]`) and cloud sync for `0` runtime dependencies, `196`-token 1-tool MCP schema, `~67 ms` startup, `~24.4 MB` RSS, `1.2 ms` local lookup, and live disk re-verification of every `file:line` quote (`0` ghost quotes at `0 ms` after `rm`).
- `mem0ai` and `zep-cloud` require external LLM/cloud API keys by default and are excluded from this zero-API-key local stdio benchmark.
- `o200k_base` and `cl100k_base` are OpenAI `tiktoken` BPE encodings used as an open, deterministic yardstick for relative schema size.
