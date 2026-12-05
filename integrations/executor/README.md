# Local MCP setup: ColdMemory and Executor

Everything here runs on your own machine. **Never route a private vault through a hosted MCP gateway**, including Executor Cloud (`mcp.executor.sh`). Your notes would leave your machine on every query.

## 1. ColdMemory in one command

From the repo root, with `npx` and Python 3.11+ available:

```bash
STORE=~/.local/share/coldmemory
PYTHONPATH="$PWD/memory" python3 -m coldmemory compile --store "$STORE" --id notes --source obsidian:/path/to/vault
npx add-mcp "env PYTHONPATH=$PWD/memory python3 -m coldmemory.mcp_server --store $STORE --local-unsigned" \
  -a claude-code -a cursor -a opencode -a hermes
```

`add-mcp` writes the stdio server into each agent's MCP config. Drop any `-a` you don't use. To see the exact JSON or TOML first, run `PYTHONPATH=memory python3 -m coldmemory.hooks_snippet <client> --local-unsigned --store "$STORE"`; it prints the config and edits nothing.

ColdMemory talks MCP over stdio only. It opens no port.

## 2. Executor, local only

[Executor](https://github.com/UsefulSoftwareCo/executor) (MIT) is a gateway that gives agents one MCP endpoint for many tools. Use its **local** mode:

```bash
npm i -g executor@beta
executor serve            # runs in this terminal; Ctrl+C stops it
```

Connect agents to it either way:

| Transport | Address |
|---|---|
| stdio | `executor mcp` |
| Streamable HTTP | `http://127.0.0.1:4312/mcp` (loopback only) |

```bash
npx add-mcp "executor mcp" -a claude-code -a cursor -a opencode -a hermes
# or, over local HTTP:
npx add-mcp http://127.0.0.1:4312/mcp -a claude-code -a cursor -a opencode -a hermes
```

Executor's documented MCP import takes remote server URLs, not local stdio commands. Keep ColdMemory registered directly with each agent (step 1) next to Executor. Don't expose either on a non-loopback address.

## 3. Hermes

`npx add-mcp ... -a hermes` writes `~/.hermes/config.yaml`. The same entry by hand:

```yaml
mcp_servers:
  coldmemory:
    command: "python3"
    args: ["-m", "coldmemory.mcp_server", "--store", "/path/to/coldmemory-store", "--local-unsigned"]
    env:
      PYTHONPATH: "/path/to/coldstack/memory"
```

**Tip:** Hermes defers tool loading with tool search. If it doesn't pick up the `memory_*` tools, turn tool search off so every tool loads eagerly:

```yaml
tools:
  tool_search:
    enabled: "off"
```

## Checked against

The Executor, add-mcp and Hermes commands above come from their public docs as read on 2026-12-04. They have not been run inside each client here.
