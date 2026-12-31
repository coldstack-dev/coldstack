# ColdMemory

<!-- mcp-name: io.github.coldstack-dev/coldmemory -->

When a new chat starts, your agent can forget a decision or repeat an old rule. ColdMemory gives it the latest decision you recorded and quotes the lines that support an answer. It reads your notes and code from disk so you can check the current text at the cited file and line. A weak match can miss the answer. If there is no verified match, check the source directly.

**Switching from Claude Code or Codex auto-memory?** [Review notes with `coldmemory adopt` and inspect the last session with `coldmemory used`](#review-auto-memory). See [how ColdMemory compared with a flat log and memory off](#memory-arena).

- **It works today without a GPU.** Disk search and live `file:line` verification are the default.
- **This public package has no training code.** It indexes, searches, and serves notes from disk using pure Python stdlib, and it can load a pre-built cartridge you already have. Cartridge training lives in the private factory build only and is not included in the public PyPI package.
- **It needs** Linux, macOS, or Windows (via WSL), Python 3.11 or newer (tested on 3.14.4), `git`, and `openssl` for signing. The package uses only the Python standard library (`dependencies = []`). On Windows, run ColdMemory inside WSL (native `cmd.exe`/PowerShell exits cleanly because ColdMemory enforces POSIX `0700`/`0600` store permissions).

## Quickstart

If you have uv, try ColdMemory without leaving demo files behind. Otherwise use the install instructions below and run `coldmemory demo`.

```bash
uvx coldmemory demo                       # self-contained temporary demo: decision override, secret redaction, rm forget
```

Install `coldmemory` on macOS, Linux, or Windows via WSL (Apache-2.0, Python 3.11+, zero runtime dependencies). Pick one line; the first avoids `externally-managed-environment` on Debian/Ubuntu (install `python3-venv` first if your distro omits it):

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install coldmemory   # macOS or Linux (Python 3.11+; Debian/Ubuntu: python3-venv)
pipx install coldmemory                   # if you have pipx
uv tool install coldmemory                # if you have uv
brew install coldstack-dev/tap/coldmemory # macOS (Homebrew)
```

Check the installed version with `coldmemory --version`. PyPI and uvx use published builds. To test a checkout, follow the source instructions below and use that environment's executable for both the CLI and MCP.

To index without editing client settings, run `coldmemory init /path/to/notes --clients none`, then `coldmemory ask "a question about your notes"`. This creates a store and records its location. For local unsigned bundles with at least 2,000 notes, run `coldmemory sync` after adding files or changing other notes. Set `COLDMEMORY_WALK_SECONDS=0` to scan on every request.

Choose one `init` line. Replace `/path/to/notes` with a folder containing Markdown files, or use `--sessions` if you already have local Claude Code or Codex transcripts. The remaining commands are optional examples. Use `connect` with an installed client and run `watch` in a separate terminal (Ctrl-C stops it).

```bash
coldmemory init --sessions --apply        # no vault needed: indexes local Claude Code & Codex history, wires MCP + hooks
coldmemory init /path/to/notes --apply    # or index a Markdown folder/repo (pass --preset llm-wiki for raw/ + wiki/ vaults)
coldmemory connect --apply                # wires Claude Code, Cursor, Codex and Windsurf (timestamped backups first), copies the Hermes plugin and prints its env step, prints OpenBot's paste-in fields, then shows a live file:line quote
coldmemory rules .                        # check agent instructions for conflicts without changing files
coldmemory sync                           # incrementally refreshes sessions + local bundles + checks llm-wiki freshness
coldmemory watch                          # lightweight stdlib watcher: auto-syncs notes/sessions + alerts on stale llm-wiki pages
coldmemory watch --status                 # is a watcher running for this store, and when did it last update
coldmemory watch --install-service        # optional background daemon (macOS launchd LaunchAgent / Linux systemd --user)
coldmemory handoff --copy                 # paste-ready, file:line-cited brief for ChatGPT/claude.ai web or another agent
coldmemory handoff --fresh-thread --copy  # under-600-token card for a brand-new AI thread: owner rules, decisions, open tasks
coldmemory audit /path/to/notes --json    # read-only conflicts and expired notes with exact line numbers
coldmemory audit-mcp                      # audits local MCP configs and estimates tools/list schema tokens (~est, stdlib)
coldmemory dedup-notes --vault /path/to/notes  # read-only: duplicate/superseded notes, archive only when every fact survives (--apply-archive, --undo)
coldmemory garden /path/to/notes          # nightly memory gardening audit: contradictions, stale cites, injections, secrets, --quarantine
coldmemory slim                           # preview in a folder with CLAUDE.md or AGENTS.md (--apply, --restore)
coldmemory compact session.jsonl --max-tokens 4000   # long transcript -> briefing of current facts, owner rules, decisions, open blockers, files; JSON receipt on stderr
coldmemory promote note.md --to-scope team-sales --owner @dana --review-by 2027-01-31   # share a note with a team scope; coldmemory quarantine note --scope team-sales --reason '...' pulls it at once (--restore)
coldmemory sync-links                     # opt-in: saved links -> local cited notes via Context.dev, then reindex; coldmemory receipts lists applied/failed writes
coldmemory snapshot create --out backup.cmbackup.tar.gz   # SHA-256-checked store backup; snapshot verify FILE checks every byte; snapshot restore FILE --target DIR (--force keeps the old store until the new one verifies)
coldmemory doctor                         # verifies Python, git, 0700 store, bundles, llm-wiki freshness, and live memory_ask
```

### Review auto-memory

After indexing your notes folder, preview the import with `coldmemory adopt --dry-run`. If your installed CLI lacks `--dry-run`, `adopt` or `used`, use the source checkout instructions below.

The preview shows each new proposal with recognized secrets and email addresses redacted. Other private details can remain. It counts Markdown files scanned, duplicates skipped and new redactions in the proposed bodies and source paths. Use `--format json` for machine-readable output or `--format text` for the default display. A dry run writes no files, even with `--disable-native`.

```bash
coldmemory adopt --dry-run --disable-native --format json
```

The settings count is one if Claude Code settings would be created or updated, and zero if they are already disabled or you omit `--disable-native`. Codex settings are always manual.

When you're ready to queue the proposals, run the following commands.

```bash
coldmemory adopt
coldmemory proposals list
coldmemory proposals show ID
coldmemory proposals approve ID
```

Replace `ID` with an ID from the list. Read each note before approving it. To skip a note, use `coldmemory proposals reject ID`.

By default, `adopt` reads Markdown files from `~/.claude/projects/*/memory/`, `~/.codex/memories/` and `~/.codex/memory/`. To import just one project, pass its memory folder with `--claude-dir` or `--codex-dir`. ColdMemory saves the redacted suggestions in the [Proposal Inbox](#proposal-inbox). The original files stay in place and only approved notes enter your vault.

**Turning off native memory is optional.** A plain `adopt` queues proposals and previews settings changes. `coldmemory adopt --disable-native` backs up existing Claude Code settings before setting `autoMemoryEnabled` to `false`. For Codex, follow the printed instructions to change the settings manually.

After a session with ColdMemory hooks enabled, run `coldmemory used` to see the decision keys and exact `file:line` citations injected in the latest recorded session for this store and scope. The receipt shows what the agent received. It cannot tell you which memories influenced the answer. Use `coldmemory used --last 5 --format json` for the last five prompt turns across sessions.

### Memory Arena

The [2026-12-31 benchmark](https://github.com/coldstack-dev/coldstack/blob/main/benchmarks/memory-arena/results/baselines-2026-12-31/LEADERBOARD.md) scored the text supplied to an agent after 500 context resets and on 30 fact questions. It ran no model. The flat log supplies the last 25,000 bytes of an append-only Markdown file. Neither control runs Claude Code or Codex.

| Measure | ColdMemory | Flat auto-memory | Memory off |
| --- | ---: | ---: | ---: |
| Rule checks passed after reset | 500/500 (100%) | 112/500 (22.4%) | 40/500 (8%) |
| Resets showing stale rules | 0/500 | 388/500 | 0/500 |
| Requested facts found | 30/30 | 0/30 | 0/30 |
| Answers free of cross-project look-alikes | 30/30 (100%) | 30/30 (100%) | 30/30 (100%) |

With memory off, the agent receives nothing. That passes all 40 checks for dropped rules and excludes every look-alike, even though the agent gets none of the requested facts. Keep each client's notes in a separate store.

### Upgrade or uninstall in a virtual environment

Close the clients first. For an upgrade, activate the original environment, run `python -m pip install --upgrade coldmemory`, then check `coldmemory --version` and `coldmemory doctor`. Restart the clients so they load the new code.

Uninstalling with pip leaves your store, MCP entries and hooks in place. Remove the integrations first to avoid errors at startup and on every prompt.

1. Compare each file with the backup printed by the first `init --apply` or `connect --apply`. If nothing else changed, restore that backup. Keep a copy of the current file before editing.
2. For new files or later edits, remove only the entries ColdMemory added. Look for `mcpServers.coldmemory` in `~/.claude.json` or your MCP client's JSON, and `[mcp_servers.coldmemory]` in `~/.codex/config.toml`. Remove only the `coldmemory.push` commands from `~/.claude/settings.json` and `~/.codex/hooks.json`, keeping unrelated hooks. Remove any groups left empty by that change.
3. Run `python -m pip uninstall coldmemory` in the same environment. Reopen your clients and check that your other tools still work.

### Review a reversed decision

Run `coldmemory audit /path/to/notes`. It compares single-line fields like
`Decision: Enable caching` under the same `decision_key`, `topic` or level-one
heading. It cites each differing value, skips repeated fields and fenced code,
and flags explicit stale status, `superseded_by` or expired `expires` and
`valid_until` metadata. Dates are inclusive through the UTC day. Timestamps
need an offset. A finding is a lead for review. Age alone never decides.

For a private unsigned Obsidian bundle, read both **whole notes** first.
Run `coldmemory audit /path/to/notes --propose old.md new.md` to print one
JSON record. Neither command writes anything. To approve replacing the entire
old note, the local owner copies that one reviewed line into
`STORE/.audit-approvals.jsonl` in a trusted store outside the vault. Create
the file with mode `0600`. Keep it private and never pipe audit output into it.
Anyone with write access as the store owner has the same authority.

Private recall follows the replacement only while both files match the
reviewed content. Delete the line to revoke it. Signed scopes and existing
explicit note links keep their previous behavior.


### Counts, lists, other names and corrections

`memory_ask` also reads the `Field: value` lines, tables and plain sentences in your notes as records. There is no schema
to set up.

- "How many clients are on the Enterprise plan and based in Japan?" returns the exact total and a `file:line` for each
  item. Joins work through a named record, such as clients whose account manager sits in the Berlin office.
- "What plan was Birch Labs on as of 2026-05-02?" uses the latest dated value on or before that day.
- Code names, abbreviations, slugs and lines such as "Birch Labs, also known as Falcon" lead to the same record. A name
  that two records share is reported and never guessed.
- A question that uses only a code or nickname also finds the line in another note that uses only the full name.
- "Birch Labs signed a $48,000 contract on 2025-03-12" counts as a fact. "This account upgraded to Growth" belongs to the
  name in its heading. Plans, denials and hearsay are not counted.
- An owner message such as "Birch Labs is on Growth now, not Starter" changes the record and is cited. Other
  corrections appear directly under the excerpt they are about. A message too unclear to apply is named beside the total.

A question that does not map onto your records goes to the normal search, and a filter word it could not apply is named.
The first count or list question in a process reads every note once. Above
10,000 notes `memory_ask` skips that read until `memory_query` has done it.

Two extra tools are off by default to keep the tool list short. Add them with
`--tools memory_ask,memory_query,memory_resolve`. `memory_query` takes conditions such as `plan = Enterprise`,
`renewal date < 2027-01-01` or `account manager.office = Berlin`. `memory_resolve` returns everything one name stands for.

### Optional graded reranking

Set `COLDMEMORY_RERANK_COMMAND` to a program that reads `{"query", "scale", "candidates"}` as JSON on stdin and prints
`{"grades": [...]}`, one whole number from 0 to 3 per candidate. It sees up to 20 candidates in one call, so it can judge
them against each other. Grade 0 is dropped, and a failure or a 10 second timeout keeps the local order. It is off by
default. If the program calls a hosted model, your excerpts go to that host.

### Client Setup (`--tools memory_ask`: `196` `o200k_base` compact `tools` JSON tokens)

All examples below use `STORE="${XDG_DATA_HOME:-$HOME/.local/share}/coldmemory"` (the default store created by `coldmemory init`). `init`, `connect --apply`, `watch` (while it keeps running) and `watch --install-service` save the store they use in `${XDG_CONFIG_HOME:-~/.config}/coldmemory/active-store.json`, and every command that can omit `--store` then uses it. `--store` wins, then `COLDMEMORY_STORE`, then the saved store, then the default.

| Client | Setup or Config Command |
|---|---|
| **Claude Code** | `/plugin marketplace add coldstack-dev/coldstack` then `/plugin install coldmemory@coldstack` (or `claude mcp add coldmemory -- uvx coldmemory mcp --local-unsigned --tools memory_ask --store "$STORE"`, which creates an empty private `$STORE` if it is missing; run `coldmemory init` to fill it with your notes) |
| **Claude Desktop / Cursor / Windsurf** | Auto-wired by `coldmemory init /path/to/notes --apply` (`--clients claude-desktop,cursor,windsurf`), or `coldmemory snippet cursor --store "$STORE" --local-unsigned --tools memory_ask` (also supports `claude-desktop` and `windsurf`) |
| **OpenCode (1.x)** | Auto-wired by `coldmemory init /path/to/notes --apply` (`--clients opencode`, writes `~/.config/opencode/opencode.json` `mcp.coldmemory`), or `coldmemory snippet opencode --store "$STORE" --local-unsigned --tools memory_ask` |
| **T3 Code (MCP Gateway)** | Auto-wired by `coldmemory init /path/to/notes --apply` (`--clients t3code`, merges `mcpServers.coldmemory` into `${T3_HOME:-~/.t3}/userdata/settings.json` when `T3_HOME` is an absolute path, else `~/.t3/userdata/settings.json`; enable `Settings -> Labs -> MCP gateway` to share across Claude Code, Codex, Antigravity, OpenCode, and Grok), or `coldmemory snippet t3code --store "$STORE" --local-unsigned --tools memory_ask` |
| **Cline** | `coldmemory snippet cline --store "$STORE" --local-unsigned --tools memory_ask` |
| **Goose** | `coldmemory snippet goose --store "$STORE" --local-unsigned --tools memory_ask` |
| **OpenBot** | `coldmemory snippet openbot --store "$STORE" --local-unsigned --tools memory_ask` |
| **Hermes** | Install into Hermes's Python environment (`pip install coldmemory`) so `hermes_agent.memory_providers` auto-registers; run `hermes memory setup` and set `COLDMEMORY_LOCAL_UNSIGNED=1` for unsigned private-store archive recall |
| **Codex / Grok CLI** | `coldmemory snippet codex ...` or `coldmemory snippet grok ...` (or `coldmemory init /path/to/notes --apply`) |

`server.json` provides Official MCP Registry metadata (`io.github.coldstack-dev/coldmemory`). For step-by-step agent installation (for example in Cline), see [llms-install.md](https://github.com/coldstack-dev/coldstack/blob/main/memory/llms-install.md).

<details>
<summary>Install from a local source checkout (including PEP 668 / offline Linux hosts)</summary>

```bash
# From coldstack/memory
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --no-deps -e .
coldmemory init /path/to/notes
```

For offline installs where `setuptools>=70.1` (which includes `bdist_wheel`) is already on the host, create the venv with `python3 -m venv --system-site-packages .venv` and pass `--no-build-isolation` to `pip install` (or install a prebuilt wheel with `--no-deps`).

</details>

`coldmemory init` auto-detects Claude Code, Claude Desktop, Cursor, Windsurf, OpenCode, Codex, OpenBot, Hermes and Grok CLI (override with `--clients claude,claude-desktop,cursor,windsurf,opencode,codex,openbot,hermes,grok`, `--clients none`, or `--dry-run`). It never overwrites an existing bundle ID for different sources unless you pass `--force` (with `--apply`, `--force` also replaces existing signed or remote ColdMemory entries in selected clients), reuses unchanged revisions on re-run, creates timestamped backups before editing any client config (close running clients before `--apply` so they cannot race config saves), wires `--tools memory_ask` (`196` `o200k_base` compact `tools` JSON tokens) plus `coldmemory.push` hooks for Claude Code and Codex (in Codex, run `/hooks` once to review and trust the generated hooks), updates `claude_desktop_config.json` (macOS/Linux), `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, and `${XDG_CONFIG_HOME:-~/.config}/opencode/opencode.json` (or an existing `opencode.jsonc` when present) when detected, copies the Hermes plugin files (printing its remaining env/config step), prints OpenBot Desktop's MCP form fields, and adds the same `memory_ask` server to `${GROK_HOME:-~/.grok}/config.toml` for Grok CLI (no hooks: Grok's session, prompt and compact hooks cannot inject model context, and Grok loads ColdMemory's MCP instructions natively).

## Try it on the synthetic company (source checkout)

From a GitHub source checkout (`git clone https://github.com/coldstack-dev/coldstack && cd coldstack/memory`; PyPI installs do not ship `tests/fixtures`, so use `coldmemory demo` above for a zero-checkout demo):

```bash
STORE=$(mktemp -d)
python3 -m coldmemory compile --store "$STORE" --id demo --source obsidian:"$PWD/tests/fixtures/synthetic_company/engineering-vault"
python3 -m coldmemory ask --local-unsigned --store "$STORE" "Do we run RabbitMQ for the Harbor event queue?"
python3 -m coldmemory status --local-unsigned --store "$STORE"
```

The answer quotes the current NATS decision and says the RabbitMQ note is out of date.

Ask about a day, like "what was I working on on October 15th?", "what did I do yesterday?" or "what happened last week?", and `ask`, `memory_ask` and the prompt hook list that day's saved turns, decisions and events with their sources. A day with nothing saved gets one line instead, such as `No records on 2026-08-18; recorded history runs 2026-09-28 to 2026-12-10.`

## Serve a signed scope

A `public` server process never opens `private` bundle content files. It reads revision pointers and manifests, which may include source paths, to select bundles. Give each client a separate store and use separate OS accounts for an OS-level boundary.

Set `STORE` to your private store directory, `REVIEWED_EXPORT` to your reviewed Notion export and `RELEASE_POLICY` to the policy JSON file. Provision keys once on the signer. Set `PUBLIC_TRUST_PEM` to the server's trusted copy of `public/trust.pem`, outside the bundle store. The policy file contains a `mosaics` array. Each rule has an `entity` string and at least two distinct `facts` strings. Use the review and custody guidance in [THREAT_MODEL.md](https://github.com/coldstack-dev/coldstack/blob/main/memory/THREAT_MODEL.md).

For separate client folders, compile each into its own signed scope with `{"mosaics": [], "require_classification": true}`. Each note must have one simple frontmatter field matching the scope, such as `classification: birch`. Mount it as `birch:ro,explicit` and pass `scope="birch"` to `memory_ask`. A rejected compile leaves the previous revision active. Omitting the flag or setting it to false preserves the existing default. The check trusts the label. It cannot detect a wrongly labelled note or separate clients in an unmarked shared bundle.

```bash
mkdir -p -m 700 ~/.local/share/coldmemory-keys
chmod 700 ~/.local/share/coldmemory-keys
python3 -m coldmemory.scope_keys ~/.local/share/coldmemory-keys public private support
python3 -m coldmemory compile --store "$STORE" --scope public --id handbook \
  --source "notion:$REVIEWED_EXPORT" --sign-key ~/.local/share/coldmemory-keys/public/sign.pem --policy "$RELEASE_POLICY"
python3 -m coldmemory.mcp_server --store "$STORE" --scope public --trust-key "public=$PUBLIC_TRUST_PEM"
```

Recompile legacy bundles from reviewed sources to migrate. Restart each client with its scope and independently provisioned trust key. The signed server withholds new and changed files until the next signed revision.

### Scope stacks

One server can mount an ordered stack of scopes, each with its own trust key. A spec is `name[:rw|ro][,auto|fallback|explicit]`. A bare name means `rw,auto`, so `--scope private` works as before. The following example assumes you have already compiled bundles for these scopes and set each PEM variable to its matching public key path.

```bash
python3 -m coldmemory.mcp_server --store "$STORE" --scope coldvoice:rw,auto --scope orch:ro,auto \
  --scope personal:ro,explicit --trust-key "coldvoice=$CV_PEM" --trust-key "orch=$ORCH_PEM" --trust-key "personal=$P_PEM"
```

- `auto` scopes are searched by default, earlier scopes first on close matches, and feed the L0 brief (earlier scopes get the larger share).
- `fallback` scopes are searched only when every `auto` scope finds nothing, and never feed the brief.
- `explicit` scopes are searched only when the caller passes `scope="<name>"`, and never feed the brief. A scope that is not mounted is refused.
- `ro` scopes refuse `memory_record_note`. They accept `memory_propose_note`, which never changes the notes ([Proposal inbox](#proposal-inbox)). A locked decision in an `ro` (shared) scope beats a locked one in an `rw` scope.
- When two scopes hold the same decision key, the earlier scope's decision is in force, unless one is `decide --locked`: a locked decision always wins, is listed first, and is shown in the brief. Later versions of a key keep its lock; `forget` the key to drop it.
- With more than one scope, `memory_ask` and `memory_locate` take a `scope` argument, a `NO_MATCH` names the scopes it searched and those it did not, and `memory_status` prints the stack.

### Proposal inbox

Many agents can read one notes folder while one designated writer changes it. A read-only agent suggests a note, and nothing reaches the notes, the ledger or any answer until the writer approves it.

```bash
coldmemory mcp --store "$STORE" --scope private:ro --tools memory_ask,memory_propose_note   # the agents' server
coldmemory propose --store "$STORE" --scope private:ro --title "Refund limit" \
  --body "Refunds over 700 dollars need two approvals." --target-path rules/refunds.md --source "ticket 12"
coldmemory proposals list --store "$STORE"          # the writer; --all includes settled ones
coldmemory proposals show --store "$STORE" ID
coldmemory proposals approve --store "$STORE" ID    # or: reject ID --reason "..."
```

- Proposals are kept in `STORE/_proposals/<scope>/proposals.jsonl`, an append-only `0600` file. Recognized credentials and email addresses are removed before a line is written. Other private facts are not recognized, so read a proposal before you approve it.
- `--target-path` is a relative `.md` path inside the notes folder. Hidden, absolute and parent paths and symlinks are refused. Approving creates the file, or adds a section to the end of one that exists, then reindexes the cartridge. If the scope has more than one cartridge, name it with `--id` (`cartridge` in the tool).
- An approval is refused if the target file changed after the proposal was written, or if the proposal was already settled. Each approval records who, when, the file, its hash and the new revision.
- `proposals` needs write access to the scope. A store with an access policy needs `--role` for both commands, and an agent's role is recorded with its proposal. Roles apply inside ColdMemory. An agent with a shell under your OS account can edit the files directly or name another role, so give agents you do not trust only the MCP server or a separate OS account.
- A signed cartridge also needs `--sign-key` (and `--policy` for a non-private scope). The approval is refused if any other note changed since it was signed. Cartridges with trained weights are refused; add the note and recompile them yourself.

### Department roles

A team store can hold one scope per department or client and an access policy at `STORE/_ledger/rbac.json`:

```json
{"version": 1, "scopes": ["shared", "pricing", "sales", "hr", "payroll"],
 "roles": {"owner": {"admin": true},
           "sales": {"read": ["shared", "pricing", "sales"], "write": ["sales"], "deny": []},
           "front-desk": {"read": ["shared"], "write": [], "deny": ["payroll", "hr"]}}}
```

A role reads every scope it may read or write and writes only its `write` scopes. `deny` always wins, even over `admin`. Pass `--role ROLE` (and `--rbac POLICY` for a policy file elsewhere) to `recall`, `grep`, `decide` and `mcp`; give the trust keys for every scope and each role uses only its own. Without `--scope` a role searches all its scopes. With `--scope`, each mount keeps its own mode (`ro`, `explicit`, `fallback`) and is writable only if it asks for `rw` and the role may write it. Asking for any scope it may not read exits with status 2 and never says whether that scope exists. Every refusal says only `access denied`. A missing or malformed policy, a symlink anywhere in the policy path, an unknown role and a scope name that is not lowercase `[a-z0-9._-]` are all refused. `coldmemory rbac show --store STORE` prints what each role may do, and `coldmemory rbac check --store STORE --role sales --scope pricing --access write` exits 0 when allowed, 1 when denied (and says why) and 2 for a bad policy or bad arguments. `HubServer(store, role_tokens={"sales": TOKEN}, rbac_policy=POLICY)` gives each role its own bearer token (role tokens need a policy): `/v1/route`, `/v1/sync` and `/v1/health` cover only that role's scopes, `/v1/events` takes a `scope` the role may write, and only the `owner` role may write `T0_OWNER` events. A store that has `_ledger/rbac.json` cannot be served without that policy, so `coldmemory hub serve` refuses it with status 2.

## Use your own notes

Keep the store outside every source folder and off shared drives. It must be a local folder you own with mode `0700`; on a shared mount owned by another user, `compile` refuses it. A `repo:` source must be a git checkout; plain paths default to `obsidian:` in `coldmemory init`.

```bash
coldmemory init /path/to/vault notion:/path/to/export repo:/path/to/repo --id work
```

To print one client's raw MCP config without editing settings, run `python3 -m coldmemory.hooks_snippet <client> --local-unsigned --tools memory_ask --store "${XDG_DATA_HOME:-$HOME/.local/share}/coldmemory"`.

### Git history

```bash
coldmemory ingest-git --repo . --since "90 days ago" --max-commits 500
```

Reads the repo's git history (no model calls) into the private decision ledger: one decision per high-signal commit (decisions, migrations, breaking changes, fixes that explain a root cause, ADR and migration files), quoting the commit with its SHA, date, author and files. Version bumps, formatting, typo and wip commits are skipped. A revert replaces the reverted commit's decision, so the original moves to history and is never served as current; `coldmemory ask "why was X reverted?"` answers with the revert commit. Credentials and email addresses are removed first. Commits already read are listed in `_ledger/<scope>/.git-ingest.json`, so later runs read only new ones. In a shallow clone only the fetched history is read.

### Live branch and retired repos

```bash
coldmemory sync-workspace ~/projects   # a repo, or a folder of repos
coldmemory audit-rules --days 7        # list stale rules; changes nothing
```

`sync-workspace` records which branch and folder of each repo is live and which repos are retired, so `coldmemory brief --scope private` and the prompt hook say it before an agent edits a file. It reads git and deploy files only, and never fetches or writes to a repo. A branch is live when a deploy workflow or `deploy.sh` names it, or when at least two merges landed on it a day or more after the default branch's last commit. If a branch only has newer commits, it asks which one is live. A repo is retired when the top of its README, AGENTS.md or CLAUDE.md says so, for example `DEPRECATED: DO NOT USE THIS REPO`. It also reports repos with more than 30 local branches or with worktrees that are missing or idle for 14 days.

The facts are one ledger decision, `workspace-truth`; when they change, the old version moves to history. Folders you pass stay tracked (`--only` replaces the list). `coldmemory watch` with owner memory on checks them again every 15 minutes and adds the repos of recent T3 threads. Without the watcher, run the command again yourself: after a day the hook line says the check may be out of date.

`audit-rules` flags rules older than `--days`, and rules that name a retired repo, a missing branch or a missing file. `--apply KEY` retires only the flagged rules you name, and their text stays in `history/`.

### Claude Code and Codex sessions

If you have local transcripts, use a separate bundle `--id` (such as `sessions`) so compiling transcripts does not replace your `work` bundle, or pass both `--source` flags together:

```bash
python3 -m coldmemory sessions
python3 -m coldmemory compile --store "${XDG_DATA_HOME:-$HOME/.local/share}/coldmemory" --id sessions \
  --source "obsidian:${XDG_DATA_HOME:-$HOME/.local/share}/coldmemory-sessions"
```

`sessions` copies the user and assistant text from `~/.claude/projects` and `~/.codex/sessions` into Markdown notes in `${XDG_DATA_HOME:-~/.local/share}/coldmemory-sessions` (change with `--out`, or pass other folders). Tool output, injected context and secrets are left out. It keeps how far it has read in each file, so later runs read only new lines, even when a sync tool replaces the file with a longer copy. A file is rebuilt when it shrinks or when the first or last 4 KiB it already read have changed; an edit only in the middle of an old transcript, or one that keeps both its size and modification time, is not noticed. It reads one line at a time, so memory stays flat however many gigabytes of transcripts you have. Only one run writes to an output folder at a time. Each note part stays under 512 KiB so `compile` can read it. New folders and notes are private to you (0700/0600); folders and notes that already exist keep their permissions.

### Live Notion sync

Connect a live Notion workspace using an official Notion Internal Integration Token (pure Python standard library, no extra packages). Create an integration in Notion, share the pages or databases you want indexed via Notion's `...` → **Connections** menu, and export your token:

```bash
export NOTION_TOKEN="ntn_..."

# Sync shared pages & databases to a local Markdown mirror and refresh ColdMemory right away
coldmemory sync-notion --out ~/.local/share/coldmemory-notion --reindex

# Preview changes without writing or deleting any files
coldmemory sync-notion --out ~/.local/share/coldmemory-notion --dry-run

# Sync only one database or only pages edited since a date
coldmemory sync-notion --out ~/.local/share/coldmemory-notion --database-id "<database-id>" --since 2026-12-01

# One-step setup: sync Notion, build a store, verify a live quote, and preview client configs
coldmemory init --notion --notion-out ~/.local/share/coldmemory-notion
```

- **Local search:** Notion pages are mirrored into plain local Markdown files with YAML frontmatter and indexed as a normal `notion:` source. Notion pages larger than 1 MiB are truncated with an explicit warning so they remain indexable.
- **Mirror sync vs `--reindex`:** Running `coldmemory sync-notion` without `--reindex` updates and deletes Markdown files in the local mirror folder only (unchanged pages are skipped without refetching blocks, and archived, trashed, deleted, or unshared pages are removed from the mirror). Add `--reindex` to also refresh matching local unsigned private bundles right away (or clear an unsigned bundle if its last mirrored note was retired). Signed (`v2`) and trained bundles are never modified automatically by `--reindex` (a warning is printed instead); recompile and sign a new revision explicitly to update signed scopes.
- **Token safety:** Pass your token through `COLDMEMORY_NOTION_TOKEN`, `NOTION_TOKEN`, a custom `--token-env VAR`, or an owner-only `chmod 600` JSON file at `~/.config/coldmemory/notion.json` (`{"token": "..."}`). Tokens are never written to Markdown or sync state, and requests only talk to `https://api.notion.com` with redirects disabled.

| Client | Name to use | Where the output goes | Checked so far |
|---|---|---|---|
| Claude Code | `claude-code` | Run the printed command | Check the command with `claude mcp add-json --help` |
| Claude Desktop | `claude-desktop` | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `${XDG_CONFIG_HOME:-~/.config}/Claude/claude_desktop_config.json` (Linux) | Valid JSON; server launch verified in tests |
| T3 Code | `t3-code` | Pass the JSON to `t3_mcp_server_update` | Matches the tool's schema |
| Codex | `codex` | `~/.codex/config.toml` | TOML configuration |
| Cursor | `cursor` | `~/.cursor/mcp.json` | Valid JSON; server launch verified in tests |
| Cline | `cline` | Cline MCP settings JSON (`mcpServers`) | Valid JSON; server launch verified in tests |
| Goose | `goose` | `goose configure` -> Command-line Extension | Command format verified; server launch verified in tests |
| Antigravity | `antigravity` | Its MCP config, under `mcpServers` | Valid JSON; location unconfirmed |
| OpenBot | `openbot` | Desktop app: Settings → MCP servers → Connect to a custom MCP; copy each printed field into the matching box | Manual entry |
| Grok CLI | `grok` | `~/.grok/config.toml` (or `./.grok/config.toml`) | Check with `grok mcp list` |

Tests start the server with the settings from all ten snippets. Confirm the connection inside your client after setup.

### Share one vault between Claude Code and Codex

Point both clients at the same store. With `COLDMEMORY_WALK_SECONDS=0` in a local unsigned store (`--local-unsigned`), a note one agent writes is returned by the other agent's next `memory_ask` call with its `file:line`. Once a note is edited, superseded or deleted, `memory_ask` stops returning the old text for both. A server started with `COLDMEMORY_WALK_SECONDS` rescans the sources at most that often, so it may find a new file only at its next scan. The demo starts a fresh server for every step. A signed store holds new and changed notes back until you compile the next signed revision.

From a GitHub source checkout (`coldstack/memory`), run the cross-tool demo script without changing either client's settings. Both CLIs must be installed and signed in. The demo makes model calls on both accounts.

```bash
tools/cross_tool_demo.sh "$(mktemp -d)"
```

The script runs Claude Code (`claude -p`) and Codex (`codex exec`) headless and passes the server settings as one-off flags. It runs six steps:

1. Claude Code writes a note.
2. Codex quotes it.
3. Codex writes a note that supersedes it.
4. Claude Code quotes only the new note.
5. Claude Code deletes both notes.
6. Codex finds no match.

It checks that each `memory_ask` call asked the same Kestrel question, checks the notes on disk after the supersede and delete steps, checks that Claude Code ran only the one `rm` command, and prints `PASS`. Tried on 2026-12-04 with Claude Code 2.1.332 and Codex CLI 0.172.0.

### Session brief for Claude Code

For the default local store, run `coldmemory brief --scope private`. The brief includes a header and the newest rule and decision lines as `file:line "quote"`, up to an estimated 250 tokens. It reads the files from disk every time it runs, so a deleted, edited, superseded or revoked note drops out of the next brief. In a signed store, a new or edited note, including a new note that supersedes an older one, enters the brief only once a new signed revision is compiled. A `--local-unsigned` store is your own single scope and needs no setup. For a signed store it checks `--scope` against `COLD_ALLOWED_SCOPES` (default `public`) before it opens any store, and prints nothing when the scope is denied or the trust key fails.

```bash
python3 -m coldmemory.hooks_snippet claude-code --hooks --store "$STORE" --scope public --trust-key "public=$PUBLIC_TRUST_PEM"
```

Merge the printed `hooks` into `.claude/settings.json`. `SessionStart` (startup, resume, clear and compact) gives the brief to the model, and `PostCompact` shows it to you after compaction. For a signed store the hook does not set `COLD_ALLOWED_SCOPES`: it inherits the allowlist from the environment that starts Claude Code, so a signed private hook prints nothing unless that environment allows `private`.

### Decision ledger and push (NOW)

Two layers, both on by default. The full archive (notes, repos, session transcripts and every owner message) searches for relevant `file:line` quotes. The decision ledger answers "what is in force now". Each scope except `public` has its own, in `<store>/_ledger/<scope>/`, with one file per decision key (`<key>.md`) holding the owner's words with secrets redacted, whitespace collapsed to one line and anything past 1,500 characters cut. Writing the same key again moves the old file to `history/` with `superseded_by:` and links the new one with `supersedes:`, so a replaced rule is never served as current. `rm _ledger/<scope>/<key>.md` forgets it.

```bash
python3 -m coldmemory decide --store "$STORE" model-routing "New builders use Opus 5.5; Sol and Astra review."
python3 -m coldmemory decide --store "$STORE" memory-store "Keep memory in SQLite files on disk." \
  --why-not "Redis (extra daemon)" --why-not "Mem0 (LLM ingest tax)"
python3 -m coldmemory decisions --store "$STORE"
python3 -m coldmemory.hooks_snippet claude-code --push --local-unsigned --store "$STORE"
```

To withdraw a decision, use `coldmemory forget KEY`. It uses `COLDMEMORY_STORE` or the store saved by `init`. If neither is set, choose the store explicitly with `--store`. The original message remains searchable as history. See [memory controls](https://github.com/coldstack-dev/coldstack/blob/main/memory/docs/memory-control.md) to withdraw linked turns as well.

Set `CLIENT_STORE` to a separate private store directory for each client's brand facts. Record the approval reference and the first date the fact must no longer be used.

```bash
coldmemory decide --store "$CLIENT_STORE" brand-offer "The summer offer is 15% off." \
  --source "approved-offers.md:12" --expires 2030-09-01
coldmemory recall --store "$CLIENT_STORE" "What is the summer offer?" --json
```

`--expires` requires a source and ends validity at midnight UTC at the start of that date. Use `--valid-until` instead for a precise timestamp with an offset. The source is a supplied reference. ColdMemory does not fetch or verify it. For a scheduled replacement, `valid_until` is the effective cutoff and `declared_expiry` keeps the original expiry. Expiry applies to the ledger entry. Separate copies in notes or transcripts have their own lifecycle.

`decide --if-current "<the words you last read>"` replaces a decision only if those words are still the one in force; if another agent changed or forgot it first, nothing is written and the command exits non-zero, naming the current words so you can read them again. A note line `depends: <key>` (or `depends: key-a, key-b`, also in frontmatter) or `decide --depends <key>` links it to decisions by hand; nothing is guessed from prose. When a linked decision, or one it depends on, is replaced or forgotten after the note was last saved, `ask` puts `[check: <key> changed]` (or `forgotten`) under that quote until the note is saved again, reading only the scopes the caller can read. `decide`, `decisions` and `forget` take `--scope` (default `private`). Merge the printed hooks into `.claude/settings.json` (or the Codex hooks file) instead of `--hooks`, not alongside it. Like `brief`, a `--local-unsigned` store needs no setup, and for a signed store the hook does nothing unless its scope is listed in `COLD_ALLOWED_SCOPES` in the client's environment. The ledger is your own local data and is not signed; a trust key covers only the archive quotes. The hooks work as follows:

- **Session start and after every compaction.** `SessionStart` sends NOW: the decisions in force, newest first, capped at an estimated 550 tokens including a count of what did not fit. A compaction starts a new `compact_epoch`, resets the seen set, and sends NOW again: at once on `SessionStart` with source `compact`, or on the next prompt after `PostCompact`. Both events with no prompt between them count as one compaction. NOW comes with a `RETRACTED` line for every decision this session saw that has since been deleted. A retraction that does not fit is sent on a later turn.
- **Every prompt.** `UserPromptSubmit` sends an estimated 350 tokens at most: changed decisions, retractions, and up to five new `file:line` quotes for the prompt from the ledger and the archive. A quote longer than 400 characters is cut, and its `file:line` holds the rest. The hook records the prompt, then normally answers in milliseconds; when `coldmemory watch` is running, the hook waits for the watcher to confirm the save. If the search for notes hangs, the hook stops it within 4.5 seconds, or sooner if you set a shorter `--deadline`, and says so in one line. If Git hangs while a new session starts, the prompt is saved but its answer may not arrive. If the watcher stops or cannot confirm the save in time, the hook warns you to check the ledger before retrying. Token counts are estimates (the larger of words plus punctuation and characters / 3), not a client's tokenizer.
- **Capture.** The same hook first appends each owner prompt, secrets redacted, to `_ledger/<scope>/turns.jsonl`, so the query tool finds it at once. The same prompt from the same session within two minutes is stored and applied once, and a turn older than the decision in force never replaces it. Lines starting `remember:`, `rule:` or `decided: <key>: <words>` become decisions, and a `why not:` or `rejected:` line under one is kept as an option the owner ruled out (`decide --why-not`, repeatable). Ruled-out options (up to 8, 300 characters each) are written one per line in the decision file. `memory_ask` cites each by `file:line`, and NOW lists them after the decision with the `file:line` of the first. A new version of a decision carries only its own. A short "yes, do it" keeps the end of the proposal it answered. A message relayed from another agent is not captured.
- **Before a compaction (opt-in).** `--push --pre-compact` adds a `PreCompact` hook. It reads the last 256 KiB of the transcript, writes every recent owner turn holding a marked line to the ledger at that turn's own time (no model calls; a turn already kept is not applied again), and shows the user a one-line `systemMessage` counting the decisions and ruled-out options on disk. A turn this session already kept in `turns.jsonl` is never applied again, so a decision forgotten since stays forgotten. Without the flag the printed hooks are unchanged.
- **Related prior notes.** On a normal prompt of a local unsigned private store, the live-card hook also searches the private notes bundle with the prompt plus the last two prompts and the last assistant reply, and when one note section shares at least 3 uncommon words with them (never on routine commands such as `run the tests` or `ok`) it adds up to two `Related prior notes (ColdMemory):` lines with `file:line`, re-read from disk and secrets removed, in room taken from the names-only rule list (never from rules with a shouted NEVER/MUST/ALWAYS) and never in the 150-token PostCompact card.
- **Clients without a hook.** For these, `python3 -m coldmemory.ledger tail --store "$STORE" --every 5` copies new owner lines from Claude Code and Codex transcripts, oldest first, keeping the assistant text before a confirmation.
- **Query tool.** `memory_ask` lists the decisions in force that match the question first, including those matched only by the words of a version they replaced. Then come matching owner messages, then the archive answer. An archive excerpt that shares words with a matched decision is labelled `archive` instead of `current`. A server for the `public` scope never reads a ledger. The query tool still needs a compiled archive bundle; a store with only a ledger answers through `decisions` and the hook, not `memory_ask`.
- **Project overview.** A question about all projects ("all active projects and blockers", "project overview") or one project's state ("how is atlas going?") gets each project's latest status line and open blocker lines, quoted as `[current]` sources before the archive answer and built at query time from lines such as `atlas status: on track`, `atlas blocker: license audit` and `atlas blocker resolved: license audit` in the live notes of the scope searched (fenced code is skipped). Every cited file is read again for each answer, so a deleted or edited note changes the next answer; questions about a value such as a timeout, path or code are not affected.
- **Hermes.** `pip install coldmemory` into Hermes's Python environment registers a native Hermes memory provider through the `hermes_agent.memory_providers` entry point; Run `coldmemory init` first; `hermes memory setup` then asks for that store folder and a scope. Archive quotes and the `coldmemory_ask` tool also need `COLDMEMORY_LOCAL_UNSIGNED=1` in Hermes's `.env` for a local unsigned store such as the one `coldmemory init` makes, or `COLDMEMORY_TRUST_KEY` (a public key file) for a signed store; without either, Hermes gets only the decisions. [integrations/hermes/coldmemory](https://github.com/coldstack-dev/coldstack/blob/main/memory/integrations/hermes/coldmemory/__init__.py) is the same provider for a plugin-folder install. It sends NOW in the system prompt, which Hermes rebuilds after compression, and the per-turn delta and quotes through `prefetch`. `on_pre_compress` asks the summarizer not to restate decisions. For a plugin-folder install, never put `$HERMES_HOME/plugins` on `PYTHONPATH` ahead of the `coldmemory` package (if `$HERMES_HOME/plugins` is on `PYTHONPATH`, keep the ColdMemory package root ahead of it so the plugin folder never shadows `coldmemory`).

### Local MCP in T3 Code or Antigravity

Run `coldmemory connect --store "$STORE"` to preview the command for your store. Add a stdio server named
`coldmemory` in the client. Use the absolute executable path from `command -v coldmemory` and these arguments,
replacing the store path with the absolute path printed by connect. Connect leaves both clients' settings alone.

```json
["mcp", "--store", "/absolute/path/to/store", "--tools", "memory_ask,memory_locate,memory_brief"]
```

Use `memory_locate` to search by topic and `memory_brief` for current rules. To allow the client to write or replace
private ledger decisions directly, append `,memory_decide` to the tool list. This requires a writable, unsigned
private store without a role. Leave it out for read-only access.

For local unsigned bundles with at least 2,000 notes, disk ask, recall, locate and brief use the active index.
They recheck cited files on disk. Record counts and lists still scan for changes. Run `coldmemory sync --store "$STORE"` to index new files and unrelated changes,
including new superseding notes. For trained bundles that sync skips, recompile or set the walk interval to zero.
Set `COLDMEMORY_WALK_SECONDS=0` to scan on every request instead.
A missing or incompatible index still needs an initial build. Auto-save keeps scanning for new notes.

### MCP tools

| Tool | What it does |
|---|---|
| `memory_ask(query, cartridge="auto", max_words=180)` | Returns a short brief with exact sources |
| `memory_locate(topic, top_k=5)` | Returns paths and line numbers only |
| `memory_list_cartridges()` | Lists the bundles this server can read |
| `memory_status()` | Shows files added, changed or deleted since compile |
| `memory_record_note(title, decision, source_paths)` | Saves a note to a private queue for your approval |
| `memory_propose_note(title, body, target_path, source="", cartridge="auto")` | Opt-in (served only when named in `--tools`): suggests a note for a writer to review; works on `ro` scopes |
| `coldmemory_compact_session(transcript, max_tokens=4000)` | Opt-in (served only when named in `--tools`): compacts a pasted transcript into a briefing plus a JSON receipt; reads no files |

`coldmemory mcp --preset openbot --store "$STORE"` serves only `memory_ask` and `memory_remember`: a remembered fact is saved, secrets redacted, as a `0600` Markdown note under `$STORE/agent-notes/notes/` that the next `memory_ask` quotes by file:line, and deleting that file forgets it (`--auto-save` adds `memory_remember` to a local unsigned lone `private` server and refuses signed, role, trust-key, read-only and multi-scope modes).

Pass `--tools memory_ask` (a comma-separated list) to serve only some tools. The compact `tools` JSON array (`json.dumps(tools, separators=(",", ":"))`) is `536` `o200k_base` tokens for all five tools and `196` tokens for `memory_ask` alone (`669` / `234` for default-spaced `{"tools": ...}` JSON, `json.dumps({"tools": tools})`; the default-spaced bare array is `667` / `232`); clients that load tools eagerly send it with their requests. [skills/coldmemory/SKILL.md](https://github.com/coldstack-dev/coldstack/blob/main/memory/skills/coldmemory/SKILL.md) lets a coding agent install ColdMemory for its user.

The server also answers MCP `resources/list` and `resources/read` for three read-only resources, without adding any tool: `coldmemory://rules` (standing rules in force now), `coldmemory://decisions` (ledger decisions in force now, each with the versions it replaced) and `coldmemory://projects/<stream>` (one live card). For rules and decisions the auto scopes decide first, in stack order, as in `memory_ask`; a fallback scope fills in only a key no auto scope holds, and an explicit scope is never read, so even a locked decision there never replaces an auto one. Project resources are served only by a local unsigned server, started with `--local-unsigned` or by the zero-flag default for an eligible private store (one `private` scope, no `--trust-key`, no `--require-signed`); a signed server never lists or serves them. A project resource shows only quotes whose file:line was checked against disk at that moment; a note with no source file to check is left out, and the header says how many were left out. Each read comes from disk at that moment, keeps only the scopes the server or its `--role` may read, and removes secrets; a card whose id holds a secret is never listed. A missing or non-text `uri` gets error -32602 (invalid params); any unknown, forbidden or malformed URI text gets the same -32002 `resource not found` error.

`coldmemory mcp` takes the same arguments as `python3 -m coldmemory.mcp_server`. The server uses stdio, so it opens no port. Only `--backend llama-server` makes a connection. It requires an HTTP URL with the numeric IPv4 loopback address and an explicit port. Run `coldmemory mcp --help` for the exact `--url` format.

### Optional CPU hybrid retrieval

Search is pure Python by default and needs no extra packages. To add a local dense index, install the optional extra from `coldstack/memory` with `pip install ".[hybrid]"` (once 0.7.7 is published, use `pip install "coldmemory[hybrid]==0.7.7"`, which includes the `tokenizers<1` constraint), download an ONNX embedding model with its `tokenizer.json`, and set these variables in the server environment:

| Variable | Effect |
|---|---|
| `COLDMEMORY_HYBRID_MODEL=/path/to/model` | Stage 1: fuse dense and BM25 ranks |
| `COLDMEMORY_RERANK_MODEL=/path/to/model` | Stage 2: rerank the stage 1 passages (needs stage 1) |
| `COLDMEMORY_VECTOR_CACHE=/path/to/dir` | Keep vectors (no note text) in owner-only files |
| `COLDMEMORY_HYBRID=off` | Turn the dense index off even when a model is set |

It runs on the CPU only. If the packages are missing, search falls back to pure Python. The dense index embeds every section, so check memory use on a large vault before you turn it on.

Models tested: `minishlab/potion-retrieval-32M` and `BAAI/bge-small-en-v1.5` (its `onnx/model.onnx` plus root `tokenizer.json`). We recommend `potion-retrieval-32M`: in our tests it stayed quiet more often on questions the notes do not answer. ColdMemory loads an embedding model only when you supply or configure one. For a folder whose name contains `bge`, the model's search instruction is added to questions automatically.

A question that shares no words with your notes can still be answered by meaning alone. The best single line must score at least 0.50 (0.25 for `potion` models), beat every other current note's best line by one standard deviation of the current notes' line scores, and come from a current note. Lines of superseded notes are left out of both checks. If the question capitalizes a word no note contains, that word alone must point to the same line, and dropping it must lower that line's score by one standard deviation. If no line passes, the best whole note can still answer under the same floor and lead, but only when the question has no unknown capitalized word. Otherwise the answer is "no match". A line match quotes the line that matched, or an excerpt of it when the 45-word quote limit or the brief's word budget trims it. The line vectors are built on the first such question, not at index time.

Limits to know about:
- Stage 2 reranks one passage per note, so it runs only when search returns one section per note.
- A dense match is cited by its section. In a long section, the quote comes from the lines that best match the question's words, which may not be the window that matched. A meaning-only answer quotes the one line that matched, or an excerpt of it when the word budget trims it.
- On a linked-note answer, an explicit `top_k` can shorten the list of linked notes but never lengthen it.

## How an answer is checked

1. Every question searches the files as they are now. Cited files are read again before the answer is returned.
2. **Verified Sources** are exact quotes with a path and line numbers. Out-of-date notes are replaced by the notes that supersede them.
3. With a model backend, recall runs even when the question shares no words with your notes. The files it names are suggestions: only indexed files are used, each is read from disk, and it is labelled `proposed by recall`.
4. **Synthesized Context** is the model's wording, kept separate from the sources. It is withheld if any of these is true:
   - The disk match is weak.
   - It cites nothing, or a cited file is missing, changed since compile or out of date without its replacement.
   - It contains a quotation or number that isn't in its cited files or related note titles.
5. Secrets are removed on the way in and again on the way out.

## Limitations

**Answers**
- These checks don't prove that the model's wording is right. A real number can still be attached to the wrong thing.
- "Weak match" means the quoted lines are real but may not answer the question. Expect it on some questions that do have an answer.
- Contradictions marked in a note (`superseded_by:`, `supersedes:`, "Replaced by", a stale `status:`) are always followed.
- Unmarked contradictions are caught only between strong matches whose titles share at least half their words, whose differing title words aren't in the question, and whose quoted lines name different numbers, number words or names. The note with the later date (`effective`, `decided`, `date`, `created`, `updated` or Notion's "Last edited time" property, else a year in the title) wins. Without two different dates, a note whose quote says the rule changed ("now", "changed", "no longer", "instead") wins. The older note's quote is left out and named as possibly out of date. If neither rule decides, both are quoted and flagged as a possible conflict. A later edit date is a heuristic, not proof of authority.
- `cartridge="auto"` picks the bundle with the best word match and tries the next only after "no match". Name the bundle if you know it. `memory_locate` doesn't use recall.

**Privacy**
- **If your agent runs in the cloud, its provider receives the returned brief,** including its quotes and paths.
- Redaction uses patterns. It can miss secrets written as ordinary words and unlabelled hex strings.
- `--scope` limits what one server process can read. It doesn't protect against other programs running as the same OS user. Use separate OS accounts for a real boundary.
- Deleting a note removes it from live answers, but not from trained weights or kept revisions. Recompile the local index and review retained revisions. Replace any affected trained cartridge separately.
- Folders are `0700` and files are `0600` on Linux and macOS. Windows doesn't enforce those modes.

## Serving a pre-built cartridge (optional)

The public PyPI/open-core package does not include cartridge training code (training lives in the private factory build only). If you already have a signed cartridge revision (`<revision>/<id>.cold/adapter.gguf`) and a local `llama-server`, you can activate it and point MCP at it:

```bash
coldmemory activate --store ~/.local/share/coldmemory --id obsidian --revision "${REVISION:?Set REVISION to your signed revision ID}"
```

Add `--backend llama-server --url URL` to the client's server arguments. Replace `URL` with the loopback URL shown by `coldmemory mcp --help`, using your server's port. If a previous revision exists, run `coldmemory activate --store ~/.local/share/coldmemory --id obsidian` to return to it.

## Refreshing your index

Use `coldmemory sync` or `coldmemory watch` to keep your local bundles fresh, or run `coldmemory compile` from your own scheduler.

`coldmemory watch` keeps running and updates after each change:

- It polls every 5 seconds (`--interval`), and every second for a short while after a change. Run `pip install watchfiles` to start on file events instead; the 5 second look stays as a safety net.
- A burst of saves becomes one update, about a quarter second after the last save.
- It re-reads only new and changed notes and keeps the parsed notes in memory. Memory use grows with the size of the vault. The search index is still rebuilt in full after an edit, which takes many seconds in a vault of 5,000 notes. The watcher rests as long as its last update took, so it never works more than half the time.
- It watches the same files the index holds: hidden files, temp files and folders such as `node_modules` are left out. `.gitignore` applies to `repo:` sources, not to plain note folders.
- One watcher runs per store. The lock ends with the process, so a crash never blocks the next start. `SIGTERM` and Ctrl-C let a running update finish; a second one stops it at once.

- Live answers use edited files straight away, before the next compile.
- If the live revision is disk only, a new compile replaces it in one step.
- If the live revision has weights, the new one waits for `activate`. The text and weights always switch together.

Notes saved by agents stay queued until you review and approve them, and only while their sources stay unchanged. They are never Verified Sources, and disk search doesn't search them.

```bash
coldmemory queue --store ~/.local/share/coldmemory --id work
coldmemory approve --store ~/.local/share/coldmemory --id work "${ENTRY:?Set ENTRY to the reviewed queue item ID}"
```

## Files and compatibility

```text
<store>/_ledger/<scope>/                     Keyed Decision Ledger notes (live authoritative rules + --why-not)
<store>/.coldmemory-index/idx-*.{sqlite,bin} SQLite metadata/trigrams + mmap binary postings (COLDMEMORY_INDEX_CACHE)
<store>/<id>/current.json                    live and previous revisions
<store>/<id>/queue.jsonl                     notes waiting for approval
<store>/<id>/<revision>/memory.json          base model, source hashes, build time, scope and file hashes
<store>/<id>/<revision>/graph.json           links, backlinks and compile-time file hashes
<store>/<id>/<revision>/{train,val}.jsonl    optional rows from compile --training-data
<store>/<id>/<revision>/SHA256SUMS
<store>/<id>/<revision>/<id>.cold/           signed five-file v2 cartridge, only after training
```

Private cartridges say `"kind": "memory"` and `"license": {"adapter": "private-local", "commercial_safe": false}`, and `LICENSE.txt` says not to share them. The v2 format doesn't know either value yet, so a v2 host refuses a private cartridge. A cartridge built with an open `--license` uses `expert` and passes the v2 check.

## Test and benchmark

Run these from `coldstack/memory` with your virtual environment active (the test suite and `coldmemory.benchmark` read `tests/fixtures/`). To save results, append `--out DIR` to `bench_v1` or `--out FILE` to the compaction benchmark.

```bash
python3 -m pip install --no-compile "setuptools>=70.1" -r requirements-test.txt
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -rs -p no:cacheprovider tests
PYTHONDONTWRITEBYTECODE=1 python3 -m coldmemory.benchmark
PYTHONDONTWRITEBYTECODE=1 python3 -m coldmemory.bench_v1
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/compaction_retention_bench.py
sha256sum -c SHA256SUMS
```

- The tests need `pytest`. To run the optional v2 spec compatibility check, set `COLDMEMORY_V2_SPEC=<V2_SPEC_PATH>` (requires `cryptography`). `-rs` shows a skipped check.
- The benchmark measures which evidence reaches the agent. It doesn't grade LLM answers. Mock recall replays training rows, so it says nothing about how well trained weights work.
- All notes, repos and planted secrets in the tests are synthetic.
- `coldmemory.bench_v1` generates a 291-file synthetic company (about 44,700 tokens across two Obsidian vaults, a Notion export and two git repos) from a fixed seed. It scores Full context, naive BM25 RAG, a tuned hybrid and ColdMemory on 100 questions in four families (paraphrase multi-hop, marked and unmarked supersession, disk grounding after edits, and 20 planted canary secrets with 20 permitted controls), plus token cost measured across all 100. `--out` also writes the corpus, questions, results and `SHA256SUMS`. Results: [docs/bench-v1.md](https://github.com/coldstack-dev/coldstack/blob/main/memory/docs/bench-v1.md). Answers quote absolute paths and the brief limit counts them, so the bench builds its corpus under `/tmp` when it is writable, ignoring `TMPDIR`. A fixed short prefix keeps the committed report reproducible on hosts with writable `/tmp`. Other temporary directory paths can change which evidence fits.
- `benchmarks/compaction_retention_bench.py` generates 20 seeded synthetic transcripts (100k to 1M characters, JSONL, Markdown and plain text) in which values change mid-session, the owner corrects and retires rules, blockers open and close, and the assistant floats wrong guesses. It checks that `coldmemory compact` keeps every final value, active rule, decision, open blocker and named file (target at least 95%), lets no superseded value, guess, retired rule or resolved blocker through (target 0%) and cuts tokens at least 8x. The engine matches fixed phrasings (`set X to Y`, `X = Y`, `X should be Y`, `Decision:`, `Blocked on:`, `Resolved:`), so the bench measures those phrasings, not every way a person states a change.
- When a long path would push evidence past the brief limit, citations become relative to a `Paths are relative to <dir>` line at the top of the answer.
- In the published synthetic run, ColdMemory passed 96 of 100 questions, including 20 of 20 on paraphrase multi-hop. When a question names one note by its title, alias or metadata and that note only links to the facts, it follows wikilinks, backlinks and shared aliases, tags and entities for up to two hops, then quotes the best-matching live lines.
- When the matching line sits deep inside a long block, such as one key in a YAML map, the quote starts at that line instead of at the top of the block.
- Direct search checks strong matches for unmarked contradictions. For linked notes, the disk backend checks pairs whose shorter title contains only terms found in the longer title. On Bench v1, 1 of 4 ties and 1 of 4 wording-based changes go unflagged.

## Verify a checkout

```sh
python -m coldmemory --help
python -m pip install --no-compile "setuptools>=70.1" -r requirements-test.txt
python -m pytest -q
```
