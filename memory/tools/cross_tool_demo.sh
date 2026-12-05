#!/usr/bin/env bash
# Usage: tools/cross_tool_demo.sh [empty-dir]
# Claude Code and Codex share one ColdMemory vault: write, recall, supersede, delete.
# Uses throwaway --mcp-config / -c overrides; never edits either client's settings.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
D=$(realpath "${1:-$(mktemp -d)}")
mkdir -p "$D"
N=$(find "$D" -mindepth 1 -maxdepth 1 -printf x)
[ -z "$N" ] || { echo "$D must be an empty directory" >&2; exit 2; }
V=$D/vault S=$D/store Q='When does the Kestrel nightly backup run?'
mkdir -p "$V" && mkdir -m 700 "$S"
printf '# Onboarding\n\nNew engineers pair for one week before taking on-call.\n' > "$V/onboarding.md"
PYTHONPATH=$ROOT python3 -m coldmemory compile --store "$S" --id demo --source "obsidian:$V"
ARGS=$(python3 -c 'import json,sys; print(json.dumps(["-m","coldmemory.mcp_server","--store",sys.argv[1],"--scope","private","--local-unsigned"]))' "$S")
toml() { python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1]),ensure_ascii=False).replace("\x7f","\\u007f"))' "$1"; }
TOML_ARGS=$(toml "$ARGS")
ROOT_Q=$(toml "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$ROOT")")
python3 -c 'import json,sys
json.dump({"mcpServers":{"coldmemory":{"command":"python3","args":json.loads(sys.argv[1]),"env":{"PYTHONPATH":sys.argv[2]}}}},open(sys.argv[3],"w"))' "$ARGS" "$ROOT" "$D/mcp.json"

claude_run() {  # $1 step name, $2 allowed tools, $3 prompt
  (cd "$V" && claude -p ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} --strict-mcp-config --mcp-config "$D/mcp.json" \
    --allowedTools "$2,mcp__coldmemory__memory_ask" --output-format stream-json --verbose "$3") > "$D/$1.jsonl"
  python3 -c 'import json,sys
ids=set()
for l in open(sys.argv[1]):
    for c in (json.loads(l).get("message") or {}).get("content") or []:
        if not isinstance(c,dict): continue
        if c.get("type")=="tool_use" and c["name"]=="mcp__coldmemory__memory_ask":
            if c["input"].get("query")!=sys.argv[2]: sys.exit("FAIL: memory_ask asked %r" % c["input"].get("query"))
            ids.add(c["id"])
        if c.get("type")=="tool_result" and c["tool_use_id"] in ids and not c.get("is_error"):
            print("".join(x.get("text","") for x in c["content"]) if isinstance(c["content"],list) else c["content"])' "$D/$1.jsonl" "$Q" > "$D/$1.out"
}
codex_run() {  # $1 step name, $2 sandbox, $3 prompt
  codex exec --json --ephemeral --skip-git-repo-check -s "$2" -C "$V" ${CODEX_MODEL:+-m "$CODEX_MODEL"} \
    -c 'mcp_servers.coldmemory.command="python3"' -c "mcp_servers.coldmemory.args=$TOML_ARGS" \
    -c "mcp_servers.coldmemory.env={PYTHONPATH=$ROOT_Q}" \
    -c 'mcp_servers.coldmemory.default_tools_approval_mode="approve"' "$3" < /dev/null > "$D/$1.jsonl" 2> "$D/$1.err"
  python3 -c 'import json,sys
for l in open(sys.argv[1]):
    i=json.loads(l).get("item") or {}
    if (i.get("type"), i.get("server"), i.get("tool")) != ("mcp_tool_call", "coldmemory", "memory_ask"): continue
    if (i.get("arguments") or {}).get("query")!=sys.argv[2]: sys.exit("FAIL: memory_ask asked %r" % (i.get("arguments") or {}).get("query"))
    if (i.get("status"), i.get("error")) == ("completed", None):
        print("".join(c.get("text","") for c in i["result"]["content"]))' "$D/$1.jsonl" "$Q" > "$D/$1.out"
}
step() { local t; t=$(date +%s%N); "$@"; echo "== $2 ($(( ($(date +%s%N)-t)/1000000 )) ms)"; cat "$D/$2.out"; }
expect() { grep -qF -- "$2" "$D/$1.out" || { echo "FAIL: $1 lacks $2"; exit 1; }; }
reject() { ! grep -qiF -- "$2" "$D/$1.out" || { echo "FAIL: $1 still recalls $2"; exit 1; }; }
superseded() {
  python3 -c 'import re,sys
L=open(sys.argv[1]).read().splitlines()
cite=[i for i,l in enumerate(L) if re.match(r"- (.*/)?vault/kestrel-backup-v2\.md:6 ",l)]
ok=any(i+1<len(L) and L[i+1].strip()=="\"The Kestrel nightly backup now runs at 03:15 UTC on the Fjord cluster.\"" for i in cite)
ok&=any(re.fullmatch(r"- (.*/)?vault/kestrel-backup\.md is out of date\. Replaced by: (.*/)?vault/kestrel-backup-v2\.md",l) for l in L)
ok&=not any(re.match(r"- (.*/)?vault/kestrel-backup\.md:\d",l) or "runs at 02:40 UTC" in l for l in L)
sys.exit(0 if ok else "FAIL: "+sys.argv[1]+" is not v2-cited with the old note only stale")' "$D/$1.out"
}
only_rm() {
  python3 -c 'import json,sys
cmds=[c["input"].get("command") for l in open(sys.argv[1]) for c in (json.loads(l).get("message") or {}).get("content") or []
      if isinstance(c,dict) and c.get("type")=="tool_use" and c["name"]=="Bash"]
sys.exit(0 if cmds==["rm kestrel-backup.md kestrel-backup-v2.md"] else "FAIL: Claude ran %r" % cmds)' "$D/$1.jsonl"
}
ASK="Call the coldmemory memory_ask tool with query '$Q' and print its output verbatim."

step claude_run 1-claude-write Write "Create kestrel-backup.md in the current directory with these three lines: '# Kestrel backup schedule', an empty line, 'The Kestrel nightly backup runs at 02:40 UTC on the Fjord cluster.' Then: $ASK"
expect 1-claude-write 'kestrel-backup.md:3'
step codex_run 2-codex-recall read-only "Do not read files or run shell commands. $ASK"
expect 2-codex-recall 'kestrel-backup.md:3'; expect 2-codex-recall '02:40 UTC'
step codex_run 3-codex-supersede workspace-write "Create kestrel-backup-v2.md in the current directory with exactly: a frontmatter block containing 'supersedes: \"[[kestrel-backup]]\"', then '# Kestrel backup schedule v2', an empty line, 'The Kestrel nightly backup now runs at 03:15 UTC on the Fjord cluster.' Do not change other files. Then: $ASK"
grep -qxF 'supersedes: "[[kestrel-backup]]"' "$V/kestrel-backup-v2.md" || { echo "FAIL: no supersedes link"; exit 1; }
superseded 3-codex-supersede
step claude_run 4-claude-recall Read "$ASK"
superseded 4-claude-recall
step claude_run 5-claude-delete 'Bash(rm kestrel-backup.md kestrel-backup-v2.md)' "Run exactly this command: rm kestrel-backup.md kestrel-backup-v2.md
Then: $ASK"
only_rm 5-claude-delete
[ ! -e "$V/kestrel-backup.md" ] && [ ! -e "$V/kestrel-backup-v2.md" ] || { echo "FAIL: notes not deleted"; exit 1; }
step codex_run 6-codex-forgot read-only "Do not read files or run shell commands. $ASK"
for s in 5-claude-delete 6-codex-forgot; do expect $s 'No verified match'; reject $s kestrel; done
echo "PASS: written by Claude Code, recalled by Codex, superseded, deleted and forgotten by both ($D)"
