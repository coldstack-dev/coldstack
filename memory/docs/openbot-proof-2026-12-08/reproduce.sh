#!/usr/bin/env bash
set -euo pipefail

# One-command, 100% synthetic, zero-dependency ColdMemory hook and memory check
# accompanying the captured OpenBot Stage-3 receipts (2026-12-08).
#
# Runs cleanly on Python 3.11+ with zero pip installs, zero API keys, and zero
# network access. Disables Python bytecode writes (-B / PYTHONDONTWRITEBYTECODE=1),
# isolates XDG_STATE_HOME inside a temporary directory, and deletes everything on exit.
#
# Usage:
#   bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
#   COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
#   COLDMEMORY_PYTHON=/path/to/python bash memory/docs/openbot-proof-2026-12-08/reproduce.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_MEMORY_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TMPDIR_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/cm-openbot-proof-XXXXXX")"
trap 'rm -rf "${TMPDIR_ROOT}"' EXIT

unset PYTHONOPTIMIZE
unset COLD_ALLOWED_SCOPES
export PYTHONDONTWRITEBYTECODE=1
export XDG_STATE_HOME="${TMPDIR_ROOT}/xdg-state"
mkdir -p "${XDG_STATE_HOME}"
export COLDMEMORY_NO_USAGE_LOG=1

PYTHON_BIN="${COLDMEMORY_PYTHON:-}"
USE_REPO_PYTHONPATH=0

if [[ -n "${PYTHON_BIN}" ]]; then
  :
elif [[ "${COLDMEMORY_FORCE_REPO:-0}" == "1" ]]; then
  PYTHON_BIN="python3"
  USE_REPO_PYTHONPATH=1
else
  # 1. Probe active python3 first (handles venvs and env-shebang installs cleanly)
  if command -v python3 >/dev/null 2>&1 && python3 -B -c "import coldmemory.watch_socket" >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  # 2. Otherwise inspect an installed `coldmemory` CLI shebang (handles direct python and /usr/bin/env)
  elif command -v coldmemory >/dev/null 2>&1; then
    SHEBANG="$(head -n 1 "$(command -v coldmemory)" || true)"
    if [[ "${SHEBANG}" == "#!"* ]]; then
      READ_SHEBANG="${SHEBANG#\#!}"
      read -r FIRST SECOND _ <<< "${READ_SHEBANG}"
      CANDIDATE="${FIRST}"
      if [[ "$(basename "${FIRST}")" == "env" ]] && [[ -n "${SECOND:-}" ]]; then
        CANDIDATE="$(command -v "${SECOND}" 2>/dev/null || true)"
      fi
      if [[ -n "${CANDIDATE}" ]] && [[ -x "${CANDIDATE}" ]] && "${CANDIDATE}" -B -c "import coldmemory" >/dev/null 2>&1; then
        PYTHON_BIN="${CANDIDATE}"
      fi
    fi
  fi
  # 3. Fallback directly to this repository's memory/ source tree (v0.6.0)
  if [[ -z "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="python3"
    USE_REPO_PYTHONPATH=1
  fi
fi

if [[ "${USE_REPO_PYTHONPATH}" == "1" ]]; then
  export PYTHONPATH="${REPO_MEMORY_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
fi

"${PYTHON_BIN}" -B - "${TMPDIR_ROOT}" <<'PY'
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import stat
import statistics
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import coldmemory
from coldmemory.push import tokens


def check(condition: bool, message: str) -> None:
    """Explicit runtime check that cannot be stripped by Python optimization flags."""
    if not condition:
        raise RuntimeError(message)


root = Path(sys.argv[1])
vault = root / "vault"
onboard_store = root / "onboard-store"
env = dict(
    os.environ,
    COLDMEMORY_NO_USAGE_LOG="1",
    PYTHONDONTWRITEBYTECODE="1",
    XDG_STATE_HOME=str(root / "xdg-state"),
)
env.pop("PYTHONOPTIMIZE", None)
env.pop("COLD_ALLOWED_SCOPES", None)

# 1. Build 100% synthetic Obsidian vault (50 Markdown notes, YAML frontmatter, [[wikilinks]], #tags)
(vault / ".obsidian").mkdir(parents=True, exist_ok=True)
(vault / ".obsidian" / "app.json").write_text('{"useMarkdownLinks": false}\n', encoding="utf-8")

now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
dusty_when = now - timedelta(days=182)

aurora_decision = (
    "Owner decision (2026-06-12): Lock Aurora Billing to Stripe webhooks only; "
    "never store raw card numbers. See [[Pricing Model]]."
)
aurora_note = vault / "Aurora Billing.md"
aurora_note.write_text(
    "---\n"
    "title: Aurora Billing\n"
    "project: aurora-billing\n"
    "tags: [billing, payments, architecture]\n"
    "---\n"
    f"{aurora_decision}\n"
    "- Status: settled 182 days ago after security review.\n",
    encoding="utf-8",
)
os.utime(aurora_note, (dusty_when.timestamp(), dusty_when.timestamp()))

pricing_note = vault / "Pricing Model.md"
pricing_note.write_text(
    "---\n"
    "title: Pricing Model\n"
    "project: pricing-model\n"
    "tags: [billing, pricing]\n"
    "---\n"
    "Decision: Starter tier is $19/month and Pro tier is $49/month with annual invoicing.\n",
    encoding="utf-8",
)

for idx in range(1, 49):
    note_path = vault / f"Project Note {idx:02d}.md"
    note_path.write_text(
        "---\n"
        f"title: Project Note {idx:02d}\n"
        f"project: synthetic-note-{idx:02d}\n"
        "tags: [engineering, synthetic]\n"
        "---\n"
        f"Decision: synthetic component {idx:02d} uses deterministic builds and links to [[Pricing Model]].\n",
        encoding="utf-8",
    )

# 2. Measure 1-step vault onboarding via real CLI and assert actual indexed count == 50
t_init = time.perf_counter()
init_proc = subprocess.run(
    [
        sys.executable, "-B", "-m", "coldmemory", "init",
        "--store", str(onboard_store),
        "--clients", "none",
        str(vault),
    ],
    capture_output=True,
    text=True,
    env=env,
    check=True,
)
init_wall_ms = round((time.perf_counter() - t_init) * 1000.0, 2)
notes_match = re.search(r"(\d+)\s+notes", init_proc.stdout)
check(bool(notes_match and int(notes_match.group(1)) == 50), f"Expected 50 indexed notes in init output:\n{init_proc.stdout}")
cli_indexed_notes = int(notes_match.group(1))

# 3. Verify OpenBot PreTurn / UserPromptSubmit JSON contract + live file:line recall + controlled instant delete
hook_store = root / "hook-store"
control_decision = "Billing control rule: keep invoice receipts in UTC across all billing services."
subprocess.run(
    [sys.executable, "-B", "-m", "coldmemory", "decide", "--store", str(hook_store), "aurora-billing", aurora_decision],
    capture_output=True, text=True, env=env, check=True,
)
subprocess.run(
    [sys.executable, "-B", "-m", "coldmemory", "decide", "--store", str(hook_store), "billing-control", control_decision],
    capture_output=True, text=True, env=env, check=True,
)

def run_preturn_cli(store_dir: Path, session_id: str, prompt: str, timeout_s: float = 5.0):
    payload = json.dumps({
        "event": "PreTurn",
        "hook_event_name": "UserPromptSubmit",
        "sessionId": session_id,
        "session_id": session_id,
        "turnId": f"turn-{session_id}",
        "prompt": prompt,
        "cwd": str(vault),
    })
    return subprocess.run(
        [sys.executable, "-B", "-m", "coldmemory", "hook", "--local-unsigned", "--store", str(store_dir), "--max-tokens", "480", "--no-capture"],
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout_s,
        check=True,
    )

hook_proc = run_preturn_cli(hook_store, "openbot-repro-1", "What did we decide on Aurora Billing?")
hook_json = json.loads(hook_proc.stdout)
hook_out = hook_json.get("hookSpecificOutput", {})
check(hook_out.get("hookEventName") == "UserPromptSubmit", f"Unexpected hookEventName: {hook_out.get('hookEventName')!r}")
hook_ctx = hook_out.get("additionalContext", "")
check("Stripe webhooks only" in hook_ctx, f"Missing target decision in hook output: {hook_ctx}")
check("aurora-billing.md:" in hook_ctx, f"Missing live file:line citation: {hook_ctx}")
check("keep invoice receipts in UTC" in hook_ctx, f"Missing control decision before delete: {hook_ctx}")

# Prove instant delete with control: remove aurora-billing.md, require parsed JSON with control present and deleted decision + citation absent
decision_file = hook_store / "_ledger" / "private" / "aurora-billing.md"
check(decision_file.is_file(), f"Expected ledger file at {decision_file}")
decision_file.unlink()
after_del = run_preturn_cli(hook_store, "openbot-repro-2", "What did we decide on Aurora Billing?")
after_del_json = json.loads(after_del.stdout)
after_del_out = after_del_json.get("hookSpecificOutput", {})
check(after_del_out.get("hookEventName") == "UserPromptSubmit", f"Unexpected post-delete hookEventName: {after_del_out.get('hookEventName')!r}")
after_del_ctx = after_del_out.get("additionalContext", "")
check("Stripe webhooks only" not in after_del_ctx, f"Deleted decision text leaked after rm: {after_del_ctx}")
check("aurora-billing.md" not in after_del_ctx, f"Stale aurora-billing.md citation leaked after rm: {after_del_ctx}")
check("keep invoice receipts in UTC" in after_del_ctx, f"Control decision missing after rm: {after_del_ctx}")
check("billing-control.md:" in after_del_ctx, f"Control citation missing after rm: {after_del_ctx}")

# Timed subprocess budget checks reporting injection, independent wall compliance, and timely injections separately
def bench_hook_budgets(cmd, session_prefix: str, prompt: str, expected_substr: str, runs: int = 20):
    results = []
    for budget_ms in (50, 100):
        times = []
        injected = 0
        within_wall = 0
        timely_injected = 0
        misses = {"timeout": 0, "nonzero_exit": 0, "empty_stdout": 0, "missing_citation": 0}
        for run in range(runs):
            payload = json.dumps({
                "event": "PreTurn",
                "hook_event_name": "UserPromptSubmit",
                "sessionId": f"{session_prefix}-{budget_ms}-{run}",
                "session_id": f"{session_prefix}-{budget_ms}-{run}",
                "turnId": f"t-{run}",
                "prompt": prompt,
                "cwd": str(vault),
            })
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    cmd, input=payload, capture_output=True, text=True, env=env, timeout=budget_ms / 1000.0
                )
                dt = (time.perf_counter() - t0) * 1000.0
                times.append(dt)
                if dt <= budget_ms:
                    within_wall += 1
                if proc.returncode != 0:
                    misses["nonzero_exit"] += 1
                elif not proc.stdout.strip():
                    misses["empty_stdout"] += 1
                else:
                    parsed = json.loads(proc.stdout)
                    ctx = parsed.get("hookSpecificOutput", {}).get("additionalContext", "")
                    if expected_substr in ctx:
                        injected += 1
                        if dt <= budget_ms:
                            timely_injected += 1
                    else:
                        misses["missing_citation"] += 1
            except subprocess.TimeoutExpired:
                times.append((time.perf_counter() - t0) * 1000.0)
                misses["timeout"] += 1
        times.sort()
        results.append({
            "budget_ms": budget_ms,
            "runs": runs,
            "injected": injected,
            "injection_rate_pct": round(injected / runs * 100.0, 1),
            "within_wall_budget": within_wall,
            "within_wall_budget_pct": round(within_wall / runs * 100.0, 1),
            "timely_injected": timely_injected,
            "timely_injected_pct": round(timely_injected / runs * 100.0, 1),
            "miss_reasons": misses,
            "median_ms": round(statistics.median(times), 2),
            "p95_ms": round(times[int(runs * 0.95) - 1], 2),
            "min_ms": round(times[0], 2),
            "max_ms": round(times[-1], 2),
        })
    return results

# Compute naive single-file ledger estimated token baseline for 3,520 threads (20 hot + 3,500 settled)
ledger_lines = []
for i in range(1, 21):
    sid = f"billing-sprint-{i:02d}"
    when = now - timedelta(minutes=i * 5)
    ledger_lines.append(f"- [{when.strftime('%Y-%m-%d')}] {sid}: Completed active billing sprint kickoff {i:02d}.")
for thread_idx in range(3500):
    if thread_idx < 20:
        sid = "aurora-billing"
        when = dusty_when + timedelta(minutes=thread_idx)
        msg = f"Completed Aurora Billing webhook check {thread_idx:02d}."
    elif thread_idx < 120:
        sid = f"billing-sprint-{(thread_idx % 20) + 1:02d}"
        when = now - timedelta(minutes=thread_idx + 100)
        msg = f"Completed billing sprint formatting task {thread_idx:03d}."
    else:
        sid = f"settled-project-{(thread_idx % 180) + 1:03d}"
        when = now - timedelta(days=3 + (thread_idx % 160))
        msg = f"Completed settled milestone {thread_idx:04d} for {sid} with passing CI verification."
    ledger_lines.append(f"- [{when.strftime('%Y-%m-%d')}] {sid}: {msg}")
naive_ledger_tokens = tokens("# Giant Single-File Project Ledger\n\n" + "\n".join(ledger_lines) + "\n")

report = {
    "coldmemory_version": coldmemory.__version__,
    "stage2_modules_available": False,
    "token_accounting_note": "Token counts are estimated tokens from coldmemory.push.tokens (character/word heuristic).",
    "obsidian_onboarding": {
        "wall_ms": init_wall_ms,
        "cli_indexed_notes": cli_indexed_notes,
        "cli_first_line": init_proc.stdout.splitlines()[0] if init_proc.stdout else "",
    },
    "openbot_preturn_contract": {
        "hook_json_valid": True,
        "live_file_line_cited": True,
        "instant_rm_forget_verified_with_control": True,
        "stale_citation_absent_after_rm": True,
        "hook_estimated_tokens": tokens(hook_ctx),
        "naive_single_md_ledger_estimated_tokens": naive_ledger_tokens,
    },
}

# 4. Run full Stage-2 proof suite automatically when Stage-2 modules are installed
has_stage2 = all(
    importlib.util.find_spec(f"coldmemory.{mod}") is not None
    for mod in ("card_router", "cold_archive", "event_log", "fast_hook", "live_cards", "obsidian_vault", "watch_socket")
)

if has_stage2:
    from coldmemory import card_router, cold_archive, fast_hook, live_cards, obsidian_vault
    from coldmemory.event_log import EventStore
    from coldmemory.watch_socket import WatchSocket

    report["stage2_modules_available"] = True
    detected = obsidian_vault.detect_obsidian_vault(vault)
    check(detected["is_obsidian"] is True, f"Expected is_obsidian=True, got {detected}")
    check(detected["markdown_files"] == 50, f"Expected 50 markdown files, got {detected}")
    report["obsidian_onboarding"]["is_obsidian_detected"] = detected["is_obsidian"]
    report["obsidian_onboarding"]["markdown_files"] = detected["markdown_files"]

    demo_store = root / "demo-store"
    store = EventStore(demo_store)
    ledger_dir = demo_store / "_ledger" / "private"
    rules_dir = ledger_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)

    owner_rules = [
        ("plain-english", "Always reply in plain English with short concrete steps."),
        ("zero-card-storage", "Never store raw payment card numbers in application databases."),
        ("verify-before-merge", "Run automated tests and verify outputs before merging any branch."),
    ]
    rule_events, rule_spans = [], []
    for key, rule_text in owner_rules:
        rfile = rules_dir / f"{key}.md"
        content = f"# Rule: {key}\n\n{rule_text}\n"
        rfile.write_text(content, encoding="utf-8")
        raw = content.encode("utf-8")
        line_raw = rule_text.encode("utf-8")
        lo = raw.index(line_raw)
        eid = f"rule-{key}"
        rule_events.append(dict(
            eid=eid, fid="owner", native_id=eid, revision="1", tier=0,
            event_time=(now - timedelta(days=5)).isoformat(), kind="rule", text=rule_text,
            ref=dict(stream_id="decisions:global", local_owner_file=True, scope="global", rule_key=f"owner-memory:{key}"),
        ))
        rule_spans.append(dict(
            sid=eid, eid=eid, source_path=str(rfile),
            byte_lo=lo, byte_hi=lo + len(line_raw), line_lo=3, line_hi=3,
            sha256=hashlib.sha256(line_raw).hexdigest(),
        ))
    store.checkpoint(dict(fid="owner"), rule_events, rule_spans)

    aurora_raw = aurora_note.read_bytes()
    aurora_line_raw = aurora_decision.encode("utf-8")
    aurora_lo = aurora_raw.index(aurora_line_raw)
    store.checkpoint(
        dict(fid="owner"),
        [dict(
            eid="aurora-billing-decision", fid="owner", native_id="aurora-billing-decision",
            revision="1", tier=0, event_time=dusty_when.isoformat(), kind="decision",
            text=aurora_decision, ref=dict(stream_id="aurora-billing", local_owner_file=True),
        )],
        [dict(
            sid="aurora-billing-decision", eid="aurora-billing-decision", source_path=str(aurora_note),
            byte_lo=aurora_lo, byte_hi=aurora_lo + len(aurora_line_raw), line_lo=6, line_hi=6,
            sha256=hashlib.sha256(aurora_line_raw).hexdigest(),
        )],
    )
    vault_scan = obsidian_vault.scan_obsidian_vault(store, vault)
    check(vault_scan["files_scanned"] == 50, f"Expected 50 scanned files, got {vault_scan}")
    report["obsidian_onboarding"]["vault_wikilinks"] = vault_scan["wikilinks"]

    hot_events, hot_spans = [], []
    for i in range(1, 21):
        sid = f"billing-sprint-{i:02d}"
        dtext = f"Decision: billing sprint {i:02d} updates invoice PDF spacing for Q4."
        p = ledger_dir / f"{sid}.md"
        p.write_text(dtext + "\n", encoding="utf-8")
        b = dtext.encode("utf-8")
        hot_events.append(dict(
            eid=f"hot-billing-{i:02d}", fid="owner", native_id=f"hot-billing-{i:02d}",
            revision="1", tier=0, event_time=(now - timedelta(minutes=i * 15)).isoformat(),
            kind="decision", text=dtext, ref=dict(stream_id=sid, local_owner_file=True),
        ))
        hot_spans.append(dict(
            sid=f"hot-billing-{i:02d}", eid=f"hot-billing-{i:02d}", source_path=str(p),
            byte_lo=0, byte_hi=len(b), line_lo=1, line_hi=1, sha256=hashlib.sha256(b).hexdigest(),
        ))
    for i in range(1, 101):
        sid = f"active-service-{i:03d}"
        dtext = f"Decision: active service {i:03d} deploys through CI health checks."
        p = ledger_dir / f"{sid}.md"
        p.write_text(dtext + "\n", encoding="utf-8")
        b = dtext.encode("utf-8")
        hot_events.append(dict(
            eid=f"hot-svc-{i:03d}", fid="owner", native_id=f"hot-svc-{i:03d}",
            revision="1", tier=0, event_time=(now - timedelta(hours=i + 1)).isoformat(),
            kind="decision", text=dtext, ref=dict(stream_id=sid, local_owner_file=True),
        ))
        hot_spans.append(dict(
            sid=f"hot-svc-{i:03d}", eid=f"hot-svc-{i:03d}", source_path=str(p),
            byte_lo=0, byte_hi=len(b), line_lo=1, line_hi=1, sha256=hashlib.sha256(b).hexdigest(),
        ))
    store.checkpoint(dict(fid="owner"), hot_events, hot_spans)

    # 3,520 distinct agent threads (20 active hot billing sprint threads + 3,500 settled threads)
    agent_events = []
    for i in range(1, 21):
        sid = f"billing-sprint-{i:02d}"
        when = now - timedelta(minutes=i * 5)
        msg = f"Completed active billing sprint kickoff {i:02d}."
        agent_events.append(dict(
            eid=f"hot-thread-{i:02d}", fid="agents", native_id=f"hot-thread-{i:02d}",
            revision="1", tier=2, event_time=when.isoformat(), thread_id=f"t-hot-{i:02d}",
            provider="codex", actor_kind="agent", kind="milestone", text=msg,
            ref=dict(stream_id=sid, thread_title=f"{sid}: {msg}"),
        ))
    for thread_idx in range(3500):
        if thread_idx < 20:
            sid = "aurora-billing"
            when = dusty_when + timedelta(minutes=thread_idx)
            msg = f"Completed Aurora Billing webhook check {thread_idx:02d}."
        elif thread_idx < 120:
            sid = f"billing-sprint-{(thread_idx % 20) + 1:02d}"
            when = now - timedelta(minutes=thread_idx + 100)
            msg = f"Completed billing sprint formatting task {thread_idx:03d}."
        else:
            sid = f"settled-project-{(thread_idx % 180) + 1:03d}"
            when = now - timedelta(days=3 + (thread_idx % 160))
            msg = f"Completed settled milestone {thread_idx:04d} for {sid} with passing CI verification."
        agent_events.append(dict(
            eid=f"thread-{thread_idx:04d}", fid="agents", native_id=f"thread-{thread_idx:04d}",
            revision="1", tier=2, event_time=when.isoformat(), thread_id=f"t-{thread_idx:04d}",
            provider="codex", actor_kind="agent", kind="milestone", text=msg,
            ref=dict(stream_id=sid, thread_title=f"{sid}: {msg}"),
        ))
    store.checkpoint(dict(fid="agents"), agent_events)
    distinct_threads = store.db.execute("SELECT count(DISTINCT thread_id) FROM event WHERE tier=2").fetchone()[0]
    check(distinct_threads == 3520, f"Expected 3520 distinct threads, got {distinct_threads}")

    views_dir = ledger_dir / "views"
    archive_path = ledger_dir / "archive.sqlite"
    views = live_cards.resolve_streams(store, now)
    t_arch = time.perf_counter()
    arch_stats = cold_archive.build_cold_archive(store, archive_path, now=now, precomputed_views=views)
    archive_build_ms = round((time.perf_counter() - t_arch) * 1000.0, 2)
    hot = live_cards.materialize_views(store, views_dir, now, views=views)
    check(arch_stats["cards"] >= 300, f"Expected >=300 archive cards, got {arch_stats}")
    check(arch_stats["archived_cards"] >= 1, f"Expected >=1 archived card, got {arch_stats}")
    check(arch_stats["bytes"] == archive_path.stat().st_size, f"Archive byte size mismatch: {arch_stats}")
    check(stat.S_IMODE(archive_path.stat().st_mode) == 0o600, "Archive file mode is not 0o600")
    with sqlite3.connect(archive_path) as conn:
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='archive_fts'").fetchone()
    check(
        bool(row and row[0] and re.match(r"^\s*create\s+virtual\s+table\b.*\busing\s+fts5\b", row[0], re.I | re.S)),
        f"archive_fts is not an FTS5 virtual table: {row}",
    )
    check("aurora-billing" not in hot["streams"], "aurora-billing must be archived, not in hot view")

    # Verify materialize_views natively wrote all 3 owner rules into owner-card-global.txt
    materialized_owner = (views_dir / "owner-card-global.txt").read_text(encoding="utf-8")
    for _, rule_text in owner_rules:
        check(rule_text in materialized_owner, f"materialize_views dropped owner rule: {rule_text!r}")

    snapshot = card_router.load_views(views_dir)
    cold_archive.warm_reader(archive_path, timeout_ms=25)

    turn1_pkt = card_router.route_snapshot(
        snapshot, "Hello, ready to start today's session.", turn_kind="session_start", now=now, deadline_ms=200
    )
    turn1_tokens = tokens(turn1_pkt)

    # Verify card #1 = aurora-billing and live Aurora Billing.md:6 citation on ALL 30 wake runs
    wake_times = []
    wake_pkt = ""
    for run_idx in range(30):
        t0 = time.perf_counter()
        pkt = card_router.route_snapshot(
            snapshot, "What did we decide on Aurora Billing?", turn_kind="turn", now=now,
            deadline_ms=200, archive_path=archive_path,
        )
        wake_times.append((time.perf_counter() - t0) * 1000.0)
        card_headers = [ln.split(" (", 1)[0] for ln in pkt.splitlines() if " (" in ln and not ln.startswith("- ")]
        check(bool(card_headers and card_headers[0] == "aurora-billing"), f"run {run_idx}: expected card #1 aurora-billing, got {card_headers}")
        check(aurora_decision in pkt and "Aurora Billing.md:6" in pkt, f"run {run_idx}: missing Aurora Billing.md:6")
        wake_pkt = pkt
    wake_times.sort()

    # Real 500-compaction soak: per-cycle checkpoint + native materialize_views (NO manual owner-card rewrite) + load_views + post_compact route
    soak_root = root / "soak-store"
    soak_store = EventStore(soak_root)
    soak_ledger = soak_root / "_ledger" / "private"
    soak_rules_dir = soak_ledger / "rules"
    soak_rules_dir.mkdir(parents=True, exist_ok=True)
    soak_events, soak_spans = [], []
    for key, rule_text in owner_rules:
        rf = soak_rules_dir / f"{key}.md"
        rf.write_text(rule_text + "\n", encoding="utf-8")
        b = rule_text.encode("utf-8")
        soak_events.append(dict(
            eid=f"s-rule-{key}", fid="owner", native_id=f"s-rule-{key}", revision="1", tier=0,
            event_time=(now - timedelta(days=5)).isoformat(), kind="rule", text=rule_text,
            ref=dict(stream_id="decisions:global", local_owner_file=True, scope="global", rule_key=f"owner-memory:{key}"),
        ))
        soak_spans.append(dict(
            sid=f"s-rule-{key}", eid=f"s-rule-{key}", source_path=str(rf),
            byte_lo=0, byte_hi=len(b), line_lo=1, line_hi=1, sha256=hashlib.sha256(b).hexdigest(),
        ))
    active_decision = "Decision: harbor-billing keeps nightly settlement exports in UTC."
    af = soak_ledger / "harbor-billing.md"
    af.write_text(active_decision + "\n", encoding="utf-8")
    ab = active_decision.encode("utf-8")
    soak_events.append(dict(
        eid="s-active", fid="owner", native_id="s-active", revision="1", tier=0,
        event_time=(now - timedelta(days=1)).isoformat(), kind="decision", text=active_decision,
        ref=dict(stream_id="harbor-billing", local_owner_file=True),
    ))
    soak_spans.append(dict(
        sid="s-active", eid="s-active", source_path=str(af),
        byte_lo=0, byte_hi=len(ab), line_lo=1, line_hi=1, sha256=hashlib.sha256(ab).hexdigest(),
    ))
    soak_store.checkpoint(dict(fid="owner"), soak_events, soak_spans)
    soak_views_dir = soak_ledger / "views"

    rules_kept = 0
    active_kept = 0
    max_soak_tokens = 0
    for cycle in range(1, 501):
        when = now - timedelta(hours=10) + timedelta(minutes=cycle)
        soak_store.checkpoint(
            dict(fid="agents"),
            [dict(
                eid=f"compact-{cycle:03d}", fid="agents", native_id=f"compact-{cycle:03d}",
                revision="1", tier=2, event_time=when.isoformat(), thread_id=f"compact-t-{cycle:03d}",
                provider="codex", actor_kind="agent", kind="milestone",
                text=f"Compaction cycle {cycle:03d} settled harbor-billing export batch.",
                ref=dict(stream_id="harbor-billing", thread_title=f"harbor-billing: compaction {cycle:03d}"),
            )],
        )
        live_cards.materialize_views(soak_store, soak_views_dir, now)
        reloaded = card_router.load_views(soak_views_dir)
        pkt = card_router.route_snapshot(
            reloaded, "harbor-billing nightly settlement exports status",
            turn_kind="post_compact", max_tokens=480, now=now + timedelta(minutes=cycle), deadline_ms=150,
        )
        tok = tokens(pkt)
        max_soak_tokens = max(max_soak_tokens, tok)
        check(tok <= 480, f"cycle {cycle} exceeded 480 estimated tokens: {tok}")
        if all(rule_text in pkt for _, rule_text in owner_rules):
            rules_kept += 1
        if active_decision in pkt:
            active_kept += 1
    check(rules_kept == 500 and active_kept == 500, f"Soak mismatch: rules={rules_kept}, active={active_kept}")
    soak_store.close()
    store.close()

    # Verify cold CLI baseline can actually recall Aurora Billing.md:6 with a generous timeout before timing tight budgets
    cold_cli_cmd = [sys.executable, "-B", "-m", "coldmemory", "hook", "--local-unsigned", "--store", str(demo_store), "--max-tokens", "480", "--no-capture"]
    sanity_proc = subprocess.run(
        cold_cli_cmd,
        input=json.dumps({
            "event": "PreTurn",
            "hook_event_name": "UserPromptSubmit",
            "sessionId": "repro-cold-sanity",
            "session_id": "repro-cold-sanity",
            "turnId": "t-sanity",
            "prompt": "What did we decide on Aurora Billing?",
            "cwd": str(vault),
        }),
        capture_output=True, text=True, env=env, timeout=5.0, check=True,
    )
    sanity_out = json.loads(sanity_proc.stdout).get("hookSpecificOutput", {})
    check(sanity_out.get("hookEventName") == "UserPromptSubmit", f"Cold CLI sanity wrong hookEventName: {sanity_out}")
    check("Aurora Billing.md:6" in sanity_out.get("additionalContext", ""), f"Cold CLI sanity missed Aurora Billing.md:6: {sanity_out}")

    # Timed cold CLI baseline BEFORE WatchSocket starts (uses --local-unsigned to route views + archive)
    cold_cli_budgets = bench_hook_budgets(
        cold_cli_cmd,
        "repro-cold", "What did we decide on Aurora Billing?", "Aurora Billing.md:6",
    )

    # Timed fast_hook.py -> WatchSocket subprocess benchmark (50 ms and 100 ms); pass criteria require timely injections
    ws = WatchSocket(demo_store).start()
    try:
        fast_budgets = bench_hook_budgets(
            [sys.executable, "-I", "-S", "-B", fast_hook.__file__, "--store", str(demo_store), "--max-tokens", "480", "--no-capture"],
            "repro-ws", "What did we decide on Aurora Billing?", "Aurora Billing.md:6",
        )
        check(fast_budgets[0]["timely_injected"] >= 15, f"Insufficient timely 50ms injections: {fast_budgets[0]}")
        check(fast_budgets[1]["timely_injected"] >= 18, f"Insufficient timely 100ms injections: {fast_budgets[1]}")
    finally:
        ws.close()

    report["stage2_proof"] = {
        "distinct_threads": distinct_threads,
        "total_streams_indexed": arch_stats["cards"],
        "archived_cards": arch_stats["archived_cards"],
        "archive_build_ms": archive_build_ms,
        "archive_bytes": arch_stats["bytes"],
        "archive_mode": "0o600",
        "archive_fts5_table": "archive_fts",
        "coldmemory_turn1_estimated_tokens": turn1_tokens,
        "naive_single_md_ledger_estimated_tokens": naive_ledger_tokens,
        "turn1_size_reduction_x": round(naive_ledger_tokens / max(turn1_tokens, 1), 1),
        "dusty_wake_all_30_ranked_first_with_citation": True,
        "dusty_wake_median_ms": round(statistics.median(wake_times), 3),
        "dusty_wake_estimated_tokens": tokens(wake_pkt),
        "compaction_soak_mode": "per-cycle EventStore checkpoint + native materialize_views (no manual owner-card rewrite) + load_views + post_compact route",
        "compaction_soak_owner_rules_kept": f"{rules_kept}/500",
        "compaction_soak_active_decision_kept": f"{active_kept}/500",
        "compaction_soak_max_estimated_tokens": max_soak_tokens,
        "fast_hook_watch_socket_budgets": fast_budgets,
        "cold_cli_baseline_budgets": cold_cli_budgets,
    }
else:
    report["openbot_preturn_contract"]["cold_cli_baseline_budgets"] = bench_hook_budgets(
        [sys.executable, "-B", "-m", "coldmemory", "hook", "--local-unsigned", "--store", str(hook_store), "--max-tokens", "480", "--no-capture"],
        "repro-v060-cold", "What did we decide on Aurora Billing?", "billing-control.md:",
    )

report["passed"] = True
print(json.dumps(report, indent=2))
PY
