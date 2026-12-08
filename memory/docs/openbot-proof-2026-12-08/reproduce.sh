#!/usr/bin/env bash
set -euo pipefail

# One-command, 100% synthetic, zero-dependency reproduction script for the
# ColdMemory + OpenBot pre-turn memory proof pack (2026-12-08).
#
# Runs cleanly on Python 3.11+ with zero pip installs, zero API keys, and zero
# network access. Uses only temporary directories and cleans up on exit.
#
# Usage:
#   bash memory/docs/openbot-proof-2026-12-08/reproduce.sh
#   COLDMEMORY_FORCE_REPO=1 bash memory/docs/openbot-proof-2026-12-08/reproduce.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_MEMORY_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TMPDIR_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/cm-openbot-proof-XXXXXX")"
trap 'rm -rf "${TMPDIR_ROOT}"' EXIT

PYTHON_BIN="${COLDMEMORY_PYTHON:-}"
USE_REPO_PYTHONPATH=0

if [[ -n "${PYTHON_BIN}" ]]; then
  :
elif [[ "${COLDMEMORY_FORCE_REPO:-0}" == "1" ]]; then
  PYTHON_BIN="python3"
  USE_REPO_PYTHONPATH=1
else
  # Prefer an installed Stage-2 ColdMemory environment if available on PATH,
  # otherwise run directly against this repository's memory/ source tree.
  if command -v coldmemory >/dev/null 2>&1; then
    SHEBANG="$(head -n 1 "$(command -v coldmemory)" || true)"
    if [[ "${SHEBANG}" == "#!"* ]]; then
      CANDIDATE="${SHEBANG#\#!}"
      CANDIDATE="${CANDIDATE%% *}"
      if [[ -x "${CANDIDATE}" ]] && "${CANDIDATE}" -c "import coldmemory" >/dev/null 2>&1; then
        PYTHON_BIN="${CANDIDATE}"
      fi
    fi
  fi
  if [[ -z "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="python3"
    USE_REPO_PYTHONPATH=1
  fi
fi

if [[ "${USE_REPO_PYTHONPATH}" == "1" ]]; then
  export PYTHONPATH="${REPO_MEMORY_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
fi

export COLDMEMORY_NO_USAGE_LOG=1

"${PYTHON_BIN}" - "${TMPDIR_ROOT}" <<'PY'
import hashlib
import importlib.util
import json
import os
import stat
import statistics
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import coldmemory
from coldmemory.push import tokens

root = Path(sys.argv[1])
vault = root / "vault"
onboard_store = root / "onboard-store"
env = dict(os.environ, COLDMEMORY_NO_USAGE_LOG="1")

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

# 2. Measure 1-step vault onboarding via real CLI
t_init = time.perf_counter()
init_proc = subprocess.run(
    [
        sys.executable, "-m", "coldmemory", "init",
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

# 3. Verify OpenBot PreTurn / UserPromptSubmit hook JSON contract + live file:line recall + instant delete
hook_store = root / "hook-store"
subprocess.run(
    [
        sys.executable, "-m", "coldmemory", "decide",
        "--store", str(hook_store),
        "aurora-billing",
        aurora_decision,
    ],
    capture_output=True,
    text=True,
    env=env,
    check=True,
)
preturn_payload = json.dumps({
    "event": "PreTurn",
    "hook_event_name": "UserPromptSubmit",
    "sessionId": "openbot-repro-1",
    "session_id": "openbot-repro-1",
    "turnId": "turn-1",
    "prompt": "What did we decide on Aurora Billing?",
    "cwd": str(vault),
})
hook_proc = subprocess.run(
    [
        sys.executable, "-m", "coldmemory", "hook",
        "--store", str(hook_store),
        "--no-capture",
    ],
    input=preturn_payload,
    capture_output=True,
    text=True,
    env=env,
    check=True,
)
hook_json = json.loads(hook_proc.stdout)
hook_ctx = hook_json.get("hookSpecificOutput", {}).get("additionalContext", "")
assert "Stripe webhooks only" in hook_ctx, f"Missing decision in hook output: {hook_ctx}"
assert "aurora-billing.md:" in hook_ctx, f"Missing live file:line citation: {hook_ctx}"

# Prove instant delete: removing the decision file removes it on the next query
decision_file = hook_store / "_ledger" / "private" / "aurora-billing.md"
assert decision_file.is_file(), f"Expected ledger file at {decision_file}"
decision_file.unlink()
after_del = subprocess.run(
    [
        sys.executable, "-m", "coldmemory", "hook",
        "--store", str(hook_store),
        "--no-capture",
    ],
    input=json.dumps({
        "event": "PreTurn",
        "hook_event_name": "UserPromptSubmit",
        "sessionId": "openbot-repro-2",
        "session_id": "openbot-repro-2",
        "turnId": "turn-2",
        "prompt": "What did we decide on Aurora Billing?",
        "cwd": str(vault),
    }),
    capture_output=True,
    text=True,
    env=env,
    check=True,
)
assert "Stripe webhooks only" not in after_del.stdout, "Deleted decision leaked after rm!"

# Compute naive single-file ledger token baseline for 3,500 settled threads
ledger_lines = []
for thread_idx in range(3500):
    if thread_idx < 20:
        sid = "aurora-billing"
        when = dusty_when + timedelta(minutes=thread_idx)
        msg = f"Completed Aurora Billing webhook check {thread_idx:02d}."
    elif thread_idx < 120:
        sid = f"billing-sprint-{(thread_idx % 20) + 1:02d}"
        when = now - timedelta(minutes=thread_idx + 1)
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
    "obsidian_onboarding": {
        "wall_ms": init_wall_ms,
        "markdown_files": 50,
        "cli_first_line": init_proc.stdout.splitlines()[0] if init_proc.stdout else "",
    },
    "openbot_preturn_contract": {
        "hook_json_valid": True,
        "live_file_line_cited": True,
        "instant_rm_forget_verified": True,
        "hook_tokens": tokens(hook_ctx),
        "naive_single_md_ledger_tokens": naive_ledger_tokens,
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
    report["obsidian_onboarding"]["is_obsidian_detected"] = detected["is_obsidian"]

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
            ref=dict(stream_id="owner-rules", local_owner_file=True, rule_key=key),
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

    agent_events = []
    for thread_idx in range(3500):
        if thread_idx < 20:
            sid = "aurora-billing"
            when = dusty_when + timedelta(minutes=thread_idx)
            msg = f"Completed Aurora Billing webhook check {thread_idx:02d}."
        elif thread_idx < 120:
            sid = f"billing-sprint-{(thread_idx % 20) + 1:02d}"
            when = now - timedelta(minutes=thread_idx + 1)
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

    views_dir = ledger_dir / "views"
    archive_path = ledger_dir / "archive.sqlite"
    views = live_cards.resolve_streams(store, now)
    t_arch = time.perf_counter()
    arch_stats = cold_archive.build_cold_archive(store, archive_path, now=now, precomputed_views=views)
    archive_build_ms = round((time.perf_counter() - t_arch) * 1000.0, 2)
    hot = live_cards.materialize_views(store, views_dir, now, views=views)
    assert "aurora-billing" not in hot["streams"]
    assert stat.S_IMODE(archive_path.stat().st_mode) == 0o600

    owner_card_lines = [f'- "{rule_text}" (_ledger/private/rules/{key}.md:3)' for key, rule_text in owner_rules]
    (views_dir / "owner-card-global.txt").write_text("\n".join(owner_card_lines) + "\n", encoding="utf-8")

    snapshot = card_router.load_views(views_dir)
    cold_archive.warm_reader(archive_path, timeout_ms=25)

    turn1_pkt = card_router.route_snapshot(
        snapshot, "Hello, ready to start today's session.", turn_kind="session_start", now=now, deadline_ms=200
    )
    turn1_tokens = tokens(turn1_pkt)

    wake_times = []
    wake_pkt = ""
    for _ in range(30):
        t0 = time.perf_counter()
        wake_pkt = card_router.route_snapshot(
            snapshot, "What did we decide on Aurora Billing?", turn_kind="turn", now=now,
            deadline_ms=200, archive_path=archive_path,
        )
        wake_times.append((time.perf_counter() - t0) * 1000.0)
    wake_times.sort()
    assert "aurora-billing" in wake_pkt and "Aurora Billing.md:6" in wake_pkt

    # 500 back-to-back compactions soak
    rules_kept = 0
    max_soak_tokens = 0
    for cycle in range(1, 501):
        pkt = card_router.route_snapshot(
            snapshot, f"Post-compaction turn {cycle}: continue billing sprint work.",
            turn_kind="post_compact", max_tokens=480, now=now + timedelta(minutes=cycle), deadline_ms=150,
        )
        tok = tokens(pkt)
        max_soak_tokens = max(max_soak_tokens, tok)
        assert tok <= 480
        if all(rule_text in pkt for _, rule_text in owner_rules):
            rules_kept += 1
    assert rules_kept == 500
    store.close()

    # Live fast_hook.py -> WatchSocket subprocess benchmark (20 OpenBot PreTurn calls)
    ws = WatchSocket(demo_store).start()
    try:
        fast_times = []
        fast_hits = 0
        for run in range(20):
            t0 = time.perf_counter()
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-S", fast_hook.__file__,
                    "--store", str(demo_store), "--max-tokens", "480", "--no-capture",
                ],
                input=json.dumps({
                    "event": "PreTurn",
                    "hook_event_name": "UserPromptSubmit",
                    "sessionId": f"repro-ws-{run}",
                    "session_id": f"repro-ws-{run}",
                    "turnId": f"turn-{run}",
                    "prompt": "What did we decide on Aurora Billing?",
                    "cwd": str(vault),
                }),
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            fast_times.append((time.perf_counter() - t0) * 1000.0)
            if "Aurora Billing.md:6" in proc.stdout:
                fast_hits += 1
        fast_times.sort()
        assert fast_hits == 20, f"Expected 20/20 fast_hook hits, got {fast_hits}/20"
    finally:
        ws.close()

    report["stage2_proof"] = {
        "archive_build_ms": archive_build_ms,
        "archive_mode": "0o600",
        "coldmemory_turn1_tokens": turn1_tokens,
        "naive_single_md_ledger_tokens": naive_ledger_tokens,
        "turn1_size_reduction_x": round(naive_ledger_tokens / max(turn1_tokens, 1), 1),
        "dusty_wake_median_ms": round(statistics.median(wake_times), 3),
        "dusty_wake_tokens": tokens(wake_pkt),
        "compaction_soak_kept": f"{rules_kept}/500",
        "compaction_soak_max_tokens": max_soak_tokens,
        "fast_hook_watch_socket_hits": f"{fast_hits}/20",
        "fast_hook_watch_socket_median_ms": round(statistics.median(fast_times), 2),
        "fast_hook_watch_socket_p95_ms": round(fast_times[18], 2),
    }

report["passed"] = True
print(json.dumps(report, indent=2))
PY
