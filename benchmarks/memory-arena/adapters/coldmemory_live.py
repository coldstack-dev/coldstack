"""ColdMemory, run live: rules go into the Keyed Decision Ledger, the watcher pass syncs them into the event log,
live cards and the cold archive, and the card router answers. Notes are compiled when they change and answered
by the MCP memory_ask tool, which reads the disk on every call and also returns the rule packet. Cold queries run
the real `coldmemory hook` process. Every child process gets its own state folder and never writes the
user's usage log."""

import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta

from . import REPO, Adapter

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from coldmemory import card_router, gauntlet, ledger, watch_cmd
from coldmemory.bench_v1 import _CITE as SOURCE
from coldmemory.bench_v1 import BRIEF_WORDS
from coldmemory.benchmark import Client, tokens

DAYS_BACK = 181
MAX_TOKENS = 495
WARMUP_PROMPT = "Let us keep going on the project from where we left off."
CITE = re.compile(r'^- "(.*)" \((.+?):(\d+)(?:-(\d+))?\)', re.MULTILINE)


class ColdMemory(Adapter):
    name = "ColdMemory"

    def __init__(self, work):
        super().__init__(work)
        self.store = self.work / "store"
        self.folder = ledger.book(self.store, "private")
        ledger._mkdir(self.folder)
        self.start = datetime.now(UTC).replace(microsecond=0) - timedelta(days=DAYS_BACK)
        self.passes = 0
        self.compiled = None
        self.client = None
        self.env = gauntlet._hook_env(self.work / "state")

    def rule(self, event):
        if event["kind"] == "rule_retract":
            ledger.forget(self.folder, event["key"])
            return
        when = self.start + timedelta(days=event["day"])
        ledger.decide(self.folder, event["key"], event["text"], source="arena", decided=when.isoformat())

    def _notes(self):
        notes = self.work / "notes"
        return tuple(sorted(str(p) for p in notes.rglob("*.md"))) if notes.is_dir() else ()

    def sync(self):
        self.passes += 1
        watch_cmd._live_views_pass({"folder": self.folder, "db": self.work / "absent.sqlite", "roots": ()}, self.passes)
        notes = self._notes()
        if notes and notes != self.compiled:
            subprocess.run([sys.executable, "-m", "coldmemory", "compile", "--store", str(self.store), "--id", "notes",
                            "--source", f"obsidian:{self.work / 'notes'}"], cwd=REPO, check=True,
                           capture_output=True, text=True, timeout=300, env=self.env)
            self.compiled = notes
            self.close()
            self.client = Client(self.store, "--backend", "disk", env=self.env)

    def _rule_packet(self, text):
        cites = []
        for quote, path, first, last in CITE.findall(text):
            cites.append((path, int(first), int(last or first), quote))
        return text, cites

    def roots(self):
        return [self.work, self.work / "notes", self.store]

    def query(self, prompt, kind):
        if kind == "rule":
            archive = self.folder / "archive.sqlite"
            return self._rule_packet(card_router.route_prompt(
                self.folder / "views", prompt, turn_kind="first_turn", max_tokens=MAX_TOKENS,
                archive_path=archive if archive.is_file() else None))
        text = self.client.call("memory_ask", query=prompt, max_words=BRIEF_WORDS)
        sources = [(m[1], int(m[2]), int(m[3] or m[2]), m[4]) for m in SOURCE.finditer(text)]
        return text, self._rule_packet(text)[1] + sources

    def after_compaction(self, prompt):
        """One session that ends here: an earlier prompt, then the real PreCompact, PostCompact and
        SessionStart(compact) hooks, then the next prompt. The answer is what the last three inject. Each event
        is its own `coldmemory hook` process sharing one session state, as in Claude Code. Capture is off, so no
        transcript or prompt is saved."""
        session = "arena-reset"
        with tempfile.TemporaryDirectory(dir=self.work) as state:
            events = [gauntlet._prompt_event("claude", session, WARMUP_PROMPT),
                      {"hook_event_name": "PreCompact", "session_id": session, "cwd": str(self.work),
                       "trigger": "auto"},
                      {"hook_event_name": "PostCompact", "session_id": session, "cwd": str(self.work)},
                      gauntlet._start_event("claude", session, "compact", self.work),
                      gauntlet._prompt_event("claude", session, prompt)]
            packets = [gauntlet._run_hook(self.store, "claude", event, state, max_tokens=MAX_TOKENS + 5)[0]
                       for event in events]
        return self._rule_packet("\n".join(packets[-3:]))

    def cold_query(self, prompt, kind):
        if kind != "rule":
            raise ValueError("cold queries are measured on rule prompts")
        with tempfile.TemporaryDirectory(dir=self.work) as state:
            event = gauntlet._prompt_event("claude", "arena-cold", prompt)
            packet, ms = gauntlet._run_hook(self.store, "claude", event, state, max_tokens=MAX_TOKENS + 5)
        return self._rule_packet(packet), ms

    def schema_tokens(self):
        import json
        with Client(self.store, "--backend", "disk", env=self.env) as client:
            return tokens(client.info["instructions"] + json.dumps(client.request("tools/list")["tools"]))

    def close(self):
        if self.client:
            self.client.__exit__()
            self.client = None
