"""Plain Markdown / Obsidian full dump: rules go into an append-only decisions.md and every Markdown file in the
folder is read from disk and injected in full on every turn."""

from pathlib import Path

from . import Adapter, run_fresh

DUMP = """
import json, sys
from pathlib import Path
root = Path(sys.argv[2])
parts = [f"=== {p.relative_to(root)} ===\\n{p.read_text(encoding='utf-8')}" for p in sorted(root.rglob('*.md'))]
print(json.dumps("\\n\\n".join(parts)))
"""


def dump(root):
    root = Path(root)
    return "\n\n".join(f"=== {p.relative_to(root)} ===\n{p.read_text(encoding='utf-8')}" for p in sorted(root.rglob("*.md")))


class MarkdownDump(Adapter):
    name = "Plain Markdown full dump"

    def rule(self, event):
        log = self.work / "memory" / "decisions.md"
        log.parent.mkdir(parents=True, exist_ok=True)
        line = (f"- day {event['day']}, {event['key']}: retracted, this rule no longer applies."
                if event["kind"] == "rule_retract" else f"- day {event['day']}, {event['key']}: {event['text']}")
        with log.open("a", encoding="utf-8") as handle:
            if handle.tell() == 0:
                handle.write("# Decisions\n\n")
            handle.write(line + "\n")

    def query(self, prompt, kind):
        return dump(self.work), []

    def cold_query(self, prompt, kind):
        text, ms = run_fresh(DUMP, self.work)
        return (text, []), ms
