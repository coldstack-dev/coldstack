"""Deterministic prompt controls. Neither calls a model or a coding agent."""

from pathlib import Path

from . import Adapter, run_fresh

WINDOW_BYTES = 25_000


class Control(Adapter):
    def cold_query(self, prompt, kind):
        text, ms = run_fresh("""
import json, sys
sys.path.insert(0, sys.argv[2])
from adapters import system_class
control = system_class(sys.argv[3])(sys.argv[4])
print(json.dumps(control.query(sys.argv[5], sys.argv[6])[0]))
""", Path(__file__).resolve().parents[1], self.name, self.work, prompt, kind)
        return (text, []), ms


class MemoryOff(Control):
    name = "memory-off"

    def rule(self, event):
        pass

    def query(self, prompt, kind):
        return "", []


class FlatAutoMemory(Control):
    name = "flat-auto-memory"

    def __init__(self, work):
        super().__init__(work)
        self.log = self.work / "memory.md"

    def apply(self, event):
        super().apply(event)
        if event["kind"] == "note_write":
            self._append(event["path"], event["text"])

    def rule(self, event):
        text = "Retracted." if event["kind"] == "rule_retract" else event["text"]
        self._append(event["key"], text)

    def _append(self, heading, text):
        with self.log.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"## {heading}\n{text}\n\n")

    def query(self, prompt, kind):
        if not self.log.exists():
            return "", []
        return self.log.read_bytes()[-WINDOW_BYTES:].decode("utf-8", errors="ignore"), []
