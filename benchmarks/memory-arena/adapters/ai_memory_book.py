"""Run with AI-Memory-Book root and its src directory on PYTHONPATH."""
from pathlib import Path

import memory_book
from benchmarks import current_evidence

from . import Adapter, run_fresh

FRESH = """
import json, sys
sys.path[:0] = sys.argv[2:4]
from benchmarks.current_evidence import CurrentEvidence
index = CurrentEvidence(sys.argv[4])
try:
    print(json.dumps(index.search(*sys.argv[5:7])))
finally:
    index.close()
"""


class BookAdapter(Adapter):
    name = "AI-Memory-Book"

    def __init__(self, work):
        super().__init__(work)
        self.index = current_evidence.CurrentEvidence(self.work)

    def rule(self, event):
        value = None if event["kind"] == "rule_retract" else event["text"]
        self.index.decision(event["key"], value)

    def apply(self, event):
        note = event["kind"] in {"note_write", "note_delete"}
        if note:
            self.index.note_path(event["path"])
        super().apply(event)
        if note:
            self.index.sync_note(event["path"])

    def query(self, prompt, kind):
        return self.index.search(prompt, kind)

    def cold_query(self, prompt, kind):
        return run_fresh(FRESH, Path(current_evidence.__file__).resolve().parents[1],
                         Path(memory_book.__file__).resolve().parents[1],
                         self.work.resolve(), prompt, kind)

    def close(self):
        self.index.close()
