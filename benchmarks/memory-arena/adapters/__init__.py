"""Memory Arena adapters. Each one takes corpus events, has an optional indexing step and answers prompts."""

import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3] / "memory"


LIVE = "live_local"
NEEDS_PAID_API = "requires_external_llm_api"


class Adapter:
    name = "base"
    mode = LIVE

    def __init__(self, work):
        self.work = Path(work)
        self.work.mkdir(parents=True, exist_ok=True)

    def apply(self, event):
        kind = event["kind"]
        if kind == "note_write":
            path = self.work / event["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(event["text"], encoding="utf-8")
        elif kind == "note_delete":
            (self.work / event["path"]).unlink()
        else:
            self.rule(event)

    def rule(self, event):
        raise NotImplementedError

    def sync(self):
        pass

    def query(self, prompt, kind):
        """(text, citations). kind is "rule" or "note": which tool an agent would reach for. Baselines ignore it."""
        raise NotImplementedError

    def after_compaction(self, prompt):
        """What the model sees on its first question after a context compaction."""
        return self.query(prompt, "rule")

    def cold_query(self, prompt, kind):
        raise NotImplementedError

    def roots(self):
        return [self.work]

    def schema_tokens(self):
        return 0

    def close(self):
        pass


def run_fresh(code, *args):
    """Run code in a fresh Python process; return (stdout JSON, milliseconds)."""
    started = time.perf_counter()
    done = subprocess.run([sys.executable, "-I", "-c", code, str(REPO), *map(str, args)],
                          capture_output=True, text=True, timeout=120, check=True)
    return json.loads(done.stdout), (time.perf_counter() - started) * 1000


def system_class(name):
    if name == "coldmemory":
        from .coldmemory_live import ColdMemory as cls
    elif name == "memory-off":
        from .controls import MemoryOff as cls
    elif name == "flat-auto-memory":
        from .controls import FlatAutoMemory as cls
    elif name == "markdown-dump":
        from .markdown_dump import MarkdownDump as cls
    elif name == "ai-memory-book":
        from .ai_memory_book import BookAdapter as cls
    elif name == "bm25":
        from .bm25_baseline import NaiveBm25 as cls
    else:
        raise ValueError(f"unknown system {name!r}")
    return cls


SYSTEMS = ("coldmemory", "memory-off", "flat-auto-memory", "markdown-dump", "bm25")

# Keep the dependency-free default runnable without the optional checkout.
if (importlib.util.find_spec("memory_book") is not None
        and importlib.util.find_spec("benchmarks") is not None
        and importlib.util.find_spec("benchmarks.current_evidence") is not None):
    SYSTEMS += ("ai-memory-book",)
