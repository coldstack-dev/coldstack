"""Naive chunked BM25 RAG (the bench v1 baseline): 1024-character windows, top hits packed to 4,000 tokens.
It indexes on sync() and does not check the disk when it answers, so it serves what it indexed last."""

from . import REPO, run_fresh
from .markdown_dump import MarkdownDump

ASK = """
import json, sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from coldmemory.bench_v1 import NaiveRag, _documents
root = Path(sys.argv[2])
text, cites = NaiveRag(root, _documents(root)).ask(sys.argv[3])
print(json.dumps([text, cites]))
"""


class NaiveBm25(MarkdownDump):
    name = "Naive BM25 RAG"

    def __init__(self, work):
        super().__init__(work)
        self.rag = None

    def sync(self):
        import sys
        if str(REPO) not in sys.path:
            sys.path.insert(0, str(REPO))
        from coldmemory.bench_v1 import NaiveRag, _documents
        rels = _documents(self.work)
        self.rag = NaiveRag(self.work, rels) if rels else None

    def query(self, prompt, kind):
        if self.rag is None:
            return "", []
        return self.rag.ask(prompt)

    def cold_query(self, prompt, kind):
        (text, cites), ms = run_fresh(ASK, self.work, prompt)
        return (text, [tuple(cite) for cite in cites]), ms
