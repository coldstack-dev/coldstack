"""ColdMemory: private memory bundles, checked against live disk, served over local MCP."""

import os


__version__ = "0.7.1"
__all__ = ["Citation", "decide", "grep", "parse_citations", "recall", "resolve_v2_spec_path"]


def recall(query, **options):
    """Decisions in force and live file:line quotes for query; see coldmemory.recall_cmd.recall."""
    from .recall_cmd import recall as run

    return run(query, **options)


def decide(key, text, **options):
    """Record the owner's decision for key; see coldmemory.recall_cmd.decide."""
    from .recall_cmd import decide as run

    return run(key, text, **options)


def grep(pattern, **options):
    """Exact literal or bounded regex matches in live notes; see coldmemory.grep_cmd.grep_store."""
    from .grep_cmd import grep_store

    return grep_store(pattern, **options)


def resolve_v2_spec_path(env=None):
    settings = os.environ if env is None else env
    path = settings.get("COLDMEMORY_V2_SPEC")
    if not path:
        return None
    from pathlib import Path

    return Path(path)


def __getattr__(name):
    if name in ('Citation', 'parse_citations'):
        from . import citations
        return getattr(citations, name)
    raise AttributeError(name)


def __dir__():
    return sorted(set(globals()) | set(__all__))
