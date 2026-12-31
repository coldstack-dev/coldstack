"""ColdMemory: private memory bundles, checked against live disk, served over local MCP."""

import os


__version__ = "0.7.6"
__all__ = ["Citation", "decide", "grep", "parse_citations", "recall", "resolve_v2_spec_path"]


def plain_error(error):
    """One plain-English line for an error a user can fix, naming the path and the next step."""
    import errno
    import json

    if isinstance(error, json.JSONDecodeError):
        return f"a JSON file is malformed ({error.msg}, line {error.lineno}); fix or replace it"
    if isinstance(error, UnicodeDecodeError):
        return "a file is not UTF-8 text; save it as UTF-8 or point at a text file"
    if not isinstance(error, OSError):
        return str(error)
    name = error.filename
    hints = {
        errno.ENOENT: f"{name} does not exist; check the path",
        errno.EACCES: f"permission denied for {name}; pick a folder you own or fix its permissions",
        errno.EPERM: f"permission denied for {name}; pick a folder you own or fix its permissions",
        errno.EROFS: f"{name} is on a read-only disk; pick a writable folder",
        errno.ENOTDIR: f"a file is in the way of {name}; point the path or --store at a folder",
        errno.EISDIR: f"{name} is a folder; pass a file path instead",
        errno.EEXIST: f"{name} already exists and is in the way; move it or pick another path",
        errno.ELOOP: f"{name} is a symlink ColdMemory will not follow; pass the real path",
        errno.ENOSPC: "the disk is full; free some space and try again",
    }
    if error.errno == errno.EADDRINUSE:
        return "that port is already in use; stop the other program or pick another --port"
    if name is not None and error.errno in hints:
        return hints[error.errno]
    return error.strerror or str(error)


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
    if name in ("gauntlet", "scorecard", "scorecard_cmd"):
        from importlib import import_module
        return import_module(f".benchmarks.{name}", __name__)
    raise AttributeError(name)


def __dir__():
    return sorted(set(globals()) | set(__all__))
