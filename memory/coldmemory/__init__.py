"""ColdMemory: private memory bundles, checked against live disk, served over local MCP."""

import os
from pathlib import Path

from .citations import Citation, parse_citations

__version__ = "0.4.0"
__all__ = ["Citation", "parse_citations", "resolve_v2_spec_path"]


def resolve_v2_spec_path(env=None) -> Path | None:
    settings = os.environ if env is None else env
    path = settings.get("COLDMEMORY_V2_SPEC")
    return Path(path) if path else None
