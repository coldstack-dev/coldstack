"""ColdMemory Hermes memory provider for a folder install: copy this folder to $HERMES_HOME/plugins/coldmemory.

The provider lives in coldmemory.hermes_provider; a pip install of coldmemory registers the same provider by entry point.
"""

from coldmemory.hermes_provider import provider


def register(ctx):
    ctx.register_memory_provider(provider())
