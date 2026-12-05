"""ColdMemory as a native Hermes memory provider: NOW in the system prompt, a delta and quotes before each call.

`pip install coldmemory` into Hermes's Python registers it through the hermes_agent.memory_providers entry point;
`hermes memory setup` then asks for COLDMEMORY_STORE and COLDMEMORY_SCOPE (default private; its ledger is
_ledger/<scope>). For archive quotes and the coldmemory_ask tool, also set COLDMEMORY_TRUST_KEY (a public key file),
or COLDMEMORY_LOCAL_UNSIGNED=1 for the private scope. Hermes is imported only when it loads the provider.

Hermes rebuilds the system prompt when it compresses the conversation, so on_pre_compress opens a new
compact_epoch and the next system_prompt_block is a fresh NOW with retractions; the seen-set starts empty.
"""

import json
import os

from . import ledger, push
from .mcp_server import Server

ASK = {"name": "coldmemory_ask",
       "description": "Search the owner's full archive (notes, transcripts, every owner message) and decision "
                      "ledger. Returns quotes pinned to file:line, read from disk now.",
       "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}
PRE_COMPRESS = ("The owner's decisions are kept by ColdMemory and sent again after this summary. Do not restate "
                "them or any retracted decision; summarize the task state only.")


class ColdMemoryProvider:
    def __init__(self):
        self.store = os.environ.get("COLDMEMORY_STORE", "")
        self.scope = os.environ.get("COLDMEMORY_SCOPE", "private")
        self.folder = None
        self.session = "default"
        self.state = None
        self.compacting = False
        self.archive = None

    @property
    def name(self):
        return "coldmemory"

    def is_available(self):
        return (bool(self.store) and os.path.isdir(os.path.expanduser(self.store)) and self.scope != "public"
                and bool(ledger.KEY.fullmatch(self.scope)))

    def unavailable_reason(self):
        return ("set COLDMEMORY_STORE to a ColdMemory store folder and COLDMEMORY_SCOPE to a non-public scope of "
                "lowercase letters, digits and -")

    def initialize(self, session_id, **kwargs):
        self.session = session_id or "default"
        self.folder = ledger.book(self.store, self.scope)
        self.state = push._load_state(push._state_path(self.folder, self.session))
        trust = os.environ.get("COLDMEMORY_TRUST_KEY")
        try:
            self.archive = Server(self.store, [self.scope], trust_keys=[f"{self.scope}={trust}"] if trust else [],
                                  local_unsigned=os.environ.get("COLDMEMORY_LOCAL_UNSIGNED") == "1")
        except (OSError, ValueError):
            self.archive = None

    def _save(self):
        push._save_state(push._state_path(self.folder, self.session), self.state)

    def _remember_told(self, before):
        told = set(before) - set(self.state["ever"])
        self.state["retracted"] = sorted((set(self.state.get("retracted", [])) | told) - set(self.state["now"]))
        self._save()

    def _replay(self, keys, text, budget):
        lines = push._fit([push._retraction(key) for key in keys], budget - push.tokens(text))
        self.state["owed"] = [key for key in keys if push._retraction(key) not in lines]
        return lines

    def system_prompt_block(self):
        if self.state is None:
            self.initialize(self.session)
        before = self.state["ever"]
        told_earlier = [key for key in self.state.get("retracted", []) if key not in before]
        text = push.start(self.folder, self.state, compacted=self.compacting)
        self.compacting = False
        kept = self._replay([key for key in told_earlier if key not in self.state["now"]], text, push.NOW_TOKENS)
        self._remember_told(before)
        return "\n".join([text, *kept])

    def prefetch(self, query, *, session_id=""):
        if self.state is None:
            self.initialize(session_id or self.session)
        before = self.state["ever"]
        try:
            text = push.turn(self.folder, self.state, query or "", self.archive, source=self.session)
            current = {d.key for d in ledger.load(self.folder)} if self.state.get("owed") else set()
        except (OSError, ValueError):
            return ""
        text = text or push.TURN_HEADER
        kept = self._replay([key for key in self.state.get("owed", []) if key not in current], text, push.TURN_TOKENS)
        self._remember_told(before)
        return "\n".join([text, *kept]) if text != push.TURN_HEADER or kept else ""

    def on_pre_compress(self, messages):
        self.compacting = True
        return PRE_COMPRESS

    def on_session_switch(self, new_session_id, *, parent_session_id="", reset=False, rewound=False, **kwargs):
        if parent_session_id and not reset and kwargs.get("reason") in ("compression", "branch"):
            if self.state is None:
                self.initialize(self.session)
            self.session, self.compacting = new_session_id, True
            self._save()
        else:
            self.session, self.state, self.compacting = new_session_id, None, False

    def get_tool_schemas(self):
        return [ASK] if self.archive else []

    def handle_tool_call(self, tool_name, args, **kwargs):
        if tool_name != ASK["name"] or self.archive is None:
            return json.dumps({"error": "unknown tool"})
        result = self.archive.call_tool({"name": "memory_ask", "arguments": {"query": str(args.get("query", ""))}})
        return json.dumps({"result": result["content"][0]["text"], "error": result["isError"]})

    def get_config_schema(self):
        from .init_cmd import default_store

        return [{"key": "store", "description": "Existing ColdMemory store folder (run coldmemory init first)",
                 "required": True, "default": self.store or str(default_store()), "env_var": "COLDMEMORY_STORE"},
                {"key": "scope", "description": "Ledger scope: lowercase letters, digits and -, not public",
                 "default": self.scope, "env_var": "COLDMEMORY_SCOPE"}]


def provider():
    from agent.memory_provider import MemoryProvider

    return type("ColdMemoryProvider", (ColdMemoryProvider, MemoryProvider), {"__module__": __name__})()


def register(ctx):
    ctx.register_memory_provider(provider())
