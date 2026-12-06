#!/usr/bin/env python3
# Copyright 2026 ColdStack Contributors
# SPDX-License-Identifier: Apache-2.0
"""Reproducible empirical benchmark comparing local stdio MCP memory servers.

Installs fresh packages from PyPI and npm into isolated temporary directories,
measures real stdio JSON-RPC `initialize` + `tools/list` schema tax (wire bytes
and exact tiktoken o200k_base / cl100k_base token counts via isolated
`uv run --with tiktoken`), cold startup latency, live process RSS, and for
Markdown-backed servers runs a 10-file vault query latency + live `rm`
instant-forget test.

Requirements: Python 3.10+, `uv`, `npm` / `node`. Zero API keys, $0.00 cost.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CANARY_MARKER = "kestrel-canary-7741"
CANARY_FILENAME = "legacy-note.md"
PROTOCOL_VERSION = "2024-11-05"


def make_fixture_vault(vault_dir: Path) -> Path:
    """Create a deterministic 10-file Markdown vault with one canary note."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    topics = [
        ("architecture", "Service topology uses local SQLite storage with daily backups."),
        ("deployments", "Production releases run every Tuesday at 14:00 UTC after CI."),
        ("oncall", "Primary on-call rotation hands off every Monday morning."),
        ("security", "All API tokens rotate every 90 days with audit logging enabled."),
        ("testing", "Integration suites execute against ephemeral local fixtures."),
        ("metrics", "Latency budgets target p95 under 50 ms for local file reads."),
        ("roadmap", "Q3 priorities focus on zero-dependency CLI ergonomics and docs."),
        ("runbook", "Disk usage alerts trigger at 85 percent capacity on build nodes."),
        ("changelog", "Release 0.3 added single-tool stdio mode and line-pinned quotes."),
    ]
    for idx, (slug, body) in enumerate(topics):
        note = vault_dir / f"note-{idx:02d}-{slug}.md"
        note.write_text(
            f"# {slug.title()} Notes\n\n"
            f"Routine project documentation entry {idx}.\n"
            f"{body}\n",
            encoding="utf-8",
        )
    canary_path = vault_dir / CANARY_FILENAME
    canary_path.write_text(
        "# Legacy Rollback Note\n\n"
        f"Deprecated rollback codename: {CANARY_MARKER}.\n"
        "Remove this file once the migration finishes.\n",
        encoding="utf-8",
    )
    return canary_path


def read_rss_mb(pid: int) -> float | None:
    """Read live resident set size (MB) for pid on Linux or macOS."""
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.exists():
        try:
            for line in proc_status.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 2)
        except OSError:
            pass
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return round(int(out) / 1024.0, 2)
    except Exception:
        pass
    return None


def isolated_env(sandbox_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a clean environment with HOME and XDG paths inside sandbox_dir."""
    env = os.environ.copy()
    env["HOME"] = str(sandbox_dir)
    env["XDG_CONFIG_HOME"] = str(sandbox_dir / ".config")
    env["XDG_DATA_HOME"] = str(sandbox_dir / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(sandbox_dir / ".cache")
    env["NO_COLOR"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    if extra:
        env.update(extra)
    return env


def install_python_pkg(
    venv_dir: Path, spec: str, dist_name: str, python_version: str
) -> dict[str, Any]:
    """Create a fresh empty uv venv, install spec, and count exact distributions."""
    t0 = time.perf_counter()
    subprocess.run(
        ["uv", "venv", str(venv_dir), "--python", python_version, "--quiet"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    py_bin = venv_dir / "bin" / "python"
    subprocess.run(
        ["uv", "pip", "install", "--python", str(py_bin), spec, "--quiet"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    install_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    probe_code = (
        "import importlib.metadata as m, json; "
        "dists = list(m.distributions()); "
        f"print(json.dumps({{'version': m.version({dist_name!r}), "
        "'total_packages': len(dists), "
        "'runtime_deps': max(0, len(dists) - 1)}))"
    )
    out = subprocess.check_output([str(py_bin), "-c", probe_code], text=True)
    meta = json.loads(out)
    meta["ecosystem"] = "pypi"
    meta["package"] = dist_name
    meta["spec"] = spec
    meta["install_ms"] = install_ms
    meta["bin_dir"] = str(venv_dir / "bin")
    return meta


def install_npm_pkg(prefix_dir: Path, pkg_name: str) -> dict[str, Any]:
    """Install an npm package into a fresh prefix dir and count exact lockfile deps."""
    prefix_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    subprocess.run(
        [
            "npm",
            "--prefix",
            str(prefix_dir),
            "install",
            "--no-audit",
            "--no-fund",
            pkg_name,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    install_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    lock_path = prefix_dir / "package-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    node_mod_keys = [k for k in packages if k.startswith("node_modules/")]
    self_entry = packages.get(f"node_modules/{pkg_name}", {})
    version = self_entry.get("version", "unknown")
    return {
        "ecosystem": "npm",
        "package": pkg_name,
        "spec": pkg_name,
        "version": version,
        "total_packages": len(node_mod_keys),
        "runtime_deps": max(0, len(node_mod_keys) - 1),
        "install_ms": install_ms,
        "bin_dir": str(prefix_dir / "node_modules" / ".bin"),
    }


class StdioMCPClient:
    """Minimal stdio JSON-RPC client supporting newline and Content-Length framing."""

    def __init__(self, cmd: list[str], env: dict[str, str], timeout: float = 30.0):
        self.cmd = cmd
        self.env = env
        self.timeout = timeout
        self.proc: subprocess.Popen[str] | None = None
        self.t_start: float = 0.0

    def start(self) -> None:
        self.t_start = time.perf_counter()
        self.proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            text=True,
            bufsize=1,
        )

    def send(self, payload: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def recv_id(self, expected_id: int) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdout is not None
        deadline = time.perf_counter() + self.timeout
        while time.perf_counter() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(
                    f"Server exited before responding to id={expected_id}: {err[:500]}"
                )
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith("content-length:"):
                length = int(stripped.split(":", 1)[1].strip())
                while True:
                    hdr = self.proc.stdout.readline()
                    if not hdr or hdr.strip() == "":
                        break
                body = self.proc.stdout.read(length)
                msg = json.loads(body)
            else:
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
            if msg.get("id") == expected_id:
                return msg
        raise TimeoutError(f"Timed out waiting for JSON-RPC response id={expected_id}")

    def handshake_and_list_tools(self) -> tuple[list[dict[str, Any]], float, float | None]:
        self.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-memory-benchmark", "version": "1.0"},
                },
            }
        )
        init_resp = self.recv_id(1)
        if "error" in init_resp:
            raise RuntimeError(f"initialize error: {init_resp['error']}")
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools_resp = self.recv_id(2)
        startup_ms = round((time.perf_counter() - self.t_start) * 1000.0, 2)
        assert self.proc is not None
        rss_mb = read_rss_mb(self.proc.pid)
        if "error" in tools_resp:
            raise RuntimeError(f"tools/list error: {tools_resp['error']}")
        tools = tools_resp.get("result", {}).get("tools", [])
        return tools, startup_ms, rss_mb

    def call_tool(self, req_id: int, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        self.send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        resp = self.recv_id(req_id)
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return resp, dt_ms

    def close(self) -> None:
        if self.proc is None:
            return
        try:
            self.proc.terminate()
            self.proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2)
        finally:
            self.proc = None


def count_tokens_with_tiktoken(wire_map: dict[str, str]) -> dict[str, Any]:
    """Count exact o200k_base and cl100k_base tokens in an isolated tiktoken env."""
    helper = (
        "import json, sys, tiktoken\n"
        "data = json.load(sys.stdin)\n"
        "enc_o = tiktoken.get_encoding('o200k_base')\n"
        "enc_c = tiktoken.get_encoding('cl100k_base')\n"
        "counts = {}\n"
        "for k, text in data.items():\n"
        "    counts[k] = {\n"
        "        'o200k_base': len(enc_o.encode(text)),\n"
        "        'cl100k_base': len(enc_c.encode(text)),\n"
        "    }\n"
        "print(json.dumps({'tiktoken_version': tiktoken.__version__, 'counts': counts}))\n"
    )
    proc = subprocess.run(
        ["uv", "run", "--quiet", "--with", "tiktoken", "python3", "-c", helper],
        input=json.dumps(wire_map),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(proc.stdout)


def run_markdown_rm_test(
    client: StdioMCPClient,
    canary_path: Path,
    tool_name: str,
    tool_args: dict[str, Any],
    followup_sec: float,
) -> dict[str, Any]:
    """Run 5 live queries, confirm canary, rm file without re-index, and re-query."""
    latencies: list[float] = []
    before_found = False
    for idx in range(5):
        resp, dt_ms = client.call_tool(100 + idx, tool_name, tool_args)
        latencies.append(dt_ms)
        if CANARY_MARKER in json.dumps(resp):
            before_found = True

    canary_path.unlink()
    resp_after_0, after_0_ms = client.call_tool(200, tool_name, tool_args)
    leaks_0 = CANARY_MARKER in json.dumps(resp_after_0)

    leaks_followup: bool | None = None
    if leaks_0 and followup_sec > 0:
        time.sleep(followup_sec)
        resp_after_f, _ = client.call_tool(201, tool_name, tool_args)
        leaks_followup = CANARY_MARKER in json.dumps(resp_after_f)

    if not before_found:
        verdict = "INCOMPLETE"
    elif not leaks_0:
        verdict = "PASS"
    else:
        verdict = "FAIL"

    return {
        "tested": True,
        "canary_found_before_rm": before_found,
        "query_latencies_ms": latencies,
        "query_median_ms": round(statistics.median(latencies), 2),
        "rm_query_0ms_latency_ms": after_0_ms,
        "rm_0ms_leaks_canary": leaks_0,
        "rm_followup_sec": followup_sec if leaks_0 and followup_sec > 0 else None,
        "rm_followup_leaks_canary": leaks_followup,
        "rm_instant_forget": verdict,
    }


def benchmark_all(
    coldmemory_spec: str, python_version: str, rm_followup_sec: float
) -> dict[str, Any]:
    wall_t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    wire_payloads: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="mcp-memory-bench-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)

        # 1. Install fresh isolated packages from real PyPI and npm.
        pkg_meta = {
            "coldmemory": install_python_pkg(
                tmp_root / "venv-coldmemory",
                coldmemory_spec,
                "coldmemory",
                python_version,
            ),
            "basic-memory": install_python_pkg(
                tmp_root / "venv-basic-memory",
                "basic-memory",
                "basic-memory",
                python_version,
            ),
            "mempalace": install_python_pkg(
                tmp_root / "venv-mempalace",
                "mempalace",
                "mempalace",
                python_version,
            ),
            "@modelcontextprotocol/server-memory": install_npm_pkg(
                tmp_root / "npm-server-memory",
                "@modelcontextprotocol/server-memory",
            ),
            "mcp-memory-keeper": install_npm_pkg(
                tmp_root / "npm-mcp-memory-keeper",
                "mcp-memory-keeper",
            ),
        }

        def measure_server(
            entry_id: str,
            label: str,
            pkg_key: str,
            mode_note: str,
            cmd: list[str],
            env: dict[str, str],
            md_test: dict[str, Any] | None = None,
        ) -> None:
            meta = pkg_meta[pkg_key]
            client = StdioMCPClient(cmd=cmd, env=env)
            client.start()
            try:
                tools, startup_ms, rss_mb = client.handshake_and_list_tools()
                wire = json.dumps(tools, separators=(",", ":"), ensure_ascii=False)
                wire_payloads[entry_id] = wire
                if md_test is not None:
                    rm_res = run_markdown_rm_test(
                        client=client,
                        canary_path=md_test["canary_path"],
                        tool_name=md_test["tool_name"],
                        tool_args=md_test["tool_args"],
                        followup_sec=rm_followup_sec,
                    )
                else:
                    rm_res = {
                        "tested": False,
                        "reason": mode_note,
                        "rm_instant_forget": "N/A",
                    }
            finally:
                client.close()

            results.append(
                {
                    "id": entry_id,
                    "label": label,
                    "package": meta["package"],
                    "ecosystem": meta["ecosystem"],
                    "version": meta["version"],
                    "runtime_deps": meta["runtime_deps"],
                    "total_packages": meta["total_packages"],
                    "install_ms": meta["install_ms"],
                    "tool_count": len(tools),
                    "tool_names": [t.get("name", "") for t in tools],
                    "schema_wire_bytes": len(wire.encode("utf-8")),
                    "cold_startup_ms": startup_ms,
                    "rss_mb": rss_mb,
                    "markdown_rm_test": rm_res,
                }
            )

        # 2. ColdMemory (1-tool --tools memory_ask)
        cm_bin = str(Path(pkg_meta["coldmemory"]["bin_dir"]) / "coldmemory")
        cm1_sb = tmp_root / "sb-cm-1tool"
        cm1_vault = cm1_sb / "vault"
        cm1_store = cm1_sb / "store"
        cm1_canary = make_fixture_vault(cm1_vault)
        cm1_env = isolated_env(cm1_sb)
        subprocess.run(
            [
                cm_bin,
                "compile",
                "--store",
                str(cm1_store),
                "--id",
                "private",
                "--source",
                f"obsidian:{cm1_vault}",
            ],
            env=cm1_env,
            stdin=subprocess.DEVNULL,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        measure_server(
            entry_id="coldmemory-1tool",
            label="ColdMemory (--tools memory_ask)",
            pkg_key="coldmemory",
            mode_note="1-tool Markdown-backed",
            cmd=[
                cm_bin,
                "mcp",
                "--store",
                str(cm1_store),
                "--local-unsigned",
                "--tools",
                "memory_ask",
            ],
            env=cm1_env,
            md_test={
                "canary_path": cm1_canary,
                "tool_name": "memory_ask",
                "tool_args": {"query": CANARY_MARKER},
            },
        )

        # 3. ColdMemory (default 5-tool)
        cm5_sb = tmp_root / "sb-cm-5tool"
        cm5_vault = cm5_sb / "vault"
        cm5_store = cm5_sb / "store"
        cm5_canary = make_fixture_vault(cm5_vault)
        cm5_env = isolated_env(cm5_sb)
        subprocess.run(
            [
                cm_bin,
                "compile",
                "--store",
                str(cm5_store),
                "--id",
                "private",
                "--source",
                f"obsidian:{cm5_vault}",
            ],
            env=cm5_env,
            stdin=subprocess.DEVNULL,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        measure_server(
            entry_id="coldmemory-5tool",
            label="ColdMemory (default 5-tool)",
            pkg_key="coldmemory",
            mode_note="5-tool Markdown-backed",
            cmd=[cm_bin, "mcp", "--store", str(cm5_store), "--local-unsigned"],
            env=cm5_env,
            md_test={
                "canary_path": cm5_canary,
                "tool_name": "memory_ask",
                "tool_args": {"query": CANARY_MARKER},
            },
        )

        # 4. Basic Memory (local Markdown MCP server)
        bm_bin = str(Path(pkg_meta["basic-memory"]["bin_dir"]) / "basic-memory")
        bm_sb = tmp_root / "sb-basic-memory"
        bm_vault = bm_sb / "vault"
        bm_canary = make_fixture_vault(bm_vault)
        bm_env = isolated_env(bm_sb, {"BASIC_MEMORY_HOME": str(bm_vault)})
        subprocess.run(
            [bm_bin, "project", "index", "main"],
            env=bm_env,
            stdin=subprocess.DEVNULL,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        measure_server(
            entry_id="basic-memory",
            label="Basic Memory (default)",
            pkg_key="basic-memory",
            mode_note="Markdown + SQLite/vector index",
            cmd=[bm_bin, "mcp", "--transport", "stdio"],
            env=bm_env,
            md_test={
                "canary_path": bm_canary,
                "tool_name": "bm_search",
                "tool_args": {
                    "query": CANARY_MARKER,
                    "project": "main",
                    "output_format": "json",
                },
            },
        )

        # 5. @modelcontextprotocol/server-memory (Anthropic reference graph server)
        sm_bin = str(
            Path(pkg_meta["@modelcontextprotocol/server-memory"]["bin_dir"])
            / "mcp-server-memory"
        )
        sm_sb = tmp_root / "sb-server-memory"
        sm_sb.mkdir(parents=True, exist_ok=True)
        sm_env = isolated_env(
            sm_sb, {"MEMORY_FILE_PATH": str(sm_sb / "memory.jsonl")}
        )
        measure_server(
            entry_id="server-memory",
            label="Anthropic server-memory",
            pkg_key="@modelcontextprotocol/server-memory",
            mode_note="JSONL knowledge graph (not Markdown-vault backed)",
            cmd=[sm_bin],
            env=sm_env,
            md_test=None,
        )

        # 6. MemPalace (light 3-tool MCP server + full 47-tool MCP server)
        mp_bin_dir = Path(pkg_meta["mempalace"]["bin_dir"])
        mp_cli = str(mp_bin_dir / "mempalace")
        mp_sb = tmp_root / "sb-mempalace"
        mp_vault = mp_sb / "vault"
        mp_canary = make_fixture_vault(mp_vault)
        mp_env = isolated_env(mp_sb)
        subprocess.run(
            [mp_cli, "init", "--yes", "--no-llm", str(mp_vault)],
            env=mp_env,
            stdin=subprocess.DEVNULL,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [mp_cli, "mine", str(mp_vault)],
            env=mp_env,
            stdin=subprocess.DEVNULL,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        measure_server(
            entry_id="mempalace-light",
            label="MemPalace (mempalace-light-mcp)",
            pkg_key="mempalace",
            mode_note="Light MCP wrapper (tested for rm on full mempalace-mcp)",
            cmd=[str(mp_bin_dir / "mempalace-light-mcp")],
            env=mp_env,
            md_test=None,
        )
        measure_server(
            entry_id="mempalace-full",
            label="MemPalace (mempalace-mcp)",
            pkg_key="mempalace",
            mode_note="ChromaDB drawer index",
            cmd=[str(mp_bin_dir / "mempalace-mcp")],
            env=mp_env,
            md_test={
                "canary_path": mp_canary,
                "tool_name": "mempalace_search",
                "tool_args": {"query": CANARY_MARKER},
            },
        )

        # 7. mcp-memory-keeper (npm SQLite context store)
        mk_bin = str(
            Path(pkg_meta["mcp-memory-keeper"]["bin_dir"]) / "mcp-memory-keeper"
        )
        mk_sb = tmp_root / "sb-memory-keeper"
        mk_sb.mkdir(parents=True, exist_ok=True)
        mk_env = isolated_env(mk_sb, {"DATA_DIR": str(mk_sb / "data")})
        measure_server(
            entry_id="mcp-memory-keeper",
            label="mcp-memory-keeper",
            pkg_key="mcp-memory-keeper",
            mode_note="SQLite session context store (not Markdown-vault backed)",
            cmd=[mk_bin],
            env=mk_env,
            md_test=None,
        )

    # 8. Exact tiktoken counts in isolated scratch tool env.
    tok_info = count_tokens_with_tiktoken(wire_payloads)
    for row in results:
        c = tok_info["counts"][row["id"]]
        row["tokens_o200k_base"] = c["o200k_base"]
        row["tokens_cl100k_base"] = c["cl100k_base"]

    total_wall_s = round(time.perf_counter() - wall_t0, 2)
    return {
        "benchmark_version": "1.0",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "host_python": platform.python_version(),
            "venv_python_target": python_version,
            "tiktoken_version": tok_info["tiktoken_version"],
        },
        "total_wall_seconds": total_wall_s,
        "servers": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    rows = report["servers"]
    cm1 = next(r for r in rows if r["id"] == "coldmemory-1tool")
    base_o200k = max(1, cm1["tokens_o200k_base"])

    lines: list[str] = []
    lines.append("# Local Stdio MCP Memory Server Benchmark")
    lines.append("")
    lines.append(
        f"- Timestamp (UTC): `{report['timestamp_utc']}`"
    )
    lines.append(
        f"- Platform: `{report['platform']['system']} {report['platform']['machine']}` "
        f"(isolated Python `{report['platform']['venv_python_target']}`, "
        f"tiktoken `{report['platform']['tiktoken_version']}`)"
    )
    lines.append(f"- Total wall-clock runtime: `{report['total_wall_seconds']}s` (cash cost: `$0.00`, zero API keys)")
    lines.append("")
    lines.append("## 1. MCP Schema Tax, Footprint & Cold Startup")
    lines.append("")
    lines.append(
        "| Server | Version | Ecosystem | Runtime Deps | Tools | Wire Bytes | "
        "Tokens (`o200k`) | Tokens (`cl100k`) | vs CM 1-tool | Cold Startup (ms) | Live RSS (MB) |"
    )
    lines.append(
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    for r in rows:
        ratio = r["tokens_o200k_base"] / base_o200k
        rss_str = f"{r['rss_mb']:.1f}" if r["rss_mb"] is not None else "N/A"
        lines.append(
            f"| {r['label']} | `{r['version']}` | {r['ecosystem']} | "
            f"{r['runtime_deps']} | {r['tool_count']} | {r['schema_wire_bytes']:,} | "
            f"{r['tokens_o200k_base']:,} | {r['tokens_cl100k_base']:,} | "
            f"{ratio:.1f}x | {r['cold_startup_ms']:.1f} | {rss_str} |"
        )

    lines.append("")
    lines.append("## 2. Live 10-File Markdown Vault Query Latency & `rm` Instant-Forget Test")
    lines.append("")
    lines.append(
        "Vault fixture: 10 Markdown files containing canary `"
        f"{CANARY_MARKER}` in `{CANARY_FILENAME}`. Each server indexes the vault, "
        "serves 5 live MCP queries (median latency reported), then "
        f"`{CANARY_FILENAME}` is deleted via `rm` with no manual re-index and "
        "queried immediately (0 ms)."
    )
    lines.append("")
    lines.append(
        "| Server | Canary Found Before `rm` | Median Query (ms) | "
        "Immediate `rm` (0 ms) | Follow-up Check (2.0 s) |"
    )
    lines.append("| --- | --- | ---: | --- | --- |")
    for r in rows:
        md = r["markdown_rm_test"]
        if not md.get("tested"):
            continue
        before = "YES" if md["canary_found_before_rm"] else "NO"
        verdict = md["rm_instant_forget"]
        if verdict == "PASS":
            imm = "PASS (0 ghost quotes)"
            fup = "N/A (already 0)"
        elif verdict == "FAIL":
            imm = "FAIL (leaked deleted canary)"
            if md["rm_followup_leaks_canary"] is False:
                fup = "Cleared after 2.0s (async watcher)"
            elif md["rm_followup_leaks_canary"] is True:
                fup = "STILL LEAKS after 2.0s (needs manual sync)"
            else:
                fup = "Not run"
        else:
            imm = verdict
            fup = "N/A"
        lines.append(
            f"| {r['label']} | {before} | {md['query_median_ms']:.2f} | {imm} | {fup} |"
        )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reproducible benchmark comparing local stdio MCP memory servers."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print raw JSON measurements to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional file path to write raw JSON measurements.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional file path to write the Markdown table report.",
    )
    parser.add_argument(
        "--coldmemory-spec",
        default="coldmemory==0.3.9",
        help="PyPI package spec for ColdMemory (default: coldmemory==0.3.9).",
    )
    parser.add_argument(
        "--python",
        default="3.12",
        help="Python version for isolated uv venvs (default: 3.12).",
    )
    parser.add_argument(
        "--rm-followup-sec",
        type=float,
        default=2.0,
        help="Seconds to wait for follow-up rm check when 0 ms check leaks (0 to disable).",
    )
    args = parser.parse_args()

    for tool in ("uv", "npm", "node"):
        if shutil.which(tool) is None:
            print(f"ERROR: required tool '{tool}' not found on PATH.", file=sys.stderr)
            return 2

    report = benchmark_all(
        coldmemory_spec=args.coldmemory_spec,
        python_version=args.python,
        rm_followup_sec=args.rm_followup_sec,
    )
    md_text = render_markdown(report)
    json_text = json.dumps(report, indent=2) + "\n"

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_text, encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md_text, encoding="utf-8")

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
