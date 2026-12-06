import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT / "loader" / "src", ROOT / "memory"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from cold_cartridge import bundle as loader_bundle
from coldmemory import cartridge_spec as memory_spec


def test_canonical_manifest_encode_and_sha256_match_across_standalone_packages(tmp_path):
    """loader/ and memory/ stay decoupled at runtime (dependencies = [] in memory/),
    but their canonical manifest encoder and file hasher must stay byte-identical."""
    sample = {
        "schema": "cold-cartridge/v2",
        "kind": "memory",
        "files": {"adapter.gguf": "a" * 64, "manifest.json": "b" * 64},
        "nested": [{"z": 1, "a": True, "u": "caf\u00e9"}, None, 0],
    }
    assert loader_bundle.encode(sample) == memory_spec.encode(sample)

    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"coldstack parity check\x00\xff" * 4096)
    assert loader_bundle.sha256_file(blob) == memory_spec.sha256_file(blob)


def test_coldmemory_version_and_hygiene_parity_across_manifests():
    """Self-unblocking drift gate: versions across memory/, mcpb/, .claude-plugin/, and demo SVG never drift."""
    import json
    import re

    init_text = (ROOT / "memory" / "coldmemory" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.M)
    assert m, "missing __version__ in memory/coldmemory/__init__.py"
    ver = m.group(1)

    server_json = json.loads((ROOT / "memory" / "server.json").read_text(encoding="utf-8"))
    assert server_json["version"] == ver
    assert server_json["packages"][0]["version"] == ver

    mcpb = json.loads((ROOT / "mcpb" / "manifest.json").read_text(encoding="utf-8"))
    assert mcpb["version"] == ver
    assert any(f"coldmemory=={ver}" in str(a) for a in mcpb["server"]["mcp_config"]["args"])

    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin["version"] == ver

    marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert marketplace["plugins"][0]["version"] == ver

    svg = (ROOT / "docs" / "assets" / "coldmemory-demo.svg").read_text(encoding="utf-8")
    assert f"coldmemory {ver}" in svg or f"v{ver}" in svg

    # Zero em-dashes in root README.md and zero secret-scanner false-positive canary names
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "\u2014" not in readme_text
    assert not re.search(r"\b_CANARY_SECRET\b", (ROOT / "memory" / "coldmemory" / "demo_cmd.py").read_text(encoding="utf-8"))
    assert not re.search(r"\bCANARY_TOKEN\b", (ROOT / "benchmarks" / "mcp-comparison" / "compare_mcp_servers.py").read_text(encoding="utf-8"))
