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
