import json
from pathlib import Path

from cold_cartridge.bundle import encode as loader_encode
from cold_cartridge.bundle import sha256_file as loader_sha256_file
from coldmemory.cartridge_spec import encode as memory_encode
from coldmemory.cartridge_spec import sha256_file as memory_sha256_file

CASES = (
    {},
    [],
    "",
    None,
    True,
    False,
    0,
    -1,
    1,
    1.0,
    -0.0,
    1e-7,
    2**53,
    "café",
    "日本語",
    "emoji 🧠 and a slash \\ and quotes \" '",
    {"zeta": 1, "alpha": {"nested": True, "list": [3, 2, 1]}, "beta": "value"},
    {
        "id": "demo",
        "scope": "private",
        "built_at": 1764950000.5,
        "counts": {"notes": 2, "train": 0},
        "files": {"memory.json": "ab", "graph.json": "cd"},
        "sources": [
            {"label": "wiki", "sha256": "00" * 32, "kind": "obsidian"},
            {"label": "atlas", "kind": "git", "sha256": "ff" * 32},
        ],
        "empty": {},
        "none": None,
    },
)


def test_loader_and_memory_canonical_json_encode_match():
    mismatches = []
    for value in CASES:
        loader = loader_encode(value)
        memory = memory_encode(value)
        if loader != memory:
            mismatches.append((value, loader, memory))
        assert isinstance(loader, bytes)
        json.loads(loader)
    assert not mismatches, (
        "cold_cartridge.bundle.encode and coldmemory.cartridge_spec.encode must "
        "produce identical canonical JSON bytes. A change in separators, "
        "ensure_ascii, sort_keys, allow_nan, or encoding on one side will drift "
        "manifest bytes across the two packages:\n"
        + "\n".join(
            f"  value={value!r}\n    loader={loader!r}\n    memory={memory!r}"
            for value, loader, memory in mismatches
        )
    )


def test_loader_and_memory_sha256_file_agree(tmp_path):
    payloads = (
        b"",
        b"hello\n",
        bytes(range(256)),
        b"\x00" * 100 + "café\n".encode() + b"\xff" * 100,
        b"x" * ((1 << 20) + 17),
    )
    mismatches = []
    for index, data in enumerate(payloads):
        path = tmp_path / f"blob-{index}"
        path.write_bytes(data)
        loader = loader_sha256_file(path)
        memory = memory_sha256_file(path)
        if loader != memory:
            mismatches.append((path.name, len(data), loader, memory))
    assert not mismatches, (
        "cold_cartridge.bundle.sha256_file and coldmemory.cartridge_spec.sha256_file "
        "must agree:\n"
        + "\n".join(
            f"  {name} ({size} bytes): loader={loader} memory={memory}"
            for name, size, loader, memory in mismatches
        )
    )
