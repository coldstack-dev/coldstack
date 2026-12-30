"""GGUF header parsing must reject memory-amplification bombs fast and keep real vocabularies working."""
import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import _string, write_gguf

from cold_cartridge import bundle, gguf, scan


def _array(items, inner=8, count=None):
    body = b"".join(_string(i) for i in items) if inner == 8 else items
    return struct.pack("<IQ", inner, len(items) if count is None else count) + body


def _header(fields):
    out = bytearray(struct.pack("<4sIQQ", b"GGUF", 3, 1, len(fields)))
    for key, kind, payload in fields:
        out += _string(key) + struct.pack("<I", kind) + payload
    out += _string("t") + struct.pack("<I", 2) + struct.pack("<2Q", 4, 4) + struct.pack("<IQ", 1, 0)
    out += b"\0" * (-len(out) % 32) + bytes(32)
    return bytes(out)


def _measure(data, *, adapter=False):
    """Parse in a fresh interpreter; return (ms, peak RSS delta in MB, error or None)."""
    code = (
        "import io, json, resource, sys, time\n"
        "from cold_cartridge import gguf\n"
        "data = sys.stdin.buffer.read()\n"
        "rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
        "t = time.perf_counter()\n"
        "try:\n"
        f"    gguf.read_index(io.BytesIO(data), adapter={adapter}); err = None\n"
        "except ValueError as e:\n"
        "    err = str(e)\n"
        "ms = (time.perf_counter() - t) * 1000\n"
        "print(json.dumps([ms, (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss) / 1024, err]))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(gguf.__file__).parents[1])}
    out = subprocess.run([sys.executable, "-c", code], input=data, capture_output=True, check=True, env=env)
    return json.loads(out.stdout)


SHORT = b"ab"


@pytest.mark.parametrize("adapter", [False, True])
def test_claimed_millions_of_short_strings_rejected_fast_and_small(adapter):
    data = _header([("general.tags", 9, _array([SHORT] * 400_000, count=50_000_000))])
    assert 1 << 20 < len(data) < 8 << 20
    ms, rss_mb, err = _measure(data, adapter=adapter)
    assert err in ("too many GGUF metadata strings", "truncated GGUF metadata")
    assert ms < 100 and rss_mb < 50


def test_compact_buffer_of_real_short_strings_rejected_before_decoding():
    data = _header([("general.tags", 9, _array([SHORT] * 700_000))])
    assert len(data) < 8 << 20
    ms, rss_mb, err = _measure(data)
    assert err == "GGUF metadata exceeds the parse memory budget"
    assert ms < 100 and rss_mb < 50


def test_many_mid_sized_arrays_stop_at_cumulative_budget():
    data = _header([(f"x.{i}", 9, _array([SHORT] * 50_000)) for i in range(40)])
    ms, rss_mb, err = _measure(data)
    assert err == "GGUF metadata exceeds the parse memory budget"
    assert rss_mb < 50


def test_skipped_tokenizer_arrays_still_count_toward_item_limit():
    data = _header([("tokenizer.ggml.tokens", 9, _array([SHORT], count=gguf.STRING_ITEM_LIMIT + 1))])
    ms, rss_mb, err = _measure(data)
    assert err == "too many GGUF metadata strings"
    assert ms < 100


def test_nested_arrays_rejected():
    nested = struct.pack("<IQ", 9, 1) + struct.pack("<IQ", 8, 1) + _string("a")
    with pytest.raises(ValueError, match="nested GGUF arrays"):
        gguf.read_index(io.BytesIO(_header([("general.tags", 9, nested)])))


def test_oversized_string_in_skipped_array_rejected():
    payload = struct.pack("<IQ", 8, 1) + struct.pack("<Q", (1 << 20) + 1)
    with pytest.raises(ValueError, match="oversized GGUF string"):
        gguf.read_index(io.BytesIO(_header([("tokenizer.ggml.tokens", 9, payload)])))


def test_bundle_surfaces_bomb_as_bundle_error(tmp_path):
    path = tmp_path / "base.gguf"
    path.write_bytes(_header([("general.tags", 9, _array([SHORT] * 1000, count=50_000_000))]))
    with pytest.raises(bundle.BundleError, match="base model: "):
        bundle._index(path, adapter=False)


def _large_vocab_fields(n_tokens, n_merges):
    tokens = [f"tok{i}\u0120".encode() for i in range(n_tokens)]
    merges = [f"a{i} b{i}".encode() for i in range(n_merges)]
    return [
        ("tokenizer.ggml.model", 8, _string("gpt2")),
        ("tokenizer.ggml.tokens", 9, _array(tokens)),
        ("tokenizer.ggml.merges", 9, _array(merges)),
        ("tokenizer.ggml.scores", 9, _array(bytes(4 * n_tokens), inner=6, count=n_tokens)),
        ("tokenizer.ggml.token_type", 9, _array(bytes(4 * n_tokens), inner=5, count=n_tokens)),
        ("tokenizer.chat_template", 8, _string("{% for m in messages %}{{ m['content'] }}{% endfor %}")),
        ("general.tags", 9, _array([b"text-generation", b"multilingual"])),
    ]


@pytest.mark.parametrize("n_tokens,n_merges", [(151_936, 151_387), (262_144, 514_906)])
def test_real_world_vocab_sizes_parse_without_false_rejection(tmp_path, n_tokens, n_merges):
    path = write_gguf(tmp_path / "base.gguf", [("blk.0.attn_q.weight", (5, 7))],
                      fields=_large_vocab_fields(n_tokens, n_merges))
    with open(path, "rb") as f:
        index = gguf.read_index(f)
    assert index.fields["tokenizer.ggml.tokens"] is None
    assert index.fields["tokenizer.ggml.merges"] is None
    assert index.fields["general.tags"] == ["text-generation", "multilingual"]
    report = scan.scan_gguf(path)
    assert report["status"] == "CLEAN", report["findings"]
    ms, rss_mb, err = _measure(path.read_bytes())
    assert err is None and rss_mb < 50


def test_adapter_metadata_is_still_fully_decoded(tmp_path):
    fields = [("general.tags", 9, _array([b"lora", b"qwen"]))]
    path = write_gguf(tmp_path / "a.gguf", [("blk.0.attn_q.weight.lora_a", (5, 2)),
                                            ("blk.0.attn_q.weight.lora_b", (2, 7))],
                      adapter=True, fields=fields)
    with open(path, "rb") as f:
        assert gguf.read_index(f, adapter=True).fields["general.tags"] == ["lora", "qwen"]
