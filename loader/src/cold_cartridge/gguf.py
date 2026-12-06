"""Read the little-endian, single-file GGUF v3 header; write a minimal-metadata adapter copy."""

import math
import os
import re
import struct
from dataclasses import dataclass

SCALARS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f",
           7: "?", 10: "Q", 11: "q", 12: "d"}
STRING, ARRAY = 8, 9
TYPED = {"general.architecture": STRING, "general.type": STRING, "adapter.type": STRING,
         "adapter.lora.alpha": 6, "general.alignment": 4, "general.quantization_version": 4,
         "split.count": 2}
ADAPTER_KEEP = ("general.architecture", "general.type", "general.alignment",
                "general.quantization_version", "adapter.type", "adapter.lora.alpha")
ARCHITECTURE = r"[a-z0-9][a-z0-9_.-]{0,63}"
LORA_TENSOR = r"[a-z0-9_]+(?:\.[a-z0-9_]+)*\.lora_[ab]"
TENSOR_NAME_LIMIT = 63
QUANTIZATION_VERSION = 2
HEADER_LIMIT = 256 << 20


@dataclass(frozen=True)
class Tensor:
    name: str
    shape: tuple
    type: int
    offset: int


@dataclass(frozen=True)
class Index:
    fields: dict
    spans: dict
    tensors: dict
    info_span: tuple
    data_start: int
    size: int


class _Reader:
    def __init__(self, stream, size, strict):
        self.stream, self.limit, self.strict = stream, min(size, HEADER_LIMIT), strict

    def read(self, n):
        if n > self.limit - self.stream.tell():
            raise ValueError("GGUF header exceeds file or header budget")
        data = self.stream.read(n)
        if len(data) != n:
            raise ValueError("truncated GGUF header")
        return data

    def number(self, fmt):
        return struct.unpack("<" + fmt, self.read(struct.calcsize("<" + fmt)))[0]

    def string(self, limit=1 << 20):
        length = self.number("Q")
        if length > limit:
            raise ValueError("oversized GGUF string")
        data = self.read(length)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            if self.strict:
                raise ValueError("GGUF string is not valid UTF-8") from None
            return data.decode("utf-8", "replace")

    def value(self, kind):
        if kind in SCALARS:
            return self.number(SCALARS[kind])
        if kind == STRING:
            return self.string()
        if kind == ARRAY:
            inner, count = self.number("I"), self.number("Q")
            if inner == STRING and count <= 2_000_000:
                return [self.string() for _ in range(count)]
            if inner in SCALARS and count <= 64_000_000:
                width = struct.calcsize("<" + SCALARS[inner]) * count
                if width > self.limit - self.stream.tell():
                    raise ValueError("truncated GGUF metadata")
                self.stream.seek(width, os.SEEK_CUR)
                return None
        raise ValueError("unsupported GGUF metadata value")


def read_index(stream, *, adapter=False, header_only=False):
    if header_only and adapter:
        raise ValueError("header_only cannot be combined with adapter=True")
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(0)
    r = _Reader(stream, size, strict=adapter)
    if r.read(4) != b"GGUF" or r.number("I") != 3:
        raise ValueError("expected little-endian GGUF v3")
    n_tensors, n_fields = r.number("Q"), r.number("Q")
    min_tensors = 0 if header_only else 1
    if not min_tensors <= n_tensors <= 65536 or n_fields > 65536:
        raise ValueError("invalid GGUF table size")
    fields, spans = {}, {}
    for _ in range(n_fields):
        start = stream.tell()
        key, kind = r.string(4096), r.number("I")
        if key in fields:
            raise ValueError("duplicate GGUF metadata key")
        if key in TYPED and kind != TYPED[key]:
            raise ValueError("wrong GGUF metadata type for " + key)
        fields[key] = r.value(kind)
        spans[key] = (start, stream.tell())
    alignment = fields.get("general.alignment", 32)
    split_count = fields.get("split.count", 1)
    if alignment < 1 or alignment & (alignment - 1) or (not header_only and split_count != 1) or split_count < 1:
        raise ValueError("unsupported alignment or sharded GGUF")
    info_start, tensors = stream.tell(), {}
    for _ in range(n_tensors):
        name, dims = r.string(4096), r.number("I")
        if name in tensors or not name or not 1 <= dims <= 4:
            raise ValueError("invalid tensor table")
        if adapter and (len(name.encode()) > TENSOR_NAME_LIMIT or not re.fullmatch(LORA_TENSOR, name)):
            raise ValueError(f"not a GGUF LoRA adapter: non-canonical tensor name {name!r}")
        shape = tuple(r.number("Q") for _ in range(dims))
        tensor = Tensor(name, shape, r.number("I"), r.number("Q"))
        if min(shape) < 1 or tensor.offset % alignment:
            raise ValueError("invalid tensor dimension or alignment")
        tensors[name] = tensor
    info_end = stream.tell()
    data_start = -(-info_end // alignment) * alignment
    end = 0
    for tensor in tensors.values():
        if tensor.offset < end or (not header_only and data_start + tensor.offset >= size):
            raise ValueError("invalid tensor offset")
        if adapter and tensor.offset != end:
            raise ValueError("non-contiguous adapter tensor data")
        if adapter and tensor.type not in (0, 1):
            raise ValueError("expected floating point LoRA")
        if tensor.type in (0, 1):
            length = tensor_bytes(tensor)
            end = tensor.offset + -(-length // alignment) * alignment
            if not header_only and data_start + end > size:
                raise ValueError("truncated GGUF tensor data or padding")
        else:
            end = tensor.offset + 1
    if adapter and data_start + end != size:
        raise ValueError("unexpected data after adapter")
    if adapter:
        check_adapter_fields(fields)
    return Index(fields, spans, tensors, (info_start, info_end), data_start, size)


def check_adapter_fields(fields):
    arch = fields.get("general.architecture")
    if not isinstance(arch, str) or not re.fullmatch(ARCHITECTURE, arch):
        raise ValueError("missing or invalid general.architecture")
    if fields.get("general.type", "adapter") != "adapter" or fields.get("adapter.type", "lora") != "lora":
        raise ValueError("expected general.type=adapter and adapter.type=lora")
    alpha = fields.get("adapter.lora.alpha", 1.0)
    if not math.isfinite(alpha) or alpha <= 0:
        raise ValueError("invalid adapter.lora.alpha")
    if fields.get("general.quantization_version", QUANTIZATION_VERSION) != QUANTIZATION_VERSION:
        raise ValueError("unsupported general.quantization_version")


def tensor_bytes(tensor):
    return math.prod(tensor.shape) * (4 if tensor.type == 0 else 2)


def strings(index):
    for key, value in index.fields.items():
        yield "metadata key", key
        if isinstance(value, str):
            yield f"metadata {key}", value
        elif isinstance(value, list):
            for item in value:
                yield f"metadata {key}", item
    for name in index.tensors:
        yield "tensor name", name


def write_minimal_adapter(src, dst):
    """Copy an adapter keeping only the metadata llama.cpp needs; tensor bytes are copied unchanged."""
    with open(src, "rb") as inp:
        index = read_index(inp, adapter=True)
        kept = [k for k in ADAPTER_KEEP if k in index.fields]
        chunks = []
        for key in kept:
            start, end = index.spans[key]
            inp.seek(start)
            chunks.append(inp.read(end - start))
        inp.seek(index.info_span[0])
        info = inp.read(index.info_span[1] - index.info_span[0])
        alignment = index.fields.get("general.alignment", 32)
        with open(dst, "xb") as out:
            out.write(b"GGUF" + struct.pack("<IQQ", 3, len(index.tensors), len(kept)))
            for chunk in chunks:
                out.write(chunk)
            out.write(info)
            out.write(b"\0" * (-out.tell() % alignment))
            for tensor in index.tensors.values():
                inp.seek(index.data_start + tensor.offset)
                left = tensor_bytes(tensor)
                while left:
                    chunk = inp.read(min(left, 1 << 20))
                    if not chunk:
                        raise ValueError("truncated GGUF tensor data")
                    out.write(chunk)
                    left -= len(chunk)
                out.write(b"\0" * (-out.tell() % alignment))
