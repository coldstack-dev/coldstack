import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from cold_cartridge import bundle, detector

TARGET = "blk.0.attn_q.weight"
ALIGN = 32


@pytest.fixture(autouse=True)
def heuristic_detector(monkeypatch):
    monkeypatch.setattr(detector, "_cache", [None])


def _string(s):
    b = s if isinstance(s, bytes) else s.encode()
    return struct.pack("<Q", len(b)) + b


def write_gguf(path, tensors, *, adapter=False, arch="qwen35", alpha=8.0, strings=(), fields=(), pad=b"\0"):
    fields = [("general.architecture", 8, _string(arch)), *fields]
    fields += [(k, 8, _string(v)) for k, v in strings]
    if adapter:
        fields += [("general.type", 8, _string("adapter")), ("adapter.type", 8, _string("lora")),
                   ("adapter.lora.alpha", 6, struct.pack("<f", alpha))]
    out = bytearray(struct.pack("<4sIQQ", b"GGUF", 3, len(tensors), len(fields)))
    for key, kind, payload in fields:
        out += _string(key) + struct.pack("<I", kind) + payload
    offset, blobs = 0, []
    for n, (name, shape) in enumerate(tensors):
        out += _string(name) + struct.pack("<I", len(shape)) + struct.pack(f"<{len(shape)}Q", *shape)
        out += struct.pack("<IQ", 1, offset)
        length = 2 * shape[0] * shape[1]
        blob = bytes((n + i) % 251 for i in range(length))
        blob += pad * (-length % ALIGN)
        blobs.append(blob)
        offset += len(blob)
    out += b"\0" * (-len(out) % ALIGN)
    for blob in blobs:
        out += blob
    Path(path).write_bytes(bytes(out))
    return Path(path)


def lora(target=TARGET, a=(5, 2), b=(2, 7)):
    return [(target + ".lora_a", a), (target + ".lora_b", b)]


@pytest.fixture
def env(tmp_path):
    base = write_gguf(tmp_path / "base.gguf", [(TARGET, (5, 7)), ("blk.0.attn_k.weight", (5, 3))])
    runtime = tmp_path / "llama-server"
    runtime.write_bytes(b"synthetic runtime")
    adapter = write_gguf(tmp_path / "adapter.gguf", lora(), adapter=True)
    bundle.generate_key("tester", tmp_path / "creator.key", tmp_path / "creator.pub")
    key = bundle.load_private_key(tmp_path / "creator.key")
    trust_file = tmp_path / "creator.pub"
    license_file = tmp_path / "LICENSE.txt"
    license_file.write_text("Apache License 2.0 (synthetic fixture)\n")
    notice_file = tmp_path / "NOTICE.txt"
    notice_file.write_text("Trained on synthetic fixture data.\n")

    def card(cid="alpha", **extra):
        return dict(dict(id=cid, creator="tester", release="0.1.0", kind="expert", registers=["review"],
                         license=dict(adapter="Apache-2.0", base="Apache-2.0", commercial_safe=True)), **extra)

    def make(cid="alpha", adapter_path=None, notice=None, out=None, **options):
        out = out or tmp_path / "bundles" / f"{cid}.cold"
        out.parent.mkdir(exist_ok=True)
        bundle.pack(out, card=options.pop("card", card(cid)), adapter=adapter_path or adapter,
                    license_text=license_file.read_text(), notice_text=notice or notice_file.read_text(),
                    key=key, base_sha256=bundle.sha256_file(base),
                    runtime_sha256=bundle.sha256_file(runtime), **options)
        return out

    def resign(path, mutate):
        manifest = json.loads((path / bundle.MANIFEST).read_bytes())
        mutate(manifest)
        raw = json.dumps(manifest).encode()
        (path / bundle.MANIFEST).write_bytes(raw)
        (path / bundle.SIGNATURE).write_bytes(key.sign(raw))

    return SimpleNamespace(tmp=tmp_path, base=base, runtime=runtime, adapter=adapter, key=key,
                           trust_file=trust_file, trust=bundle.load_trust(trust_file),
                           license=license_file, notice=notice_file, card=card, make=make, resign=resign)


@pytest.fixture
def two(env):
    return [bundle.verify(env.make(cid), env.trust, env.base) for cid in ("alpha", "beta")]
