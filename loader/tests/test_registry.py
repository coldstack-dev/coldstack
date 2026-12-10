import io
import re
import socket
import tarfile
from pathlib import Path

import pytest

from cold_cartridge import bundle, registry

PUBLIC = {"a.example": "93.184.216.34", "b.example": "1.1.1.1", "c.example": "8.8.8.8", "evil.example": "127.0.0.1"}


class FakeSock:
    def __init__(self, response: bytes):
        self.response = response
        self.sent = b""

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        return io.BytesIO(self.response)

    def close(self):
        pass


@pytest.fixture
def net(monkeypatch):
    state = {"lookups": [], "connects": [], "sni": [], "socks": [], "routes": {}, "down": set()}

    def getaddrinfo(host, port, *args, **kwargs):
        state["lookups"].append(host)
        ips = PUBLIC[host] if isinstance(PUBLIC[host], list) else [PUBLIC[host]]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    def create_connection(address, timeout=None):
        state["connects"].append(address)
        if address[0] in state["down"]:
            raise ConnectionRefusedError("down")
        sock = FakeSock(state["routes"][address[0]])
        state["socks"].append(sock)
        return sock

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            state["sni"].append(server_hostname)
            return sock

    monkeypatch.setattr(registry.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(registry.socket, "create_connection", create_connection)
    monkeypatch.setattr(registry.ssl, "create_default_context", FakeContext)
    return state


def ok(body=b"hello"):
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)


def redirect(location, code=302):
    return b"HTTP/1.1 %d Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n" % (code, location.encode())


def test_connection_is_pinned_to_validated_ip_and_tls_checks_hostname(net):
    net["routes"]["93.184.216.34"] = ok(b"catalog")
    with registry._open_https("https://a.example/catalog.json?v=1") as resp:
        assert resp.read() == b"catalog"
    assert net["lookups"] == ["a.example"]
    assert net["connects"] == [("93.184.216.34", 443)]
    assert net["sni"] == ["a.example"]
    request = net["socks"][0].sent
    assert request.startswith(b"GET /catalog.json?v=1 HTTP/1.1\r\n")
    assert b"\r\nHost: a.example\r\n" in request


def test_falls_back_only_to_other_validated_ips(net, monkeypatch):
    monkeypatch.setitem(PUBLIC, "a.example", ["93.184.216.34", "1.1.1.1"])
    net["down"].add("93.184.216.34")
    net["routes"]["1.1.1.1"] = ok()
    with registry._open_https("https://a.example/x") as resp:
        assert resp.read() == b"hello"
    assert net["connects"] == [("93.184.216.34", 443), ("1.1.1.1", 443)]
    assert net["sni"] == ["a.example"]


def test_host_with_any_private_ip_is_refused_before_connecting(net, monkeypatch):
    monkeypatch.setitem(PUBLIC, "a.example", ["93.184.216.34", "10.0.0.5"])
    with pytest.raises(registry.RegistryError, match="non-public"):
        registry._open_https("https://a.example/x")
    assert net["connects"] == []


def test_redirect_hop_is_revalidated_and_pinned_to_its_own_ip(net):
    net["routes"]["93.184.216.34"] = redirect("https://b.example/next", 307)
    net["routes"]["1.1.1.1"] = ok(b"final")
    with registry._open_https("https://a.example/start") as resp:
        assert resp.read() == b"final"
    assert net["lookups"] == ["a.example", "b.example"]
    assert net["connects"] == [("93.184.216.34", 443), ("1.1.1.1", 443)]
    assert net["sni"] == ["a.example", "b.example"]
    assert b"\r\nHost: b.example\r\n" in net["socks"][1].sent


@pytest.mark.parametrize("target, match", [
    ("http://b.example/plain", "non-HTTPS"),
    ("https://evil.example/secret", "non-public"),
    ("https://127.0.0.1/secret", "non-public"),
    ("https://169.254.169.254/latest/meta-data", "non-public"),
])
def test_redirect_to_http_or_private_target_is_refused(net, target, match):
    net["routes"]["93.184.216.34"] = redirect(target)
    with pytest.raises(registry.RegistryError, match=match):
        registry._open_https("https://a.example/start")
    assert net["connects"] == [("93.184.216.34", 443)]


def test_redirect_chain_is_capped(net):
    net["routes"]["93.184.216.34"] = redirect("/again", 301)
    with pytest.raises(registry.RegistryError, match="too many HTTP redirects"):
        registry._open_https("https://a.example/start")
    assert len(net["connects"]) == registry.MAX_REDIRECTS + 1


def test_non_200_response_is_an_error(net):
    net["routes"]["93.184.216.34"] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    with pytest.raises(registry.RegistryError, match="HTTP 404"):
        registry._open_https("https://a.example/missing")


def test_oversized_pax_header_aborts_before_any_member(tmp_path):
    archive = tmp_path / "pax.cold.tar.gz"
    info = tarfile.TarInfo("demo.cold")
    info.type = tarfile.DIRTYPE
    info.pax_headers = {"comment": "A" * (registry.MAX_TAR_HEADER_BYTES * 4)}
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        tf.addfile(info)
    assert archive.stat().st_size < 64 * 1024
    (tmp_path / "ext").mkdir()
    yielded = []
    original_next = tarfile.TarFile.next

    def spy_next(self):
        member = original_next(self)
        yielded.append(member)
        return member

    tarfile.TarFile.next = spy_next
    try:
        with pytest.raises(registry.RegistryError, match="header exceeded its byte budget"):
            registry._safe_extract_bundle_tar(archive, tmp_path / "ext", "demo")
    finally:
        tarfile.TarFile.next = original_next
    assert yielded == []
    assert list((tmp_path / "ext" / "demo.cold").iterdir()) == []


def test_decompressed_total_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(registry, "MAX_DECOMPRESSED_BYTES", 64 * 1024)
    archive = tmp_path / "big.cold.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        root = tarfile.TarInfo("demo.cold")
        root.type = tarfile.DIRTYPE
        tf.addfile(root)
        data = b"\0" * (200 * 1024)
        member = tarfile.TarInfo("demo.cold/LICENSE.txt")
        member.size = len(data)
        tf.addfile(member, io.BytesIO(data))
    (tmp_path / "ext").mkdir()
    with pytest.raises(registry.RegistryError, match="decompressed size exceeds limit"):
        registry._safe_extract_bundle_tar(archive, tmp_path / "ext", "demo")


def test_valid_bundle_archive_still_extracts(env, tmp_path):
    bundle_dir = env.make("demo-ok")
    archive = tmp_path / "demo-ok.cold.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(bundle_dir, arcname="demo-ok.cold")
    (tmp_path / "ext").mkdir()
    out = registry._safe_extract_bundle_tar(archive, tmp_path / "ext", "demo-ok")
    for f in bundle_dir.iterdir():
        assert (out / f.name).read_bytes() == f.read_bytes()


def test_public_demo_catalog_and_default_url():
    assert registry.DEFAULT_CATALOG_URL == (
        "https://raw.githubusercontent.com/coldstack-dev/coldstack/main/loader/catalog.json"
    )
    assert "cold-cartridges" not in registry.DEFAULT_CATALOG_URL

    catalog_path = Path(__file__).resolve().parents[1] / "catalog.json"
    cat = registry.load_catalog(catalog_path)
    assert cat["schema_version"] == "coldstack-catalog/v1"

    cartridge_ids = [c["id"] for c in cat["cartridges"]]
    detector_ids = [d["id"] for d in cat.get("detectors", [])]
    assert cartridge_ids == [
        "coldvoice-rewrite-v3-9b",
        "anti-slop-editor-v2-9b",
        "invoice-extract-v2-9b",
        "json-repair-v1-9b",
    ]
    assert detector_ids == [
        "coldvoice-check-large-v1.1",
        "coldvoice-check-browser-v2",
    ]

    for c in cat["cartridges"]:
        assert bundle.matches(c["id"], bundle.SLUG)
        assert bundle.matches(c["bundle_sha256"], bundle.HEX)
        assert bundle.matches(c["revision"], bundle.HEX)
        assert bundle.matches(c["adapter_sha256"], bundle.HEX)
        assert bundle.matches(c["base_sha256"], bundle.HEX)
        assert c["bundle_bytes"] > 0 and c["adapter_bytes"] > 0
        assert re.fullmatch(
            r"https://huggingface\.co/Coldstack/[a-z0-9-]+/resolve/[0-9a-f]{40}/[a-z0-9-]+\.cold\.tar\.gz",
            c["release_url"],
        )

    listed = registry.list_remote(catalog_source=catalog_path)
    assert [it["id"] for it in listed] == cartridge_ids
