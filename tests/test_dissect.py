"""Capture files and packet decoding."""

import gzip
import random
import struct

import pytest

from tests.packets import *              # noqa: F401,F403
from core.capture import CaptureError, decompress, read_capture, write_pcap
from core.dissect import NEED_MORE, dissect, layer_tree, parse_client_hello

A, B = "192.168.1.10", "93.184.216.34"
FRAME = tcp(A, 50000, B, 80, "PA", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")


# ── Files ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("endian", "<>")
@pytest.mark.parametrize("magic,unit", [(0xA1B2C3D4, 1e-6), (0xA1B23C4D, 1e-9)])
def test_pcap_variants(endian, magic, unit):
    data = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    data += struct.pack(endian + "IIII", 1700000000, 500, len(FRAME), len(FRAME)) + FRAME
    (p,) = read_capture(data)
    assert p.data == FRAME and p.linktype == 1
    assert p.ts == pytest.approx(1700000000 + 500 * unit, abs=1e-6)
    assert data[p.offset:p.offset + len(p.data)] == FRAME


def ng_block(kind, body, endian="<"):
    body += b"\0" * (-len(body) % 4)
    size = struct.pack(endian + "I", len(body) + 12)
    return struct.pack(endian + "I", kind) + size + body + size


@pytest.mark.parametrize("endian", "<>")
def test_pcapng_with_nanosecond_clock(endian):
    opts = struct.pack(endian + "HHB3xHH", 9, 1, 9, 0, 0)
    ticks = 1700000000_000000500
    data = ng_block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
    data += ng_block(1, struct.pack(endian + "HHI", 1, 0, 0) + opts, endian)
    data += ng_block(5, b"\0" * 12, endian)                       # statistics, ignored
    data += ng_block(6, struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                                    len(FRAME), len(FRAME)) + FRAME, endian)
    (p,) = read_capture(data)
    assert p.data == FRAME and p.ts == pytest.approx(1700000000, abs=1e-3)
    assert data[p.offset:p.offset + len(FRAME)] == FRAME


@pytest.mark.parametrize("data", [b"", b"hello, not a capture", b"\xd4\xc3\xb2\xa1\x02"])
def test_unreadable_files_explain_themselves(data):
    with pytest.raises(CaptureError) as e:
        list(read_capture(data))
    assert len(str(e.value)) > 15


def test_cut_off_capture_keeps_whole_packets():
    data = write_pcap([(1, FRAME), (2, FRAME)])
    assert len(list(read_capture(data[:-10]))) == 1


def test_gzip_and_bomb_limit():
    data = write_pcap([(1, FRAME)])
    assert decompress(gzip.compress(data), 10_000) == data
    with pytest.raises(CaptureError):
        decompress(gzip.compress(b"\0" * 100_000), 10_000)


# ── Decoding ────────────────────────────────────────────────────────────────

def test_tcp_fields_and_http():
    p = dissect(FRAME, 1, 5.0)
    assert (p["src_ip"], p["src_port"], p["dst_ip"], p["dst_port"]) == (A, 50000, B, 80)
    assert p["flags"] == "PSH|ACK" and p["app"] == "HTTP" and p["http"]["host"] == "example.com"
    assert FRAME[p["payload_at"]:].startswith(b"GET /")


def test_ethernet_padding_is_not_payload():
    p = dissect(tcp(A, 1, B, 2, "A") + b"\0" * 6)
    assert p["payload"] == b"" and p["payload_len"] == 0


def test_vlan_and_ipv6_extension_headers():
    tagged = FRAME[:12] + b"\x81\x00\x00\x2a" + FRAME[12:]
    p = dissect(tagged)
    assert p["vlan"] == 42 and p["dst_port"] == 80
    seg = struct.pack("!HHHH", 5000, 53, 8 + len(dns_query("a.example")), 0) + dns_query("a.example")
    hop = bytes([17, 0]) + b"\0" * 6
    v6 = struct.pack("!IHBB", 6 << 28, len(hop + seg), 0, 64) + b"\x20\x01" + b"\0" * 13 + b"\x01" \
        + b"\x20\x01" + b"\0" * 13 + b"\x02" + hop + seg
    p = dissect(ether(v6, mac(1), mac(2), 0x86DD))
    assert p["protocol"] == "UDP" and p["dns"]["name"] == "a.example" and p["ttl"] == 64
    names = [l["name"] for l in layer_tree(ether(v6, mac(1), mac(2), 0x86DD))]
    assert names == ["Ethernet", "IPv6", "UDP", "DNS"]


def test_later_fragment_has_no_ports():
    raw = bytearray(FRAME)
    raw[20:22] = struct.pack("!H", 100)
    p = dissect(bytes(raw))
    assert p["fragment"] and p["src_port"] is None


def test_dns_answer_and_pointer_loop():
    p = dissect(udp("8.8.8.8", 53, A, 5000, dns_answer("example.com", B)))
    assert p["dns"]["answers"] == [["example.com", "A", B]]
    loop = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\0\1\0\1"
    assert dissect(udp(A, 5000, "8.8.8.8", 53, loop))["app"] == "DNS"


def test_client_hello_whole_and_split():
    hello = client_hello("shop.example.com")
    got = parse_client_hello(hello)
    assert got["sni"] == "shop.example.com" and got["alpn"] == ["h2", "http/1.1"]
    assert got["offers"] == "TLS 1.3" and len(got["ja3"]) == 32
    assert parse_client_hello(hello[:60]) is NEED_MORE
    assert parse_client_hello(b"\x17\x03\x03\x00\x05hello") is None


def test_server_hello_version():
    assert dissect(tcp(B, 443, A, 5000, "PA", server_hello(0x0304)))["tls_version"] == "TLS 1.3"
    assert dissect(tcp(B, 443, A, 5000, "PA", server_hello(0x0301)))["tls_version"] == "TLS 1.0"


def test_secrets_are_masked():
    assert "hunter2" not in dissect(tcp(A, 5, B, 21, "PA", b"PASS hunter2\r\n"))["info"]
    tree = layer_tree(tcp(A, 5, B, 80, "PA", b"GET / HTTP/1.1\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"))
    assert "c2VjcmV0" not in str(tree)


def test_layer_ranges_stay_inside_packet():
    for raw in (FRAME, arp(1, mac(1), A, "192.168.1.1"), icmp(A, B), udp(A, 9, "8.8.8.8", 53, dns_query("x.y"))):
        tree = layer_tree(raw)
        assert len(tree) >= 2
        for layer in tree:
            for _, _, start, end in layer["fields"]:
                assert 0 <= start <= end <= len(raw)


def test_damaged_packets_never_raise():
    rng = random.Random(7)
    seeds = [FRAME, udp(A, 9, "8.8.8.8", 53, dns_answer("a.b", B)), tcp(A, 5, B, 443, "PA", client_hello("x.test")),
             tcp(B, 443, A, 5, "PA", server_hello()), arp(2, mac(1), A, B), icmp(A, B),
             udp("0.0.0.0", 68, "255.255.255.255", 67, rng.randbytes(236) + b"\x63\x82\x53\x63\x35\x01\x01\x0c\x04test\xff")]
    for i in range(6000):
        raw = bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(1, 6)):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        raw = bytes(raw[:rng.randrange(len(raw) + 1)])
        link = rng.choice([1, 1, 1, 0, 101, 113, 276, 999])
        dissect(raw, link)
        layer_tree(raw, link)


def test_incomplete_or_joined_gzip_is_refused_not_half_read():
    data = gzip.compress(b"first part" * 50)
    for bad in (data[:-12], data + gzip.compress(b"second part")):
        with pytest.raises(CaptureError):
            decompress(bad, 10_000)
    assert decompress(data + b"\0" * 16, 10_000) == b"first part" * 50      # padding is harmless
