"""
utils/packetgen.py
------------------
Builds byte-accurate Ethernet/IP packets with the standard library. Used by the
demo capture, the simulated live feed and the tests, so all of them go through
the same decoder that real traffic does.
"""

import random
import socket
import struct

from core.netinfo import classify_ip


def mac(n: int) -> bytes:
    """A locally administered hardware address."""
    return b"\x02\x00\x00" + struct.pack("!I", n)[1:]


_MACS = {}


def mac_of(ip: str, router="192.168.1.1") -> bytes:
    """A device's hardware address. Outside addresses arrive through the router."""
    if classify_ip(ip) == "public":
        ip = router
    if ip not in _MACS:
        _MACS[ip] = mac(sum((i + 7) * b * 131 for i, b in enumerate(ip.encode())) & 0xFFFFFF)
    return _MACS[ip]


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ether(payload, src, dst, ethertype=0x0800):
    return dst + src + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, body, ttl=64, src_mac=None, dst_mac=None, ident=None):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body),
                       random.randrange(65536) if ident is None else ident, 0x4000, ttl, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return ether(head + body, src_mac or mac_of(src), dst_mac or mac_of(dst))


def _pseudo(src, dst, proto, body):
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, len(body)) + body


_BITS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32}


def tcp(src, sport, dst, dport, flags="A", data=b"", seq=1, ack=0, ttl=64, **kw):
    bits = sum(_BITS[f] for f in flags)
    body = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, bits, 64240, 0, 0) + data
    body = body[:16] + struct.pack("!H", checksum(_pseudo(src, dst, 6, body))) + body[18:]
    return ipv4(src, dst, 6, body, ttl, **kw)


def udp(src, sport, dst, dport, data=b"", ttl=64, **kw):
    body = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    body = body[:6] + struct.pack("!H", checksum(_pseudo(src, dst, 17, body)) or 0xFFFF) + body[8:]
    return ipv4(src, dst, 17, body, ttl, **kw)


def icmp(src, dst, kind=8, code=0, data=b"abcdefghijklmnop", ttl=64, **kw):
    body = struct.pack("!BBHHH", kind, code, 0, 1, 1) + data
    body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    return ipv4(src, dst, 1, body, ttl, **kw)


def arp(op, sender_mac, sender_ip, target_ip, target_mac=b"\0" * 6):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sender_mac + socket.inet_aton(sender_ip) \
        + target_mac + socket.inet_aton(target_ip)
    return ether(body, sender_mac, b"\xff" * 6 if op == 1 else target_mac, 0x0806)


# ── Application payloads ────────────────────────────────────────────────────

def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".") if p) + b"\0"


def dns_query(name, ident=1, qtype=1):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_answer(name, ip, ident=1):
    return (struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)
            + struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(ip))


def dns_missing(name, ident=1, qtype=1):
    return struct.pack("!HHHHHH", ident, 0x8183, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def client_hello(sni, pad=0, rng=random):
    def ext(kind, body):
        return struct.pack("!HH", kind, len(body)) + body
    host = sni.encode()
    exts = (ext(21, b"\0" * pad) if pad else b"")      # before the name, so it spills into a second packet
    exts += ext(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
    exts += ext(10, struct.pack("!HHH", 4, 29, 23)) + ext(11, b"\x01\0")
    exts += ext(16, b"\0\x0c\x02h2\x08http/1.1") + ext(43, b"\x04\x03\x04\x03\x03")
    body = b"\x03\x03" + rng.randbytes(32) + b"\0" + struct.pack("!HHHH", 6, 0x1301, 0x1302, 0xC02F) + b"\x01\0"
    body += struct.pack("!H", len(exts)) + exts
    return _handshake(1, body)


def server_hello(version=0x0304, rng=random):
    exts = struct.pack("!HHH", 43, 2, version) if version == 0x0304 else b""
    body = struct.pack("!H", min(version, 0x0303)) + rng.randbytes(32) + b"\0" + struct.pack("!HB", 0x1301, 0)
    return _handshake(2, body + struct.pack("!H", len(exts)) + exts)


def _handshake(kind, body):
    msg = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(msg)) + msg


def tls_data(n, rng=random):
    return b"\x17\x03\x03" + struct.pack("!H", n) + rng.randbytes(n)


# ── Whole conversations ─────────────────────────────────────────────────────

def tcp_session(t, src, sport, dst, dport, exchange=(), rtt=0.02, close=True, ttl=64, peer_ttl=56, mss=1400):
    """A complete TCP conversation. `exchange` is [("c"|"s", bytes), ...]."""
    out, seq, ack = [], random.randrange(1 << 30), random.randrange(1 << 30)

    def c(flags, data=b""):
        out.append((t, tcp(src, sport, dst, dport, flags, data, seq, ack if "A" in flags else 0, ttl)))

    def s(flags, data=b""):
        out.append((t, tcp(dst, dport, src, sport, flags, data, ack, seq, peer_ttl)))

    c("S"); seq += 1
    t += rtt; s("SA"); ack += 1
    t += 0.0005; c("A")
    for who, data in exchange:
        t += rtt / 2
        for i in range(0, len(data), mss):
            part = data[i:i + mss]
            t += 0.0004
            if who == "c":
                c("PA", part); seq += len(part)
            else:
                s("PA", part); ack += len(part)
        t += 0.0004
        (s if who == "c" else c)("A")
    if close:
        t += rtt; c("FA"); seq += 1
        t += rtt; s("FA"); ack += 1
        t += 0.0005; c("A")
    return out


def https_session(t, src, sport, dst, sni, up=400, down=6000, dport=443, version=0x0304, pad=0,
                  rng=random, **kw):
    return tcp_session(t, src, sport, dst, dport, [
        ("c", client_hello(sni, pad, rng)), ("s", server_hello(version, rng) + tls_data(900, rng)),
        ("c", tls_data(up, rng)), ("s", tls_data(down, rng))], **kw)
