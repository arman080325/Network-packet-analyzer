"""
utils/scenario.py
-----------------
The demo story: fifteen minutes in a small office while several things go wrong.

Every packet is built byte by byte and goes through the same engine as real
traffic, so the demo can't show anything NetScope doesn't actually detect.
Addresses and names come from ranges reserved for documentation.
"""

import random

from core.capture import write_pcap
from utils import packetgen as g
from utils.packetgen import (arp, dns_answer, dns_query, https_session, icmp, mac_of, tcp, tcp_session, udp)

DURATION = 900
ROUTER, ALICE, BEN, NAS = "192.168.1.1", "192.168.1.10", "192.168.1.11", "192.168.1.20"
RECEPTION, PRINTER, CAMERA, GUEST = "192.168.1.23", "192.168.1.30", "192.168.1.50", "192.168.1.66"
DNS_SERVER = "192.168.1.1"
INTRUDER, CONTROLLER = "203.0.113.66", "198.51.100.77"

DEVICES = {ALICE: "alice-laptop", BEN: "ben-desktop", NAS: "office-nas", RECEPTION: "reception-pc",
           PRINTER: "printer", CAMERA: "lobby-camera", GUEST: "guest-laptop"}
SITES = {"mail.example.com": "198.51.100.10", "docs.example.com": "198.51.100.11", "video.example.net": "198.51.100.25",
         "news.example.org": "198.51.100.32", "cdn.example.net": "198.51.100.40", "shop.example.com": "198.51.100.51",
         "maps.example.org": "198.51.100.63", "chat.example.com": "198.51.100.70"}
_TTL = {ALICE: 128, BEN: 128, RECEPTION: 128}


class _Story:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.frames = []
        self.port = 49152

    def add(self, frames):
        self.frames += frames

    def next_port(self):
        self.port = 49152 + (self.port - 49152 + 1) % 16000
        return self.port

    def session(self, t, src, dst, dport, exchange, **kw):
        kw.setdefault("ttl", _TTL.get(src, 64))
        self.add(tcp_session(t, src, self.next_port(), dst, dport, exchange, **kw))

    def lookup(self, t, src, name, ip):
        port, ident = self.next_port(), self.rng.randrange(65536)
        self.add([(t, udp(src, port, DNS_SERVER, 53, dns_query(name, ident), _TTL.get(src, 64))),
                  (t + 0.008, udp(DNS_SERVER, 53, src, port, dns_answer(name, ip, ident)))])

    def visit(self, t, src, name, pages=1):
        ip, rng = SITES[name], self.rng
        self.lookup(t, src, name, ip)
        for i in range(pages):
            self.add(https_session(t + 0.03 + i * rng.uniform(0.5, 4), src, self.next_port(), ip, name,
                                   up=rng.randrange(200, 1500), down=rng.randrange(2000, 12000),
                                   rtt=rng.uniform(0.01, 0.05), pad=rng.choice([0, 0, 1500]), rng=rng,
                                   ttl=_TTL.get(src, 64)))


def build_frames(seed=11):
    """[(seconds from start, packet bytes)] in time order."""
    state = random.getstate()
    random.seed(seed)                      # packetgen's sequence numbers
    try:
        s = _Story(seed)
        _everyday(s)
        _attacks(s)
    finally:
        random.setstate(state)
    s.frames.sort(key=lambda f: f[0])
    return s.frames


def build_scenario(start=1_798_790_400.0, seed=11) -> bytes:
    """The whole story as a .pcap file."""
    return write_pcap([(start + t, data) for t, data in build_frames(seed)])


def _everyday(s):
    rng = s.rng
    for i, (ip, name) in enumerate(DEVICES.items()):
        answer = dns_answer(f"{name}.local", ip, 0)
        s.add([(1 + i * 0.3, arp(1, mac_of(ip), ip, ROUTER)), (1.01 + i * 0.3, arp(2, mac_of(ROUTER), ROUTER, ip, mac_of(ip))),
               (1.1 + i * 0.3, udp(ip, 5353, "224.0.0.251", 5353, answer, 255))])
    for src, busy in ((ALICE, 14), (BEN, 17), (RECEPTION, 30), (GUEST, 45)):
        t = rng.uniform(4, 20)
        while t < DURATION - 15:
            s.visit(t, src, rng.choice(list(SITES)), rng.choice([1, 1, 2, 3]))
            t += rng.expovariate(1 / busy) + 1.5
    for t in range(30, DURATION, 75):                                   # file shares and printing
        src = rng.choice([ALICE, BEN])
        s.session(t + rng.random() * 20, src, NAS, 445, [
            ("c", b"\0\0\0\x40\xfeSMB" + rng.randbytes(60)), ("s", b"\0\0\0\x40\xfeSMB" + rng.randbytes(rng.randrange(800, 9000)))], rtt=0.001, peer_ttl=64)
    s.session(333, BEN, PRINTER, 631, [
        ("c", b"POST /ipp/print HTTP/1.1\r\nHost: printer\r\nContent-Type: application/ipp\r\n\r\n" + rng.randbytes(4200)),
        ("s", b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\n\r\n")], rtt=0.001, peer_ttl=64)
    for t in range(12, DURATION, 128):
        for src in (ALICE, NAS):
            s.add([(t, udp(src, 123, "198.51.100.5", 123, b"\x23" + b"\0" * 47)),
                   (t + 0.03, udp("198.51.100.5", 123, src, 123, b"\x24" + b"\0" * 47, 56))])
    for t in range(20, DURATION, 90):
        s.add([(t, icmp(NAS, ROUTER)), (t + 0.001, icmp(ROUTER, NAS, 0))])


def _attacks(s):
    rng = s.rng
    router_mac = mac_of(ROUTER)

    # 1. The lobby camera is infected and phones home every 30 seconds
    for i in range(29):
        s.add(tcp_session(20 + i * 30 + rng.uniform(-0.8, 0.8), CAMERA, s.next_port(), CONTROLLER, 8081,
                          [("c", b"\x01\x07" + rng.randbytes(46)), ("s", b"\x01\x02" + rng.randbytes(14))], rtt=0.08))

    # 2. Someone outside scans the NAS, finds three open ports, then guesses SSH passwords
    for i, port in enumerate(rng.sample(range(1, 1025), 180) + [22, 80, 445]):
        t, sport = 95 + i * 0.05, 41000 + i
        opened = port in (22, 80, 445)
        s.add([(t, tcp(INTRUDER, sport, NAS, port, "S", seq=rng.randrange(1 << 30), ttl=49, src_mac=router_mac)),
               (t + 0.002, tcp(NAS, port, INTRUDER, sport, "SA" if opened else "RA", dst_mac=router_mac))])
        if opened:
            s.add([(t + 0.06, tcp(INTRUDER, sport, NAS, port, "R", seq=5, ttl=49, src_mac=router_mac))])
    for i in range(34):
        s.add(tcp_session(160 + i * 1.7, INTRUDER, 42000 + i, NAS, 22, [
            ("s", b"SSH-2.0-OpenSSH_9.6\r\n"), ("c", b"SSH-2.0-Go\r\n"), ("c", rng.randbytes(480)), ("s", rng.randbytes(420))],
            rtt=0.06, ttl=49, peer_ttl=64))

    # 3. The reception PC downloads a program over plain HTTP, which then opens a remote shell
    s.lookup(262, RECEPTION, "files.example.net", "198.51.100.90")
    s.session(262.1, RECEPTION, "198.51.100.90", 80, [
        ("c", b"GET /invoice-viewer.exe HTTP/1.1\r\nHost: files.example.net\r\nUser-Agent: Mozilla/5.0\r\n\r\n"),
        ("s", b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 24000\r\n\r\nMZ" + rng.randbytes(24000))], rtt=0.04)
    s.session(281, RECEPTION, CONTROLLER, 4444, [
        ("s", b"whoami\n"), ("c", b"reception-pc\\user\n"), ("s", b"ipconfig\n"), ("c", b"IPv4 Address: 192.168.1.23\n")], rtt=0.08)

    # 4. It then smuggles data out through name lookups
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(70):
        name = "".join(rng.choice(alphabet) for _ in range(52)) + f".{i:02d}.sync.example.org"
        t, port = 390 + i * 0.9 + rng.random() * 0.4, s.next_port()
        s.add([(t, udp(RECEPTION, port, DNS_SERVER, 53, dns_query(name, i, 16), 128)),
               (t + 0.05, udp(DNS_SERVER, 53, RECEPTION, port, g.dns_query(name, i, 16)[:2] + b"\x81\x80" + g.dns_query(name, i, 16)[4:]))])

    # 5. The guest laptop pretends to be the router
    for i in range(24):
        s.add([(505 + i * 2, arp(2, mac_of(GUEST), ROUTER, ALICE, mac_of(ALICE)))])
        if i % 3 == 0:
            s.add([(505.8 + i * 2, arp(2, router_mac, ROUTER, ALICE, mac_of(ALICE)))])

    # 6. Ben signs in to the printer's page without encryption
    s.session(588, BEN, PRINTER, 80, [
        ("c", b"POST /admin/login HTTP/1.1\r\nHost: printer.local\r\nContent-Type: application/x-www-form-urlencoded\r\n"
              b"Content-Length: 39\r\n\r\nuser=admin&password=not-a-real-password"),
        ("s", b"HTTP/1.1 302 Found\r\nLocation: /admin\r\n\r\n")], rtt=0.001, peer_ttl=64)

    # 7. A flood from forged addresses hits the NAS web page
    for i in range(1100):
        src = f"{rng.choice(['192.0.2', '198.51.100', '203.0.113'])}.{rng.randrange(100, 250)}"
        if src in (CONTROLLER, INTRUDER):
            continue
        s.add([(700 + i * 0.004, tcp(src, rng.randrange(1024, 65000), NAS, 80, "S", seq=rng.randrange(1 << 30),
                                     ttl=rng.randrange(40, 60), src_mac=router_mac))])


def stream(speed=3.0, seed=None):
    """Replay the story for ever: yields (seconds to wait, packet bytes)."""
    while True:
        seed = random.randrange(1 << 20) if seed is None else seed + 1
        last = 0.0
        for t, data in build_frames(seed):
            yield (t - last) / speed, data
            last = t
