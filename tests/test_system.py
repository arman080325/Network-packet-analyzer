"""What only the local computer knows: programs, neighbours, hardware makers. And ATT&CK."""

import os
import socket
import sys
import time

import pytest

from tests.packets import *              # noqa: F401,F403
from core import devices
from core.capture import RawPacket, write_pcap
from core.engine import Engine, analyze
from core.knowledge import KNOWLEDGE, TECHNIQUES
from core.programs import Watcher, _windows

T0, PC, SITE = 1.7e9, "192.168.1.10", "93.184.216.34"


def live(sockets, names, packets):
    e = Engine(live=True)
    e.know_me({PC})
    e.watcher = Watcher(lambda: sockets, lambda pids: {p: names[p] for p in pids})
    e.watcher.look()
    now = time.time()
    for t, data in packets:
        e.feed_raw(RawPacket(now + t, data, 0, len(data), 1))
    return e


def test_connections_get_their_program():
    e = live([("TCP", PC, 50000, 7)], {7: "browser.exe"}, https_session(0, PC, 50000, SITE, "a.example"))
    r = e.changes()
    assert r["flows"][0]["program"] == "browser.exe"
    name, talks, out, back = r["programs"][0]
    assert (name, talks) == ("browser.exe", 1) and out > 0 and back > 0
    assert next(h for h in r["hosts"] if h["ip"] == PC)["me"]
    assert e.dataset()["programs"] == r["programs"]


def test_program_is_left_open_when_uncertain():
    session = https_session(0, PC, 50000, SITE, "a.example")
    for sockets in ([], [("TCP", "10.9.9.9", 50000, 7)], [("UDP", PC, 50000, 7)], [("TCP", PC, 50000, 7), ("TCP", PC, 50000, 8)]):
        assert live(sockets, {7: "a.exe", 8: "b.exe"}, session).changes()["flows"][0]["program"] == ""
    w = Watcher(lambda: [("UDP", "0.0.0.0", 5353, 7)], lambda pids: {7: "a.exe"})
    w.look()
    now = time.time()
    assert w.find("UDP", PC, 5353, now, now) == "a.exe"             # listening on every address
    assert w.find("UDP", PC, 5353, now - 90, now - 60) == ""        # the port belonged to someone else then


def test_watcher_gives_up_quietly_when_not_allowed():
    def denied():
        raise PermissionError
    w = Watcher(denied)
    w.look()
    assert not w.works and w.find("TCP", PC, 1, 0, 0) == ""


def test_script_tools_going_online_are_noted():
    def found(tool, server=SITE):
        e = live([("TCP", PC, 50000, 7)], {7: tool}, https_session(0, PC, 50000, server, "a.example"))
        return [f for f in e.changes()["findings"] if f["type"] == "SCRIPT CONNECTION"]
    f = found("mshta.exe")[0]
    assert (f["severity"], f["attack"]["id"]) == ("WARNING", "T1059") and "mshta.exe" in f["message"] and f["evidence"]
    assert found("powershell.exe")[0]["severity"] == "INFO"
    assert not found("browser.exe") and not found("mshta.exe", "192.168.1.20")


def test_quiet_devices_appear_until_they_speak():
    e = Engine(live=True)
    e.add_neighbours([("192.168.1.77", "B8:27:EB:00:00:01")])
    r = e.changes()
    h = r["hosts"][0]
    assert h["quiet"] and h["maker"] == "Raspberry Pi" and h["packets"] == h["first"] == h["last"] == 0
    assert (r["summary"]["hosts"], r["summary"]["quiet"]) == (0, 1)
    data = udp("192.168.1.77", 5000, "192.168.1.1", 53, dns_query("a.example"))
    e.feed_raw(RawPacket(T0, data, 0, len(data), 1))
    h = next(x for x in e.changes()["hosts"] if x["ip"] == "192.168.1.77")
    assert not h["quiet"] and h["first"] == 0 and h["last"] == 0 and h["packets"] == 1
    assert e.summary()["quiet"] == 0


def test_my_public_address_is_not_the_internet_or_a_router():
    me, router, my_mac = "45.33.32.156", "192.168.1.1", mac_of(PC)           # most often a public IPv6 address
    e = Engine(live=True)

    def feed(src, dst, hardware, n):
        for i in range(n):
            data = udp(src, 5000, dst, 443, b"x" * 50, src_mac=hardware)
            e.feed_raw(RawPacket(T0 + i, data, 0, len(data), 1))

    feed(me, SITE, my_mac, 9)
    feed(PC, router, my_mac, 1)
    feed(SITE, me, mac_of(router), 4)
    feed(router, PC, mac_of(router), 1)
    e.know_me({me, PC}, [":".join(f"{b:02X}" for b in my_mac)])
    roles = {h["ip"]: h["role"] for h in e.changes()["hosts"]}
    assert roles[PC] == "device" and roles[me] != "internet"
    assert roles[router] == "gateway" and roles[SITE] == "internet"


def test_uploads_from_my_public_address_are_noticed():
    me = "45.33.32.156"
    def found(known):
        e = Engine(live=True)
        if known:
            e.know_me({me})
        for t, data in tcp_session(T0, me, 50000, SITE, 443, [("c", b"x" * 1400)] * 3_800):
            e.feed_raw(RawPacket(t, data, 0, len(data), 1))
        return [f["type"] for f in e.changes()["findings"]]
    assert "LARGE UPLOAD" in found(True) and "LARGE UPLOAD" not in found(False)


def test_dropped_quiet_devices_are_not_counted(monkeypatch):
    monkeypatch.setattr("core.engine._TRACKED_HOSTS", 3)
    e = Engine(live=True)
    e.add_neighbours([("192.168.1.%d" % i, "B8:27:EB:00:00:01") for i in range(2, 9)])
    assert len(e.quiet) == len(e.hosts) == 3


def test_hardware_makers():
    assert devices.maker("00:0c:29:aa:bb:cc") == "VMware"
    assert "private address" in devices.maker("DA-A1-19-00-00-01")
    assert devices.maker("") == devices.maker("junk") == ""


def test_neighbour_lists_of_other_systems():
    linux = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a8:5e:45:00:00:01     *        wlan0
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0
10.0.0.1         0x1         0x2         a8:5e:45:00:00:02     *        eth0
"""
    assert list(devices._linux("wlan0", linux)) == [("192.168.1.1", "A8:5E:45:00:00:01")]
    mac = "router (192.168.1.1) at a8:5e:45:0:0:1 on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n"
    assert list(devices._mac("en0", mac)) == [("192.168.1.1", "A8:5E:45:00:00:01")]
    assert not devices._usable("224.0.0.251", "01:00:5E:00:00:FB") and not devices._usable("192.168.1.255", "FF:FF:FF:FF:FF:FF")


@pytest.mark.skipif(sys.platform != "win32", reason="reads Windows' own tables")
def test_windows_names_this_very_program():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert ("TCP", "127.0.0.1", port, os.getpid()) in set(_windows())
        w, now = Watcher(), time.time()
        w.look()
        assert w.works and w.find("TCP", "127.0.0.1", port, now, now).lower().startswith("py")


def test_every_finding_has_a_known_technique():
    for kind, about in KNOWLEDGE.items():
        assert not about["attack"] or about["attack"] in TECHNIQUES, kind


def test_scans_from_outside_are_reconnaissance():
    def attack(src):
        scan = [(T0 + i * 0.01, tcp(src, 40000, PC, 1000 + i, "S")) for i in range(60)]
        return next(f["attack"] for f in analyze(write_pcap(scan))["findings"] if f["type"] == "PORT SCAN")
    assert attack("203.0.113.66")["tactic"] == "Reconnaissance"
    assert attack("192.168.1.66") == {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery",
                                      "url": "https://attack.mitre.org/techniques/T1046/"}
