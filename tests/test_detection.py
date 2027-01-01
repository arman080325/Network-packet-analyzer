"""
Every detector is tested twice: on the attack, and on the ordinary traffic that
looks most like it. Packets are real bytes, run through the full pipeline.
"""

import os
import random
import struct

import pytest

from tests.packets import *              # noqa: F401,F403
from core.capture import CaptureError, write_pcap
from core.engine import Engine, analyze

T0 = 1_700_000_000.0
PC, NAS, ROUTER, WEB = "192.168.1.10", "192.168.1.20", "192.168.1.1", "93.184.216.34"


def run(*groups, **kw):
    frames = sorted((f for g in groups for f in g), key=lambda f: f[0])
    return analyze(write_pcap([(T0 + t, d) for t, d in frames]), **kw)


def kinds(result, at_least="INFO"):
    order = ["INFO", "WARNING", "CRITICAL"]
    return {f["type"] for f in result["findings"] if order.index(f["severity"]) >= order.index(at_least)}


def find(result, kind):
    (f,) = [f for f in result["findings"] if f["type"] == kind]
    return f


def host(result, ip):
    return next(h for h in result["hosts"] if h["ip"] == ip)


# ── Scans ───────────────────────────────────────────────────────────────────

def probes(attacker, target, ports, gap=0.01, opened=()):
    out = []
    for i, p in enumerate(ports):
        out.append((i * gap, tcp(attacker, 40000 + i, target, p, "S")))
        out.append((i * gap + 0.002, tcp(target, p, attacker, 40000 + i, "SA" if p in opened else "RA")))
    return out


def test_port_scan_names_attacker_victim_and_open_ports():
    r = run(probes("10.0.0.99", PC, range(1, 200), opened=(22, 80)))
    f = find(r, "PORT SCAN")
    assert (f["attacker"], f["victim"], f["severity"], f["confidence"]) == ("10.0.0.99", PC, "CRITICAL", "high")
    assert f["facts"]["ports_tried"] == 199 and f["facts"]["ports_open"] == [22, 80]
    assert host(r, "10.0.0.99")["level"] == "malicious" and host(r, PC)["level"] == "affected"
    assert len(f["evidence"]) >= 20


def test_slow_port_scan():
    assert "PORT SCAN" in kinds(run(probes("10.0.0.99", PC, range(1, 40), gap=12)))


def test_server_answering_many_clients_is_not_a_scan():
    r = run([(i * 60, tcp(NAS, 80, f"10.0.1.{i + 1}", 40000 + i * 7, "SA")) for i in range(60)])
    assert kinds(r) == set()


def test_browsing_many_sites_is_not_a_scan():
    r = run(*[https_session(i * 0.05, PC, 50000 + i, f"151.101.{i}.5", f"site{i}.com") for i in range(80)])
    assert kinds(r) == set()


def test_many_working_ports_on_one_server_is_not_a_scan():
    r = run(*[tcp_session(i, PC, 50000 + i, NAS, 20000 + i, [("s", b"file data")]) for i in range(40)])
    assert kinds(r) == set()


def test_host_sweep():
    r = run([(i * 0.1, tcp(PC, 50000 + i, f"192.168.1.{i + 30}", 445, "S")) for i in range(60)])
    assert find(r, "HOST SWEEP")["attacker"] == PC and "PORT SCAN" not in kinds(r)


def test_stealth_scans_and_single_oddity():
    xmas = [(i, tcp("10.0.0.9", 999, PC, 20 + i, "FPU")) for i in range(6)]
    null = [(i, tcp("10.0.0.8", 999, PC, 20 + i, "")) for i in range(6)]
    assert kinds(run(xmas, null), "WARNING") == {"XMAS SCAN", "NULL SCAN"}
    assert kinds(run(null[:1]), "WARNING") == set()


def test_udp_scan_but_not_traceroute():
    def refused(ports):
        out = []
        for i, p in enumerate(ports):
            probe = udp("10.0.0.99", 5555, PC, p, b"x" * 8)
            out += [(i, probe), (i + 0.01, icmp(PC, "10.0.0.99", 3, 3, probe[14:]))]
        return out
    assert find(run(refused(range(1000, 1030))), "UDP SCAN")["attacker"] == "10.0.0.99"
    assert "UDP SCAN" not in kinds(run(refused(range(33434, 33464))))


# ── Floods ──────────────────────────────────────────────────────────────────

def test_syn_flood_single_source_and_spoofed():
    one = run([(i * 0.002, tcp("203.0.113.66", 1024 + i, NAS, 80, "S")) for i in range(900)])
    f = find(one, "SYN FLOOD")
    assert f["attacker"] == "203.0.113.66" and f["victim"] == NAS and f["facts"]["peak_per_second"] >= 300
    rng = random.Random(1)
    many = run([(i * 0.002, tcp(f"{rng.randrange(1, 220)}.{rng.randrange(256)}.9.{rng.randrange(1, 250)}",
                                1024 + i, NAS, 80, "S")) for i in range(900)])
    f = find(many, "SYN FLOOD")
    assert f["attacker"] == "" and f["facts"]["sources"] > 500


def test_slow_connections_are_not_a_flood():
    r = run([(i * 24, tcp(PC, 30000 + i, WEB, 443, "S")) for i in range(150)])
    assert "SYN FLOOD" not in kinds(r)


def test_busy_server_with_finished_handshakes_is_not_a_flood():
    r = run(*[tcp_session(i * 0.004, f"198.51.100.{i % 200 + 1}", 20000 + i, NAS, 80,
                          [("c", b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\nhi")])
              for i in range(800)])
    assert kinds(r) == set()


def test_ping_flood_but_not_ping():
    assert "ICMP FLOOD" in kinds(run([(i * 0.005, icmp("10.0.0.9", PC)) for i in range(300)]))
    assert kinds(run([(i, icmp("10.0.0.9", PC)) for i in range(300)])) == set()


# ── Local network ───────────────────────────────────────────────────────────

def test_arp_spoofing_points_at_the_impostor():
    evil = mac_of("192.168.1.66")
    good = mac_of(ROUTER)
    frames = [(0, arp(1, evil, "192.168.1.66", ROUTER)), (1, arp(2, good, ROUTER, PC, mac_of(PC)))]
    for i in range(6):
        frames += [(2 + i, arp(2, evil, ROUTER, PC, mac_of(PC))), (2.5 + i, arp(2, good, ROUTER, PC, mac_of(PC)))]
    f = find(run(frames), "ARP SPOOFING")
    assert f["attacker"] == "192.168.1.66" and f["victim"] == ROUTER and f["confidence"] == "high"


def test_address_handed_to_new_device_is_low_confidence():
    f = find(run([(0, arp(1, mac(1), NAS, PC)), (7200, arp(1, mac(2), NAS, PC))]), "ARP SPOOFING")
    assert f["confidence"] == "low" and f["severity"] == "WARNING"


def test_router_failover_address_is_fine():
    vrrp = b"\x00\x00\x5e\x00\x01\x0a"
    assert kinds(run([(0, arp(2, mac(1), ROUTER, PC)), (1, arp(2, vrrp, ROUTER, PC))])) == set()


def test_multicast_ttl_is_quiet_and_traceroute_is_a_note():
    r = run([(i * 30, udp("192.168.1.7", 1900, "239.255.255.250", 1900, b"M-SEARCH * HTTP/1.1\r\n", ttl=1)) for i in range(5)])
    assert kinds(r) == set()
    r = run([(i, udp(PC, 40000, WEB, 33434 + i, b"x" * 20, ttl=i + 1)) for i in range(8)])
    assert kinds(r) == {"LOW TTL"} and r["verdict"]["level"] == "ok"


# ── Malware behaviour ───────────────────────────────────────────────────────

def test_beacon_every_minute():
    rng = random.Random(3)
    r = run(*[https_session(i * 60 + rng.uniform(-3, 3) + 5, PC, 50000 + i, "185.220.101.4", "", up=100, down=100)
              for i in range(30)])
    f = find(r, "C2 BEACONING")
    assert f["victim"] == PC and f["attacker"] == "185.220.101.4" and f["confidence"] == "high"
    assert 55 <= f["facts"]["every_seconds"] <= 65
    assert host(r, PC)["level"] == "affected"


def test_person_browsing_is_not_a_beacon():
    rng = random.Random(4)
    t, sessions = 0, []
    for i in range(60):
        t += rng.expovariate(1 / 40) + 3
        sessions.append(https_session(t, PC, 50000 + i, "185.220.101.4", "news.example"))
    assert kinds(run(*sessions)) == set()


def test_clock_sync_is_not_a_beacon():
    assert kinds(run([(i * 64, udp(PC, 123, "17.253.34.123", 123, b"\x23" + b"\0" * 47)) for i in range(40)])) == set()


def test_dns_tunnel_but_not_cdn_or_one_odd_name():
    rng = random.Random(5)
    def coded(n):
        return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(n))
    tunnel = [(i, udp(PC, 5000 + i, "8.8.8.8", 53, dns_query(f"{coded(50)}.t.evil.example"))) for i in range(40)]
    f = find(run(tunnel), "DNS TUNNELING")
    assert f["severity"] == "CRITICAL" and f["facts"]["domain"] == "evil.example" and f["victim"] == PC
    cdn = [(i, udp(PC, 5000 + i, "8.8.8.8", 53, dns_query(f"d{coded(40)}.cloudfront.net"))) for i in range(40)]
    assert kinds(run(cdn)) == set()
    assert kinds(run(tunnel[:1]), "WARNING") == set()


def test_random_domains():
    rng = random.Random(6)
    names = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(14)) + ".com" for _ in range(40)]
    r = run([(i, udp("8.8.8.8", 53, PC, 5000 + i, dns_missing(n))) for i, n in enumerate(names)])
    assert find(r, "RANDOM DOMAINS")["victim"] == PC
    r = run([(i, udp("8.8.8.8", 53, PC, 5000 + i, dns_missing("printer.local"))) for i in range(40)])
    assert kinds(r) == set()


def test_malware_port_needs_an_answer():
    answered = run(tcp_session(0, PC, 50000, "185.220.101.5", 4444, [("s", b"cmd"), ("c", b"ok")]))
    assert find(answered, "SUSPICIOUS PORT")["attacker"] == "185.220.101.5"
    assert kinds(run([(0, tcp("203.0.113.5", 50000, PC, 4444, "S")), (0.1, tcp(PC, 4444, "203.0.113.5", 50000, "RA"))])) == set()
    # 54321 handed out as a return address
    assert kinds(run(tcp_session(0, PC, 54321, WEB, 80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n")]))) == set()


def test_program_download():
    exe = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ" + b"\0" * 400
    ask = b"GET /setup.exe HTTP/1.1\r\nHost: files.example\r\n\r\n"
    r = run(tcp_session(0, PC, 50000, WEB, 80, [("c", ask), ("s", exe)]))
    assert find(r, "EXECUTABLE DOWNLOAD")["facts"]["host"] == "files.example"
    page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>MZ</p>"
    assert kinds(run(tcp_session(0, PC, 50000, WEB, 80, [("c", ask), ("s", page)]))) == set()


# ── Sign-ins and data ───────────────────────────────────────────────────────

def test_passwords_are_found_and_never_repeated():
    form = b"POST /login HTTP/1.1\r\nHost: a.b\r\nContent-Length: 27\r\n\r\nuser=admin&password=hunter2"
    basic = b"GET / HTTP/1.1\r\nHost: a.b\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n"
    r = run(tcp_session(0, PC, 50000, WEB, 80, [("c", form)]), tcp_session(5, PC, 50001, NAS, 80, [("c", basic)]),
            tcp_session(9, PC, 50002, NAS, 21, [("s", b"220 hi\r\n"), ("c", b"USER bob\r\n"), ("c", b"PASS hunter2\r\n")]))
    found = [f for f in r["findings"] if f["type"] == "CREDENTIAL EXPOSURE"]
    assert len(found) == 3 and all(f["attacker"] == "" and f["victim"] == PC for f in found)
    assert "hunter2" not in str(r) and "aHVudGVyMg" not in str(r)


def test_page_that_mentions_passwords_is_fine():
    page = b"HTTP/1.1 200 OK\r\n\r\n<input name=q value='?password=x'>"
    assert kinds(run(tcp_session(0, PC, 50000, WEB, 80, [("c", b"GET /?page=2 HTTP/1.1\r\n\r\n"), ("s", page)]))) == set()


def test_password_guessing_but_not_a_few_sign_ins():
    def ssh(n, gap):
        return [tcp_session(i * gap, "203.0.113.9", 40000 + i, NAS, 22,
                            [("s", b"SSH-2.0-OpenSSH_9.6\r\n"), ("c", b"SSH-2.0-libssh\r\n")]) for i in range(n)]
    assert find(run(*ssh(30, 1.5)), "BRUTE FORCE")["attacker"] == "203.0.113.9"
    assert kinds(run(*ssh(8, 1.5))) == set()
    ftp = [tcp_session(i * 3, "203.0.113.9", 40000 + i, NAS, 21,
                       [("c", b"PASS x\r\n"), ("s", b"530 Login incorrect.\r\n")]) for i in range(8)]
    f = find(run(*ftp), "BRUTE FORCE")
    assert f["confidence"] == "high" and f["severity"] == "CRITICAL" and f["facts"]["refused"] >= 5


def test_large_upload_is_a_note_and_download_is_not():
    up = run(tcp_session(0, PC, 50000, WEB, 443, [("c", tls_data(16000))] * 400))
    assert find(up, "LARGE UPLOAD")["severity"] == "INFO" and up["verdict"]["level"] == "ok"
    assert kinds(run(tcp_session(0, PC, 50000, WEB, 443, [("s", tls_data(16000))] * 400))) == set()


def test_old_tls():
    assert "WEAK TLS" in kinds(run(https_session(0, PC, 50000, NAS, "nas.local", version=0x0301)))
    assert kinds(run(https_session(0, PC, 50000, WEB, "a.example", version=0x0303))) == set()


# ── Measurements ────────────────────────────────────────────────────────────

def test_encrypted_share_counts_data_not_ports():
    empty = run([(i, tcp(PC, 5000, WEB, 443, "A", seq=i)) for i in range(20)])
    assert empty["summary"]["encrypted_pct"] == 0
    tls = run(https_session(0, PC, 50000, WEB, "a.example", down=20000))
    assert tls["summary"]["encrypted_pct"] == 100
    plain = run(tcp_session(0, PC, 50000, WEB, 80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n" + b"hello " * 900)]))
    assert plain["summary"]["encrypted_pct"] == 0


def test_conversation_details():
    r = run([(0, udp(PC, 5000, "8.8.8.8", 53, dns_query("shop.example"))), (0.01, udp("8.8.8.8", 53, PC, 5000, dns_answer("shop.example", WEB)))],
            https_session(1, PC, 50000, WEB, "shop.example", pad=1600))
    f = next(f for f in r["flows"] if f["proto"] == "TCP")
    assert f["host"] == "shop.example" and f["app"] == "TLS" and f["tls"] == "TLS 1.3" and f["ja3"]
    assert f["rtt"] == pytest.approx(20, abs=0.1) and f["state"] == "closed" and f["resent"] == 0
    assert host(r, WEB)["name"] == "shop.example"


def test_resent_and_out_of_order_are_told_apart():
    a = [(i * 0.01, tcp(PC, 5000, WEB, 80, "PA", b"x" * 100, seq=1000 + i * 100)) for i in range(6)]
    assert run(a)["summary"]["resent"] == 0
    assert run(a, [(0.1, a[2][1])])["summary"]["resent"] == 1
    swapped = [a[0], a[1], (0.02, a[3][1]), (0.03, a[2][1]), a[4], a[5]]
    assert run(swapped)["summary"]["resent"] == 0
    wrap = [(i * 0.01, tcp(PC, 5000, WEB, 80, "PA", b"x" * 100, seq=(0xFFFFFF80 + i * 100))) for i in range(4)]
    assert run(wrap)["summary"]["resent"] == 0


# ── Odd captures ────────────────────────────────────────────────────────────

def test_same_time_and_backwards_time():
    same = run([(0, tcp(PC, 5, WEB, 80, "A", seq=i)) for i in range(50)])
    assert same["summary"]["duration"] == 0 and sum(same["timeline"]["packets"]) == 50
    frames = [(T0 + 100 - i, tcp(PC, 5, WEB, 80, "A", seq=i)) for i in range(50)]
    back = analyze(write_pcap(frames))
    assert back["summary"]["packets"] == 50 and sum(back["timeline"]["packets"]) == 50


def test_damaged_packet_among_good_ones():
    good = tcp(PC, 5, WEB, 80, "A")
    r = analyze(write_pcap([(T0, good), (T0 + 1, good[:30]), (T0 + 2, b""), (T0 + 3, good)]))
    assert r["summary"]["packets"] == 4 and r["summary"]["malformed"] == 2


def test_empty_and_unsupported_captures_explain_themselves():
    with pytest.raises(CaptureError, match="no packets"):
        analyze(write_pcap([]))
    with pytest.raises(CaptureError, match="Wi-Fi"):
        analyze(write_pcap([(T0, b"\0" * 60)], linktype=127))


def test_rows_are_capped_but_evidence_is_kept(monkeypatch):
    monkeypatch.setattr("core.engine.MAX_ROWS", 100)
    noise = [(i * 0.01, icmp(PC, NAS, ident=1)) for i in range(300)]
    r = run(noise, [(10 + t, d) for t, d in probes("10.0.0.99", PC, range(1, 60))])
    ids = {row[0] for row in r["rows"]}
    assert 100 <= len(ids) < 300 and r["summary"]["rows_left_out"] > 0
    assert len(ids & set(find(r, "PORT SCAN")["evidence"])) >= 20


def test_live_changes_and_bounded_memory():
    from core.capture import RawPacket
    e = Engine(live=True)
    rng = random.Random(8)
    for i in range(12_000):
        raw = tcp(f"10.{rng.randrange(256)}.{rng.randrange(256)}.7", 1000 + i % 60000, NAS, 80, "S")
        e.feed_raw(RawPacket(T0 + i * 0.001, raw, 0, len(raw), 1))
    c = e.changes()
    assert len(c["rows"]) == 400 and c["rows_skipped"] == 11_600 and len(c["hosts"]) <= 300
    assert any(f["type"] == "SYN FLOOD" for f in c["findings"])
    assert len(e.rows) == 5000
    again = e.changes()
    assert again["rows"] == [] and again["findings"] == [] and again["hosts"] == []


def test_findings_start_when_the_pattern_did():
    """Not at the packet that made it certain."""
    from utils.scenario import build_scenario
    found = {f["type"]: f for f in analyze(build_scenario())["findings"]}
    offset = 1.0                                     # the capture's first packet is one second into the story
    assert abs(found["C2 BEACONING"]["first"] - (20 - offset)) < 2
    assert abs(found["BRUTE FORCE"]["first"] - (160 - offset)) < 2
    scan = found["PORT SCAN"]
    assert abs(scan["first"] - (95 - offset)) < 1 and scan["last"] < 110      # sign-ins later aren't more scanning
    assert found["DNS TUNNELING"]["message"].startswith("reception-pc.local (192.168.1.23)")


def test_system_guess_ignores_discovery_traffic():
    r = run([(0, udp(PC, 5353, "224.0.0.251", 5353, dns_answer("pc.local", PC, 0), 255))],
            https_session(1, PC, 50000, "93.184.216.34", "a.example", ttl=128))
    assert next(h for h in r["hosts"] if h["ip"] == PC)["os"] == "Windows"


def test_time_zero_is_a_time():
    session = https_session(0, PC, 50000, "93.184.216.34", "a.example")
    assert 0 < analyze(write_pcap(session))["summary"]["duration"] < 5
    # Without times nothing can be said about speed
    knocks = [(0, tcp(f"192.168.1.{i % 200 + 2}", 4000 + i, NAS, 80, "S")) for i in range(400)]
    assert "SYN FLOOD" not in {f["type"] for f in analyze(write_pcap(knocks))["findings"]}


def test_saved_report_escapes_names_and_lists_conversations(tmp_path):
    from core.analyzer import PacketAnalyzer
    from core.anomaly import AnomalyDetector
    from core.crypto_detector import CryptoDetector
    from reports.reporter import Reporter
    a, n, c = PacketAnalyzer(), AnomalyDetector(), CryptoDetector()
    login = b"GET / HTTP/1.1\r\nAuthorization: Basic " + __import__("base64").b64encode(b"<script>x:pw") + b"\r\n\r\n"
    for p in decode([(T0, udp(PC, 5000, "8.8.8.8", 53, dns_query("<img src=x>.example"))), (T0 + 1, tcp(PC, 5001, NAS, 80, "PA", login))]):
        a.process(p); n.check(p); c.inspect(p)
    html = open(Reporter(str(tmp_path)).generate(a.summary(), n.full_report(), c.report(), 1), encoding="utf-8").read()
    assert "<img" not in html and "user <script>x" not in html and "user &lt;script&gt;x" in html
    assert f"<td>{PC}</td><td>⇄</td><td>8.8.8.8</td>" in html


@pytest.mark.parametrize("args", [["--offline", "x.pcap", "-f", "tcp"], ["--dashboard", "-o", "x.pcap"], ["--dashboard", "-t", "5"], ["--dashboard", "-f", "tcp"]])
def test_options_that_would_do_nothing_are_refused(monkeypatch, tmp_path, args):
    import main
    monkeypatch.chdir(tmp_path)
    (tmp_path / "x.pcap").write_bytes(write_pcap([(T0, icmp(PC, NAS))]))
    monkeypatch.setattr("sys.argv", ["main.py", *args])
    with pytest.raises(SystemExit) as stop:
        main.main()
    assert stop.value.code == 1
