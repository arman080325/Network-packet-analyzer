"""The server, over real sockets."""

import base64
import gzip
import http.client
import json
import os
import select
import socket
import struct
import threading
import time

import pytest

from tests.packets import *              # noqa: F401,F403
import backend.app as app
from core import live
from core.capture import read_capture, write_pcap
from core.engine import analyze
from utils.scenario import CAMERA, CONTROLLER, GUEST, INTRUDER, NAS, RECEPTION, ALICE, BEN, PRINTER, build_scenario

SMALL = write_pcap([(1.7e9 + t, d) for t, d in https_session(0, "192.168.1.10", 50000, "93.184.216.34", "a.example")])


@pytest.fixture(params=["local", "hosted"])
def server(request):
    yield from serve(request.param == "local")


@pytest.fixture
def local():
    yield from serve(True)


@pytest.fixture
def hosted():
    yield from serve(False)


def serve(is_local):
    s = app.make_server(port=0, local=is_local)
    threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield s
    s.hub.stop()
    s.shutdown()
    s.server_close()


def call(server, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=15)
    c.request(method, path, body, headers or {})
    r = c.getresponse()
    data = r.read()
    if r.getheader("Content-Encoding") == "gzip":
        data = gzip.decompress(data)
    c.close()
    try:
        return r, json.loads(data)
    except ValueError:
        return r, data


# ── Uploads ─────────────────────────────────────────────────────────────────

def test_upload_is_analyzed(server):
    r, got = call(server, "POST", "/api/analyze", SMALL, {"Accept-Encoding": "gzip"})
    assert r.status == 200 and got["summary"]["packets"] == len(list(read_capture(SMALL)))
    assert got["flows"][0]["host"] == "a.example"
    row = dict(zip(got["columns"], got["rows"][0]))
    assert dissect(SMALL[row["off"]:row["off"] + row["cap"]])["flags"] == "SYN"


def test_zipped_upload(server):
    r, got = call(server, "POST", "/api/analyze", gzip.compress(SMALL))
    assert r.status == 200 and got["source"]["zipped"] is True


@pytest.mark.parametrize("body,status", [(b"", 422), (b"GIF89a not a capture", 422), (b"\x1f\x8bbroken", 422)])
def test_unreadable_upload_gets_an_explanation(server, body, status):
    r, got = call(server, "POST", "/api/analyze", body)
    assert r.status == status and len(got["error"]) > 15


def test_oversize_and_busy(server, monkeypatch):
    monkeypatch.setattr(app, "MAX_UPLOAD", 1000)
    r, got = call(server, "POST", "/api/analyze", b"x" * 1500)
    assert r.status == 413 and "larger" in got["error"]
    server.slot_wait = 0.05
    server.slots.acquire(); server.slots.acquire()
    r, got = call(server, "POST", "/api/analyze", SMALL[:500])
    assert r.status == 503 and "busy" in got["error"]
    server.slots.release(); server.slots.release()


def test_interrupted_upload_frees_its_slot(hosted):
    for _ in range(3):
        s = socket.create_connection(hosted.server_address[:2] if hosted.server_address[0] != "0.0.0.0" else ("127.0.0.1", hosted.server_address[1]))
        s.sendall(b"POST /api/analyze HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\npartial")
        s.close()
    time.sleep(0.2)
    assert call(hosted, "POST", "/api/analyze", SMALL)[0].status == 200


def test_dissect_one_packet(server):
    raw = tcp("10.0.0.1", 5, "10.0.0.2", 80, "PA", b"GET / HTTP/1.1\r\n\r\n")
    r, got = call(server, "POST", "/api/dissect", json.dumps({"link": 1, "data": base64.b64encode(raw).decode()}))
    assert [l["name"] for l in got["layers"]] == ["Ethernet", "IPv4", "TCP", "HTTP"]
    for bad in ("{}", "[]", "nope", '{"data": "***"}', '{"data": 5}'):
        assert call(server, "POST", "/api/dissect", bad)[0].status == 400


# ── Who may use it ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("headers", [{"Origin": "https://evil.example"}, {"Origin": "null"}, {"Host": "evil.example"}])
def test_other_websites_are_refused_locally(local, headers):
    for method, path in (("POST", "/api/live/start"), ("GET", "/api/info"), ("GET", "/ws"), ("GET", "/api/live/capture.pcap")):
        assert call(local, method, path, "{}" if method == "POST" else None, headers)[0].status == 403
    assert local.hub.mode == "idle"


def test_local_sends_no_sharing_headers(local):
    assert call(local, "GET", "/api/info")[0].getheader("Access-Control-Allow-Origin") is None


def test_hosted_shares_analysis_but_never_captures(hosted):
    r, got = call(hosted, "GET", "/api/info", headers={"Origin": "https://netscope.vercel.app"})
    assert r.getheader("Access-Control-Allow-Origin") == "*" and got["can_capture"] is False
    assert call(hosted, "OPTIONS", "/api/analyze")[0].status == 204
    for method, path in (("GET", "/api/interfaces"), ("POST", "/api/live/start"), ("POST", "/api/live/stop"), ("GET", "/api/live/capture.pcap")):
        assert call(hosted, method, path, "{}" if method == "POST" else None)[0].status == 403


def test_static_files_stay_inside_the_web_folder(local):
    r, page = call(local, "GET", "/")
    assert r.status == 200 and b"NetScope" in page
    for path in ("/../main.py", "/%2e%2e/main.py", "/..%5cmain.py", "/vercel.json/../../main.py", "/nope.js", "/samples"):
        assert call(local, "GET", path)[0].status == 404


# ── Live ────────────────────────────────────────────────────────────────────

class Socket:
    def __init__(self, server):
        self.s = socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10)
        port = server.server_address[1]
        self.s.sendall((f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n").encode())
        self.f = self.s.makefile("rb")
        assert b"101" in self.f.readline()
        while self.f.readline() != b"\r\n":
            pass

    def frame(self):
        a, n = self.f.read(2)
        n = struct.unpack("!H", self.f.read(2))[0] if n == 126 else struct.unpack("!Q", self.f.read(8))[0] if n == 127 else n
        return a & 15, self.f.read(n)

    def next(self, kind):
        for _ in range(40):
            op, data = self.frame()
            if op == 1:
                m = json.loads(data)
                if m["type"] == kind:
                    return m
        raise AssertionError("no " + kind)

    def send(self, op, data=b""):
        mask = b"\1\2\3\4"
        self.s.sendall(bytes([0x80 | op, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def test_hosted_stream_starts_when_watched_and_answers_pings(hosted):
    w = Socket(hosted)
    assert w.next("full")["status"]["mode"] == "demo"
    tick = w.next("tick")
    assert tick["summary"]["packets"] >= 0 and "rows" in tick
    w.send(9, b"hey")
    for _ in range(40):
        op, data = w.frame()
        if op == 10:
            break
    assert (op, data) == (10, b"hey")
    w.send(8)
    for _ in range(50):
        if not hosted.hub.viewers:
            break
        time.sleep(0.05)
    assert not hosted.hub.viewers


def test_simulated_session_start_stop_save(local):
    r, got = call(local, "POST", "/api/live/start", '{"demo": true}')
    assert got["mode"] == "demo"
    w = Socket(local)
    w.next("tick")
    time.sleep(1.0)
    assert call(local, "POST", "/api/live/stop", "{}")[1]["mode"] == "stopped"
    full = w.next("full")
    assert full["status"]["mode"] in ("demo", "stopped")
    data = call(local, "GET", "/api/live/capture.pcap")[1]
    assert len(list(read_capture(data))) == local.hub.engine.analyzer.total_packets > 0


def test_capture_problem_is_reported(local, monkeypatch):
    from core import sniffer

    def broken(*a, **k):
        raise sniffer.CaptureUnavailable("Install the driver.")
        yield
    monkeypatch.setattr(sniffer, "capture", broken)
    r, got = call(local, "POST", "/api/live/start", "{}")
    assert r.status == 503 and got["error"] == "Install the driver."
    assert call(local, "GET", "/api/info")[1]["live"] == dict(local.hub.status(), mode="idle", error="Install the driver.")


def test_slow_viewer_gets_a_fresh_copy_instead_of_a_backlog():
    hub, gate, got = live.LiveHub(), threading.Event(), []

    def send(text):
        got.append(json.loads(text))
        gate.wait(5)
    v = hub.join(send)
    t = threading.Thread(target=v.run, daemon=True)
    t.start()
    while not got:
        time.sleep(0.01)
    for i in range(50):
        v.push(json.dumps({"type": "tick", "n": i}))
    gate.set()
    time.sleep(0.2)
    hub.leave(v)
    t.join(2)
    assert not t.is_alive() and [m["type"] for m in got].count("full") == 2 and len(got) < 12


# ── The demo ────────────────────────────────────────────────────────────────

def test_demo_tells_its_story_and_accuses_nobody_else():
    r = analyze(build_scenario())
    found = {(f["type"], f["attacker"], f["victim"]) for f in r["findings"]}
    assert found == {
        ("C2 BEACONING", CONTROLLER, CAMERA), ("PORT SCAN", INTRUDER, NAS), ("BRUTE FORCE", INTRUDER, NAS),
        ("EXECUTABLE DOWNLOAD", "198.51.100.90", RECEPTION), ("SUSPICIOUS PORT", CONTROLLER, RECEPTION),
        ("DNS TUNNELING", "", RECEPTION), ("ARP SPOOFING", GUEST, "192.168.1.1"),
        ("CREDENTIAL EXPOSURE", "", BEN), ("SYN FLOOD", "", NAS)}
    hosts = {h["ip"]: h for h in r["hosts"]}
    assert hosts[ALICE]["level"] == hosts[PRINTER]["level"] == "clean"
    assert hosts["192.168.1.1"]["role"] == "gateway" and hosts[NAS]["role"] == "server"
    assert hosts[CAMERA]["name"] == "lobby-camera.local"
    assert "not-a-real-password" not in json.dumps(r)


def test_very_slow_upload_is_cut_off(hosted):
    hosted.upload_time = 0.3
    s = socket.create_connection(("127.0.0.1", hosted.server_address[1]), timeout=5)
    s.sendall(b"POST /api/analyze HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
    answered = False
    for _ in range(30):                         # keeps trickling until the server answers
        answered = bool(select.select([s], [], [], 0.05)[0])
        if answered:
            break
        s.sendall(b"x")
    assert answered and b" 408 " in s.recv(200)
    s.close()


def test_first_viewers_share_one_simulated_session(hosted):
    got = []
    threads = [threading.Thread(target=lambda: got.append(Socket(hosted).next("full")["status"]["session"])) for _ in range(6)]
    for t in threads: t.start()
    for t in threads: t.join(10)
    assert len(got) == 6 and len(set(got)) == 1


def test_restarted_simulation_reaches_those_already_watching(local):
    local.hub.start_demo()
    w = Socket(local)
    first = w.next("full")["status"]["session"]
    local.hub.start_demo()
    assert w.next("full")["status"]["session"] != first


def test_sessions_differ_after_a_restart_and_hosted_keeps_no_packets(hosted):
    assert hosted.hub.session > 1_000_000
    hosted.hub.start_demo()
    time.sleep(0.5)
    assert hosted.hub.engine.analyzer.total_packets and not hosted.hub._kept
