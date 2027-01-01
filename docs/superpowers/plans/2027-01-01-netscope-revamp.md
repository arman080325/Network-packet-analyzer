# NetScope Revamp Implementation Plan

**Goal:** Rebuild NetScope so anyone can analyze their own uploaded or live traffic in an immersive UI with trustworthy detection.

**Architecture:** One pipeline: bytes -> `core/capture.py` (pcap/pcapng) -> `core/dissect.py` (packet dict) -> `core/engine.py` (flows, hosts, detectors, scoring) -> one dataset format. Uploads, live capture and the shipped demo all use it. A stdlib HTTP/WebSocket server exposes it; a static ES-module frontend renders it.

**Tech Stack:** Python 3.8+ stdlib, Scapy (live only), plain ES modules, Canvas 2D.

**Spec:** docs/superpowers/specs/2027-01-01-netscope-revamp-design.md

## Global Constraints
- No new runtime dependencies; no frontend build step.
- 25 MB upload, 300,000 packets, 20,000 rows, 2 concurrent analyses, 60 s budget.
- Detection uses packet time (`pkt["ts"]`), falling back to the clock only when absent.
- Local mode binds 127.0.0.1 and checks Host and Origin on every live route and the WebSocket.

## Review Focus
- Truncated, empty or non-capture file: clear message, never a crash.
- Capture with out-of-order or identical timestamps: no division by zero, sensible timeline.
- Malformed packet inside a valid capture: counted as malformed, the rest still analyzed.
- Hostile strings in traffic (hostnames, URLs): shown as text, never run as HTML.
- A web page on another site calling the local server: refused.

## Tasks
### 1. Capture reader and dissector
Create `core/capture.py`, `core/dissect.py`; test `tests/test_dissect.py`.
- `read_capture(data: bytes) -> Iterator[RawPacket(ts, data, offset, orig_len, linktype)]`, `CaptureError` with a user-facing message.
- `dissect(raw: bytes, linktype: int, ts: float) -> dict`, `layer_tree(raw, linktype) -> list[layer]`, `parse_client_hello(bytes) -> dict|None`.
- Tests: pcap both endiannesses and nanosecond, pcapng, VLAN, IPv6 extension headers, fragments, DNS compression loops, SNI, 2,000 random mutations without an exception.

### 2. Conversations, detection, findings
Rewrite `core/analyzer.py`, `core/anomaly.py`, `core/crypto_detector.py`, `core/threat.py`; create `core/knowledge.py`, `core/engine.py`; test `tests/test_detection.py`.
- `Engine(live=False).feed(pkt)`, `.finish()`, `.dataset(source) -> dict`, `.changes(since) -> dict`.
- Every detector has an attack test and a normal-traffic test, including the five cases that failed in review: server replies are not a port scan, slow connections are not a flood, a 60 s beacon is found, multicast TTL 1 is quiet, empty 443 packets are not "encrypted".
- `test_port_inference` changes: it pinned the inflated "encrypted" count.

### 3. Demo capture
Create `utils/scenario.py` (`build_scenario() -> bytes` pcap) and `tools/build_demo.py`, writing `webapp/samples/`.
- Test: the demo yields each advertised finding and no finding on its bystander hosts.

### 4. Backend and live capture
Rewrite `backend/app.py`; create `core/live.py`; update `core/sniffer.py`, `main.py`; test `tests/test_server.py`.
- `GET /health`, `GET /api/info`, `POST /api/analyze`, `POST /api/dissect`, `GET /api/interfaces`, `POST /api/live/start|stop`, `GET /api/live/capture.pcap`, `WS /ws`.
- Tests: upload, oversize, garbage, busy, foreign Origin, foreign Host, WebSocket stream, slow client.

### 5. Web app
Replace `webapp/index.html`, CSS and JS with modules under `webapp/js/`.
- Opening screen, map, timeline, findings, packets, conversations, hosts, inspector, live controls, light and dark, keyboard and screen-reader support, reduced motion.

### 6. Verify and document
Browser checks on desktop and phone sizes with upload, demo and real live capture; README and Usage updates; final full test run.
