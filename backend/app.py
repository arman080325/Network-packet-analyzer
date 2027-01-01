#!/usr/bin/env python3
"""
backend/app.py
--------------
NetScope's server: HTTP and WebSocket on one port, standard library only.

It runs in one of two modes:

  hosted  (python backend/app.py, used on Render)
          Analyzes uploaded captures in memory and streams a simulated feed.
          It can't capture and stores nothing.

  local   (python main.py --dashboard)
          Also serves the web app and captures from this computer. It listens on
          127.0.0.1 only and refuses requests made by other websites.

  GET  /health                   liveness probe
  GET  /api/info                 mode, limits, live status
  POST /api/analyze              body: a .pcap/.pcapng(.gz) file -> full analysis
  POST /api/dissect              {"link": 1, "data": "<base64>"} -> one packet, layer by layer
  GET  /api/interfaces           local only
  POST /api/live/start           local only: {"interface", "filter"} or {"demo": true}
  POST /api/live/stop            local only
  GET  /api/live/capture.pcap    local only: what was captured so far
  WS   /ws                       live updates
"""

import base64
import gzip
import hashlib
import json
import os
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.capture import CaptureError, decompress                    # noqa: E402
from core.dissect import layer_tree                                  # noqa: E402
from core.engine import analyze                                      # noqa: E402
from core.live import KEEP_BYTES, LiveHub                              # noqa: E402

MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "25")) << 20
MAX_VIEWERS = 40
WEBAPP = ROOT / "webapp"
CSP = ("default-src 'self'; connect-src 'self' ws://localhost:* ws://127.0.0.1:*; "
       "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
       "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
          ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
          ".webmanifest": "application/manifest+json", ".pcap": "application/vnd.tcpdump.pcap", ".woff2": "font/woff2"}


class Problem(Exception):
    """An error with a message meant for the person using NetScope."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class App(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    # On Windows, reusing an address would let two servers share one port
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, local, hub):
        super().__init__(address, Handler)
        self.local, self.hub = local, hub
        self.slots = threading.BoundedSemaphore(2)
        self.slot_wait = 15.0
        self.upload_time = 240.0        # so a few very slow uploads can't keep everyone else out
        self.started = time.time()

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "NetScope", ""
    timeout = 60

    # ── Routing ─────────────────────────────────────────────────────────────

    def do_OPTIONS(self):
        self._guard(lambda: self._reply(204, b"", "text/plain"))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._guard(self._get)

    def do_POST(self):
        self._guard(self._post)

    def _guard(self, action):
        try:
            if self.server.local:
                self._refuse_strangers()
            action()
        except Problem as e:
            # An unread body would be mistaken for the next request
            self.close_connection = True
            self._json({"error": str(e)}, e.status)

    def _refuse_strangers(self):
        """Keep other websites from using this computer's NetScope."""
        port = self.server.server_address[1]
        own = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")}
        if self.headers.get("Host", "") not in own:
            raise Problem(403, "NetScope only answers on this computer.")
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {"http://" + h for h in own}:
            raise Problem(403, "Another website tried to use NetScope, so the request was refused.")

    def _get(self):
        path, hub = urlsplit(self.path).path, self.server.hub
        if path == "/ws":
            return self._websocket()
        if path == "/health":
            return self._json({"status": "ok", "uptime_s": round(time.time() - self.server.started, 1)})
        if path == "/api/info":
            return self._json({"name": "NetScope", "mode": "local" if self.server.local else "hosted",
                               "can_capture": self.server.local, "max_upload": MAX_UPLOAD, "live": hub.status()})
        if path == "/api/interfaces":
            self._local_only()
            from core.sniffer import CaptureUnavailable, interfaces
            try:
                return self._json({"interfaces": interfaces()})
            except CaptureUnavailable as e:
                raise Problem(503, str(e))
        if path == "/api/live/capture.pcap":
            self._local_only()
            data = hub.saved_capture()
            return self._reply(200, data, _TYPES[".pcap"], {"Content-Disposition": "attachment; filename=netscope-capture.pcap"})
        if self.server.local and not path.startswith("/api/"):
            return self._static(path)
        if path == "/":
            return self._json({"name": "NetScope API", "see": "https://github.com/arman080325/Network-packet-analyzer"})
        raise Problem(404, "There is nothing at this address.")

    def _post(self):
        path, hub = urlsplit(self.path).path, self.server.hub
        if path == "/api/analyze":
            return self._analyze()
        if path == "/api/dissect":
            request = self._request_json(400_000)
            try:
                raw, link = base64.b64decode(request["data"], validate=True), int(request.get("link", 1))
            except (KeyError, TypeError, ValueError):
                raise Problem(400, "This packet can't be read.")
            return self._json({"layers": layer_tree(raw, link)})
        if path == "/api/live/start":
            self._local_only()
            request = self._request_json(10_000)
            if request.get("demo"):
                hub.start_demo()
                return self._json(hub.status())
            from core.sniffer import CaptureUnavailable
            text = str(request.get("filter") or "")[:500]
            if request.get("loopback"):
                # Otherwise the page's own updates would be captured, causing more updates
                own = f"not port {self.server.server_address[1]}"
                text = f"({text}) and {own}" if text else own
            try:
                hub.start_capture(request.get("interface") or None, text, str(request.get("label") or "")[:80])
            except CaptureUnavailable as e:
                raise Problem(503, str(e))
            return self._json(hub.status())
        if path == "/api/live/stop":
            self._local_only()
            self._request_json(10_000)
            hub.stop()
            return self._json(hub.status())
        raise Problem(404, "There is nothing at this address.")

    def _local_only(self):
        if not self.server.local:
            raise Problem(403, "Live capture works only in NetScope on your own computer.")

    # ── Bodies ──────────────────────────────────────────────────────────────

    def _body(self, limit, too_big):
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise Problem(411, "The upload didn't say how large it is.")
        if size < 0 or size > limit:
            self._drain(min(max(size, 0), 2 * limit))      # so the browser gets to read the answer
            raise Problem(413, too_big)
        data, deadline = bytearray(), time.monotonic() + self.server.upload_time
        while len(data) < size:
            if time.monotonic() > deadline:
                raise Problem(408, "The upload took too long. Try a smaller capture or a faster connection.")
            try:
                chunk = self.rfile.read1(min(1 << 16, size - len(data)))
            except (TimeoutError, OSError):
                chunk = b""
            if not chunk:
                raise Problem(400, "The upload was interrupted. Please try again.")
            data += chunk
        return bytes(data)

    def _drain(self, size):
        deadline = time.monotonic() + 10
        try:
            while size > 0 and time.monotonic() < deadline:
                got = len(self.rfile.read(min(1 << 16, size)))
                if not got:
                    return
                size -= got
        except OSError:
            pass

    def _request_json(self, limit):
        try:
            value = json.loads(self._body(limit, "This request is too large.") or b"{}")
        except ValueError:
            value = None
        if not isinstance(value, dict):
            raise Problem(400, "This request can't be read.")
        return value

    def _analyze(self):
        mb = MAX_UPLOAD >> 20
        if not self.server.slots.acquire(timeout=self.server.slot_wait):
            self._drain(int(self.headers.get("Content-Length") or 0))
            raise Problem(503, "NetScope is busy with other captures. Try again in a minute.")
        try:
            data = self._body(MAX_UPLOAD, f"This capture is larger than {mb} MB. In Wireshark you can save a smaller part of it.")
            try:
                plain = decompress(data, MAX_UPLOAD * 2)
                result = analyze(plain, {"kind": "upload", "size": len(data)})
            except CaptureError as e:
                raise Problem(422, str(e))
            result["source"]["zipped"] = plain is not data
            self._json(result)
        finally:
            self.server.slots.release()

    # ── Answers ─────────────────────────────────────────────────────────────

    def _json(self, value, status=200):
        self._reply(status, json.dumps(value, separators=(",", ":")).encode(), "application/json")

    def _reply(self, status, body, kind, extra=None):
        headers = {"Content-Type": kind, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
        if not self.server.local:
            headers.update({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type",
                            "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Max-Age": "86400"})
        headers.update(extra or {})
        if len(body) > 1400 and "gzip" in self.headers.get("Accept-Encoding", "") and not kind.startswith("image/png"):
            body = gzip.compress(body, 5)
            headers["Content-Encoding"] = "gzip"
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _static(self, path):
        target = (WEBAPP / unquote(path).lstrip("/")).resolve()
        if target == WEBAPP:
            target = WEBAPP / "index.html"
        if WEBAPP not in target.parents or target.suffix not in _TYPES or not target.is_file():
            raise Problem(404, "There is nothing at this address.")
        self._reply(200, target.read_bytes(), _TYPES[target.suffix], {
            "Content-Security-Policy": CSP, "Cache-Control": "no-cache", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})

    def log_message(self, fmt, *args):
        pass                       # addresses of the people using NetScope are not written down

    # ── WebSocket ───────────────────────────────────────────────────────────

    def _websocket(self):
        key, hub = self.headers.get("Sec-WebSocket-Key"), self.server.hub
        if "websocket" not in self.headers.get("Upgrade", "").lower() or not key:
            raise Problem(400, "This address is for live updates only.")
        if len(hub.viewers) >= MAX_VIEWERS:
            raise Problem(503, "Too many people are watching right now. Try again later.")
        accept = base64.b64encode(hashlib.sha1((key + _WS_MAGIC).encode()).digest()).decode()
        self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        self.close_connection = True
        self.connection.settimeout(45)
        lock = threading.Lock()

        def send(text):
            data = text.encode()
            n = len(data)
            head = (bytes([0x81, n]) if n < 126 else b"\x81\x7e" + struct.pack("!H", n) if n < 65536
                    else b"\x81\x7f" + struct.pack("!Q", n))
            with lock:
                self.connection.sendall(head + data)

        viewer = hub.join(send)                 # first, so the feed can't stop for lack of viewers meanwhile
        if not self.server.local:
            hub.start_demo(only_while_watched=True, only_if_idle=True)
        threading.Thread(target=self._read_frames, args=(viewer, lock), daemon=True).start()
        try:
            viewer.run()
        except OSError:
            pass
        finally:
            hub.leave(viewer)

    def _read_frames(self, viewer, lock):
        """Nothing is expected from viewers except pings and goodbyes."""
        def read(n):
            data = b""
            while len(data) < n:
                try:
                    chunk = self.connection.recv(n - len(data))
                except TimeoutError:                        # quiet is normal; the timeout is for sending
                    if viewer.closed:
                        raise ConnectionError
                    continue
                if not chunk:
                    raise ConnectionError
                data += chunk
            return data

        try:
            while not viewer.closed:
                head = read(2)
                op, size = head[0] & 15, head[1] & 127
                if size == 126:
                    size = struct.unpack("!H", read(2))[0]
                elif size == 127:
                    break                                   # far larger than anything we accept
                mask = read(4) if head[1] & 128 else b""
                data = read(size)
                if op == 8:
                    break
                if op == 9 and mask and size < 126:
                    with lock:
                        self.connection.sendall(bytes([0x8A, size]) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        except OSError:
            pass
        viewer.close()


# ── Starting ────────────────────────────────────────────────────────────────

def make_server(host="127.0.0.1", port=8080, local=True, syn_threshold=100, port_scan_threshold=20):
    return App((host, port), local, LiveHub(
        syn_threshold, port_scan_threshold, keep_bytes=KEEP_BYTES if local else 0))


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = make_server("0.0.0.0", port, local=False,
                         syn_threshold=int(os.environ.get("SYN_THRESHOLD", "100")),
                         port_scan_threshold=int(os.environ.get("PORT_SCAN_THRESHOLD", "20")))
    print(f"[*] NetScope backend listening on port {port} (hosted mode: uploads and simulated feed)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server stopped.")


if __name__ == "__main__":
    main()
