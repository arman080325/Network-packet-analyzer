"""
core/live.py
------------
Runs one live session (a real capture or the simulated feed) and sends what
changed to every viewer twice a second.

A viewer that can't keep up never slows the others down: its backlog is thrown
away and it gets a fresh full copy when it is ready again.
"""

import json
import threading
import time
from collections import deque

from core.capture import RawPacket, write_pcap
from core.engine import Engine

TICK = 0.5
MAX_BACKLOG = 6
NEIGHBOURS_EVERY = 30.0
KEEP_BYTES = 64 << 20          # raw packets kept for "Save capture"


class Viewer:
    """Outgoing side of one connection; `send` may block, so it has its own thread."""

    def __init__(self, hub, send):
        self.hub, self._send = hub, send
        self._ready = threading.Condition()
        self._queue = deque()
        self._full, self.closed = True, False
        self._last_sent = time.monotonic()

    def push(self, text):
        with self._ready:
            if len(self._queue) >= MAX_BACKLOG:
                self._queue.clear()
                self._full = True
            if not self._full:
                self._queue.append(text)
            self._ready.notify()

    def refresh(self):
        with self._ready:
            self._queue.clear()
            self._full = True
            self._ready.notify()

    def close(self):
        with self._ready:
            self.closed = True
            self._ready.notify()

    def run(self):
        """Send until closed. Raises when the connection breaks."""
        while True:
            with self._ready:
                while not (self._queue or self._full or self.closed):
                    if not self._ready.wait(15):
                        break                               # quiet: send a sign of life
                if self.closed:
                    return
                full, self._full = self._full, False
                text = None if full or not self._queue else self._queue.popleft()
            if full:
                text = self.hub.full_message()
            self._send(text or '{"type":"alive"}')


class LiveHub:
    def __init__(self, syn_threshold=100, port_scan_threshold=20, keep_bytes=KEEP_BYTES):
        self.keep_bytes = keep_bytes
        self._options = {"syn_threshold": syn_threshold, "port_scan_threshold": port_scan_threshold}
        self._lock = threading.RLock()
        self._control = threading.Lock()
        self.viewers = set()
        self.engine = None
        self.mode = "idle"                 # idle | starting | capture | demo | stopped
        self.error = ""
        self.source = {}
        self.session = int(time.time())    # which session viewers are looking at, different after a restart
        self._run = 0                      # increases with each session, so old threads can tell
        self._kept, self._kept_bytes, self._link = deque(), 0, 1

    # ── Viewers ─────────────────────────────────────────────────────────────

    def join(self, send):
        v = Viewer(self, send)
        with self._lock:
            self.viewers.add(v)
        return v

    def leave(self, v):
        v.close()
        with self._lock:
            self.viewers.discard(v)

    def status(self):
        return {"mode": self.mode, "error": self.error, "source": self.source, "session": self.session, "viewers": len(self.viewers)}

    def full_message(self):
        with self._lock:
            data = self.engine.dataset(self.source) if self.engine else None
            if data:
                data["rows"] = data["rows"][-1500:]
            return json.dumps({"type": "full", "status": self.status(), "data": data}, separators=(",", ":"))

    def _broadcast(self, message):
        text = json.dumps(message, separators=(",", ":"))
        with self._lock:
            viewers = list(self.viewers)
        for v in viewers:
            v.push(text)

    def _refresh_all(self):
        with self._lock:
            viewers = list(self.viewers)
        for v in viewers:
            v.refresh()

    # ── Sessions ────────────────────────────────────────────────────────────

    def _begin(self, mode, source):
        with self._lock:
            self._run += 1
            self.session += 1
            self.engine = Engine(live=True, **self._options)
            self.mode, self.source, self.error = mode, source, ""
            self._kept, self._kept_bytes = deque(), 0
            run = self._run
        threading.Thread(target=self._ticker, args=(run,), daemon=True).start()
        return run

    def start_demo(self, only_while_watched=False, only_if_idle=False):
        with self._control:
            if only_if_idle and self.mode != "idle":       # someone else just started it
                return
            run = self._begin("demo", {"kind": "demo", "name": "Simulated office network"})
        threading.Thread(target=self._demo_loop, args=(run, only_while_watched), daemon=True).start()
        self._refresh_all()

    def start_capture(self, interface=None, bpf_filter="", label="", wait=6.0):
        """Start capturing. Raises CaptureUnavailable if it can't."""
        from core.sniffer import CaptureUnavailable
        with self._control:
            run = self._begin("starting", {"kind": "capture", "name": label or "This PC", "filter": bpf_filter})
            ready, problem = threading.Event(), []
            threading.Thread(target=self._capture_loop, daemon=True,
                             args=(run, interface, bpf_filter, ready, problem)).start()
            if not ready.wait(wait) and not problem:
                problem.append("The network connection didn't respond. Try another one.")
            if problem:
                with self._lock:
                    self._run += 1
                    self.mode, self.error, self.engine = "idle", problem[0], None
                self._refresh_all()
                raise CaptureUnavailable(problem[0])
            with self._lock:
                self.mode = "capture"
            threading.Thread(target=self._system_loop, args=(run, interface), daemon=True).start()
        self._refresh_all()

    def stop(self):
        with self._control, self._lock:
            self._run += 1
            if self.engine:
                self.mode = "stopped"
        self._refresh_all()

    def saved_capture(self):
        with self._lock:
            return write_pcap([(p.ts, p.data) for p in self._kept], self._link)

    def _feed(self, run, raw):
        with self._lock:
            if run != self._run:
                return False
            self.engine.feed_raw(raw)
            self._link = raw.linktype
            if not self.keep_bytes:
                return True
            self._kept.append(raw)
            self._kept_bytes += len(raw.data)
            while self._kept_bytes > self.keep_bytes:
                self._kept_bytes -= len(self._kept.popleft().data)
        return True

    def _system_loop(self, run, interface):
        """Add what only this computer knows: its programs and the devices it has met."""
        from core.devices import neighbours
        from core.programs import Watcher
        from core.sniffer import about
        card = about(interface)
        watcher = Watcher().start() if card["ips"] else None
        with self._lock:
            if run == self._run and self.engine:
                self.engine.know_me(card["ips"], [card["mac"]])
                self.engine.watcher = watcher if watcher and watcher.works else None
        try:
            while run == self._run:
                found = neighbours(card["name"], card["index"]) if card["index"] is not None or card["name"] else []
                with self._lock:
                    if run != self._run or not self.engine:
                        return
                    self.engine.add_neighbours([d for d in found if d[0] not in card["ips"]])
                until = time.monotonic() + NEIGHBOURS_EVERY
                while run == self._run and time.monotonic() < until:
                    time.sleep(0.5)
        finally:
            if watcher:
                watcher.stop()

    def _capture_loop(self, run, interface, bpf_filter, ready, problem):
        from core.sniffer import CaptureUnavailable, capture
        try:
            for raw in capture(interface, bpf_filter, lambda: run != self._run, ready.set):
                if raw is not None and not self._feed(run, raw):
                    return
        except Exception as e:
            text = str(e) if isinstance(e, CaptureUnavailable) else f"The capture stopped unexpectedly: {e}"
            if not ready.is_set():
                problem.append(text)
                ready.set()
            else:
                with self._lock:
                    if run == self._run:
                        self._run += 1
                        self.mode, self.error = "stopped", text
                self._refresh_all()

    def _demo_loop(self, run, only_while_watched):
        from utils.scenario import stream
        idle_since = time.monotonic()
        for wait, data in stream():
            if wait > 0.002:
                time.sleep(wait)
            if run != self._run:
                return
            if self.viewers:
                idle_since = time.monotonic()
            elif only_while_watched and time.monotonic() - idle_since > 20:
                with self._lock:
                    if not self.viewers and run == self._run:
                        self._run += 1
                        self.mode, self.engine = "idle", None
                        return
            if not self._feed(run, RawPacket(time.time(), data, 0, len(data), 1)):
                return

    def _ticker(self, run):
        while run == self._run:
            time.sleep(TICK)
            with self._lock:
                if run != self._run or not self.engine:
                    return
                changes = self.engine.changes()
                status = self.status()
            self._broadcast(dict(changes, type="tick", status=status))
