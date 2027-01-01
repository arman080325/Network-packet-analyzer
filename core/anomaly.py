"""
core/anomaly.py
---------------
Decides what in the traffic deserves attention.

Each detector produces one *finding* per incident, which grows as more evidence
arrives, instead of an alert per packet. A finding names who did it, who it was
done to, how sure we are, and which packets show it.

Rules every detector follows:
  • Time comes from the packets, so a saved capture is judged like live traffic.
  • Answers matter: a probe nobody answered is not the same as a connection.
  • The more a harmless explanation fits, the lower the severity or confidence.
"""

import base64
import math
import re
import time
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime

from core.netinfo import classify_ip, is_internal, risky_port, service_name

INFO, WARNING, CRITICAL = "INFO", "WARNING", "CRITICAL"
LOW, MEDIUM, HIGH = "low", "medium", "high"
_SEV_RANK = {INFO: 0, WARNING: 1, CRITICAL: 2}
_CONF_RANK = {LOW: 0, MEDIUM: 1, HIGH: 2}

MAX_FINDINGS = 500
MAX_EVIDENCE = 60
SCAN_WINDOW = 600.0          # seconds over which unanswered probes add up
SWEEP_HOSTS = 25
LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC"}
_NOT_BEACONS = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355}
# These services legitimately put long coded names in lookups.
_CODED_DNS_OK = ("in-addr.arpa", "ip6.arpa", "cloudfront.net", "amazonaws.com", "akamaiedge.net", "akadns.net",
                 "sophosxl.net", "mcafee.com", "trendmicro.com", "spamhaus.org", "acm-validations.aws",
                 "googlevideo.com", "azureedge.net", "windows.net", "fastly.net", "e5.sk", "webrootcloudav.com")
_SHARED_MACS = ("00:00:5e:00:01", "00:00:5e:00:02", "00:00:0c:07:ac", "00:00:0c:9f:f")   # router failover pairs

_BASIC = re.compile(rb"\r\nAuthorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)
_FORM = re.compile(rb"(?:^|[?&\n])(?:password|passwd|pwd|pass)=([^&\s]+)", re.I)
_PASS = re.compile(rb"^PASS\s+(\S+)", re.I)
_METHOD = re.compile(rb"^(?:GET|POST|PUT|PATCH|DELETE|HEAD) ")


def _entropy(s) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def span(seconds: float) -> str:
    """A duration the way a person would say it."""
    if seconds < 1:
        return "under a second"
    if seconds < 90:
        n, unit = round(seconds), "second"
    elif seconds < 5400:
        n, unit = round(seconds / 60), "minute"
    else:
        n, unit = round(seconds / 3600, 1), "hour"
        n = int(n) if n == int(n) else n
    return f"{n} {unit}{'' if n == 1 else 's'}"


def _plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


class _Table(OrderedDict):
    """A dict of per-key state that forgets the least recently used entry."""

    def __init__(self, factory, limit=20_000):
        super().__init__()
        self.factory, self.limit = factory, limit

    def touch(self, key):
        try:
            self.move_to_end(key)
            return self[key]
        except KeyError:
            value = self[key] = self.factory()
            if len(self) > self.limit:
                self.popitem(last=False)
            return value


class _Recent(OrderedDict):
    """key -> (time, packet id), forgetting entries older than a window."""

    def put(self, key, now, pid, window, limit=3000):
        self[key] = (now, pid)
        self.move_to_end(key)
        while self:
            first = next(iter(self))
            if now - self[first][0] <= window and len(self) <= limit:
                break
            del self[first]

    def ids(self):
        return [pid for _, pid in self.values()]

    def since(self):
        return next(iter(self.values()))[0]


# System tools that run scripts. The first group seldom has a reason to go online.
_SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe"}
_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "pwsh", "bash", "sh", "zsh", "osascript"}


class AnomalyDetector:

    def __init__(self, syn_threshold=100, port_scan_threshold=20, icmp_threshold=50):
        self.syn_threshold = syn_threshold
        self.port_scan_threshold = port_scan_threshold
        self.icmp_threshold = icmp_threshold
        self.names = {}                      # ip -> known website name, shared by the engine
        self.mine = set()                    # this computer's own addresses, if known: public ones are inside too
        self.findings = OrderedDict()        # key -> finding
        self.changed = set()                 # ids of findings that changed since last asked
        self.total_checked = 0
        self._all_alerts = deque(maxlen=2000)
        self._new_alerts = deque()
        self._alert_types = Counter()
        self._ids = 0
        self._now = 0.0
        self._timed = True

        self._syns = _Table(deque)                      # (dst, port) -> (time, src, sport, id) in the last second
        self._half_open = _Table(dict)                  # (dst, port) -> {(src, sport): time}
        self._flooded = {}
        self._probes = _Table(_Recent)                  # (src, dst) -> unanswered ports
        self._opened = _Table(set)                      # (src, dst) -> ports that answered
        self._sweeps = _Table(_Recent)                  # (src, port) -> unanswered hosts
        self._odd_flags = _Table(_Recent)               # (kind, src) -> ports
        self._closed_udp = _Table(_Recent)              # (prober, target) -> ports reported closed
        self._logins = _Table(deque)                    # (src, dst, port) -> answered connections
        self._refusals = _Table(deque)                  # (src, dst, port) -> failed sign-ins
        self._pings = _Table(deque)
        self._arp_table = _Table(dict)                  # ip -> {mac: [first, last, count]}
        self._mac_owner = {}                            # mac -> first address it used
        self._arp_asks = _Table(_Recent)
        self._tunnels = _Table(_Recent)
        self._nxdomain = _Table(_Recent)
        self._beacons = _Table(lambda: {"last": 0.0, "times": deque(maxlen=40), "ids": deque(maxlen=40), "ports": set()})
        self._uploads = _Table(lambda: [0, 0, None], 5000)
        self._ttls = _Table(_Recent)

    # ── Public API ──────────────────────────────────────────────────────────

    def check(self, pkt: dict):
        self.total_checked += 1
        ts = pkt.get("ts")
        if ts is None:
            ts = time.time()
        self._timed = ts > 0            # some captures store no times, so nothing can be said about speed
        # Tolerate slightly shuffled packets, but follow real jumps in time
        self._now = max(self._now, ts) if abs(ts - self._now) < 5 else ts
        if pkt.get("malformed") or pkt.get("fragment"):
            return
        proto = pkt.get("protocol", "")
        if proto == "TCP":
            self._tcp(pkt)
        elif proto == "UDP":
            self._udp(pkt)
        elif proto == "ICMP":
            self._icmp(pkt)
        elif proto == "ARP":
            self._arp(pkt)
        self._ttl(pkt)

    def get_new_alerts(self):
        alerts = list(self._new_alerts)
        self._new_alerts.clear()
        return alerts

    def full_report(self) -> dict:
        return {
            "total_alerts": sum(self._alert_types.values()),
            "by_type": dict(self._alert_types),
            "alerts": list(self._all_alerts)[-50:],
            "findings": [self.public(f) for f in self.findings.values()],
            "unique_scanners": sorted({f["attacker"] for f in self.findings.values()
                                       if f["type"] in ("PORT SCAN", "UDP SCAN", "HOST SWEEP") and f["attacker"]}),
            "arp_anomalies": {ip: list(macs) for ip, macs in self._arp_table.items() if len(macs) > 1},
        }

    @staticmethod
    def public(f):
        return {k: v for k, v in f.items() if not k.startswith("_")}

    # ── TCP ─────────────────────────────────────────────────────────────────

    def _tcp(self, pkt):
        src, dst, sport, dport = pkt.get("src_ip", ""), pkt.get("dst_ip", ""), pkt.get("src_port"), pkt.get("dst_port")
        flags, now, pid = pkt.get("flags", ""), self._now, pkt.get("id")
        if not src or not dst or dport is None:
            return
        syn, ack = "SYN" in flags, "ACK" in flags

        if syn and not ack:
            self._on_open(pkt, src, sport, dst, dport, now, pid)
        elif syn:
            self._on_accept(pkt, server=src, port=sport, client=dst, cport=dport)
        elif ack:
            half = self._half_open.get((dst, dport))
            if half:
                half.pop((src, sport), None)

        if not syn and not ack and "RST" not in flags:
            kind = ("NULL SCAN" if not flags else
                    "XMAS SCAN" if all(f in flags for f in ("FIN", "PSH", "URG")) else
                    "FIN SCAN" if flags == "FIN" else None)
            if kind:
                self._stealth(kind, pkt, src, dst, dport, now, pid)

        if not syn:
            self._risky(pkt, src, sport, dst, dport)
            self._beacon(pkt, src, sport, dst, dport, now, pid)
        payload = pkt.get("payload") or b""
        if payload:
            self._secrets(pkt, payload, src, dst, dport)
            self._refused_login(pkt, payload, src, sport, dst, now, pid)
            self._download(pkt, src, dst)
            self._upload(pkt, src, dst)
        if pkt.get("tls_version") in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
            self._find(("WEAK TLS", src, sport), "WEAK TLS", INFO, HIGH,
                       f"{self._name(src)} chose {pkt['tls_version']}, which is outdated",
                       "", src, pkt, version=pkt["tls_version"], client=dst)

    def _on_open(self, pkt, src, sport, dst, dport, now, pid):
        # Flood: many openings at one service, mostly never completed
        target = (dst, dport)
        recent, half = self._syns.touch(target), self._half_open.touch(target)
        recent.append((now, src, sport, pid))
        half[(src, sport)] = now
        while recent and now - recent[0][0] > 1.0:
            recent.popleft()
        if len(half) > 20_000:
            half.pop(next(iter(half)))
        n = len(recent)
        if n >= self.syn_threshold and self._timed:
            # Give real handshakes time to complete before judging a burst
            settled = now - recent[0][0] >= 0.3 or n >= 2 * self.syn_threshold
            if target in self._flooded or (settled and self._unfinished(recent, half) > 0.5):
                self._flood(pkt, target, recent, now)

        # Scan: many ports of one device, unanswered
        ports = self._probes.touch((src, dst))
        if dport not in self._opened.get((src, dst), ()):       # going back to a port known to be open isn't scanning
            ports.put(dport, now, pid, SCAN_WINDOW)
            if len(ports) >= self.port_scan_threshold:
                self._scan(pkt, src, dst, ports)

        # Sweep: one port on many devices, unanswered for at least a second
        hosts = self._sweeps.touch((src, dport))
        hosts.put(dst, now, pid, SCAN_WINDOW / 2)
        if len(hosts) >= SWEEP_HOSTS and len(hosts) % 5 == 0:
            waiting = [h for h, (t, _) in hosts.items() if now - t >= 1.0]
            if len(waiting) >= SWEEP_HOSTS:
                self._find(("HOST SWEEP", src, dport), "HOST SWEEP", WARNING, HIGH if len(waiting) >= 50 else MEDIUM,
                           f"{self._name(src)} tried {_plural(len(hosts), 'device')} on port {self._port(dport)} without an answer",
                           src, "", pkt, ids=hosts.ids(), since=hosts.since(), devices=len(hosts), port=dport)

    @staticmethod
    def _unfinished(recent, half):
        return sum((src, sport) in half for _, src, sport, _ in recent) / len(recent)

    def _flood(self, pkt, target, recent, now):
        state = self._flooded.setdefault(target, {"peak": 0, "sources": Counter(), "last": 0})
        if len(state["sources"]) < 5000 or pkt["src_ip"] in state["sources"]:
            state["sources"][pkt["src_ip"]] += 1
        state["peak"] = max(state["peak"], len(recent))
        if state["last"] and 0 <= now - state["last"] < 0.1:       # don't re-describe it for every packet
            return
        state["last"] = now
        (top, hits), total = state["sources"].most_common(1)[0], sum(state["sources"].values())
        single = hits / total > 0.5
        who = self._name(top) if single else f"{len(state['sources']):,} different addresses"
        self._find(("SYN FLOOD",) + target, "SYN FLOOD", CRITICAL, HIGH,
                   f"{who} opened up to {state['peak']:,} connections per second to {self._name(target[0])} "
                   f"on port {self._port(target[1])} and left them unfinished",
                   top if single else "", target[0], pkt, ids=[r[3] for r in recent], since=recent[0][0],
                   peak_per_second=state["peak"], sources=len(state["sources"]), port=target[1])

    def _scan(self, pkt, src, dst, ports):
        opened = sorted(self._opened.get((src, dst), ()))
        n = len(ports) + len(opened)
        times = [t for t, _ in ports.values()]
        text = f"{self._name(src)} tried {n:,} ports on {self._name(dst)} in {span(max(times) - min(times))}"
        if opened:
            text += f"; {_plural(len(opened), 'port')} answered ({', '.join(map(self._port, opened[:5]))})"
        sample = list(ports)[:12]
        self._find(("PORT SCAN", src, dst), "PORT SCAN", CRITICAL if n >= 100 or opened else WARNING,
                   HIGH if n >= self.port_scan_threshold * 1.5 else MEDIUM, text, src, dst, pkt,
                   ids=ports.ids(), since=ports.since(), ports_tried=n, ports_open=opened[:50], sample=sample)

    def _on_accept(self, pkt, server, port, client, cport):
        now, pid = self._now, pkt.get("id")
        probes = self._probes.get((client, server))
        if probes is not None and probes.pop(port, None):
            opened = self._opened.touch((client, server))
            new = port not in opened
            opened.add(port)
            if new and probes and ("PORT SCAN", client, server) in self.findings:
                self._scan(pkt, client, server, probes)
        sweep = self._sweeps.get((client, port))
        if sweep is not None:
            sweep.pop(server, None)
        self._risky(pkt, client, cport, server, port, answered=True)
        if port in LOGIN_PORTS:
            tries = self._logins.touch((client, server, port))
            tries.append((now, pid))
            while tries and now - tries[0][0] > 60:
                tries.popleft()
            if len(tries) >= 12 and self._timed:
                failures = len(self._refusals.get((client, server, port), ()))
                self._brute(pkt, client, server, port, len(tries), failures, tries)

    def _refused_login(self, pkt, p, server, port, client, now, pid):
        http = pkt.get("http")
        if not (p.startswith((b"530 ", b"-ERR")) and port in (21, 110)) and not (http and http["status"] == 401):
            return
        fails = self._refusals.touch((client, server, port))
        fails.append((now, pid))
        while fails and now - fails[0][0] > 120:
            fails.popleft()
        if len(fails) >= (12 if http else 5):
            self._brute(pkt, client, server, port, len(fails), len(fails), fails)

    def _brute(self, pkt, client, server, port, tries, failures, seen):
        name = LOGIN_PORTS.get(port) or service_name(port) or f"port {port}"
        key = ("BRUTE FORCE", client, server, port)
        old = self.findings.get(key)
        total = max(tries, old["facts"]["attempts"] + 1 if old else 0)
        text = f"{self._name(client)} made {total:,} {name} sign-in attempts on {self._name(server)}"
        if failures:
            text += f"; the server refused at least {failures}"
        self._find(key, "BRUTE FORCE", CRITICAL if failures >= 5 and not self._inside(client) else WARNING,
                   HIGH if failures >= 5 else MEDIUM, text, client, server, pkt, ids=[i for _, i in seen], since=seen[0][0],
                   attempts=total, refused=failures, service=name)

    def _stealth(self, kind, pkt, src, dst, dport, now, pid):
        ports = self._odd_flags.touch((kind, src))
        ports.put((dst, dport), now, pid, SCAN_WINDOW)
        n = len(ports)
        if kind == "FIN SCAN" and n < 5:         # leftovers of old connections
            return
        targets = {d for d, _ in ports}
        self._find((kind, src), kind, WARNING if n >= 3 else INFO, HIGH if n >= 5 else MEDIUM if n >= 3 else LOW,
                   f"{self._name(src)} sent {_plural(n, 'impossible packet')} to "
                   f"{self._name(dst) if len(targets) == 1 else _plural(len(targets), 'device')}",
                   src, dst if len(targets) == 1 else "", pkt, ids=ports.ids(), probes=n)

    def _risky(self, pkt, client, cport, server, port, answered=False):
        label = risky_port(port)
        if not label or cport is None:
            return
        # High port numbers are also handed out as return addresses
        if not answered and (cport < 1024 or service_name(cport) or port >= 32768):
            return
        public = not (self._inside(client) and self._inside(server))
        if port in (23, 3389, 5900) and not public:
            return
        self._find(("SUSPICIOUS PORT", client, server, port), "SUSPICIOUS PORT", WARNING,
                   MEDIUM if public else LOW, f"{self._name(client)} connected to {self._name(server)} on port {port}: {label}",
                   "" if self._inside(server) and self._inside(client) else (server if self._inside(client) else client),
                   client if self._inside(client) else server, pkt, port=port, known_for=label)

    def program(self, name, flow, pid):
        """A connection on this computer was traced to a program."""
        tool = name.lower()
        rare = tool in _SCRIPT_HOSTS
        if (rare or tool in _SHELLS) and not self._inside(flow.server):
            pkt = {"ts": flow.last, "id": pid}
            self._find(("SCRIPT CONNECTION", tool, flow.server), "SCRIPT CONNECTION", WARNING if rare else INFO,
                       MEDIUM if rare else LOW, f"{name} on this computer connected to {self._name(flow.server)}",
                       "", flow.client, pkt, since=flow.start, program=name)

    def _secrets(self, pkt, p, src, dst, dport):
        kind = user = ""
        if _METHOD.match(p):
            basic = _BASIC.search(p)
            if basic:
                kind = "web sign-in"
                try:
                    user = base64.b64decode(basic.group(1) + b"==").split(b":")[0].decode("utf-8", "replace")[:40]
                except ValueError:
                    pass
            elif _FORM.search(p):
                kind = "web form"
        elif dport in (21, 110) and _PASS.match(p):
            kind = service_name(dport) + " sign-in"
        elif dport == 143 and b" LOGIN " in p[:40].upper():
            kind = "email sign-in"
        elif p[:1] != b"\x16" and pkt.get("from_client") and pkt.get("app") == "HTTP" and _FORM.match(p):
            kind = "web form"
        if not kind or classify_ip(src) == "loopback":
            return
        text = f"{self._name(src)} sent a password to {self._name(dst)} in readable text ({kind}{f', user {user}' if user else ''})"
        self._find(("CREDENTIAL EXPOSURE", src, dst, dport), "CREDENTIAL EXPOSURE", CRITICAL, HIGH,
                   text, "", src, pkt, sent_to=dst, method=kind, user=user, password="•••••• (hidden)")

    def _download(self, pkt, src, dst):
        http = pkt.get("http")
        if not http or http["status"] != 200:
            return
        body = http["body"]
        kind = "Windows program" if body[:2] == b"MZ" and len(body) > 64 else \
            "Linux program" if body[:4] == b"\x7fELF" else ""
        if kind:
            flow = pkt.get("flow")
            host = (flow and flow.http_host) or self._name(src)
            self._find(("EXECUTABLE DOWNLOAD", src, dst), "EXECUTABLE DOWNLOAD", WARNING, HIGH,
                       f"{self._name(dst)} downloaded a {kind} from {host} without encryption", src, dst, pkt, file_type=kind, host=host)

    def _upload(self, pkt, src, dst):
        """Outbound volume to one outside address, far above what came back."""
        out = self._inside(src) and not self._inside(dst) and self._outside(dst)
        back = not out and self._inside(dst) and self._outside(src)
        if not out and not back:
            return
        key = (src, dst) if out else (dst, src)
        totals = self._uploads.touch(key)
        totals[0 if out else 1] += pkt.get("payload_len") or len(pkt["payload"])
        mb = totals[0] / 1e6
        if out and mb >= 5 and totals[0] > 10 * totals[1] and (totals[2] is None or mb >= totals[2] * 1.1):
            totals[2] = mb
            self._find(("LARGE UPLOAD",) + key, "LARGE UPLOAD", INFO, MEDIUM,
                       f"{self._name(src)} sent {mb:.1f} MB to {self._name(dst)} and received {totals[1] / 1e6:.1f} MB",
                       "", src, pkt, sent_mb=round(mb, 1), sent_to=dst)

    # ── Check-ins ───────────────────────────────────────────────────────────

    def _beacon(self, pkt, src, sport, dst, dport, now, pid):
        if dport in _NOT_BEACONS or not self._inside(src) or not self._outside(dst):
            return
        flow = pkt.get("flow")
        if flow is not None and not pkt.get("from_client"):
            return
        b = self._beacons.touch((src, dst, dport))
        quiet, b["last"] = now - b["last"], now
        if quiet <= 2.0:                          # still the same visit
            return
        b["times"].append(now)
        b["ids"].append(pid)
        if len(b["ports"]) < 50:
            b["ports"].add(sport)
        times = b["times"]
        if len(times) < 8:
            return
        gaps = sorted(times[i + 1] - times[i] for i in range(len(times) - 1))
        median = gaps[len(gaps) // 2]
        jitter = 1.4826 * sorted(abs(g - median) for g in gaps)[len(gaps) // 2] / median if median else 1
        if median < 4 or jitter > (0.1 if len(times) < 12 else 0.2):
            return
        name = self.names.get(dst, "")
        one_connection = len(b["ports"]) == 1
        confidence = LOW if one_connection else (MEDIUM if name else HIGH)
        text = f"{self._name(src)} contacted {self._name(dst)} every {span(median)}, {len(times)} times in a row"
        if not name:
            text += ". No website name was ever looked up for this address"
        self._find(("C2 BEACONING", src, dst, dport), "C2 BEACONING", INFO if one_connection else WARNING,
                   confidence, text, dst, src, pkt, ids=b["ids"], since=times[0], every_seconds=round(median, 1),
                   variation=f"{jitter:.0%}", contacts=len(times), port=dport)

    # ── UDP and DNS ─────────────────────────────────────────────────────────

    def _udp(self, pkt):
        src, dst = pkt.get("src_ip", ""), pkt.get("dst_ip", "")
        info, dns, now, pid = pkt.get("info", ""), pkt.get("dns"), self._now, pkt.get("id")
        if dns is None and info.startswith("DNS query:"):
            dns = {"name": info[10:].strip().rstrip("."), "type": "A", "response": False, "rcode": ""}
        if dns and pkt.get("app", "DNS") == "DNS":
            self._dns(pkt, dns, src, dst, now, pid)
        elif pkt.get("dst_port") is not None:
            self._beacon(pkt, src, pkt.get("src_port"), dst, pkt["dst_port"], now, pid)
            if pkt.get("payload"):
                self._upload(pkt, src, dst)

    def _dns(self, pkt, dns, src, dst, now, pid):
        name = dns["name"].lower().rstrip(".")
        labels = name.split(".")
        keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
        parent, sub = ".".join(labels[-keep:]), "".join(labels[:-keep])

        if dns["response"]:
            if dns["rcode"] == "no such name" and len(labels) > 1:
                missing = self._nxdomain.touch(dst)
                missing.put(parent, now, pid, 300)
                odd = [d for d in missing if len(d.split(".")[0]) >= 10 and _entropy(d.split(".")[0]) >= 3.0]
                if len(odd) >= 15:
                    self._find(("RANDOM DOMAINS", dst), "RANDOM DOMAINS", WARNING, HIGH if len(odd) >= 30 else MEDIUM,
                               f"{self._name(dst)} looked up {len(odd)} random-looking names that don't exist", "", dst, pkt,
                               ids=missing.ids(), since=missing.since(), names=len(odd), examples=odd[:5])
            return
        if name.endswith(_CODED_DNS_OK):
            return
        longest = max(map(len, labels))
        coded = (longest >= 30 and _entropy(name) >= 3.8) or (
            len(sub) >= 24 and _entropy(sub) >= 3.5) or (dns["type"] in ("TXT", "NULL") and len(sub) >= 16)
        if not coded:
            return
        seen = self._tunnels.touch((src, parent))
        seen.put(sub, now, pid, 600)
        n = len(seen)
        hidden = sum(map(len, seen))
        self._find(("DNS TUNNELING", src, parent), "DNS TUNNELING", CRITICAL if n >= 10 else WARNING if n >= 4 else INFO,
                   HIGH if n >= 10 else MEDIUM if n >= 4 else LOW,
                   f"{self._name(src)} looked up {_plural(n, 'long coded name')} under {parent}"
                   + (f", enough to carry about {hidden:,} characters of data" if n >= 4 else ""),
                   "", src, pkt, ids=seen.ids(), domain=parent, lookups=n, example=name[:120])

    # ── ICMP, ARP, TTL ──────────────────────────────────────────────────────

    def _icmp(self, pkt):
        src, dst, now, pid = pkt.get("src_ip", ""), pkt.get("dst_ip", ""), self._now, pkt.get("id")
        kind = pkt.get("icmp_type", 8)
        if kind == 8:
            pings = self._pings.touch((src, dst))
            pings.append((now, pid))
            while pings and now - pings[0][0] > 1.0:
                pings.popleft()
            if len(pings) >= self.icmp_threshold and self._timed:
                old = self.findings.get(("ICMP FLOOD", src, dst))
                peak = max(len(pings), old["facts"]["peak_per_second"] if old else 0)
                self._find(("ICMP FLOOD", src, dst), "ICMP FLOOD", WARNING, HIGH,
                           f"{self._name(src)} sent up to {peak:,} pings per second to {self._name(dst)}", src, dst, pkt,
                           ids=[i for _, i in pings], since=pings[0][0], peak_per_second=peak)
            if pkt.get("length", 0) > 1500:
                self._find(("LARGE PACKET", src, dst), "LARGE PACKET", INFO, LOW,
                           f"{self._name(src)} sent pings of {pkt['length']:,} bytes to {self._name(dst)}", src, dst, pkt,
                           size=pkt["length"])
        elif kind == 3 and "port" in pkt.get("info", ""):
            inner = pkt.get("payload") or b""          # starts with the packet that was refused
            if len(inner) >= 24 and inner[9] == 17:
                at = (inner[0] & 15) * 4 + 2
                port = int.from_bytes(inner[at:at + 2], "big")
                # traceroute counts upwards from 33434 and ends in exactly this reply
                if 33434 <= port <= 33600:
                    return
                closed = self._closed_udp.touch((dst, src))
                closed.put(port, now, pid, SCAN_WINDOW)
                if len(closed) >= self.port_scan_threshold:
                    self._find(("UDP SCAN", dst, src), "UDP SCAN", WARNING, HIGH,
                               f"{self._name(dst)} tried {len(closed):,} closed UDP ports on {self._name(src)}", dst, src, pkt,
                               ids=closed.ids(), since=closed.since(), ports_tried=len(closed))

    def _arp(self, pkt):
        ip, mac, now, pid = pkt.get("src_ip", ""), pkt.get("src_mac", ""), self._now, pkt.get("id")
        if not mac or not ip or ip == "0.0.0.0" or mac.startswith(_SHARED_MACS):
            return
        owner = self._mac_owner.setdefault(mac, ip) if len(self._mac_owner) < 20_000 else ip
        claims = self._arp_table.touch(ip)
        seen = claims.get(mac)
        if seen:
            returned = len(claims) > 1 and max(claims, key=lambda m: claims[m][1]) != mac
            seen[1], seen[2] = now, seen[2] + 1
            seen[3] += returned
        elif len(claims) < 20:
            claims[mac] = [now, now, 1, 0]
        if len(claims) < 2:
            if pkt.get("arp_op") == 1:
                asks = self._arp_asks.touch(mac)
                asks.put(pkt.get("dst_ip"), now, pid, 10)
                if len(asks) >= 60:
                    self._find(("HOST SWEEP", mac, "arp"), "HOST SWEEP", INFO, MEDIUM,
                               f"{self._name(ip)} asked for {len(asks)} local addresses in {span(10)}", ip, "", pkt,
                               ids=asks.ids(), devices=len(asks))
            return
        # The newest claimant is the suspect; the address itself is the victim
        newest = max(claims, key=lambda m: claims[m][0])
        others = [m for m in claims if m != newest]
        gap = claims[newest][0] - max(claims[m][1] for m in others)
        switches = sum(c[3] for c in claims.values())
        if seen and not switches and mac == newest and (("ARP SPOOFING", ip) in self.findings):
            self.findings[("ARP SPOOFING", ip)]["count"] += 1
            return
        owner = self._mac_owner.get(newest, "")
        attacker = owner if owner != ip else ""
        confidence = HIGH if switches >= 2 or attacker else MEDIUM if gap < 300 else LOW
        self._find(("ARP SPOOFING", ip), "ARP SPOOFING", WARNING if confidence == LOW else CRITICAL, confidence,
                   f"{ip} was {others[0]}, then {newest}" + (f", which belongs to {self._name(attacker)}," if attacker else "")
                   + " claimed the same address", attacker, ip, pkt,
                   claimed_by=list(claims), times_switched=switches)

    def _ttl(self, pkt):
        ttl, dst = pkt.get("ttl"), pkt.get("dst_ip", "")
        if ttl is None or ttl > 5 or pkt.get("protocol") in ("IGMP", "ICMPv6", "OSPF", "VRRP"):
            return
        if classify_ip(dst) in ("multicast", "broadcast", "link-local") or dst.endswith(".255"):
            return                                   # meant to stay on the local network
        if pkt.get("protocol") == "ICMP" and pkt.get("icmp_type", 8) != 8:
            return
        src = pkt.get("src_ip", "")
        seen = self._ttls.touch((src, dst))
        seen.put(ttl, self._now, pkt.get("id"), 60)
        self._find(("LOW TTL", src, dst), "LOW TTL", INFO, HIGH if len(seen) >= 3 else LOW,
                   f"{self._name(src)} traced the route to {self._name(dst)}" if len(seen) >= 3 else
                   f"{self._name(src)} sent a packet to {self._name(dst)} that expires after {_plural(ttl, 'hop')}",
                   "", src, pkt, ids=seen.ids())

    # ── Findings ────────────────────────────────────────────────────────────

    def _inside(self, ip):
        return ip in self.mine or is_internal(ip)

    def _outside(self, ip):
        return ip not in self.mine and classify_ip(ip) == "public"

    def _name(self, ip):
        name = self.names.get(ip)
        return f"{name} ({ip})" if name else ip

    @staticmethod
    def _port(port):
        name = service_name(port)
        return f"{port} ({name})" if name else str(port)

    def _find(self, key, kind, severity, confidence, message, attacker, victim, pkt, ids=None, since=None, **facts):
        """Record or refresh a finding. `since` is when the pattern began, if that was before this packet."""
        ts, pid = pkt.get("ts") or self._now, pkt.get("id")
        f = self.findings.get(key)
        worse = False
        if f is None:
            self._ids += 1
            f = self.findings[key] = {
                "id": self._ids, "type": kind, "severity": severity, "confidence": confidence,
                "message": message, "attacker": attacker, "victim": victim, "first": ts, "last": ts,
                "count": 0, "facts": {}, "evidence": []}
            if len(self.findings) > MAX_FINDINGS:
                self.findings.popitem(last=False)
            worse = True
        else:
            if _SEV_RANK[severity] > _SEV_RANK[f["severity"]]:
                f["severity"], worse = severity, True
            if _CONF_RANK[confidence] > _CONF_RANK[f["confidence"]]:
                f["confidence"] = confidence
            f["message"], f["attacker"], f["victim"] = message, attacker, victim
            f["last"] = max(f["last"], ts)
        if since is not None:
            f["first"] = min(f["first"], since)
        f["count"] += 1
        f["facts"].update({k: v for k, v in facts.items() if v not in ("", None, [])})
        evidence = f["evidence"]
        if len(evidence) < MAX_EVIDENCE:
            known = set(evidence)
            for i in list(ids or ()) + [pid]:
                if i is not None and i not in known and len(evidence) < MAX_EVIDENCE:
                    evidence.append(i)
                    known.add(i)
            pkt["evidence"] = True
        self.changed.add(key)
        if worse:
            alert = {"severity": f["severity"], "type": kind, "message": message, "confidence": f["confidence"],
                     "src": attacker, "dst": victim, "ts": ts,
                     "time": datetime.fromtimestamp(max(0, min(ts, 4e9))).strftime("%H:%M:%S")}
            self._all_alerts.append(alert)
            self._new_alerts.append(alert)
            self._alert_types[kind] += 1
