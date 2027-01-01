"""
core/engine.py
--------------
One pipeline for every source of traffic: an uploaded capture, the live feed
and the demo all go through Engine and come out in the same format.

    engine = Engine()
    for raw in read_capture(data):
        engine.feed_raw(raw)
    result = engine.dataset({"name": "my.pcap"})

For live traffic, changes() returns only what moved since the previous call.
"""

import base64
import time
from collections import Counter, OrderedDict, defaultdict, deque

from core.analyzer import PacketAnalyzer
from core.anomaly import AnomalyDetector, span
from core.crypto_detector import CryptoDetector
from core.dissect import LINK_NAMES, dissect
from core.devices import maker
from core.knowledge import explain, technique
from core.netinfo import classify_ip, is_internal, service_name
from core.threat import score_findings

FORMAT = 2
COLUMNS = ["id", "t", "proto", "app", "src", "dst", "sport", "dport", "len", "flags", "info",
           "flow", "note", "off", "cap", "pat", "plen"]
MAX_ROWS = 20_000
LIVE_ROWS = 5_000
LIVE_BYTES = 2048             # raw bytes sent per live packet, enough for any normal frame
MAX_HOSTS = 1_500             # fully described in a reply; the rest are listed by address only
MAX_FLOWS = 4_000
LIVE_HALF_LIFE = 900.0
_TRACKED_HOSTS = 20_000


class Host:
    __slots__ = ("id", "ip", "kind", "names", "mac", "ttl", "packets", "sent", "received",
                 "first", "last", "serves", "peers")

    def __init__(self, hid, ip, ts):
        self.id, self.ip, self.kind = hid, ip, classify_ip(ip)
        self.names, self.mac, self.ttl = [], "", 0
        self.packets = self.sent = self.received = 0
        self.first = self.last = ts
        self.serves, self.peers = set(), set()


class Timeline:
    """Traffic over time in at most 240 steps, whatever the capture's length."""
    STEPS = 240

    def __init__(self, step=0.01):
        self.step, self.start = step, None
        self.bytes, self.packets = [0], [0]

    def add(self, ts, length):
        if self.start is None:
            self.start = ts
        i = max(0, int((ts - self.start) / self.step))
        while i >= self.STEPS:
            for name in ("bytes", "packets"):
                v = getattr(self, name)
                setattr(self, name, [sum(v[j:j + 2]) for j in range(0, len(v), 2)])
            self.step *= 2
            i = int((ts - self.start) / self.step)
        while len(self.bytes) <= i:
            self.bytes.append(0)
            self.packets.append(0)
        self.bytes[i] += length
        self.packets[i] += 1

    def public(self):
        return {"step": self.step, "bytes": self.bytes, "packets": self.packets}


class Engine:

    def __init__(self, live=False, syn_threshold=100, port_scan_threshold=20):
        self.live = live
        self.analyzer = PacketAnalyzer()
        self.anomaly = AnomalyDetector(syn_threshold, port_scan_threshold)
        self.crypto = CryptoDetector()
        self.timeline = Timeline()
        self.hosts = OrderedDict()                      # ip -> Host, least recently seen first
        self.names = self.anomaly.names
        self.mix = defaultdict(lambda: [0, 0])          # protocol or app -> packets, bytes
        self.dns = OrderedDict()                        # name -> [lookups, answer, who asked]
        self.rows = deque(maxlen=LIVE_ROWS) if live else []
        self.linktype = None
        self.skipped_rows = 0
        self._packet_id = self._host_id = 0
        self._router_macs = Counter()
        self._dhcp_names = {}                           # hardware address -> name the device gave
        self._fresh_rows, self._fresh_count = deque(maxlen=1000), 0
        self._dirty_hosts, self._dirty_flows = {}, {}
        self._last_levels = {}
        self.quiet = set()                              # addresses known from the system, without traffic so far
        self.watcher, self.my_ips, self._my_macs = None, set(), set()         # names programs during a live capture
        self._unnamed = {}                              # flow id -> flow still without a program

    # ── Input ───────────────────────────────────────────────────────────────

    def feed_raw(self, raw):
        if self.linktype is None:
            self.linktype = raw.linktype
        pkt = dissect(raw.data, raw.linktype, raw.ts, raw.orig_len)
        pkt["offset"], pkt["captured"] = raw.offset, len(raw.data)
        if self.live:
            pkt["raw"] = raw.data
        return self.feed(pkt)

    def feed(self, pkt):
        self._packet_id += 1
        pkt["id"] = self._packet_id
        ts, length = pkt["ts"], pkt["length"]
        self.analyzer.process(pkt)
        self.timeline.add(ts, length)
        self._learn_names(pkt)
        src, dst = self._hosts_of(pkt, ts, length)
        self.crypto.inspect(pkt)
        self.anomaly.check(pkt)

        label = pkt["app"] or pkt["protocol"]
        entry = self.mix[label]
        entry[0] += 1
        entry[1] += length
        flow = pkt.get("flow")
        self._keep_row(pkt, src, dst, flow)
        if self.live:
            for h in (src, dst):
                if h:
                    self._dirty_hosts[h.id] = h
            if flow:
                self._dirty_flows[flow.id] = flow
                if self.watcher and not flow.program and (flow.client in self.my_ips or flow.server in self.my_ips):
                    if flow.pkts_c + flow.pkts_s == 1:
                        self.watcher.poke()
                    self._unnamed[flow.id] = (flow, pkt["id"])
        return pkt

    def _keep_row(self, pkt, src, dst, flow):
        if not self.live and len(self.rows) >= MAX_ROWS and not pkt.get("evidence"):
            self.skipped_rows += 1
            return
        row = [pkt["id"], round(pkt["ts"] - self.timeline.start, 6), pkt["protocol"], pkt["app"],
               src.id if src else -1, dst.id if dst else -1, pkt["src_port"], pkt["dst_port"], pkt["length"],
               pkt["flags"], pkt["info"][:200], flow.id if flow else -1, self._note(pkt),
               pkt.get("offset", 0), pkt.get("captured", 0), pkt["payload_at"], pkt["payload_len"]]
        if self.live:
            row.append(base64.b64encode(pkt["raw"][:LIVE_BYTES]).decode() if "raw" in pkt else "")
            self._fresh_rows.append(row)
            self._fresh_count += 1
        self.rows.append(row)

    @staticmethod
    def _note(pkt):
        if pkt["malformed"]:
            return "damaged"
        return pkt.get("note") or ("fragment" if pkt.get("fragment") else "")

    def _hosts_of(self, pkt, ts, length):
        src = self._host(pkt["src_ip"], ts)
        dst = self._host(pkt["dst_ip"], ts)
        if src:
            src.packets += 1
            src.sent += length
            src.last = max(src.last, ts)
            mac = pkt["src_mac"]
            if mac:
                if src.kind == "public":
                    self._router_macs[mac] += 1
                elif not src.mac:                  # keep the first, so an impostor can't replace it
                    src.mac = mac
            if pkt["ttl"] and pkt["protocol"] == "TCP":       # mDNS and others always use 255
                src.ttl = max(src.ttl, pkt["ttl"])
        if dst and dst is not src:
            dst.packets += 1
            dst.received += length
            dst.last = max(dst.last, ts)
        if src and dst:
            if len(src.peers) < 500:
                src.peers.add(dst.ip)
            if len(dst.peers) < 500:
                dst.peers.add(src.ip)
            flow = pkt.get("flow")
            if flow and not pkt["from_client"] and len(src.serves) < 50 and (
                    flow.proto == "TCP" and flow.state != "refused" or flow.proto == "UDP" and flow.pkts_c):
                if service_name(flow.sport) or flow.sport < 10_000:
                    src.serves.add(flow.sport)
        return src, dst

    def _host(self, ip, ts):
        if not ip:
            return None
        host = self.hosts.get(ip)
        if host is None:
            host = self.hosts[ip] = Host(self._host_id, ip, ts)
            if ip in self.my_ips:
                host.kind = "private"                   # even with a public IPv6 address
            self._host_id += 1
            name = self.names.get(ip)
            if name:
                host.names.append(name)
            if len(self.hosts) > _TRACKED_HOSTS:
                self.quiet.discard(self.hosts.popitem(last=False)[0])
        else:
            self.hosts.move_to_end(ip)
            if ip in self.quiet:                        # known before, and now it has spoken
                self.quiet.discard(ip)
                host.first = host.last = ts
        return host

    # ── What the system knows (live capture on this computer) ───────────────

    def know_me(self, ips, macs=()):
        """These addresses belong to the computer NetScope runs on."""
        self.my_ips, self.anomaly.mine, self._my_macs = set(ips), set(ips), {m.lower() for m in macs}
        for ip in self.my_ips & set(self.hosts):        # packets can arrive before this is known
            host = self.hosts[ip]
            host.kind = "private"
            self._dirty_hosts[host.id] = host

    def add_neighbours(self, devices):
        """Show local devices that haven't sent anything: [(address, hardware address)]."""
        for ip, mac in devices:
            if ip not in self.hosts and len(self.quiet) < 500:
                host = self._host(ip, 0)
                host.mac = mac.lower()
                self.quiet.add(ip)
                self._dirty_hosts[host.id] = host

    def _name_programs(self):
        """Find the program behind connections of this computer."""
        now = self.analyzer.last_ts
        for fid, (flow, pid) in list(self._unnamed.items()):
            mine = (flow.client, flow.cport) if flow.client in self.my_ips else (flow.server, flow.sport)
            name = self.watcher.find(flow.proto, *mine, flow.start, flow.last)
            if name:
                flow.program = name
                self._dirty_flows[fid] = flow
                if flow.client in self.my_ips:
                    self.anomaly.program(name, flow, pid)
            if name or now - flow.last > 5:
                del self._unnamed[fid]

    def programs(self):
        """[name, connections, bytes sent, bytes received] for this computer, busiest first."""
        if not self.watcher:
            return []
        found = {}
        for f in self.analyzer.conversations:
            if f.program:
                row = found.setdefault(f.program, [f.program, 0, 0, 0])
                out, back = (f.bytes_c, f.bytes_s) if f.client in self.my_ips else (f.bytes_s, f.bytes_c)
                row[1] += 1
                row[2] += out
                row[3] += back
        return sorted(found.values(), key=lambda r: -(r[2] + r[3]))[:40]

    # ── Names ───────────────────────────────────────────────────────────────

    def _learn_names(self, pkt):
        dns, flow = pkt.get("dns"), pkt.get("flow")
        if dns:
            if pkt["app"] == "DNS" and dns["name"]:
                entry = self.dns.get(dns["name"])
                if entry is None:
                    entry = self.dns[dns["name"]] = [0, "", pkt["dst_ip"] if dns["response"] else pkt["src_ip"]]
                    if len(self.dns) > 5000:
                        self.dns.popitem(last=False)
                if not dns["response"]:
                    entry[0] += 1
                elif dns["rcode"]:
                    entry[1] = dns["rcode"]
            for owner, kind, value in dns["answers"]:
                if kind in ("A", "AAAA"):
                    name = owner if pkt["app"] == "mDNS" else dns["name"]
                    self._name(value, name)
                    if pkt["app"] == "DNS" and dns["name"] in self.dns:
                        self.dns[dns["name"]][1] = value
        if flow is not None and flow.host and (pkt.get("hello") or pkt.get("http")):
            self._name(flow.server, flow.host)
        dhcp = pkt.get("dhcp")
        if dhcp:
            if dhcp["host"] and len(self._dhcp_names) < 5000:
                self._dhcp_names[dhcp["mac"]] = dhcp["host"]
            # The device states its name; the confirmation states its address
            if dhcp.get("kind") == 5 and dhcp["ip"] != "0.0.0.0" and dhcp["mac"] in self._dhcp_names:
                self._name(dhcp["ip"], self._dhcp_names[dhcp["mac"]])

    def _name(self, ip, name):
        name = name.rstrip(".").lower()
        if not name or name.replace(".", "").isdigit() or ":" in name:
            return
        if len(self.names) > 20_000:
            self.names.clear()
        self.names.setdefault(ip, name)
        host = self.hosts.get(ip)
        if host and name not in host.names and len(host.names) < 12:
            host.names.append(name)

    # ── Output ──────────────────────────────────────────────────────────────

    def _rel(self, ts):
        return round(ts - (self.timeline.start or 0), 6)

    def _gateway_macs(self):
        return {m for m, n in self._router_macs.most_common(3) if n >= 3 and m.lower() not in self._my_macs}

    def _role(self, host, gateways):
        if host.kind in ("multicast", "broadcast") or host.ip.endswith(".255"):
            return "group"
        if host.kind == "public":
            return "internet"
        if host.mac and host.mac in gateways:
            return "gateway"
        return "server" if host.serves else "device"

    def _public_host(self, host, score, gateways):
        quiet = host.ip in self.quiet
        guess = ("Windows" if 64 < host.ttl <= 128 else "Linux, macOS or mobile" if 32 < host.ttl <= 64
                 else "Network equipment" if host.ttl > 128 else "")
        role = self._role(host, gateways)
        return {
            "i": host.id, "ip": host.ip, "name": host.names[0] if host.names else "", "names": host.names[1:],
            "kind": host.kind, "role": role, "mac": host.mac if role != "internet" else "",
            "maker": maker(host.mac) if host.mac and role not in ("internet", "group") else "", "me": host.ip in self.my_ips, "quiet": quiet,
            "os": guess if role in ("device", "server", "gateway") else "",
            "packets": host.packets, "sent": host.sent, "received": host.received,
            "first": 0 if quiet else self._rel(host.first), "last": 0 if quiet else self._rel(host.last), "peers": len(host.peers),
            "serves": sorted(host.serves)[:20],
            "score": score["score"] if score else 0, "level": score["level"] if score else "clean",
            "findings": score["findings"] if score else [],
        }

    def _public_flow(self, f):
        def hid(ip):
            host = self.hosts.get(ip)
            return host.id if host else -1
        return {
            "i": f.id, "a": hid(f.client), "b": hid(f.server), "cport": f.cport, "sport": f.sport,
            "proto": f.proto, "app": f.app or service_name(f.sport), "host": f.host,
            "state": f.state if f.proto == "TCP" else "", "start": self._rel(f.start), "last": self._rel(f.last),
            "pa": f.pkts_c, "pb": f.pkts_s, "ba": f.bytes_c, "bb": f.bytes_s, "da": f.data_c, "db": f.data_s,
            "rtt": round(f.rtt, 2) if f.rtt is not None else None, "resent": f.retrans,
            "tls": f.tls, "ja3": f.ja3, "alpn": list(f.alpn), "program": f.program,
        }

    def _public_finding(self, f):
        out = AnomalyDetector.public(f)
        about = explain(f["type"])
        out.update(title=about["title"], why=about["why"], harmless=about["harmless"],
                   next=about["next"], attack=technique(self._technique(f, about["attack"])),
                   first=self._rel(f["first"]), last=self._rel(f["last"]))
        return out

    def _technique(self, f, number):
        # Scanning from outside is a different step than scanning from within
        outside = f["attacker"] and self.anomaly._outside(f["attacker"])
        return "T1595" if number == "T1046" and outside else number

    def _scores(self):
        return score_findings(self.anomaly.findings.values(), self.analyzer.last_ts,
                              LIVE_HALF_LIFE if self.live else None)

    def summary(self):
        a, c = self.analyzer, self.crypto.report()
        opened, closed, total = a._states()
        return {
            "packets": a.total_packets, "bytes": a.total_bytes,
            "start": self.timeline.start or 0, "duration": round(a.duration, 6),
            "malformed": a.malformed, "fragments": a.fragments, "resent": a.retransmissions,
            "connections": total, "connections_open": opened, "latency_ms": a.latency_ms(),
            "hosts": len(self.hosts) - len(self.quiet), "quiet": len(self.quiet), "names_looked_up": len(self.dns),
            "data_bytes": self.crypto.data_bytes, "encrypted_bytes": self.crypto.encrypted_bytes,
            "encrypted_pct": c["encrypted_pct"], "encryption": c["protocol_breakdown"],
            "rate": {"bytes": a.throughput[-1]["bytes"], "packets": a.throughput[-1]["pkts"]}
                    if self.live and a.throughput else None,
            "rows_left_out": self.skipped_rows,
        }

    def verdict(self):
        sure = [f for f in self.anomaly.findings.values() if f["confidence"] != "low"]
        serious = sum(f["severity"] == "CRITICAL" for f in sure)
        check = sum(f["severity"] == "WARNING" for f in sure)
        notes = len(self.anomaly.findings) - serious - check
        seen = f"{self.analyzer.total_packets:,} packets over {span(self.analyzer.duration)}"
        if serious:
            title = f"{serious} serious problem{'s' if serious > 1 else ''} found"
            text = f"Start with the first one. NetScope checked {seen}."
            level = "danger"
        elif check:
            title = f"{check} thing{'s' if check > 1 else ''} worth checking"
            text = f"Nothing looks like a clear attack. NetScope checked {seen}."
            level = "caution"
        else:
            title = "Nothing suspicious found"
            text = f"NetScope checked {seen}. That covers only the traffic it could see."
            level = "ok"
        return {"level": level, "title": title, "text": text, "serious": serious, "check": check, "notes": notes}

    def _ranked_findings(self):
        sev, conf = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}, {"high": 0, "medium": 1, "low": 2}
        return sorted(self.anomaly.findings.values(),
                      key=lambda f: (sev[f["severity"]], conf[f["confidence"]], f["first"]))

    def dataset(self, source=None):
        """Everything, in the format the web app loads."""
        scores, gateways = self._scores(), self._gateway_macs()
        self._last_levels = {ip: (s["level"], s["score"]) for ip, s in scores.items()}
        ranked = sorted(self.hosts.values(), key=lambda h: (-(scores.get(h.ip) or {"score": 0})["score"],
                                                            h.ip not in scores, -(h.sent + h.received)))
        full = ranked[:MAX_HOSTS]
        used = {i for row in self.rows for i in (row[4], row[5])}
        flows = sorted(self.analyzer.conversations, key=lambda f: -(f.bytes_c + f.bytes_s))[:MAX_FLOWS]
        return {
            "format": FORMAT, "live": self.live,
            "source": dict(source or {}, link=LINK_NAMES.get(self.linktype, "") if self.linktype is not None else "",
                           linktype=self.linktype),
            "summary": self.summary(), "verdict": self.verdict(),
            "protocols": sorted(([k, v[0], v[1]] for k, v in self.mix.items()), key=lambda r: -r[2]),
            "hosts": [self._public_host(h, scores.get(h.ip), gateways) for h in full],
            "minor": [[h.id, h.ip] for h in ranked[MAX_HOSTS:] if h.id in used],
            "flows": [self._public_flow(f) for f in flows],
            "findings": [self._public_finding(f) for f in self._ranked_findings()],
            "timeline": self.timeline.public(), "programs": self.programs(),
            "dns": [[n, e[0], e[1], e[2]] for n, e in
                    sorted(self.dns.items(), key=lambda kv: -kv[1][0])[:500]],
            "columns": COLUMNS + (["raw"] if self.live else []),
            "rows": list(self.rows),
        }

    def changes(self, max_rows=400):
        """What is new since the last call (live view)."""
        if self.watcher:
            self._name_programs()
        scores, gateways = self._scores(), self._gateway_macs()
        hosts = dict(self._dirty_hosts)
        levels = {ip: (s["level"], s["score"]) for ip, s in scores.items()}
        for ip in set(levels) | set(self._last_levels):
            if levels.get(ip) != self._last_levels.get(ip) and ip in self.hosts:
                hosts[self.hosts[ip].id] = self.hosts[ip]
        self._last_levels = levels
        ranked = sorted(hosts.values(), key=lambda h: (h.ip not in scores, -(h.sent + h.received)))
        rows = list(self._fresh_rows)[-max_rows:]
        flows = sorted(self._dirty_flows.values(), key=lambda f: -f.last)[:max_rows]
        findings = [self.anomaly.findings[k] for k in self.anomaly.changed if k in self.anomaly.findings]
        out = {
            "summary": self.summary(), "verdict": self.verdict(),
            "protocols": sorted(([k, v[0], v[1]] for k, v in self.mix.items()), key=lambda r: -r[2])[:40],
            "hosts": [self._public_host(h, scores.get(h.ip), gateways) for h in ranked[:300]],
            "minor": [[h.id, h.ip] for h in ranked[300:1500]],
            "flows": [self._public_flow(f) for f in flows],
            "findings": [self._public_finding(f) for f in findings],
            "timeline": self.timeline.public(), "programs": self.programs(),
            "rows": rows, "rows_skipped": self._fresh_count - len(rows),
        }
        self._fresh_rows.clear()
        self._fresh_count = 0
        self._dirty_hosts, self._dirty_flows = {}, {}
        self.anomaly.changed.clear()
        return out


def analyze(data, source=None, max_packets=300_000, budget=60.0, **options):
    """Analyze a capture file held in memory."""
    from core.capture import CaptureError, read_capture
    engine, deadline, cut = Engine(**options), time.monotonic() + budget, False
    for n, raw in enumerate(read_capture(data)):
        if n >= max_packets or (n % 1000 == 0 and time.monotonic() > deadline):
            cut = True
            break
        engine.feed_raw(raw)
    if not engine.analyzer.total_packets:
        raise CaptureError("This capture is valid but contains no packets.")
    if engine.linktype not in LINK_NAMES:
        raise CaptureError("This capture comes from a type of connection NetScope can't read yet "
                           f"(link type {engine.linktype}). Wi-Fi monitor-mode captures are the usual cause.")
    result = engine.dataset(source)
    result["source"]["cut_short"] = cut
    return result
