"""
core/analyzer.py
----------------
Running totals for a capture: protocols, addresses, services, throughput,
plus the conversation table from core/flows.py.

Call .process(pkt) for each packet, then .summary() at the end, or
.live_snapshot() at any time. All tables have a fixed maximum size, so a
server can run for weeks without growing.
"""

import time
from collections import Counter, defaultdict, deque

from core.flows import FlowTable
from core.netinfo import classify_ip, service_name

MAX_KEYS = 10_000


def _bounded(counter):
    """Drop the rarest entries once a counter gets large."""
    if len(counter) > MAX_KEYS:
        keep = counter.most_common(MAX_KEYS // 2)
        counter.clear()
        counter.update(dict(keep))


class PacketAnalyzer:

    def __init__(self):
        self.total_packets = self.total_bytes = 0
        self.fragments = self.malformed = 0
        self.payload_bytes = self.payload_packets = 0
        self.protocol_counts = Counter()
        self.bytes_per_proto = defaultdict(int)
        self.src_ip_counts, self.dst_ip_counts = Counter(), Counter()
        self.port_counts, self.service_counts = Counter(), Counter()
        self.flag_counts, self.ipclass_counts = Counter(), Counter()
        self.dns_counts = Counter()
        self.dns_queries = deque(maxlen=200)
        self.conversations = FlowTable()
        self.pairs = {}                             # (a, b) -> [bytes, packets, protocols]
        self.first_ts = self.last_ts = None
        self.throughput = deque(maxlen=120)         # [{t, bytes, pkts}], one per second
        self._second = None
        self._second_bytes = self._second_pkts = 0

    def process(self, pkt: dict):
        ts = pkt.get("ts")
        if ts is None:                              # 0 is a real time in some captures
            ts = time.time()
        if self.first_ts is None:
            self.first_ts = self.last_ts = ts
        self.first_ts, self.last_ts = min(self.first_ts, ts), max(self.last_ts, ts)

        length, proto = pkt.get("length", 0), pkt.get("protocol", "UNKNOWN")
        self.total_packets += 1
        self.total_bytes += length
        self.protocol_counts[proto] += 1
        self.bytes_per_proto[proto] += length
        self.fragments += bool(pkt.get("fragment"))
        self.malformed += bool(pkt.get("malformed"))

        src, dst = pkt.get("src_ip", ""), pkt.get("dst_ip", "")
        if src:
            self.src_ip_counts[src] += 1
            self.ipclass_counts[classify_ip(src)] += 1
        if dst:
            self.dst_ip_counts[dst] += 1
        if pkt.get("flags"):
            self.flag_counts[pkt["flags"]] += 1

        flow = self.conversations.update(pkt)
        if flow:
            # Count the service being used, whichever direction this packet goes
            self.port_counts[flow.sport] += 1
            service = service_name(flow.sport)
            if service:
                self.service_counts[service] += 1

        dns, info = pkt.get("dns"), pkt.get("info", "")
        if dns and not dns["response"]:
            self._dns(dns["name"])
        elif info.startswith("DNS query:"):
            self._dns(info.replace("DNS query: ", ""))

        if src and dst:
            pair = (src, dst) if src <= dst else (dst, src)
            entry = self.pairs.get(pair)
            if entry is None:
                entry = self.pairs[pair] = [0, 0, set()]
                if len(self.pairs) > MAX_KEYS:
                    top = sorted(self.pairs.items(), key=lambda kv: -kv[1][0])[:MAX_KEYS // 2]
                    self.pairs = dict(top)
            entry[0] += length
            entry[1] += 1
            entry[2].add(proto)

        size = pkt.get("payload_len") or len(pkt.get("payload") or b"")
        if size:
            self.payload_bytes += size
            self.payload_packets += 1
        if self.total_packets % 5000 == 0:
            for counter in (self.src_ip_counts, self.dst_ip_counts, self.port_counts, self.dns_counts):
                _bounded(counter)
        self._throughput(length, ts)

    def _dns(self, name):
        self.dns_queries.append(name)
        self.dns_counts[name] += 1

    def _throughput(self, length, ts):
        sec = int(ts)
        if self._second is None:
            self._second = sec
        if sec > self._second:
            self.throughput.append({"t": self._second, "bytes": self._second_bytes, "pkts": self._second_pkts})
            for gap in range(self._second + 1, min(sec, self._second + 121)):
                self.throughput.append({"t": gap, "bytes": 0, "pkts": 0})
            self._second, self._second_bytes, self._second_pkts = sec, 0, 0
        self._second_bytes += length
        self._second_pkts += 1

    # ── Reports ─────────────────────────────────────────────────────────────

    @property
    def duration(self):
        return (self.last_ts - self.first_ts) if self.first_ts is not None else 0.0

    @property
    def retransmissions(self):
        return self.conversations.retransmissions

    def latency_ms(self):
        rtts = sorted(self.conversations.rtts_ms)
        return round(rtts[len(rtts) // 2], 1) if rtts else 0

    def _states(self):
        states = Counter(f.state for f in self.conversations if f.proto == "TCP")
        return states["open"], states["closed"] + states["reset"] + states["refused"], sum(states.values())

    def summary(self) -> dict:
        elapsed = max(self.duration, 1e-3)
        established, closed, total = self._states()
        per_second = list(self.throughput) + (
            [{"t": self._second, "bytes": self._second_bytes, "pkts": self._second_pkts}] if self._second is not None else [])
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_kb": round(self.total_bytes / 1024, 2),
            "pps": round(self.total_packets / max(elapsed, 1), 2),
            "duration_sec": round(self.duration, 2),
            "protocol_counts": dict(self.protocol_counts.most_common()),
            "bytes_per_proto": dict(self.bytes_per_proto),
            "top_src_ips": self.src_ip_counts.most_common(10),
            "top_dst_ips": self.dst_ip_counts.most_common(10),
            "top_ports": self.port_counts.most_common(10),
            "top_services": self.service_counts.most_common(10),
            "top_conversations": [((f["a"], f["b"]), f["packets"]) for f in self.top_flows(8)],
            "ipclass_counts": dict(self.ipclass_counts),
            "flag_distribution": dict(self.flag_counts),
            "dns_queries": list(self.dns_queries)[-20:],
            "top_dns_domains": self.dns_counts.most_common(10),
            "connections_total": total,
            "connections_est": established,
            "connections_closed": closed,
            "retransmissions": self.retransmissions,
            "top_flows": self.top_flows(10),
            "avg_pkt_size": round(self.total_bytes / max(self.total_packets, 1), 2),
            "avg_payload_bytes": round(self.payload_bytes / max(self.payload_packets, 1), 2),
            "avg_latency_ms": self.latency_ms(),
            "fragments": self.fragments,
            "malformed": self.malformed,
            "timeline_labels": [time.strftime("%H:%M:%S", time.localtime(p["t"])) for p in per_second],
            "timeline_bytes": [p["bytes"] for p in per_second],
        }

    def top_flows(self, n=10):
        top = sorted(self.pairs.items(), key=lambda kv: -kv[1][0])[:n]
        return [{"a": a, "b": b, "bytes": v[0], "packets": v[1], "protos": sorted(v[2])}
                for (a, b), v in top]

    def live_snapshot(self) -> dict:
        established, _, total = self._states()
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "pps": round(self.total_packets / max(self.duration, 1), 1),
            "protocol_counts": dict(self.protocol_counts),
            "ipclass_counts": dict(self.ipclass_counts),
            "connections_est": established,
            "connections_total": total,
            "retransmissions": self.retransmissions,
            "throughput": list(self.throughput),
            "top_services": self.service_counts.most_common(6),
            "top_flows": self.top_flows(8),
        }
