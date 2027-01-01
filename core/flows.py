"""
core/flows.py
-------------
Groups packets into two-way conversations.

A flow knows who started it, whether it was answered, how long the other side
took to reply, what was resent, and which application it carries. Knowledge
gained from one packet (say, a TLS hello) is applied to the rest of the flow.
"""

from collections import OrderedDict

from core.dissect import NEED_MORE, is_tls, parse_client_hello
from core.netinfo import SERVICE_PORTS

MAX_FLOWS = 20_000
UDP_IDLE = 120.0
_HELLO_LIMIT = 16_384
_ENCRYPTED_APPS = {"TLS", "SSH", "QUIC", "WireGuard"}


class Flow:
    __slots__ = ("id", "rev", "proto", "client", "server", "cport", "sport", "start", "last",
                 "pkts_c", "pkts_s", "bytes_c", "bytes_s", "data_c", "data_s", "state", "app",
                 "host", "alpn", "ja3", "tls", "rtt", "retrans", "disorder", "_next", "_gaps",
                 "_syn", "_hello", "http_host", "program")

    def __init__(self, fid, proto, client, cport, server, sport, ts):
        self.id, self.rev, self.proto = fid, 0, proto
        self.client, self.cport, self.server, self.sport = client, cport, server, sport
        self.start = self.last = ts
        self.pkts_c = self.pkts_s = self.bytes_c = self.bytes_s = self.data_c = self.data_s = 0
        self.state = "open"
        self.app = self.host = self.ja3 = self.tls = self.http_host = ""
        self.alpn = ()
        self.program = ""                    # on this computer, known only while capturing live
        self.rtt = None
        self.retrans = self.disorder = 0
        self._next, self._gaps = [None, None], [[], []]
        self._syn = None
        self._hello = b""


class FlowTable:
    def __init__(self, max_flows=MAX_FLOWS):
        self.max_flows = max_flows
        self._open = OrderedDict()
        self.total = 0
        self.retransmissions = 0
        self.rtts_ms = []

    def __iter__(self):
        return iter(self._open.values())

    def update(self, pkt):
        """Attach the packet to its flow: sets pkt["flow"] and pkt["from_client"]."""
        sport, dport = pkt.get("src_port"), pkt.get("dst_port")
        proto = pkt.get("protocol")
        if sport is None or dport is None or proto not in ("TCP", "UDP"):
            return None
        ts, flags = pkt.get("ts") or 0.0, pkt.get("flags", "")
        a, b = (pkt["src_ip"], sport), (pkt["dst_ip"], dport)
        key = (proto, a, b) if a <= b else (proto, b, a)
        opening = proto == "TCP" and "SYN" in flags and "ACK" not in flags
        flow = self._open.get(key)

        if flow is not None and (
                (opening and flow.state in ("closed", "reset", "refused")) or
                (proto == "UDP" and ts - flow.last > UDP_IDLE)):
            self._open[("old", flow.id)] = self._open.pop(key)     # the ports were reused
            flow = None
        if flow is None:
            flow = self._create(key, proto, a, b, flags, ts)
        else:
            self._open.move_to_end(key)

        from_client = (flow.client, flow.cport) == a
        pkt["flow"], pkt["from_client"] = flow, from_client
        flow.last = max(flow.last, ts)
        length = pkt.get("length", 0)
        payload = pkt.get("payload") or b""
        size = pkt.get("payload_len") or len(payload)
        if from_client:
            flow.pkts_c += 1; flow.bytes_c += length; flow.data_c += size
        else:
            flow.pkts_s += 1; flow.bytes_s += length; flow.data_s += size
        if proto == "TCP":
            self._tcp(flow, pkt, flags, from_client, size, ts)
        self._application(flow, pkt, payload, from_client)
        return flow

    def _create(self, key, proto, a, b, flags, ts):
        if "SYN" in flags:
            client, server = (b, a) if "ACK" in flags else (a, b)
        elif (b[1] in SERVICE_PORTS) != (a[1] in SERVICE_PORTS):
            client, server = (a, b) if b[1] in SERVICE_PORTS else (b, a)
        elif proto == "UDP":
            client, server = a, b
        else:
            client, server = (a, b) if b[1] <= a[1] else (b, a)
        flow = Flow(self.total, proto, client[0], client[1], server[0], server[1], ts)
        self.total += 1
        self._open[key] = flow
        if len(self._open) > self.max_flows:
            self._open.popitem(last=False)
        return flow

    def _tcp(self, flow, pkt, flags, from_client, size, ts):
        if "SYN" in flags:
            if "ACK" in flags:
                flow.state = "open"
                if flow._syn is not None and flow.rtt is None and ts >= flow._syn:
                    flow.rtt = (ts - flow._syn) * 1000
                    if len(self.rtts_ms) < 50_000:
                        self.rtts_ms.append(flow.rtt)
            elif flow._syn is None or flow.pkts_s == 0:
                flow.state, flow._syn = "opening", ts
        elif "RST" in flags:
            flow.state = "refused" if flow.state == "opening" and not from_client else "reset"
        elif "FIN" in flags and flow.state != "opening":
            flow.state = "closed"

        seq = pkt.get("seq")
        if seq is None or not (size or "SYN" in flags or "FIN" in flags):
            return
        side = 0 if from_client else 1
        end = (seq + size + ("SYN" in flags) + ("FIN" in flags)) & 0xFFFFFFFF
        expected = flow._next[side]
        if expected is None:
            flow._next[side] = end
            return
        ahead = (seq - expected) & 0xFFFFFFFF
        if ahead < 0x80000000:
            if ahead and len(flow._gaps[side]) < 32:
                flow._gaps[side].append((expected, seq))     # something is missing in between
            flow._next[side] = end
        elif (end - expected) & 0xFFFFFFFF < 0x80000000 and end != expected:
            flow._next[side] = end                            # partly new data
            self._resent(flow, pkt)
        elif size <= 1 and "SYN" not in flags and (expected - seq) & 0xFFFFFFFF == 1:
            pkt["info"] = pkt.get("info") or "Keep-alive"
        else:
            for gap in flow._gaps[side]:
                if (seq - gap[0]) & 0xFFFFFFFF < (gap[1] - gap[0]) & 0xFFFFFFFF:
                    flow.disorder += 1
                    flow._gaps[side].remove(gap)
                    pkt["note"] = "out of order"
                    return
            self._resent(flow, pkt)

    def _resent(self, flow, pkt):
        flow.retrans += 1
        self.retransmissions += 1
        pkt["note"] = "resent"

    def _application(self, flow, pkt, payload, from_client):
        app = pkt.get("app")
        if app and not flow.app:
            flow.app = app
        elif flow.app and not app and payload:
            pkt["app"] = flow.app
            pkt["info"] = ("Encrypted data" if flow.app in _ENCRYPTED_APPS
                           else f"{flow.app} data, {pkt.get('payload_len', len(payload))} bytes")
        if pkt.get("tls_version"):
            flow.tls = pkt["tls_version"]
        if pkt.get("http") and pkt["http"]["host"]:
            flow.http_host = flow.host = pkt["http"]["host"].split(":")[0].lower()
        # The hello often spans two packets, and the name can be in either.
        if flow.app == "TLS" and from_client and not flow.ja3 and payload and len(flow._hello) < _HELLO_LIMIT:
            hello = pkt.get("hello")
            if not hello and (flow._hello or is_tls(payload)):
                flow._hello += payload
                hello = parse_client_hello(flow._hello)
                if hello is NEED_MORE:
                    return
                if hello is None:
                    flow._hello = b"\0" * _HELLO_LIMIT          # give up on this flow
                    return
                pkt["hello"] = hello
                if hello["sni"]:
                    pkt["info"] = f"Client hello for {hello['sni']}"
            if hello:
                flow.host, flow.ja3, flow.alpn = hello["sni"], hello["ja3"], tuple(hello["alpn"])
                flow._hello = b""
