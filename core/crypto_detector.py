"""
core/crypto_detector.py
-----------------------
Works out how much of the traffic is protected by encryption.

Only packets that carry data count, and only evidence counts: a recognised
protocol (TLS, SSH, QUIC, WireGuard) or a flow already known to use one. Data
that merely looks random is reported separately, because compressed files look
the same.
"""

import math
from collections import Counter, defaultdict, deque

FERNET_MAGIC = b"\x80"
_TLS_RECORDS = {0x14: "TLS Change Cipher", 0x15: "TLS Alert", 0x16: "TLS Handshake", 0x17: "TLS Application Data"}

# Used only when a packet carries data and nothing better is known about it.
ENCRYPTED_PORTS = {
    22: "SSH", 443: "HTTPS/TLS", 465: "SMTPS", 636: "LDAPS", 853: "DNS-over-TLS",
    993: "IMAPS", 995: "POP3S", 8443: "HTTPS-alt", 8883: "MQTT-TLS",
}
_B64 = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_MIN_SAMPLE = 256          # entropy of fewer bytes says nothing


def random_entropy(n: int) -> float:
    """Entropy that n truly random bytes are expected to measure."""
    return 8 - 255 / (2 * n * math.log(2))


class CryptoDetector:

    def __init__(self):
        self._results = deque(maxlen=200)
        self._proto_counts = defaultdict(int)
        self.recent_entropy = deque(maxlen=60)
        self._entropy_sum = self._entropy_n = 0
        self._high_entropy = 0
        self._encrypted = self._with_data = 0
        self.encrypted_bytes = self.data_bytes = 0
        self.total_inspected = 0
        self.last_entropy = 0.0

    def inspect(self, pkt: dict):
        """Returns the findings for this packet (also kept for report())."""
        self.total_inspected += 1
        payload = pkt.get("payload") or b""
        if not payload:
            return []
        size = pkt.get("payload_len") or len(payload)
        self._with_data += 1
        self.data_bytes += size

        findings = self._recognise(payload, pkt)
        encrypted = bool(findings)
        known_app = pkt.get("app") or ""

        if not known_app or not encrypted:
            entropy = self._shannon_entropy(payload[:2048])
            self.last_entropy = round(entropy, 3)
            self.recent_entropy.append(entropy)
            self._entropy_sum += entropy
            self._entropy_n += 1
            sample = min(len(payload), 2048)
            if sample >= _MIN_SAMPLE and entropy >= random_entropy(sample) - 0.15:
                self._high_entropy += 1
                findings.append({"method": "entropy", "confidence": "medium",
                                 "detail": f"Looks random ({entropy:.2f} of 8 bits): encrypted or compressed"})

        if not encrypted and not known_app:
            for port in (pkt.get("dst_port"), pkt.get("src_port")):
                if port in ENCRYPTED_PORTS:
                    service = ENCRYPTED_PORTS[port]
                    findings.append({"method": "port_inference", "detail": service, "confidence": "low"})
                    self._proto_counts[service] += 1
                    encrypted = True
                    break
            else:
                if len(payload) >= 24 and len(payload) % 4 == 0 and all(c in _B64 for c in payload):
                    findings.append({"method": "base64_heuristic", "confidence": "medium",
                                     "detail": "Base64 text, which hides content but does not protect it"})

        if encrypted:
            self._encrypted += 1
            self.encrypted_bytes += size
        if findings:
            self._results.append({
                "timestamp": pkt.get("timestamp", ""), "src": pkt.get("src_ip", ""), "dst": pkt.get("dst_ip", ""),
                "protocol": pkt.get("protocol", ""), "dst_port": pkt.get("dst_port") or 0,
                "payload_bytes": size, "findings": findings})
        return findings

    def _recognise(self, p, pkt):
        if len(p) >= 3 and p[0] in _TLS_RECORDS and p[1] == 3 and p[2] <= 4:
            self._proto_counts["TLS"] += 1
            return [{"method": "tls_signature", "detail": _TLS_RECORDS[p[0]], "confidence": "high"}]
        if p[:4] == b"SSH-":
            self._proto_counts["SSH"] += 1
            banner = p.split(b"\n")[0][:60].decode("ascii", "replace").strip()
            return [{"method": "ssh_banner", "detail": f"SSH banner: {banner}", "confidence": "high"}]
        app = pkt.get("app")
        if app in ("TLS", "SSH", "QUIC", "WireGuard"):
            self._proto_counts[app] += 1
            return [{"method": "conversation", "detail": f"Part of a {app} session", "confidence": "high"}]
        # version byte, 8-byte time, 16-byte IV, whole AES blocks, 32-byte signature
        if p[:1] == FERNET_MAGIC and len(p) >= 73 and (len(p) - 57) % 16 == 0 and not app:
            self._proto_counts["Fernet"] += 1
            return [{"method": "fernet_magic", "detail": "Shaped like a Fernet token", "confidence": "medium"}]
        return []

    def report(self) -> dict:
        recent = self.recent_entropy
        return {
            "total_inspected": self.total_inspected,
            "encrypted_payloads": self._encrypted,
            "encrypted_bytes": self.encrypted_bytes,
            "high_entropy_payloads": self._high_entropy,
            "avg_entropy": round(self._entropy_sum / max(self._entropy_n, 1), 3),
            "recent_avg_entropy": round(sum(recent) / max(len(recent), 1), 3),
            "last_entropy": self.last_entropy,
            # share of the data, not of the packets
            "encrypted_pct": round(100 * self.encrypted_bytes / max(self.data_bytes, 1), 1),
            "protocol_breakdown": dict(self._proto_counts),
            "detections": list(self._results)[-30:],
        }

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        n = len(data)
        return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) + 0.0
