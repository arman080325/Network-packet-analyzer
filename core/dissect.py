"""
core/dissect.py
---------------
Turns raw packet bytes into the flat dict every NetScope engine works on.

  dissect(raw, linktype, ts)  -> dict used for analysis (fast path)
  layer_tree(raw, linktype)   -> labelled fields with byte ranges (inspector)

Traffic is untrusted input: nothing here may raise on malformed bytes. A packet
that can't be fully read comes back with "malformed": True and whatever was
understood before the damage.
"""

import hashlib
import socket
import struct

from core.netinfo import service_name

LINK_NAMES = {0: "Loopback", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP", 101: "Raw IP",
              108: "Loopback", 113: "Linux cooked", 228: "IPv4", 229: "IPv6", 276: "Linux cooked v2"}

_FLAGS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
          (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"))
FLAG_TEXT = ["|".join(n for bit, n in _FLAGS if v & bit) for v in range(256)]

_ICMP = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request",
         9: "Router advertisement", 11: "Time exceeded", 12: "Parameter problem"}
_ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded",
          128: "Echo request", 129: "Echo reply", 130: "Multicast listener query",
          131: "Multicast listener report", 133: "Router solicitation",
          134: "Router advertisement", 135: "Neighbour solicitation",
          136: "Neighbour advertisement", 143: "Multicast listener report"}
_UNREACH = {0: "network", 1: "host", 2: "protocol", 3: "port", 4: "needs fragmentation", 13: "blocked by filter"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT",
              28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
_RCODES = {0: "", 1: "format error", 2: "server failure", 3: "no such name", 5: "refused"}
_IP_PROTO = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_TLS_HANDSHAKE = {1: "Client hello", 2: "Server hello", 4: "Session ticket", 11: "Certificate",
                  12: "Server key exchange", 14: "Server hello done", 16: "Client key exchange", 20: "Finished"}
# Services that talk in readable lines; the first one makes a useful summary.
_TEXT_PORTS = {21: "FTP", 25: "SMTP", 587: "SMTP", 110: "POP3", 143: "IMAP", 6667: "IRC"}

_DAMAGED = (struct.error, IndexError, ValueError, OSError)

NEED_MORE = object()       # parse_client_hello(): the hello continues in a later packet


def _mac(b):
    return b.hex(":")


def _clean(b, limit=160):
    """Bytes from the wire as a single printable line."""
    return "".join(c if c.isprintable() else "·" for c in b[:limit].decode("utf-8", "replace"))


# ── Fast path ───────────────────────────────────────────────────────────────

def dissect(raw: bytes, linktype: int = 1, ts: float = 0.0, orig_len: int = 0) -> dict:
    pkt = {
        "ts": ts, "protocol": "OTHER", "app": "", "src_ip": "", "dst_ip": "",
        "src_port": None, "dst_port": None, "length": orig_len or len(raw), "flags": "",
        "payload": b"", "payload_at": 0, "payload_len": 0, "ttl": None, "seq": None, "ack": None,
        "window": None, "info": "", "src_mac": "", "dst_mac": "", "malformed": False,
    }
    try:
        ethertype, pos = _link(raw, linktype, pkt)
        if ethertype == 0x0800:
            _ipv4(raw, pos, pkt)
        elif ethertype == 0x86DD:
            _ipv6(raw, pos, pkt)
        elif ethertype == 0x0806:
            _arp(raw, pos, pkt)
        elif ethertype is None:
            pkt["info"] = f"Link type {linktype} is not supported"
        elif ethertype < 0x0600:
            pkt["protocol"], pkt["info"] = "LLC", "Link-layer control frame"
        else:
            names = {0x88CC: ("LLDP", "Device announcement"), 0x888E: ("EAPOL", "Network sign-in"),
                     0x8863: ("PPPoE", "Session discovery"), 0x8864: ("PPPoE", "Session data")}
            pkt["protocol"], pkt["info"] = names.get(ethertype, ("OTHER", f"EtherType 0x{ethertype:04x}"))
    except _DAMAGED:
        pkt["malformed"] = True
        pkt["info"] = pkt["info"] or "Damaged or cut-off packet"
    return pkt


def _link(raw, linktype, pkt):
    """Return (ethertype, offset of the next layer)."""
    if linktype == 1:
        pkt["dst_mac"], pkt["src_mac"] = _mac(raw[0:6]), _mac(raw[6:12])
        ethertype, pos = struct.unpack_from("!H", raw, 12)[0], 14
        while ethertype in (0x8100, 0x88A8, 0x9100):        # VLAN tags, possibly stacked
            pkt["vlan"] = struct.unpack_from("!H", raw, pos)[0] & 0x0FFF
            ethertype = struct.unpack_from("!H", raw, pos + 2)[0]
            pos += 4
        return ethertype, pos
    if linktype == 113:
        pkt["src_mac"] = _mac(raw[6:12])
        return struct.unpack_from("!H", raw, 14)[0], 16
    if linktype == 276:
        pkt["src_mac"] = _mac(raw[12:18])
        return struct.unpack_from("!H", raw, 0)[0], 20
    if linktype in (0, 108):
        return (0x0800 if raw[4] >> 4 == 4 else 0x86DD), 4
    if linktype in (12, 14, 101, 228, 229):
        return (0x0800 if raw[0] >> 4 == 4 else 0x86DD), 0
    return None, 0


def _ipv4(raw, pos, pkt):
    first, _, total, _, frag, ttl, proto = struct.unpack_from("!BBHHHBB", raw, pos)
    header = (first & 0x0F) * 4
    if first >> 4 != 4 or header < 20:
        raise ValueError
    pkt["src_ip"] = socket.inet_ntoa(raw[pos + 12:pos + 16])
    pkt["dst_ip"] = socket.inet_ntoa(raw[pos + 16:pos + 20])
    pkt["ttl"] = ttl
    # total == 0 happens when the network card splits packets after capture
    end = pos + total if total >= header else len(raw)
    if frag & 0x1FFF:
        pkt["fragment"] = True
        pkt["protocol"] = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, "IP")
        pkt["info"] = "Continuation of a fragmented packet"
        return
    _transport(raw, pos + header, end, proto, pkt)


def _ipv6(raw, pos, pkt):
    if raw[pos] >> 4 != 6:
        raise ValueError
    length, nxt, hops = struct.unpack_from("!HBB", raw, pos + 4)
    pkt["src_ip"] = socket.inet_ntop(socket.AF_INET6, raw[pos + 8:pos + 24])
    pkt["dst_ip"] = socket.inet_ntop(socket.AF_INET6, raw[pos + 24:pos + 40])
    pkt["ttl"] = hops
    end = pos + 40 + length if length else len(raw)
    pos += 40
    for _ in range(8):
        if nxt in (0, 43, 60):
            nxt, pos = raw[pos], pos + raw[pos + 1] * 8 + 8
        elif nxt == 44:
            offset = struct.unpack_from("!H", raw, pos + 2)[0] >> 3
            nxt, pos = raw[pos], pos + 8
            if offset:
                pkt["fragment"] = True
                pkt["protocol"] = {6: "TCP", 17: "UDP"}.get(nxt, "IP")
                pkt["info"] = "Continuation of a fragmented packet"
                return
        else:
            break
    _transport(raw, pos, end, nxt, pkt)


def _transport(raw, pos, end, proto, pkt):
    if proto == 6:
        pkt["protocol"] = "TCP"
        sport, dport, seq, ack, off, flags, window = struct.unpack_from("!HHIIBBH", raw, pos)
        header = (off >> 4) * 4
        if header < 20:
            raise ValueError
        pkt.update(src_port=sport, dst_port=dport, seq=seq, ack=ack, window=window, flags=FLAG_TEXT[flags])
        _set_payload(raw, pos + header, end, pkt)
        _tcp_app(pkt)
    elif proto == 17:
        pkt["protocol"] = "UDP"
        sport, dport, length = struct.unpack_from("!HHH", raw, pos)
        pkt.update(src_port=sport, dst_port=dport)
        _set_payload(raw, pos + 8, min(end, pos + length) if length >= 8 else end, pkt)
        _udp_app(pkt)
    elif proto == 1:
        pkt["protocol"] = "ICMP"
        kind, code = raw[pos], raw[pos + 1]
        pkt["icmp_type"] = kind
        pkt["info"] = _ICMP.get(kind, f"Type {kind}")
        if kind == 3:
            pkt["info"] += f" ({_UNREACH.get(code, f'code {code}')})"
        _set_payload(raw, pos + 8, end, pkt)
    elif proto == 58:
        pkt["protocol"] = "ICMPv6"
        pkt["icmp_type"] = raw[pos]
        pkt["info"] = _ICMP6.get(raw[pos], f"Type {raw[pos]}")
        _set_payload(raw, pos + 4, end, pkt)
    else:
        pkt["protocol"] = _IP_PROTO.get(proto, "IP")
        pkt["info"] = {"IGMP": "Multicast group membership", "ESP": "IPsec encrypted data"}.get(
            pkt["protocol"], f"IP protocol {proto}")
        _set_payload(raw, pos, end, pkt)


def _set_payload(raw, start, end, pkt):
    pkt["payload_at"] = start
    pkt["payload_len"] = max(0, end - start)      # on the wire, even if the capture kept less
    pkt["payload"] = raw[start:end] if end > start else b""


def _arp(raw, pos, pkt):
    pkt["protocol"] = "ARP"
    op = struct.unpack_from("!H", raw, pos + 6)[0]
    sender, target = raw[pos + 14:pos + 18], raw[pos + 24:pos + 28]
    pkt["src_ip"], pkt["dst_ip"] = socket.inet_ntoa(sender), socket.inet_ntoa(target)
    pkt["src_mac"] = _mac(raw[pos + 8:pos + 14])
    pkt["arp_op"] = op
    if op == 1:
        pkt["info"] = (f"Announces {pkt['src_ip']}" if sender == target
                       else f"Who has {pkt['dst_ip']}?")
    else:
        pkt["info"] = f"{pkt['src_ip']} is at {pkt['src_mac']}"


# ── Applications over TCP ───────────────────────────────────────────────────

def _tcp_app(pkt):
    p, sport, dport = pkt["payload"], pkt["src_port"], pkt["dst_port"]
    if not p:
        pkt["info"] = _tcp_note(pkt["flags"])
        return
    if is_tls(p):
        pkt["app"] = "TLS"
        _tls(p, pkt)
    elif p.startswith(_HTTP_METHODS) or p.startswith(b"HTTP/1."):
        pkt["app"] = "HTTP"
        pkt["http"] = http = parse_http(p)
        pkt["info"] = http["line"] + (f"  ({http['host']})" if http["host"] else "")
    elif p.startswith(b"SSH-"):
        pkt["app"], pkt["info"] = "SSH", _clean(p.split(b"\n")[0].strip())
    elif p[4:8] in (b"\xffSMB", b"\xfeSMB"):
        pkt["app"], pkt["info"] = "SMB", "Windows file sharing"
    elif 53 in (sport, dport) and len(p) > 14:
        _dns(p[2:], pkt, "DNS")
    else:
        for port in (dport, sport):
            if port in _TEXT_PORTS and 9 <= p[0] < 127:
                pkt["app"] = _TEXT_PORTS[port]
                line = p.split(b"\r\n")[0]
                pkt["info"] = "PASS ••••••" if line[:5].upper() == b"PASS " else _clean(line)
                return
        pkt["info"] = f"{pkt['payload_len']} bytes of data"


def _tcp_note(flags):
    if "RST" in flags:
        return "Connection reset"
    if "SYN" in flags:
        return "Connection accepted" if "ACK" in flags else "Opens a connection"
    if "FIN" in flags:
        return "Closes the connection"
    return "Acknowledgement" if flags == "ACK" else ""


def is_tls(p):
    return len(p) >= 5 and 0x14 <= p[0] <= 0x17 and p[1] == 3 and p[2] <= 4


def _tls(p, pkt):
    kind = p[0]
    if kind == 0x17:
        pkt["info"] = "Encrypted data"
    elif kind == 0x15:
        pkt["info"] = "TLS alert"
    elif kind == 0x14:
        pkt["info"] = "Switches to encryption"
    else:
        step = p[5] if len(p) > 5 else 0
        pkt["info"] = _TLS_HANDSHAKE.get(step, "Encrypted handshake")
        pkt["tls_step"] = step
        if step == 1:
            hello = parse_client_hello(p)
            if hello and hello is not NEED_MORE:
                pkt["hello"] = hello
                if hello["sni"]:
                    pkt["info"] += f" for {hello['sni']}"
        elif step == 2:
            version = server_hello_version(p)
            if version:
                pkt["tls_version"] = version
                pkt["info"] += f", {version}"


def _handshake_body(data, want):
    """Join TLS handshake records and return one message body, or NEED_MORE."""
    out, pos = b"", 0
    while pos + 5 <= len(data):
        if data[pos] != 0x16:
            return None
        length = struct.unpack_from("!H", data, pos + 3)[0]
        out += data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(out) >= 4:
            if out[0] != want:
                return None
            size = int.from_bytes(out[1:4], "big")
            if size > 65536:
                return None
            if len(out) >= 4 + size:
                return out[4:4 + size]
    return NEED_MORE


def _grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def parse_client_hello(data: bytes):
    """Website name, ALPN and JA3 fingerprint from a TLS client hello.

    Returns None if it isn't one, or NEED_MORE if it continues in a later packet.
    """
    body = _handshake_body(data, 1)
    if body is None or body is NEED_MORE:
        return body
    try:
        version = struct.unpack_from("!H", body, 0)[0]
        pos = 34 + 1 + body[34]
        n = struct.unpack_from("!H", body, pos)[0]
        ciphers = struct.unpack_from(f"!{n // 2}H", body, pos + 2)
        pos += 2 + n
        pos += 1 + body[pos]
        sni, alpn, exts, groups, formats, versions = "", [], [], (), b"", ()
        if pos + 2 <= len(body):
            end = pos + 2 + struct.unpack_from("!H", body, pos)[0]
            pos += 2
            while pos + 4 <= min(end, len(body)):
                kind, size = struct.unpack_from("!HH", body, pos)
                ext = body[pos + 4:pos + 4 + size]
                pos += 4 + size
                exts.append(kind)
                if kind == 0 and len(ext) > 5:
                    sni = _clean(ext[5:5 + struct.unpack_from("!H", ext, 3)[0]], 253).lower()
                elif kind == 16:
                    i = 2
                    while i < len(ext):
                        alpn.append(_clean(ext[i + 1:i + 1 + ext[i]], 32))
                        i += 1 + ext[i]
                elif kind == 10 and len(ext) >= 2:
                    groups = struct.unpack_from(f"!{(len(ext) - 2) // 2}H", ext, 2)
                elif kind == 11:
                    formats = ext[1:]
                elif kind == 43 and ext:
                    versions = struct.unpack_from(f"!{(len(ext) - 1) // 2}H", ext, 1)
    except _DAMAGED:
        return None
    ja3 = ",".join([str(version)] + ["-".join(str(v) for v in vals if not _grease(v))
                                     for vals in (ciphers, exts, groups)] + ["-".join(map(str, formats))])
    best = max([v for v in versions if not _grease(v)] or [version])
    return {"sni": sni, "alpn": alpn, "offers": TLS_VERSIONS.get(best, hex(best)),
            "ja3": hashlib.md5(ja3.encode()).hexdigest()}


def server_hello_version(data: bytes) -> str:
    body = _handshake_body(data, 2)
    if not isinstance(body, bytes):
        return ""
    try:
        version = struct.unpack_from("!H", body, 0)[0]
        pos = 35 + body[34] + 3
        if pos + 2 <= len(body):
            pos += 2
            while pos + 4 <= len(body):
                kind, size = struct.unpack_from("!HH", body, pos)
                if kind == 43:
                    version = struct.unpack_from("!H", body, pos + 4)[0]
                pos += 4 + size
        return TLS_VERSIONS.get(version, "")
    except _DAMAGED:
        return ""


def parse_http(p: bytes) -> dict:
    head, _, body = p[:8192].partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    headers = {}
    for line in lines[1:60]:
        name, sep, value = line.partition(b":")
        if sep:
            headers[_clean(name, 60).strip().lower()] = _clean(value, 300).strip()
    first = lines[0].split(b" ")
    is_response = lines[0].startswith(b"HTTP/")
    return {
        "line": _clean(lines[0]), "host": headers.get("host", ""), "headers": headers,
        "method": "" if is_response else _clean(first[0], 10),
        "path": "" if is_response or len(first) < 2 else _clean(first[1], 300),
        "status": int(first[1]) if is_response and len(first) > 1 and first[1].isdigit() else None,
        "body": body,
    }


# ── Applications over UDP ───────────────────────────────────────────────────

def _udp_app(pkt):
    p, ports = pkt["payload"], (pkt["src_port"], pkt["dst_port"])
    if 53 in ports:
        _dns(p, pkt, "DNS")
    elif 5353 in ports:
        _dns(p, pkt, "mDNS")
    elif 5355 in ports:
        _dns(p, pkt, "LLMNR")
    elif 67 in ports or 68 in ports:
        _dhcp(p, pkt)
    elif 443 in ports and p and p[0] & 0x40:
        pkt["app"] = "QUIC"
        pkt["info"] = "Opens an encrypted QUIC session" if p[0] & 0xF0 == 0xC0 else "Encrypted data"
    elif 123 in ports and len(p) >= 48:
        pkt["app"], pkt["info"] = "NTP", "Clock synchronisation"
    elif 1900 in ports:
        pkt["app"], pkt["info"] = "SSDP", _clean(p.split(b"\r\n")[0]) or "Device discovery"
    elif 137 in ports or 138 in ports:
        pkt["app"], pkt["info"] = "NetBIOS", "Windows name service"
    elif len(p) >= 32 and p[0] in (1, 2, 3, 4) and p[1:4] == b"\0\0\0" and (
            (p[0], len(p)) in ((1, 148), (2, 92), (3, 64)) or (p[0] == 4 and 51820 in ports)):
        pkt["app"], pkt["info"] = "WireGuard", "VPN traffic"
    else:
        name = service_name(pkt["dst_port"]) or service_name(pkt["src_port"])
        pkt["info"] = f"{name + ', ' if name else ''}{pkt['payload_len']} bytes of data"


def _dns_name(p, pos):
    """Read a possibly compressed name; returns (name, offset after it)."""
    labels, after, hops, size = [], None, 0, 0
    while True:
        n = p[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if after is None:
                after = pos + 2
            pos = struct.unpack_from("!H", p, pos)[0] & 0x3FFF
            hops += 1
            if hops > 20:                 # a pointer loop
                raise ValueError
            continue
        if n & 0xC0:
            raise ValueError
        labels.append(_clean(p[pos + 1:pos + 1 + n], 63))
        size += n + 1
        if size > 255:
            raise ValueError
        pos += 1 + n
    return ".".join(labels), (pos if after is None else after)


def _dns(p, pkt, app):
    pkt["app"] = app
    pkt["dns"] = dns = parse_dns(p)
    if not dns:
        pkt["info"] = f"{app} message"
        return
    what = f"{dns['type']} {dns['name']}".strip()
    if not dns["response"]:
        pkt["info"] = f"Asks {what}"
    elif dns["rcode"]:
        pkt["info"] = f"Answer {what}: {dns['rcode']}"
    else:
        pkt["info"] = f"Answer {what}" + (f" → {dns['answers'][0][2]}" if dns["answers"] else "")


def parse_dns(p):
    try:
        ident, flags, qd, an = struct.unpack_from("!HHHH", p, 0)
        if qd > 50 or an > 500:
            return None
        pos, name, qtype = 12, "", 0
        for i in range(qd):
            n, pos = _dns_name(p, pos)
            t = struct.unpack_from("!H", p, pos)[0]
            pos += 4
            if i == 0:
                name, qtype = n, t
    except _DAMAGED:
        return None
    answers = []
    try:
        for _ in range(min(an, 30)):
            owner, pos = _dns_name(p, pos)
            t, _, ttl, size = struct.unpack_from("!HHIH", p, pos)
            pos += 10
            data = p[pos:pos + size]
            if t == 1 and size == 4:
                value = socket.inet_ntoa(data)
            elif t == 28 and size == 16:
                value = socket.inet_ntop(socket.AF_INET6, data)
            elif t in (2, 5, 12):
                value = _dns_name(p, pos)[0]
            elif t == 16:
                value = _clean(data[1:], 120)
            else:
                value = f"{size} bytes"
            answers.append([owner.lower(), _DNS_TYPES.get(t, str(t)), value])
            pos += size
    except _DAMAGED:
        pass                               # keep the answers read so far
    if not name and answers:
        name = answers[0][0]
    return {"id": ident, "response": bool(flags & 0x8000), "rcode": _RCODES.get(flags & 15, f"error {flags & 15}"),
            "name": name.lower(), "type": _DNS_TYPES.get(qtype, str(qtype) if qtype else ""), "answers": answers}


def _dhcp(p, pkt):
    pkt["app"] = "DHCP"
    kinds = {1: "Looks for an address", 2: "Offers an address", 3: "Requests an address",
             4: "Declines", 5: "Address confirmed", 6: "Address refused", 7: "Releases its address"}
    pkt["info"] = "Address assignment"
    if p[236:240] != b"\x63\x82\x53\x63":
        return
    pos, dhcp = 240, {"ip": socket.inet_ntoa(p[16:20]), "host": "", "mac": _mac(p[28:34])}
    while pos + 1 < len(p) and p[pos] != 255:
        if p[pos] == 0:
            pos += 1
            continue
        code, size = p[pos], p[pos + 1]
        value = p[pos + 2:pos + 2 + size]
        if code == 53 and value:
            pkt["info"] = kinds.get(value[0], pkt["info"])
            dhcp["kind"] = value[0]
        elif code == 12:
            dhcp["host"] = _clean(value, 63)
        pos += 2 + size
    if dhcp["host"]:
        pkt["info"] += f" ({dhcp['host']})"
    pkt["dhcp"] = dhcp


# ── Inspector view ──────────────────────────────────────────────────────────

def layer_tree(raw: bytes, linktype: int = 1) -> list:
    """Describe a packet layer by layer.

    Each layer is {"name", "summary", "start", "end", "fields"}, each field
    [label, value, start, end]; byte ranges let the UI highlight raw bytes.
    """
    pkt = dissect(raw, linktype)
    layers = []
    try:
        ethertype, pos = _link(raw, linktype, {})
        if linktype == 1:
            fields = [["To (hardware address)", pkt["dst_mac"], 0, 6], ["From (hardware address)", pkt["src_mac"], 6, 12]]
            if "vlan" in pkt:
                fields.append(["VLAN", str(pkt["vlan"]), 14, 16])
            fields.append(["Carries", {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP"}.get(ethertype, hex(ethertype or 0)),
                           pos - 2, pos])
            layers.append(_layer("Ethernet", f"{pkt['src_mac']} → {pkt['dst_mac']}", 0, pos, fields))
        elif pos:
            layers.append(_layer(LINK_NAMES.get(linktype, "Link"), "", 0, pos, []))
        if ethertype == 0x0806:
            layers.append(_layer("ARP", pkt["info"], pos, pos + 28, [
                ["Operation", {1: "Request", 2: "Reply"}.get(pkt.get("arp_op"), "Other"), pos + 6, pos + 8],
                ["Sender hardware address", pkt["src_mac"], pos + 8, pos + 14],
                ["Sender address", pkt["src_ip"], pos + 14, pos + 18],
                ["Target address", pkt["dst_ip"], pos + 24, pos + 28]]))
        elif ethertype == 0x0800:
            pos = _ipv4_layer(raw, pos, pkt, layers)
        elif ethertype == 0x86DD:
            start, end = pos, pkt["payload_at"] or pos + 40
            pos += 40
            layers.append(_layer("IPv6", f"{pkt['src_ip']} → {pkt['dst_ip']}", start, pos, [
                ["From", pkt["src_ip"], start + 8, start + 24], ["To", pkt["dst_ip"], start + 24, start + 40],
                ["Hop limit", str(pkt["ttl"]), start + 7, start + 8]]))
            header = {"TCP": 20, "UDP": 8, "ICMPv6": 4}.get(pkt["protocol"], 0)
            if pkt["protocol"] == "TCP" and end - pos >= 20:
                while pos + 20 < end and (raw[pos + 12] >> 4) * 4 != end - pos:
                    pos += 8
            else:
                pos = max(pos, end - header)
        if not pkt.get("fragment"):
            _transport_layer(raw, pos, pkt, layers)
            _app_layer(pkt, layers)
    except _DAMAGED + (TypeError,):
        pass
    if pkt["malformed"]:
        layers.append(_layer("Damaged data", "The rest of this packet could not be read", 0, len(raw), []))
    return layers


def _layer(name, summary, start, end, fields):
    return {"name": name, "summary": summary, "start": start, "end": end, "fields": fields}


def _ipv4_layer(raw, pos, pkt, layers):
    header = (raw[pos] & 0x0F) * 4
    total, ident, frag = struct.unpack_from("!HHH", raw, pos + 2)
    notes = [n for bit, n in ((0x4000, "Don't fragment"), (0x2000, "More fragments")) if frag & bit]
    layers.append(_layer("IPv4", f"{pkt['src_ip']} → {pkt['dst_ip']}", pos, pos + header, [
        ["From", pkt["src_ip"], pos + 12, pos + 16], ["To", pkt["dst_ip"], pos + 16, pos + 20],
        ["Time to live", str(pkt["ttl"]), pos + 8, pos + 9], ["Carries", pkt["protocol"], pos + 9, pos + 10],
        ["Total length", f"{total} bytes", pos + 2, pos + 4], ["Identification", str(ident), pos + 4, pos + 6],
        ["Flags", ", ".join(notes) or "None", pos + 6, pos + 8]]))
    return pos + header


def _transport_layer(raw, pos, pkt, layers):
    proto, end = pkt["protocol"], pkt["payload_at"]
    if proto in ("TCP", "UDP"):
        def port(n):
            name = service_name(n)
            return f"{n} ({name})" if name else str(n)
        fields = [["From port", port(pkt["src_port"]), pos, pos + 2], ["To port", port(pkt["dst_port"]), pos + 2, pos + 4]]
        if proto == "TCP":
            fields += [["Sequence number", str(pkt["seq"]), pos + 4, pos + 8],
                       ["Acknowledges", str(pkt["ack"]), pos + 8, pos + 12],
                       ["Flags", pkt["flags"].replace("|", ", ") or "None", pos + 13, pos + 14],
                       ["Window", str(pkt["window"]), pos + 14, pos + 16]]
        fields.append(["Data", f"{pkt['payload_len']} bytes", end, min(len(raw), end + pkt["payload_len"])])
        layers.append(_layer(proto, f"{pkt['src_port']} → {pkt['dst_port']}", pos, end, fields))
    elif proto in ("ICMP", "ICMPv6"):
        layers.append(_layer(proto, pkt["info"], pos, end, [["Message", pkt["info"], pos, pos + 2]]))


def _app_layer(pkt, layers):
    if not pkt["app"]:
        return
    start, end = pkt["payload_at"], pkt["payload_at"] + len(pkt["payload"])
    fields = []
    if pkt.get("dns"):
        d = pkt["dns"]
        fields = [["Kind", "Answer" if d["response"] else "Question"], ["Name", d["name"]], ["Record type", d["type"]]]
        if d["rcode"]:
            fields.append(["Result", d["rcode"]])
        fields += [[f"Answer ({t})", v] for _, t, v in d["answers"][:12]]
    elif pkt.get("http"):
        fields = [["First line", pkt["http"]["line"]]]
        fields += [[k.title(), mask_header(k, v)] for k, v in list(pkt["http"]["headers"].items())[:24]]
    elif pkt["app"] == "TLS":
        fields = [["Record", pkt["info"]]]
        hello = pkt.get("hello")
        if hello:
            fields += [["Website", hello["sni"] or "Not stated"], ["Newest version offered", hello["offers"]],
                       ["Application", ", ".join(hello["alpn"]) or "Not stated"], ["JA3 fingerprint", hello["ja3"]]]
        if pkt.get("tls_version"):
            fields.append(["Version chosen", pkt["tls_version"]])
    elif pkt.get("dhcp"):
        fields = [["Message", pkt["info"]], ["Device name", pkt["dhcp"]["host"] or "Not stated"],
                  ["Address", pkt["dhcp"]["ip"]]]
    layers.append(_layer(pkt["app"], pkt["info"], start, end, [f + [start, end] for f in fields]))


def mask_header(name, value):
    if name in ("authorization", "proxy-authorization", "cookie", "set-cookie"):
        return value.split(" ")[0][:12] + " •••••• (hidden)"
    return value
