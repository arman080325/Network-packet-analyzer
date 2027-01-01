"""
core/sniffer.py
---------------
Live capture. Scapy opens the network card; decoding is done by core/dissect.py,
which is the same code that reads saved captures and is much faster.

Scapy is imported only when a live capture starts, so reading files never needs it.
"""

import sys
import time
from datetime import datetime

from core.capture import RawPacket, read_capture, write_pcap
from core.dissect import dissect


class CaptureUnavailable(RuntimeError):
    """Live capture can't start. The message says what to do about it."""


def _scapy():
    try:
        import logging
        logging.getLogger("scapy").setLevel(logging.ERROR)
        from scapy.config import conf
        import scapy.arch                       # noqa: F401  (sets up capture sockets)
        import scapy.layers.all                 # noqa: F401  (registers link types)
    except ImportError:
        raise CaptureUnavailable("Live capture needs Scapy. Install it with: pip install scapy")
    if sys.platform == "win32" and not conf.use_pcap:
        raise CaptureUnavailable("Live capture on Windows needs the free Npcap driver. Install it from "
                                 "npcap.com, then start NetScope again.")
    return conf


def interfaces():
    """Network connections that can be captured, the most useful first."""
    conf = _scapy()
    try:
        from scapy.interfaces import get_working_ifaces
        found = get_working_ifaces()
    except Exception as e:
        raise CaptureUnavailable(f"Couldn't list network connections: {e}")
    default = getattr(conf.iface, "name", str(conf.iface))
    rows = []
    for i in found:
        # 169.254.x.x is what a connection gives itself when nothing is plugged in
        ip = i.ip if i.ip and i.ip != "0.0.0.0" and not i.ip.startswith("169.254.") else ""
        rows.append({"id": i.network_name or i.name, "name": i.name, "detail": i.description or "", "ip": ip,
                     "default": i.name == default, "loopback": "loopback" in (i.name + (i.description or "")).lower() or ip.startswith("127.")})
    rows.sort(key=lambda r: (not r["default"], not r["ip"], r["loopback"], r["name"].lower()))
    return rows


def about(interface=None):
    """Name, number and own addresses of a network card, as far as Scapy knows them."""
    try:
        conf = _scapy()
        card = interface or conf.iface
        if isinstance(card, str):
            try:
                card = conf.ifaces.dev_from_networkname(card)
            except ValueError:
                card = conf.ifaces.dev_from_name(card)
        ips = {ip.split("%")[0] for group in getattr(card, "ips", {}).values() for ip in group if ip}
        ips |= {card.ip} if card.ip else set()
        return {"name": card.name, "index": card.index, "ips": ips - {"0.0.0.0"}, "mac": card.mac or ""}
    except Exception:
        return {"name": "", "index": None, "ips": set(), "mac": ""}


def capture(interface=None, bpf_filter="", stop=lambda: False, ready=None):
    """Yield RawPacket from a network card until stop() returns True.

    Yields None about five times a second when nothing arrives, so the caller
    can do timed work.
    """
    conf = _scapy()
    iface = interface or conf.iface
    try:
        sock = conf.L2listen(iface=iface, filter=bpf_filter or None)
    except PermissionError:
        raise CaptureUnavailable("Your system doesn't allow this program to capture. "
                                 + ("Run NetScope as administrator." if sys.platform == "win32" else "Start NetScope with sudo."))
    except Exception as e:
        text = str(e)
        if bpf_filter and ("filter" in text.lower() or "syntax" in text.lower()):
            raise CaptureUnavailable(f'The capture filter "{bpf_filter}" isn\'t valid. Example: tcp port 443')
        raise CaptureUnavailable(f"Couldn't open this network connection: {text}")
    if ready:
        ready()
    link = None
    try:
        while not stop():
            if not sock.select([sock], 0.2):
                yield None
                continue
            cls, data, ts = sock.recv_raw()
            if not data:
                time.sleep(0.005)
                yield None
                continue
            if link is None:
                link = conf.l2types.layer2num.get(cls, 1)
            data = bytes(data)
            yield RawPacket(float(ts or time.time()), data, 0, len(data), link)
    finally:
        try:
            sock.close()
        except Exception:
            pass


class PacketSniffer:
    """Callback-style capture used by the command line."""

    def __init__(self, interface=None, bpf_filter="", packet_count=0, output_file=None, offline=None):
        self.interface = interface or ("" if offline else "default connection")
        self._iface = interface
        self.bpf_filter, self.packet_count = bpf_filter, packet_count
        self.output_file, self.offline = output_file, offline
        self._stop = False

    def start(self, callback, tick=None):
        """Call callback(pkt) for each packet, and tick() while it's quiet."""
        if self.offline:
            with open(self.offline, "rb") as f:
                source = read_capture(f.read())
        else:
            source = capture(self._iface, self.bpf_filter, lambda: self._stop)
        saved, count, link = [], 0, 1
        try:
            for raw in source:
                if self._stop:
                    break
                if raw is None:
                    if tick:
                        tick()
                    continue
                count += 1
                link = raw.linktype
                pkt = dissect(raw.data, raw.linktype, raw.ts, raw.orig_len)
                pkt["id"] = count
                pkt["timestamp"] = datetime.fromtimestamp(max(0, min(raw.ts, 4e9))).strftime("%H:%M:%S.%f")[:-3]
                if self.output_file:
                    saved.append((raw.ts, raw.data))
                callback(pkt)
                if self.packet_count and count >= self.packet_count:
                    break
        finally:
            if self.output_file and saved:
                with open(self.output_file, "wb") as f:
                    f.write(write_pcap(saved, link))

    def stop(self):
        self._stop = True
