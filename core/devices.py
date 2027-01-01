"""
core/devices.py
---------------
Devices this computer already knows about, and who made them.

Every computer keeps a list of the local devices it has talked to (the ARP
table). Reading it shows quiet devices that send nothing during a capture.
Nothing is sent to the network: this is a look at a list, not a scan.
"""

import re
import socket
import struct
import subprocess
import sys

# Virtual machines and a few others, for when Scapy's registry isn't installed
_MAKERS = {
    "00:0C:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM virtual machine",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
}
_registry = None


def maker(mac: str) -> str:
    """Who made a network card, from the first half of its hardware address."""
    global _registry
    mac = mac.replace("-", ":").upper()
    if len(mac) != 17:
        return ""
    if mac[:8] in _MAKERS:
        return _MAKERS[mac[:8]]
    if int(mac[:2], 16) & 2:                    # chosen by the device itself, as phones do for privacy
        return "Unknown, it uses a private address"
    if _registry is None:
        try:
            from scapy.data import MANUFDB
            _registry = MANUFDB
        except Exception:
            _registry = False
    if not _registry:
        return ""
    name = _registry.lookup(mac)[1]
    return "" if name == mac else name


def _usable(ip, mac):
    first = int(ip.split(".")[0])
    return (0 < first < 224 and first != 127 and not ip.endswith(".255")
            and mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") and not int(mac[:2], 16) & 1)


def _windows(index):
    import ctypes
    table = ctypes.windll.iphlpapi.GetIpNetTable
    size = ctypes.c_ulong(0)
    table(None, ctypes.byref(size), 0)
    for _ in range(3):                          # the list can grow between the two calls
        buf = ctypes.create_string_buffer(size.value + 1024)
        size = ctypes.c_ulong(len(buf))
        if table(buf, ctypes.byref(size), 0) == 0:
            break
    else:
        return
    for i in range(struct.unpack_from("<I", buf.raw)[0]):
        card, length, mac, ip, kind = struct.unpack_from("<II8s4sI", buf.raw, 4 + 24 * i)
        if length == 6 and kind != 2 and (index is None or card == index):       # 2: no longer valid
            yield socket.inet_ntoa(ip), ":".join(f"{b:02X}" for b in mac[:6])


def _linux(name, text=None):
    if text is None:
        with open("/proc/net/arp", encoding="ascii", errors="replace") as f:
            text = f.read()
    for line in text.splitlines()[1:]:
        ip, _, flags, mac, _, card = line.split()[:6]
        if int(flags, 16) & 2 and (not name or card == name):
            yield ip, mac.upper()


def _mac(name, text=None):
    if text is None:
        text = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=5).stdout
    for ip, mac, card in re.findall(r"\(([\d.]+)\) at ([0-9a-f:]+) on (\S+)", text):
        if not name or card == name:
            yield ip, ":".join(part.zfill(2) for part in mac.split(":")).upper()


def neighbours(name="", index=None):
    """[(address, hardware address)] of devices seen on one network card. Empty if the system won't say."""
    try:
        found = (_windows(index) if sys.platform == "win32" else _mac(name) if sys.platform == "darwin" else _linux(name))
        return [(ip, mac) for ip, mac in found if _usable(ip, mac)]
    except Exception:
        return []
