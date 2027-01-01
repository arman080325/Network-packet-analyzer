"""
core/capture.py
---------------
Reads .pcap and .pcapng files held in memory, using only the standard library.

read_capture() yields RawPacket tuples. `offset` is where the packet's bytes
start inside the file, so a browser that still has the file can show the raw
bytes without the server sending them back.
"""

import struct
import zlib
from typing import Iterator, NamedTuple


class CaptureError(ValueError):
    """The file can't be read. The message is written for the person who chose it."""


class RawPacket(NamedTuple):
    ts: float          # seconds since 1970
    data: bytes        # captured bytes
    offset: int        # position of `data` in the (uncompressed) file
    orig_len: int      # length on the wire, which can exceed len(data)
    linktype: int


_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_NG_SECTION = 0x0A0D0D0A
_MAX_PACKET = 1 << 20      # nothing legitimate is larger than this

NOT_A_CAPTURE = ("This doesn't look like a packet capture. NetScope reads .pcap and .pcapng "
                 "files, which you can save from Wireshark, tcpdump or NetScope itself.")


def decompress(data: bytes, limit: int) -> bytes:
    """Unzip a .gz capture, refusing to expand past `limit` bytes."""
    if data[:2] != b"\x1f\x8b":
        return data
    d = zlib.decompressobj(wbits=31)
    try:
        out = d.decompress(data, limit + 1)
    except zlib.error:
        raise CaptureError("This .gz file is damaged and can't be opened.")
    if len(out) > limit:
        raise CaptureError(f"This file expands to more than {limit // (1 << 20)} MB.")
    if not d.eof:
        raise CaptureError("This .gz file is cut off. Copy or download it again, or unzip it first.")
    if d.unused_data.strip(b"\0"):
        raise CaptureError("This .gz file holds several files joined together. Unzip it first, then open the result.")
    return out


def read_capture(data: bytes) -> Iterator[RawPacket]:
    """Yield every packet in a capture. Raises CaptureError if it isn't one."""
    if not data:
        raise CaptureError("This file is empty.")
    if data[:4] in _PCAP_MAGIC:
        if len(data) < 24:
            raise CaptureError("This capture is cut off before its first packet.")
        return _read_pcap(data)
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    raise CaptureError(NOT_A_CAPTURE)


def _read_pcap(data):
    endian, unit = _PCAP_MAGIC[data[:4]]
    linktype = struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF
    header = struct.Struct(endian + "IIII")
    pos, end = 24, len(data)
    while pos + 16 <= end:
        sec, frac, caplen, orig = header.unpack_from(data, pos)
        pos += 16
        if caplen > _MAX_PACKET or pos + caplen > end:
            return                       # cut off mid-packet: keep what was readable
        yield RawPacket(sec + frac * unit, data[pos:pos + caplen], pos, orig or caplen, linktype)
        pos += caplen


def _read_pcapng(data):
    pos, end, endian = 0, len(data), "<"
    interfaces = []                      # (linktype, seconds per tick, offset seconds)
    last_ts = 0.0
    while pos + 12 <= end:
        btype = struct.unpack_from(endian + "I", data, pos)[0]
        if btype == _NG_SECTION:
            magic = data[pos + 8:pos + 12]
            if magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                return
            interfaces = []
        blen = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if blen < 12 or blen % 4 or pos + blen > end:
            return
        body, stop = pos + 8, pos + blen - 4

        if btype == 1 and stop - body >= 8:                       # interface
            linktype = struct.unpack_from(endian + "H", data, body)[0]
            tick, shift = _interface_clock(data, body + 8, stop, endian)
            interfaces.append((linktype, tick, shift))
        elif btype == 6 and stop - body >= 20:                    # enhanced packet
            iface, hi, lo, caplen, orig = struct.unpack_from(endian + "IIIII", data, body)
            start = body + 20
            if iface < len(interfaces) and start + caplen <= stop:
                linktype, tick, shift = interfaces[iface]
                last_ts = ((hi << 32) | lo) * tick + shift
                yield RawPacket(last_ts, data[start:start + caplen], start, orig or caplen, linktype)
        elif btype == 3 and interfaces and stop - body >= 4:      # simple packet, no time
            orig = struct.unpack_from(endian + "I", data, body)[0]
            start = body + 4
            caplen = min(orig, stop - start)
            yield RawPacket(last_ts, data[start:start + caplen], start, orig, interfaces[0][0])
        pos += blen


def _interface_clock(data, pos, stop, endian):
    tick, shift = 1e-6, 0
    while pos + 4 <= stop:
        code, length = struct.unpack_from(endian + "HH", data, pos)
        pos += 4
        if code == 0 or pos + length > stop:
            break
        if code == 9 and length:                                   # if_tsresol
            v = data[pos]
            tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        elif code == 14 and length == 8:                           # if_tsoffset
            shift = struct.unpack_from(endian + "q", data, pos)[0]
        pos += (length + 3) & ~3
    return tick, shift


def write_pcap(packets, linktype=1) -> bytes:
    """Build a .pcap from (timestamp, bytes) pairs."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)]
    for ts, data in packets:
        micros = round(ts * 1_000_000)
        out.append(struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(data), len(data)))
        out.append(data)
    return b"".join(out)
