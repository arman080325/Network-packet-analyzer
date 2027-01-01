"""
core/programs.py
----------------
Which program on this computer a connection belongs to.

Packets don't say which program sent them, but the system knows who owns each
port. Watcher reads that list about once a second, and right away when a new
connection appears. A connection that opens and closes between two looks stays
unnamed; nothing is guessed.
"""

import socket
import struct
import sys
import threading
import time

LOOK_EVERY = 1.0
SLACK = 3.0                    # seconds a port may be seen before or after the packets


def _windows():
    """Yield (proto, address, port, pid) from the system's own tables."""
    import ctypes
    api = ctypes.windll.iphlpapi
    # function, kind of table, and for IPv4 and IPv6: row format with address, port and pid
    for proto, call, kind, rows in (
            ("TCP", api.GetExtendedTcpTable, 5, {2: ("<4x4sI4x4xI", 0), 23: ("<16s4xI16x4x4x4xI", 0)}),
            ("UDP", api.GetExtendedUdpTable, 1, {2: ("<4sII", 0), 23: ("<16s4xII", 0)})):
        for family, (layout, _) in rows.items():
            size = ctypes.c_ulong(0)
            call(None, ctypes.byref(size), False, family, kind, 0)
            for _ in range(3):
                buf = ctypes.create_string_buffer(size.value + 4096)
                size = ctypes.c_ulong(len(buf))
                if call(buf, ctypes.byref(size), False, family, kind, 0) == 0:
                    break
            else:
                continue
            raw, step = buf.raw, struct.calcsize(layout)
            for i in range(struct.unpack_from("<I", raw)[0]):
                address, port, pid = struct.unpack_from(layout, raw, 4 + step * i)
                yield proto, socket.inet_ntop(socket.AF_INET if family == 2 else socket.AF_INET6, address), socket.ntohs(port & 0xFFFF), pid


def _windows_names(pids):
    """{pid: name}, from the list of running programs, which every user may read."""
    import ctypes
    from ctypes import wintypes as w

    class Entry(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", ctypes.c_size_t),
                    ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD), ("priority", w.LONG),
                    ("flags", w.DWORD), ("name", w.WCHAR * 260)]

    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateToolhelp32Snapshot.restype = w.HANDLE
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [w.HANDLE, ctypes.POINTER(Entry)]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    snapshot, names = kernel.CreateToolhelp32Snapshot(2, 0), {}
    try:
        entry = Entry(size=ctypes.sizeof(Entry))
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            names[entry.pid] = entry.name
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return {pid: "Windows" if pid in (0, 4) else names.get(pid, "") for pid in pids}


def _psutil():
    import psutil
    for c in psutil.net_connections(kind="inet"):
        if c.laddr and c.pid:
            yield "TCP" if c.type == socket.SOCK_STREAM else "UDP", c.laddr.ip, c.laddr.port, c.pid


def _psutil_names(pids):
    import psutil
    names = {}
    for pid in pids:
        try:
            names[pid] = psutil.Process(pid).name()
        except psutil.Error:
            names[pid] = ""
    return names


class Watcher:
    def __init__(self, sockets=None, names_of=None):
        windows = sys.platform == "win32"
        self._sockets = sockets or (_windows if windows else _psutil)
        self._names_of = names_of or (_windows_names if windows else _psutil_names)
        self._seen = {}                 # (proto, port) -> {(address, pid): [name, first seen, last seen]}
        self._names = {}                # pid -> name, forgotten once the program has no connections
        self._lock = threading.Lock()
        self._wake, self._stopped = threading.Event(), False
        self.works = True

    def start(self):
        self.look()
        threading.Thread(target=self._run, daemon=True).start()
        return self

    def stop(self):
        self._stopped = True
        self._wake.set()

    def poke(self):
        """A new connection appeared: look soon, before it is gone."""
        self._wake.set()

    def _run(self):
        while not self._stopped and self.works:
            self._wake.wait(LOOK_EVERY)
            self._wake.clear()
            if not self._stopped:
                self.look()
                time.sleep(0.15)        # however many connections appear, look at most a few times a second

    def look(self):
        try:
            found = list(self._sockets())
            pids = {pid for *_, pid in found}
            known = {pid: name for pid, name in self._names.items() if name and pid in pids}
            names = {**self._names_of(pids - set(known)), **known} if pids - set(known) else known
        except Exception:               # not allowed, or psutil isn't installed
            self.works = False
            return
        now = time.time()
        with self._lock:
            self._names = names
            for proto, address, port, pid in found:
                entry = self._seen.setdefault((proto, port), {}).setdefault((address, pid), [names[pid], now, now])
                entry[2] = now
            if len(self._seen) > 2000:
                for key in [k for k, v in self._seen.items() if all(now - e[2] > 60 for e in v.values())]:
                    del self._seen[key]

    def find(self, proto, address, port, start, last):
        """The program that held this port at that time, or "" if that isn't certain."""
        with self._lock:
            held = [(a, e[0]) for (a, _), e in self._seen.get((proto, port), {}).items()
                    if e[1] <= last + SLACK and e[2] >= start - SLACK]
        exact = {name for a, name in held if a == address}
        names = exact or {name for a, name in held if a in ("0.0.0.0", "::")}
        return names.pop() if len(names) == 1 else ""
