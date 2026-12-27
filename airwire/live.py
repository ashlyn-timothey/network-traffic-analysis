"""Live capture through the system's libpcap or Npcap, using only ctypes."""

import ctypes
import os
import socket
import sys
from ctypes import (
    POINTER, Structure, byref, c_char_p, c_int, c_long, c_ubyte,
    c_uint, c_uint32, c_ushort, c_void_p, create_string_buffer, string_at,
)
from ctypes.util import find_library
from pathlib import Path
from typing import NamedTuple

from .pcapio import Frame

SNAPLEN = 2048
ERRORS = {
    -1: "capture error", -3: "that interface doesn't exist",
    -4: "the interface is busy", -5: "monitor mode isn't supported by this adapter",
    -6: "not supported by this adapter",
    -7: "the interface is down", -8: "permission denied",
    -11: "promiscuous mode needs more privileges",
}


class LiveError(RuntimeError):
    pass


class _Sockaddr(Structure):
    _fields_ = [("family", c_ushort), ("data", c_ubyte * 26)]


class _Addr(Structure):
    pass


_Addr._fields_ = [("next", POINTER(_Addr)), ("addr", POINTER(_Sockaddr)),
                  ("netmask", POINTER(_Sockaddr)), ("broad", POINTER(_Sockaddr)),
                  ("dst", POINTER(_Sockaddr))]


class _If(Structure):
    pass


_If._fields_ = [("next", POINTER(_If)), ("name", c_char_p), ("description", c_char_p),
                ("addresses", POINTER(_Addr)), ("flags", c_uint32)]


class _Header(Structure):
    # tv_usec is 32 bits wide on macOS and Windows, a long elsewhere.
    _fields_ = [("sec", c_long),
                ("usec", c_int if sys.platform == "darwin" else c_long),
                ("caplen", c_uint32), ("len", c_uint32)]


class _Program(Structure):
    _fields_ = [("length", c_uint), ("instructions", c_void_p)]


class _Stats(Structure):
    _fields_ = [("received", c_uint), ("dropped", c_uint), ("ifdropped", c_uint),
                ("extra", c_uint * 4)]


class Interface(NamedTuple):
    name: str
    description: str
    addresses: tuple[str, ...]
    loopback: bool


_library = None


def _pcap():
    global _library
    if _library is not None:
        return _library
    if os.name == "nt":
        root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        npcap = root / "Npcap"
        if not (npcap / "wpcap.dll").exists():
            raise LiveError(
                "Live capture on Windows needs Npcap. Install it from "
                "https://npcap.com and try again.")
        os.add_dll_directory(str(npcap))
        lib = ctypes.CDLL(str(npcap / "wpcap.dll"))
    else:
        name = find_library("pcap")
        candidates = [name, "libpcap.so.1", "libpcap.so.0.8", "libpcap.dylib"]
        for candidate in filter(None, candidates):
            try:
                lib = ctypes.CDLL(candidate)
                break
            except OSError:
                continue
        else:
            raise LiveError(
                "libpcap wasn't found. Install it with your package manager, for "
                "example: sudo apt install libpcap0.8")
    signatures = {
        "pcap_findalldevs": (c_int, [POINTER(POINTER(_If)), c_char_p]),
        "pcap_freealldevs": (None, [POINTER(_If)]),
        "pcap_create": (c_void_p, [c_char_p, c_char_p]),
        "pcap_set_snaplen": (c_int, [c_void_p, c_int]),
        "pcap_set_promisc": (c_int, [c_void_p, c_int]),
        "pcap_set_timeout": (c_int, [c_void_p, c_int]),
        "pcap_set_buffer_size": (c_int, [c_void_p, c_int]),
        "pcap_activate": (c_int, [c_void_p]),
        "pcap_datalink": (c_int, [c_void_p]),
        "pcap_next_ex": (c_int, [c_void_p, POINTER(POINTER(_Header)),
                                 POINTER(c_void_p)]),
        "pcap_compile": (c_int, [c_void_p, POINTER(_Program), c_char_p, c_int,
                                 c_uint32]),
        "pcap_setfilter": (c_int, [c_void_p, POINTER(_Program)]),
        "pcap_freecode": (None, [POINTER(_Program)]),
        "pcap_geterr": (c_char_p, [c_void_p]),
        "pcap_stats": (c_int, [c_void_p, POINTER(_Stats)]),
        "pcap_close": (None, [c_void_p]),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(lib, name)
        function.restype, function.argtypes = result, arguments
    for optional in ("pcap_set_rfmon", "pcap_can_set_rfmon"):
        function = getattr(lib, optional, None)
        if function is not None:
            function.restype = c_int
            function.argtypes = [c_void_p] + ([c_int] if "can" not in optional else [])
    _library = lib
    return lib


def _address(pointer) -> str | None:
    if not pointer:
        return None
    raw = string_at(pointer, 28)
    # BSD systems put a length byte first and an 8-bit family second.
    family = raw[1] if sys.platform == "darwin" else int.from_bytes(
        raw[:2], sys.byteorder)
    if family == socket.AF_INET:
        return socket.inet_ntop(socket.AF_INET, raw[4:8])
    if family == socket.AF_INET6:
        return socket.inet_ntop(socket.AF_INET6, raw[8:24])
    return None


def interfaces() -> list[Interface]:
    lib = _pcap()
    error = create_string_buffer(256)
    head = POINTER(_If)()
    if lib.pcap_findalldevs(byref(head), error) != 0:
        raise LiveError(error.value.decode(errors="replace"))
    found = []
    node = head
    while node:
        item = node.contents
        addresses, entry = [], item.addresses
        while entry:
            text = _address(entry.contents.addr)
            if text:
                addresses.append(text)
            entry = entry.contents.next
        name = item.name.decode(errors="replace")
        found.append(Interface(
            name, (item.description or b"").decode(errors="replace") or name,
            tuple(addresses), bool(item.flags & 1)))
        node = item.next
    lib.pcap_freealldevs(head)
    return found


def primary_address() -> str | None:
    """The address used for internet traffic. Connecting UDP sends no packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError:
            return None


def choose(wanted: str | None) -> Interface:
    available = interfaces()
    if not available:
        raise LiveError(
            "No interfaces can be opened. Run this from an administrator terminal, or "
            "with sudo.")
    if wanted is None:
        address = primary_address()
        for item in available:
            if address in item.addresses:
                return item
        return next((i for i in available if i.addresses and not i.loopback),
                    available[0])
    if wanted.isdigit() and 1 <= int(wanted) <= len(available):
        return available[int(wanted) - 1]
    exact = [i for i in available if wanted in (i.name, *i.addresses)]
    loose = [i for i in available if wanted.lower() in i.description.lower()]
    matches = exact or loose
    if len(matches) != 1:
        problem = "matches several interfaces" if matches else "matches no interface"
        raise LiveError(f"'{wanted}' {problem}. Run 'airwire interfaces' for the list.")
    return matches[0]


class LiveCapture:
    def __init__(self, interface: str, monitor=False, promiscuous=True, bpf=""):
        lib = self.lib = _pcap()
        error = create_string_buffer(256)
        self.handle = lib.pcap_create(interface.encode(), error)
        if not self.handle:
            raise LiveError(error.value.decode(errors="replace"))
        try:
            lib.pcap_set_snaplen(self.handle, SNAPLEN)
            lib.pcap_set_promisc(self.handle, int(promiscuous))
            lib.pcap_set_timeout(self.handle, 200)
            lib.pcap_set_buffer_size(self.handle, 16 * 1024 * 1024)
            if monitor:
                if (getattr(lib, "pcap_set_rfmon", None) is None
                        or lib.pcap_can_set_rfmon(self.handle) != 1):
                    raise LiveError(
                        "This adapter or driver can't enter monitor mode, so raw Wi-Fi "
                        "frames aren't available on it.")
                lib.pcap_set_rfmon(self.handle, 1)
            status = lib.pcap_activate(self.handle)
            if status < 0:
                detail = lib.pcap_geterr(self.handle).decode(errors="replace")
                message = ERRORS.get(status, "couldn't open the interface")
                hint = (" Try an administrator terminal, or sudo."
                        if status in (-8, -11) else "")
                raise LiveError(f"{message}. {detail}{hint}".strip())
            self.linktype = lib.pcap_datalink(self.handle)
            if bpf:
                self._filter(bpf)
        except LiveError:
            self.close()
            raise

    def _filter(self, text: str) -> None:
        program = _Program()
        if (self.lib.pcap_compile(self.handle, byref(program), text.encode(), 1,
                                  0xFFFFFFFF) != 0
                or self.lib.pcap_setfilter(self.handle, byref(program)) != 0):
            detail = self.lib.pcap_geterr(self.handle).decode(errors="replace")
            raise LiveError(f"bad filter: {detail}")
        self.lib.pcap_freecode(byref(program))

    def batch(self, limit=512) -> list[Frame] | None:
        """Up to ``limit`` waiting frames, [] on a quiet interval, None at the end."""
        header, data, frames = POINTER(_Header)(), c_void_p(), []
        while len(frames) < limit:
            status = self.lib.pcap_next_ex(self.handle, byref(header), byref(data))
            if status == 0:
                break
            if status < 0:
                if frames:
                    break
                if status == -2:
                    return None
                raise LiveError(self.lib.pcap_geterr(self.handle).decode(
                    errors="replace") or "the interface stopped")
            head = header.contents
            frames.append(Frame(head.sec + head.usec / 1e6, self.linktype,
                                string_at(data, head.caplen), head.len))
        return frames

    def dropped(self) -> int:
        stats = _Stats()
        if self.lib.pcap_stats(self.handle, byref(stats)) != 0:
            return 0
        return stats.dropped

    def close(self) -> None:
        if self.handle:
            self.lib.pcap_close(self.handle)
            self.handle = None
