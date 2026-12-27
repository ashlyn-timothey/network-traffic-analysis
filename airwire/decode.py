"""Link, network and transport decoding for wired and 802.11 frames."""

import socket
import struct
from functools import lru_cache

from .pcapio import Frame
from .wifi import WifiFrame, decode_80211, strip_radiotap

ETHERNET, NULL, LOOP, SLL, SLL2 = 1, 0, 108, 113, 276
RAW_IP = {12, 14, 101, 228, 229}
IEEE80211, RADIOTAP = 105, 127
SUPPORTED_LINKS = {ETHERNET, NULL, LOOP, SLL, SLL2, IEEE80211, RADIOTAP} | RAW_IP
VLAN = {0x8100, 0x88A8, 0x9100}

FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32

_H = struct.Struct("!H").unpack_from
_HH = struct.Struct("!HH").unpack_from
_I = struct.Struct("!I").unpack_from


@lru_cache(maxsize=65536)
def ip_text(raw: bytes) -> str:
    return socket.inet_ntop(
        socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw
    )


@lru_cache(maxsize=65536)
def mac_text(raw: bytes) -> str:
    return raw.hex(":")


class Packet:
    """One decoded frame. Unset fields are ``None``; nothing is guessed."""

    __slots__ = (
        "ts", "frame", "wire_len", "smac", "dmac", "src", "dst", "proto", "ttl",
        "sport", "dport", "flags", "seq", "payload", "payload_len", "header_end",
        "arp", "icmp", "wifi", "malformed",
    )

    def __init__(self, frame: Frame):
        self.ts = frame.ts
        self.frame = frame
        self.wire_len = frame.wire_len
        self.smac = self.dmac = self.src = self.dst = self.proto = None
        self.ttl = self.sport = self.dport = self.seq = None
        self.arp = self.icmp = self.wifi = None
        self.flags = 0
        self.payload = b""
        self.payload_len = 0
        self.header_end = len(frame.raw)
        self.malformed = False


class ArpInfo:
    __slots__ = ("op", "sender_mac", "sender_ip", "target_ip")

    def __init__(self, op, sender_mac, sender_ip, target_ip):
        self.op, self.sender_mac = op, sender_mac
        self.sender_ip, self.target_ip = sender_ip, target_ip


def decode(frame: Frame) -> Packet:
    packet = Packet(frame)
    try:
        _link(packet, frame.raw, frame.linktype)
    except (struct.error, IndexError, ValueError):
        packet.malformed = True
    return packet


def _link(p: Packet, raw: bytes, link: int) -> None:
    if link == ETHERNET:
        if len(raw) < 14:
            p.malformed = True
            return
        p.dmac, p.smac = mac_text(raw[0:6]), mac_text(raw[6:12])
        ethertype, offset = _H(raw, 12)[0], 14
        while ethertype in VLAN:
            ethertype, offset = _H(raw, offset + 2)[0], offset + 4
        _network(p, raw, ethertype, offset)
    elif link in (NULL, LOOP):
        version = raw[4] >> 4
        _network(p, raw, 0x0800 if version == 4 else 0x86DD, 4)
    elif link in RAW_IP:
        _network(p, raw, 0x0800 if raw[0] >> 4 == 4 else 0x86DD, 0)
    elif link == SLL:
        ethertype = _H(raw, 14)[0]
        if _H(raw, 4)[0] == 6:
            p.smac = mac_text(raw[6:12])
        _network(p, raw, ethertype, 16)
    elif link == SLL2:
        if raw[11] == 6:
            p.smac = mac_text(raw[12:18])
        _network(p, raw, _H(raw, 0)[0], 20)
    elif link in (RADIOTAP, IEEE80211):
        start, end, signal, channel = (
            strip_radiotap(raw) if link == RADIOTAP else (0, len(raw), None, None)
        )
        wifi: WifiFrame | None = decode_80211(raw, start, end, signal, channel)
        if wifi is None:
            p.malformed = True
            return
        p.wifi = wifi
        p.proto = "802.11"
        if wifi.kind == "data" and wifi.llc_offset is not None:
            p.smac, p.dmac = wifi.source, wifi.destination
            ethertype = _H(raw, wifi.llc_offset + 6)[0]
            _network(p, raw, ethertype, wifi.llc_offset + 8)


def _network(p: Packet, raw: bytes, ethertype: int, offset: int) -> None:
    if ethertype == 0x0800:
        _ipv4(p, raw, offset)
    elif ethertype == 0x86DD:
        _ipv6(p, raw, offset)
    elif ethertype == 0x0806:
        hardware, protocol, hlen, plen, op = struct.unpack_from("!HHBBH", raw, offset)
        if (hardware, protocol, hlen, plen) != (1, 0x0800, 6, 4):
            p.malformed = True
            return
        if len(raw) < offset + 28:
            p.malformed = True
            return
        p.proto = "ARP"
        p.arp = ArpInfo(
            op,
            mac_text(raw[offset + 8 : offset + 14]),
            ip_text(raw[offset + 14 : offset + 18]),
            ip_text(raw[offset + 24 : offset + 28]),
        )
    elif ethertype == 0x888E:
        p.proto = "EAPOL"
    else:
        p.proto = f"0x{ethertype:04x}" if ethertype >= 0x600 else "LLC"


def _ipv4(p: Packet, raw: bytes, o: int) -> None:
    first = raw[o]
    header = (first & 15) * 4
    if first >> 4 != 4 or header < 20 or len(raw) < o + header:
        p.malformed = True
        return
    total = _H(raw, o + 2)[0]
    if total == 0:  # segmentation offload leaves this empty
        total = p.wire_len - o
    elif total < header:
        p.malformed = True
        return
    p.ttl = raw[o + 8]
    p.src, p.dst = ip_text(raw[o + 12 : o + 16]), ip_text(raw[o + 16 : o + 20])
    _transport(
        p, raw, raw[o + 9], o + header, o + total, bool(_H(raw, o + 6)[0] & 0x1FFF)
    )


def _ipv6(p: Packet, raw: bytes, o: int) -> None:
    if len(raw) < o + 40 or raw[o] >> 4 != 6:
        p.malformed = True
        return
    length, following = _H(raw, o + 4)[0], raw[o + 6]
    p.ttl = raw[o + 7]
    p.src, p.dst = ip_text(raw[o + 8 : o + 24]), ip_text(raw[o + 24 : o + 40])
    position = o + 40
    end = position + length if length else p.wire_len
    fragment = False
    while following in (0, 43, 44, 51, 60, 135):
        kind, following = following, raw[position]
        if kind == 44:
            fragment = bool(_H(raw, position + 2)[0] & 0xFFF8)
            position += 8
        elif kind == 51:
            position += (raw[position + 1] + 2) * 4
        else:
            position += (raw[position + 1] + 1) * 8
        if fragment:
            break
    _transport(p, raw, following, position, end, fragment)


_NAMES = {2: "IGMP", 41: "6in4", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF",
          112: "VRRP", 132: "SCTP"}


def _transport(p, raw, number, o, end, fragment) -> None:
    """``end`` is where the IP datagram ends on the wire, maybe past the capture."""
    captured_end = min(end, len(raw))
    if number == 6:
        p.proto = "TCP"
        if fragment:
            return
        if captured_end < o + 14:
            p.malformed = True
            return
        p.sport, p.dport = _HH(raw, o)
        p.seq = _I(raw, o + 4)[0]
        header = (raw[o + 12] >> 4) * 4
        p.flags = raw[o + 13]
        if header < 20:
            p.malformed = True
            return
    elif number == 17:
        p.proto = "UDP"
        if fragment:
            return
        if captured_end < o + 8:
            p.malformed = True
            return
        p.sport, p.dport = _HH(raw, o)
        header = 8
    elif number in (1, 58):
        p.proto = "ICMP" if number == 1 else "ICMPv6"
        if fragment:
            return
        if captured_end < o + 4:
            p.malformed = True
            return
        p.icmp = (raw[o], raw[o + 1])
        header = 8
    else:
        p.proto = _NAMES.get(number, f"IP/{number}")
        p.header_end = min(o, len(raw))
        return
    p.header_end = min(o + header, len(raw))
    p.payload = raw[o + header : captured_end]
    p.payload_len = max(0, end - o - header)
