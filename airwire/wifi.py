"""802.11 management/data header parsing, with or without radiotap."""

import struct

MANAGEMENT = {
    0: "assoc-req", 1: "assoc-resp", 2: "reassoc-req", 3: "reassoc-resp",
    4: "probe-req", 5: "probe-resp", 8: "beacon", 10: "disassoc", 11: "auth",
    12: "deauth", 13: "action",
}
_IE_START = {0: 28, 2: 34, 4: 24, 5: 36, 8: 36}
BROADCAST = "ff:ff:ff:ff:ff:ff"


class WifiFrame:
    __slots__ = (
        "kind", "receiver", "transmitter", "bssid", "source", "destination", "ssid",
        "channel", "signal", "security", "pmf", "reason", "protected", "llc_offset",
    )

    def __init__(self):
        for name in self.__slots__:
            setattr(self, name, None)
        self.protected = False


def strip_radiotap(raw: bytes):
    """Return (frame start, frame end, signal dBm, channel)."""
    length = struct.unpack_from("<H", raw, 2)[0]
    if raw[0] != 0 or length < 8 or length > len(raw):
        raise ValueError("bad radiotap header")
    position, present = 4, []
    while True:
        word = struct.unpack_from("<I", raw, position)[0]
        present.append(word)
        position += 4
        if not word & 0x80000000:
            break
    signal = channel = None
    end = len(raw)
    first = present[0]
    for bit, size, align in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2), (4, 2, 2),
                             (5, 1, 1)):
        if not first >> bit & 1:
            continue
        position = (position + align - 1) // align * align
        if position + size > length:
            break
        if bit == 1 and raw[position] & 0x10:
            end -= 4  # frame check sequence is included in the capture
        elif bit == 3:
            channel = _channel(struct.unpack_from("<H", raw, position)[0])
        elif bit == 5:
            signal = struct.unpack_from("b", raw, position)[0]
        position += size
    return length, end, signal, channel


def _channel(mhz: int) -> int | None:
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if 5000 < mhz < 5925:
        return (mhz - 5000) // 5
    if 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5
    return None


def decode_80211(raw, start, end, signal, channel) -> WifiFrame | None:
    body = raw[start:end]
    if len(body) < 10 or body[0] & 3:
        return None
    kind, subtype = body[0] >> 2 & 3, body[0] >> 4
    flags = body[1]
    frame = WifiFrame()
    frame.signal, frame.channel = signal, channel
    frame.receiver = body[4:10].hex(":")
    if kind == 1:
        frame.kind = "control"
        return frame
    if len(body) < 24 or kind == 3:
        return None
    frame.transmitter = body[10:16].hex(":")
    third = body[16:22].hex(":")
    frame.protected = bool(flags & 0x40)
    if kind == 0:
        frame.kind = MANAGEMENT.get(subtype, "management")
        frame.source, frame.destination = frame.transmitter, frame.receiver
        frame.bssid = third
        if subtype in (10, 12) and not frame.protected and len(body) >= 26:
            frame.reason = struct.unpack_from("<H", body, 24)[0]
        if subtype in _IE_START and len(body) >= _IE_START[subtype]:
            privacy = False
            if subtype in (5, 8):
                privacy = bool(body[34] & 0x10)
            _elements(frame, body[_IE_START[subtype]:], privacy, subtype in (5, 8))
        return frame

    frame.kind = "data"
    to_ds, from_ds = flags & 1, flags >> 1 & 1
    header = 24
    if to_ds and from_ds:
        if len(body) < 30:
            return None
        frame.destination, frame.source, header = third, body[24:30].hex(":"), 30
    elif to_ds:
        frame.bssid, frame.source = frame.receiver, frame.transmitter
        frame.destination = third
    elif from_ds:
        frame.bssid, frame.source = frame.transmitter, third
        frame.destination = frame.receiver
    else:
        frame.bssid, frame.source = third, frame.transmitter
        frame.destination = frame.receiver
    if subtype & 8:
        header += 2
    has_body = not subtype & 4
    if (has_body and not frame.protected
            and body[header : header + 6] in (b"\xaa\xaa\x03\0\0\0",)
            and len(body) >= header + 8):
        frame.llc_offset = start + header
    return frame


def _elements(frame: WifiFrame, data: bytes, privacy: bool, from_ap: bool) -> None:
    position = 0
    rsn = wpa = False
    while position + 2 <= len(data):
        tag, length = data[position], data[position + 1]
        value = data[position + 2 : position + 2 + length]
        if len(value) < length:
            break
        if tag == 0 and frame.ssid is None:
            # An all-zero or empty name is a hidden network, not a name.
            frame.ssid = (
                value.decode("utf-8", "replace") if value.strip(b"\0") else ""
            )
        elif tag == 3 and length == 1:
            frame.channel = value[0]
        elif tag == 61 and length >= 1 and frame.channel is None:
            frame.channel = value[0]
        elif tag == 48:
            rsn = True
            frame.security, frame.pmf = _rsn(value)
        elif tag == 221 and value[:4] == b"\x00\x50\xf2\x01":
            wpa = True
        position += 2 + length
    if from_ap and not rsn:
        frame.security = "WPA" if wpa else "WEP" if privacy else "Open"


def _rsn(value: bytes) -> tuple[str, bool]:
    try:
        ciphers = struct.unpack_from("<H", value, 6)[0]
        position = 8 + 4 * ciphers
        count = struct.unpack_from("<H", value, position)[0]
        position += 2
        suites = {
            value[position + 4 * i + 3]
            for i in range(count)
            if value[position + 4 * i : position + 4 * i + 3] == b"\x00\x0f\xac"
        }
        position += 4 * count
        caps = (
            struct.unpack_from("<H", value, position)[0]
            if position + 2 <= len(value) else 0
        )
    except (struct.error, IndexError):
        return "WPA2", False
    sae, psk = suites & {8, 9, 24, 25}, suites & {2, 4, 6}
    if sae and psk:
        name = "WPA2/WPA3"
    elif sae:
        name = "WPA3"
    elif 18 in suites:
        name = "OWE"
    elif suites & {1, 3, 5, 11, 12, 13}:
        name = "WPA-Enterprise"
    else:
        name = "WPA2"
    return name, bool(caps & 0x40)
