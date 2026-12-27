"""Application metadata decoding: DNS family, TLS hellos with JA4, HTTP, DHCP.

Only metadata leaves this module. Credentials are detected, never returned.
"""

import hashlib
import struct

from .decode import ip_text


class DnsMessage:
    __slots__ = ("id", "response", "rcode", "name", "qtype", "answers")

    def __init__(self, id_, response, rcode, name, qtype, answers):
        self.id, self.response, self.rcode = id_, response, rcode
        self.name, self.qtype, self.answers = name, qtype, answers


def _name(data: bytes, position: int) -> tuple[str, int]:
    labels, end, jumps, size = [], None, 0, 0
    while True:
        length = data[position]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = position + 2
            position = (length & 0x3F) << 8 | data[position + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("DNS compression loop")
            continue
        if length & 0xC0:
            raise ValueError("bad DNS label")
        position += 1
        if length == 0:
            break
        label = data[position : position + length]
        size += length + 1
        if len(label) < length or size > 255:
            raise ValueError("bad DNS name")
        labels.append(
            "".join(chr(c) if 0x20 < c < 0x7F else f"\\{c:03d}" for c in label)
            if label.isascii() else label.decode("utf-8", "replace")
        )
        position += length
    return ".".join(labels), position if end is None else end


def parse_dns(data: bytes) -> DnsMessage | None:
    try:
        ident, flags, questions, answers, authority, extra = struct.unpack_from(
            "!6H", data
        )
        if questions > 32 or flags >> 11 & 15 > 6:
            return None
        position, name, qtype = 12, "", 0
        for index in range(questions):
            text, position = _name(data, position)
            kind = struct.unpack_from("!HH", data, position)[0]
            position += 4
            if index == 0:
                name, qtype = text, kind
        records = []
        try:
            for _ in range(min(answers + authority + extra, 128)):
                owner, position = _name(data, position)
                kind, _, _, size = struct.unpack_from("!HHIH", data, position)
                position += 10
                value = data[position : position + size]
                if len(value) < size:
                    break
                if kind in (1, 28) and size in (4, 16):
                    records.append((owner, kind, ip_text(value)))
                elif kind in (5, 12):
                    records.append((owner, kind, _name(data, position)[0]))
                elif kind == 16:
                    texts, at = [], 0
                    while at < size:
                        texts.append(value[at + 1 : at + 1 + value[at]].decode(
                            "utf-8", "replace"))
                        at += 1 + value[at]
                    records.append((owner, kind, tuple(texts)))
                else:
                    records.append((owner, kind, None))
                position += size
        except (struct.error, IndexError, ValueError):
            pass  # a snapped response still has a useful question
        return DnsMessage(ident, bool(flags & 0x8000), flags & 15, name, qtype, records)
    except (struct.error, IndexError, ValueError):
        return None


def netbios_name(encoded: str) -> str:
    label = encoded.split(".")[0]
    if len(label) != 32:
        return encoded
    try:
        raw = bytes(
            (ord(label[i]) - 65) << 4 | (ord(label[i + 1]) - 65)
            for i in range(0, 32, 2)
        )
    except ValueError:
        return encoded
    return raw[:15].decode("ascii", "replace").strip(" \0")


class ClientHello:
    __slots__ = ("sni", "ja4", "version")

    def __init__(self, sni, ja4, version):
        self.sni, self.ja4, self.version = sni, ja4, version


_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3",
             0x0002: "s2"}


def _grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def hello_size(data: bytes) -> int | None:
    """Bytes needed for the complete first TLS record, or None if not a hello."""
    if len(data) < 6 or data[0] != 22 or data[1] != 3 or data[5] not in (1, 2):
        return None
    return 5 + struct.unpack_from("!H", data, 3)[0]


def parse_client_hello(data: bytes) -> ClientHello | None:
    try:
        if data[0] != 22 or data[5] != 1:
            return None
        legacy = struct.unpack_from("!H", data, 9)[0]
        position = 43
        position += 1 + data[position]
        size = struct.unpack_from("!H", data, position)[0]
        ciphers = [
            value for (value,) in struct.iter_unpack(
                "!H", data[position + 2 : position + 2 + size]
            ) if not _grease(value)
        ]
        position += 2 + size
        position += 1 + data[position]
        extensions, sni, alpn, signatures, versions = [], None, None, [], []
        if position + 2 <= len(data):
            end = position + 2 + struct.unpack_from("!H", data, position)[0]
            position += 2
            if end > len(data):
                return None
            while position + 4 <= end:
                kind, size = struct.unpack_from("!HH", data, position)
                value = data[position + 4 : position + 4 + size]
                position += 4 + size
                if _grease(kind):
                    continue
                extensions.append(kind)
                if kind == 0 and size > 5:
                    length = struct.unpack_from("!H", value, 3)[0]
                    sni = value[5 : 5 + length].decode("ascii", "replace").lower()
                elif kind == 16 and size > 3:
                    alpn = value[3 : 3 + value[2]]
                elif kind == 13 and size >= 2:
                    signatures = [f"{v:04x}" for (v,) in struct.iter_unpack(
                        "!H", value[2:]) if not _grease(v)]
                elif kind == 43 and size >= 1:
                    versions = [v for (v,) in struct.iter_unpack("!H", value[1:])
                                if not _grease(v)]
    except (struct.error, IndexError):
        return None
    version = max(versions) if versions else legacy
    if not alpn:
        marker = "00"
    else:
        first, last = chr(alpn[0]), chr(alpn[-1])
        if (first.isascii() and first.isalnum() and last.isascii()
                and last.isalnum()):
            marker = first + last
        else:
            marker = alpn.hex()[0] + alpn.hex()[-1]
    head = (
        f"t{_VERSIONS.get(version, '00')}{'d' if 0 in extensions else 'i'}"
        f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{marker}"
    )
    cipher_text = ",".join(sorted(f"{v:04x}" for v in ciphers))
    extension_text = ",".join(sorted(f"{v:04x}" for v in extensions if v not in (0, 16)))
    if signatures:
        extension_text += "_" + ",".join(signatures)
    return ClientHello(
        sni, f"{head}_{_digest(cipher_text, ciphers)}_{_digest(extension_text, extensions)}",
        version,
    )


def _digest(text: str, present: list) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if present else "0" * 12


def server_hello_version(data: bytes) -> int | None:
    """Negotiated TLS version from a complete-enough ServerHello."""
    try:
        if data[0] != 22 or data[5] != 2:
            return None
        version = struct.unpack_from("!H", data, 9)[0]
        position = 43
        position += 1 + data[position] + 3
        if position + 2 > len(data):
            return version
        end = min(len(data), position + 2 + struct.unpack_from("!H", data, position)[0])
        position += 2
        while position + 4 <= end:
            kind, size = struct.unpack_from("!HH", data, position)
            if kind == 43 and size == 2:
                return struct.unpack_from("!H", data, position + 4)[0]
            position += 4 + size
        return version
    except (struct.error, IndexError):
        return None


_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def http_path(data: bytes) -> str | None:
    """The page a plain HTTP request asked for, without anything after "?" or "#"."""
    parts = data[:4000].split(b"\r\n", 1)[0].split(b" ")
    if len(parts) < 2 or not parts[1].startswith(b"/"):
        return None
    path = parts[1].split(b"?", 1)[0].split(b"#", 1)[0].split(b";", 1)[0]
    text = "".join(c if c.isprintable() else "?" for c in path.decode("utf-8", "replace"))
    return text[:200]


def parse_http(data: bytes) -> tuple[str | None, bool] | None:
    """Return (host, carries cleartext Basic credentials) for an HTTP request."""
    if not data.startswith(_METHODS):
        return None
    head = data.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    if b" HTTP/1" not in head[0] and len(head) > 1:
        return None
    host, basic = None, False
    for line in head[1:]:
        key, _, value = line.partition(b":")
        key = key.strip().lower()
        if key == b"host":
            host = value.strip().decode("ascii", "replace").rsplit(":", 1)[0].lower()
        elif key == b"authorization" and value.strip()[:6].lower() == b"basic ":
            basic = True
    return host, basic


class DhcpInfo:
    __slots__ = ("kind", "mac", "hostname", "vendor", "server", "assigned", "router")

    def __init__(self):
        self.kind = self.mac = self.hostname = self.vendor = None
        self.server = self.assigned = self.router = None


def parse_dhcp(data: bytes) -> DhcpInfo | None:
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        return None
    info = DhcpInfo()
    info.mac = data[28:34].hex(":")
    if any(data[16:20]):
        info.assigned = ip_text(data[16:20])
    position = 240
    while position + 2 <= len(data) and data[position] != 255:
        if data[position] == 0:
            position += 1
            continue
        code, size = data[position], data[position + 1]
        value = data[position + 2 : position + 2 + size]
        if len(value) < size:
            break
        if code == 53 and size == 1:
            info.kind = value[0]
        elif code == 12:
            info.hostname = value.decode("utf-8", "replace").strip("\0")
        elif code == 60:
            info.vendor = value.decode("ascii", "replace")
        elif code == 54 and size == 4:
            info.server = ip_text(value)
        elif code == 3 and size >= 4:
            info.router = ip_text(value[:4])
        position += 2 + size
    return info
