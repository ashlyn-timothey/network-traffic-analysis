"""Streaming PCAP/PCAPNG reader and a small PCAP writer.

The reader never loads the whole capture, transparently opens ``.gz`` files and,
unlike most strict parsers, keeps everything read before a truncated tail. That is
the normal state of a capture whose recorder was killed.
"""

import gzip
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, NamedTuple

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
SHB = b"\x0a\x0d\x0d\x0a"
MAX_RECORD = 16 * 1024 * 1024


class CaptureError(ValueError):
    """The file is not a capture, or is damaged beyond a truncated tail."""


class Frame(NamedTuple):
    ts: float
    linktype: int
    raw: bytes
    wire_len: int


class CaptureReader:
    """Iterate over frames. ``warnings`` lists recoverable problems afterwards."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.warnings: list[str] = []

    def __iter__(self) -> Iterator[Frame]:
        with open(self.path, "rb") as probe:
            zipped = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if zipped else open
        with opener(self.path, "rb") as handle:
            try:
                yield from self._read(handle)
            except (EOFError, gzip.BadGzipFile) as exc:
                self.warnings.append(f"compressed data ended early: {exc}")

    def _read(self, handle: BinaryIO) -> Iterator[Frame]:
        magic = handle.read(4)
        if magic in MAGICS:
            yield from self._pcap(handle, *MAGICS[magic])
        elif magic == SHB:
            yield from self._pcapng(handle)
        else:
            raise CaptureError(f"{self.path.name} is not a PCAP or PCAPNG file")

    def _pcap(self, handle: BinaryIO, endian: str, unit: float) -> Iterator[Frame]:
        header = handle.read(20)
        if len(header) < 20:
            raise CaptureError("truncated PCAP header")
        linktype = struct.unpack(endian + "I", header[16:20])[0] & 0xFFFF
        record = struct.Struct(endian + "IIII")
        while True:
            head = handle.read(16)
            if not head:
                return
            if len(head) < 16:
                self.warnings.append("capture ends inside a packet header")
                return
            seconds, fraction, captured, original = record.unpack(head)
            if captured > MAX_RECORD:
                raise CaptureError("packet record is implausibly large")
            raw = handle.read(captured)
            if len(raw) < captured:
                self.warnings.append("capture ends inside a packet")
                return
            yield Frame(
                seconds + fraction * unit, linktype, raw, max(original, captured)
            )

    def _pcapng(self, handle: BinaryIO) -> Iterator[Frame]:
        endian = "<"
        interfaces: list[tuple[int, float, float, int]] = []
        last_ts = 0.0
        head = SHB + handle.read(4)
        while head:
            if len(head) < 8:
                self.warnings.append("capture ends inside a block header")
                return
            prefix = b""
            if head[:4] == SHB:
                prefix = handle.read(4)
                if prefix == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif prefix == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    raise CaptureError("invalid PCAPNG byte-order magic")
                interfaces = []
            kind, length = struct.unpack(endian + "II", head)
            if length < 12 or length % 4 or length > MAX_RECORD:
                raise CaptureError("invalid PCAPNG block length")
            body = prefix + handle.read(length - 8 - len(prefix))
            if len(body) < length - 8:
                self.warnings.append("capture ends inside a block")
                return
            body = body[:-4]
            if kind == 1 and len(body) >= 8:
                linktype, _, snaplen = struct.unpack(endian + "HHI", body[:8])
                interfaces.append((linktype, *_if_options(body[8:], endian), snaplen))
            elif kind == 6 and len(body) >= 20:
                index, high, low, captured, original = struct.unpack(
                    endian + "IIIII", body[:20]
                )
                if index >= len(interfaces):
                    raise CaptureError("PCAPNG packet uses an unknown interface")
                linktype, unit, offset, _ = interfaces[index]
                last_ts = ((high << 32) | low) * unit + offset
                raw = body[20 : 20 + captured]
                yield Frame(last_ts, linktype, raw, max(original, len(raw)))
            elif kind == 3 and len(body) >= 4 and interfaces:
                # Simple Packet Blocks carry no timestamp; reuse the latest one.
                original = struct.unpack(endian + "I", body[:4])[0]
                linktype, _, _, snaplen = interfaces[0]
                captured = min(original, snaplen or original)
                raw = body[4 : 4 + captured]
                yield Frame(last_ts, linktype, raw, max(original, len(raw)))
            head = handle.read(8)


def _if_options(options: bytes, endian: str) -> tuple[float, float]:
    unit, offset, position = 1e-6, 0.0, 0
    while position + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[position : position + 4])
        value = options[position + 4 : position + 4 + length]
        if code == 0:
            break
        if code == 9 and len(value) == 1:
            exponent = value[0] & 0x7F
            unit = 2.0**-exponent if value[0] & 0x80 else 10.0**-exponent
        elif code == 14 and len(value) == 8:
            offset = float(struct.unpack(endian + "q", value)[0])
        position += 4 + ((length + 3) & ~3)
    return unit, offset


def pcap_bytes(frames: list[Frame]) -> bytes:
    """Serialise frames that share one link type as a classic PCAP."""
    linktype = frames[0].linktype if frames else 1
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
    for frame in frames:
        if frame.linktype != linktype:
            continue
        micros = round(frame.ts * 1_000_000)
        out += struct.pack(
            "<IIII",
            micros // 1_000_000,
            micros % 1_000_000,
            len(frame.raw),
            max(frame.wire_len, len(frame.raw)),
        )
        out += frame.raw
    return bytes(out)


def write_pcapng(path: str | Path, frames: list[Frame]) -> None:
    """Write frames of mixed link types as PCAPNG (used by the demo exporter)."""
    links = sorted({frame.linktype for frame in frames})
    out = bytearray(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
    for link in links:
        out += struct.pack("<IIHHII", 1, 20, link, 0, 262144, 20)
    for frame in frames:
        pad = -len(frame.raw) % 4
        length = 32 + len(frame.raw) + pad
        micros = round(frame.ts * 1_000_000)
        out += struct.pack(
            "<IIIIIII",
            6,
            length,
            links.index(frame.linktype),
            micros >> 32,
            micros & 0xFFFFFFFF,
            len(frame.raw),
            frame.wire_len,
        )
        out += frame.raw + b"\0" * pad + struct.pack("<I", length)
    Path(path).write_bytes(out)
