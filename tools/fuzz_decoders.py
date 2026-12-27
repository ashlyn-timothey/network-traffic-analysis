"""Fuzz Airwire's packet decoders and parsers.

Every decoder here runs on bytes an attacker fully controls, usually while the
live capture holds root. Each one promises a simple contract: return a value or
``None``, never raise, never loop forever. A single packet that breaks that
contract could crash the capture (a denial of service) or, in DNS mode, take the
whole network's name resolution down with it.

This throws random and mutated inputs at every parser and reports any that
raises. Mutating a *valid* seed packet reaches code paths that pure random bytes
almost never hit -- a parser that only trips past an otherwise-correct header --
so both strategies run together.

Run a long soak from the repo root:

    python -m tools.fuzz_decoders --iterations 200000

or import :func:`fuzz` for a fast, seeded, bounded check (see the test suite).
"""

from __future__ import annotations

import argparse
import os
import random
import struct
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from airwire import apps, resolver  # noqa: E402
from airwire.decode import SUPPORTED_LINKS, decode  # noqa: E402
from airwire.pcapio import Frame  # noqa: E402


# -- valid seed packets, to mutate -----------------------------------------

def _dns(name: str, response: bool) -> bytes:
    flags = 0x8180 if response else 0x0100
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    message = struct.pack("!6H", 1, flags, 1, int(response), 0, 0) + qname
    message += struct.pack("!HH", 1, 1)
    if response:
        message += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 1, 1])
    return message


def _client_hello() -> bytes:
    body = (b"\x03\x03" + bytes(32) + b"\0"          # version, random, no session id
            + b"\0\x02\x13\x01" + b"\x01\0"          # one cipher, one compression
            + b"\0\0")                               # no extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _dhcp() -> bytes:
    base = bytearray(240)
    base[0] = 1
    base[28:34] = b"\x02\x00\x00\x00\x00\x0a"
    base[236:240] = b"\x63\x82\x53\x63"
    return bytes(base) + bytes([53, 1, 1, 12, 4]) + b"host" + bytes([255])


def _beacon() -> bytes:
    radiotap = b"\x00\x00\x08\x00\x00\x00\x00\x00"   # version 0, length 8, no fields
    header = (b"\x80\x00" + b"\x00\x00" + b"\xff\xff\xff\xff\xff\xff"
              + b"\x02\x00\x00\x00\x00\x0b" + b"\x02\x00\x00\x00\x00\x0b" + b"\x00\x00")
    fixed = bytes(8) + b"\x64\x00" + b"\x01\x00"     # timestamp, interval, capabilities
    ssid = b"\x00\x04test"
    rsn = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
    return radiotap + header + fixed + ssid + rsn


_HTTP = (b"GET /a/b?q=1#x HTTP/1.1\r\nHost: example.com:80\r\n"
         b"Authorization: Basic eGE6eQ==\r\n\r\n")


def _seeds() -> list[bytes]:
    from tools.pcap_fixtures import arp_reply, dns_frame, icmp_frame, tcp_frame
    return [
        _dns("example.com", False), _dns("example.com", True),
        _dns("a.rather.long.sub.domain.example.co.uk", True),
        _client_hello(), _dhcp(), _beacon(), _HTTP,
        tcp_frame("10.0.0.5", "10.0.0.9", 80, 2),
        dns_frame("example.com"), dns_frame("example.com", response=True),
        arp_reply("10.0.0.5", b"\x02\x00\x00\x00\x00\x0a"),
        icmp_frame("10.0.0.5", "10.0.0.9"),
        b"", b"\0", bytes(40), bytes(1500),
    ]


# -- the targets, each promising never to raise ----------------------------

_BYTE_TARGETS = (
    ("apps.parse_dns", apps.parse_dns),
    ("apps.parse_client_hello", apps.parse_client_hello),
    ("apps.server_hello_version", apps.server_hello_version),
    ("apps.hello_size", apps.hello_size),
    ("apps.parse_http", apps.parse_http),
    ("apps.http_path", apps.http_path),
    ("apps.parse_dhcp", apps.parse_dhcp),
    ("resolver._question_end", resolver._question_end),
    ("resolver._is_question", resolver._is_question),
)

_TEXT_TARGETS = (
    ("apps.netbios_name", apps.netbios_name),
    ("resolver.on_link", lambda text: resolver.on_link(text, {"10.0.0.1", "fe80::1"})),
)

_LINKS = sorted(SUPPORTED_LINKS)
_TEXT_ALPHABET = "ABCDEFGHIJKLMNOP.\0 \t\n/:abcxyz0129\x7f\x80\xff\u2603"


def _mutate(rng: random.Random, seed: bytes) -> bytes:
    out = bytearray(seed)
    for _ in range(rng.randint(1, 10)):
        choice = rng.randint(0, 6)
        if choice == 0 and out:
            out[rng.randrange(len(out))] ^= 1 << rng.randint(0, 7)
        elif choice == 1 and out:
            out[rng.randrange(len(out))] = rng.randint(0, 255)
        elif choice == 2 and out:
            del out[rng.randrange(len(out)):]
        elif choice == 3:
            out += rng.randbytes(rng.randint(1, 24))
        elif choice == 4 and out:
            cut = rng.randrange(len(out))
            out[cut:cut] = out[cut:cut + rng.randint(1, 6)]
        elif choice == 5 and out:
            out[rng.randrange(len(out))] = 0
        elif choice == 6 and len(out) >= 2:
            at = rng.randrange(len(out) - 1)
            out[at:at + 2] = rng.randbytes(2)
    return bytes(out)


def _next_bytes(rng: random.Random, seeds: list[bytes]) -> bytes:
    if rng.random() < 0.5:
        return rng.randbytes(rng.randint(0, 600))
    return _mutate(rng, rng.choice(seeds))


def _next_text(rng: random.Random) -> str:
    size = rng.choice((rng.randint(0, 40), 32))  # 32 exercises the NetBIOS path
    return "".join(rng.choice(_TEXT_ALPHABET) for _ in range(size))


@dataclass
class Finding:
    target: str
    data: bytes
    error: str

    def __str__(self) -> str:
        return f"{self.target} raised {self.error} on {self.data.hex()!r}"


def fuzz(iterations: int = 4000, seed: int = 0, stop_after: int = 50) -> list[Finding]:
    """Hammer every target; return the contract violations found (ideally none)."""
    rng = random.Random(seed)
    seeds = _seeds()
    findings: list[Finding] = []

    def check(target: str, fn, data, shown: bytes) -> None:
        try:
            fn(data)
        except Exception as exc:  # the contract is "never raise"
            findings.append(Finding(target, shown, f"{type(exc).__name__}: {exc}"))

    for _ in range(iterations):
        data = _next_bytes(rng, seeds)
        for name, fn in _BYTE_TARGETS:
            check(name, fn, data, data)
        for link in _LINKS:
            check(f"decode(link={link})", lambda d: decode(Frame(1000.0, link, d, len(d))),
                  data, data)
        text = _next_text(rng)
        for name, fn in _TEXT_TARGETS:
            check(name, fn, text, text.encode("utf-8", "replace"))
        if len(findings) >= stop_after:
            break
    return findings


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=50000)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    print(f"fuzzing {len(_BYTE_TARGETS) + len(_LINKS) + len(_TEXT_TARGETS)} targets, "
          f"{args.iterations} iterations, seed {args.seed}")
    findings = fuzz(args.iterations, args.seed, stop_after=1_000_000)
    if not findings:
        print("no crashes: every parser honoured its contract")
        return 0
    print(f"{len(findings)} contract violation(s):")
    for finding in findings[:50]:
        print(f"  {finding}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
