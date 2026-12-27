"""Robustness tests: no packet, however hostile, may crash a decoder.

Airwire's parsers run on attacker-controlled bytes while the capture holds root,
and the DNS resolver answers packets straight off the network. The fuzz run keeps
that guarantee honest in CI; the explicit cases pin down the nastiest shapes.
"""

import struct

import pytest

from airwire import resolver
from airwire.apps import parse_dns
from airwire.decode import SUPPORTED_LINKS, decode
from airwire.pcapio import Frame
from tools.fuzz_decoders import fuzz


@pytest.mark.parametrize("seed", [0, 1, 2, 3])
def test_fuzz_finds_no_crashes(seed):
    findings = fuzz(iterations=3000, seed=seed)
    assert findings == [], "\n".join(str(f) for f in findings)


def test_truncating_a_valid_frame_never_raises():
    from tools.pcap_fixtures import dns_frame

    frame = dns_frame("example.com")
    for end in range(len(frame) + 1):
        for link in SUPPORTED_LINKS:
            packet = decode(Frame(1000.0, link, frame[:end], end))
            assert packet is not None  # it flags malformed; it never raises


def test_dns_compression_loop_terminates():
    # A name that is a pointer to itself would loop forever without a guard.
    packet = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c" + b"\0\1\0\1"
    assert parse_dns(packet) is None  # returns, does not hang


def test_dns_oversized_counts_are_bounded():
    # Claims 65535 answers in a 20-byte packet: must not try to read them all.
    packet = struct.pack("!6H", 1, 0x8180, 1, 0xFFFF, 0xFFFF, 0xFFFF)
    packet += b"\x07example\x03com\0" + b"\0\1\0\1"
    message = parse_dns(packet)
    assert message is not None and message.name == "example.com"
    assert len(message.answers) < 200


def test_resolver_listener_survives_a_parser_bug():
    # If answering ever raises, the listener must count it and stay up, not die
    # and take DNS down for the whole network.
    r = resolver.Resolver(["127.0.0.1"], "10.0.0.1", lambda a: True, lambda *a: None)

    def boom(*args, **kwargs):
        raise RuntimeError("induced bug")

    r.answer = boom

    class FakeServer:
        def sendto(self, data, client):
            pass

    r._waiting.acquire()  # _datagrams acquires this before handing off to _reply
    r._reply(FakeServer(), ("10.0.0.5", 5000), b"\0" * 20)  # must not raise
    assert r.errors == 1
    assert r._waiting.acquire(blocking=False)  # released in the finally
    r._waiting.release()
    r.close()
