#!/usr/bin/env python3
"""Score Airwire's behavioural detectors against a labelled capture corpus.

This harness runs the real :class:`airwire.engine.Engine` over a set of labelled
captures and reports precision, recall and false-positive rate for each detection
category. It changes no detector and tunes no threshold: it only observes what the
shipped rules do on traffic whose contents are known.

Two corpora are supported:

* A built-in **synthetic** corpus, generated deterministically with the demo frame
  builder. Every capture is one hand-built attack or one benign/near-threshold
  control, so each category has positives and hard negatives. Results on it are
  *not* operational accuracy -- see the limitations section of
  ``docs/detection-evaluation.md``.
* An **external** directory of real ``.pcap`` / ``.pcapng`` files plus a
  ``labels.json`` manifest, so a labelled public dataset can be scored with the
  same metrics. External captures are read as plain data (paths passed as
  arguments); this file is never imported from that directory.

Run from the repository root with the project interpreter::

    python tools/evaluate_airwire.py
    python tools/evaluate_airwire.py --format json
    python tools/evaluate_airwire.py --captures ./some-labelled-pcaps
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from airwire.demo import Studio, client_hello, scene  # noqa: E402
from airwire.engine import Engine  # noqa: E402
from airwire.pcapio import CaptureReader, Frame, write_pcapng  # noqa: E402
from airwire.rules import RULES  # noqa: E402

# Categories the offline harness cannot exercise, with the reason. ``new_device``
# compares a live network against memory of earlier days; a single capture has no
# "earlier day", so it is reported separately rather than scored.
UNEXERCISED = {
    "new_device": "needs cross-session device memory; not reachable from one capture",
}
CATEGORIES = tuple(name for name in RULES if name not in UNEXERCISED)
_SCORED = frozenset(CATEGORIES)

BASE = 1_790_000_000.0


# --------------------------------------------------------------------------- #
# Frame builders for categories the demo scene does not already contain.
# Each mirrors the packet shape the matching rule looks for.
# --------------------------------------------------------------------------- #

def _icmp_echo(s: Studio, t, src, dst, ident=1, seq=1, payload=b"") -> None:
    segment = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + payload
    s.ip(t, src, dst, 1, segment)


def _icmp_unreachable_udp(s: Studio, t, scanned, scanner, dport) -> None:
    """A closed-UDP-port reply, as a host sends back during a UDP port scan."""
    inner_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                           socket.inet_aton(scanner), socket.inet_aton(scanned))
    inner_udp = struct.pack("!HHHH", 40000, dport, 8, 0)
    segment = struct.pack("!BBHI", 3, 3, 0, 0) + inner_ip + inner_udp
    s.ip(t, scanned, scanner, 1, segment)


def _llmnr_response(s: Studio, t, responder, name, client="192.168.1.21") -> None:
    qname = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    answer = qname + b"\0\x01\0\x01\0\0\0\x1e\0\x04" + socket.inet_aton("192.168.1.99")
    message = struct.pack("!6H", 0x1234, 0x8000, 0, 1, 0, 0) + answer
    s.udp(t, responder, 5355, client, 50000, message)


def _server_hello(version: int) -> bytes:
    body = struct.pack("!H", version) + bytes(32) + b"\0" + b"\x00\x2f" + b"\0"
    shake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(shake)) + shake


def _tls_session(s: Studio, t, client, server, version) -> None:
    port = s.next_port()
    s.tcp(t, client, port, server, 443, 2, seq=1000)
    s.tcp(t + 0.01, server, 443, client, port, 18)
    s.tcp(t + 0.02, client, port, server, 443, 16)
    s.tcp(t + 0.03, client, port, server, 443, 24, client_hello("x.example"))
    s.tcp(t + 0.04, server, 443, client, port, 24, _server_hello(version))


def _dhcp_ack_from(s: Studio, t, server_ip, client_ip="192.168.1.80",
                   mac="aa:bb:cc:dd:ee:ff") -> None:
    raw_mac = bytes.fromhex(mac.replace(":", ""))
    packet = (struct.pack("!BBBBIHH4s4s4s4s", 2, 1, 6, 0, 1, 0, 0, bytes(4),
                          socket.inet_aton(client_ip), socket.inet_aton(server_ip),
                          bytes(4))
              + raw_mac + bytes(10 + 64 + 128) + b"\x63\x82\x53\x63"
              + bytes([53, 1, 5]) + b"\x36\x04" + socket.inet_aton(server_ip)
              + b"\x03\x04" + socket.inet_aton(server_ip) + b"\xff")
    s.udp(t, server_ip, 67, client_ip, 68, packet)


def _probe_response(s: Studio, t, bssid, ssid, channel=6, signal=-40) -> None:
    name = ssid.encode()
    body = bytes(8) + b"\x64\0" + b"\x01\0"
    body += bytes([0, len(name)]) + name + bytes([3, 1, channel])
    s.air(t, 5, "aa:aa:aa:aa:aa:aa", bssid, bssid, body, channel, signal)


# --------------------------------------------------------------------------- #
# Scenario corpus. Each scenario builds frames and declares which categories
# its traffic is designed to contain (``expected``). ``kind`` is descriptive.
# --------------------------------------------------------------------------- #

LOCAL = "192.168.1.21"
REMOTE = "203.0.113.66"


@dataclass(frozen=True)
class Scenario:
    name: str
    kind: str  # "attack", "benign" or "boundary"
    expected: frozenset
    note: str
    build: object = field(repr=False)  # callable(Studio) -> None
    engine_kwargs: dict = field(default_factory=dict)

    def frames(self) -> list[Frame]:
        studio = Studio(BASE)
        self.build(studio)
        return sorted(studio.frames, key=lambda frame: frame.ts)


def _s(name, kind, expected, note, build, **engine_kwargs) -> Scenario:
    return Scenario(name, kind, frozenset(expected), note, build, engine_kwargs)


# -- positive (attack) builders, one isolated capture per category ---------- #

def _port_scan(s):
    for i, port in enumerate(range(10000, 10020)):
        s.tcp(1 + i * 0.1, LOCAL, s.next_port(), "192.168.1.50", port, 2,
              seq=1_000 + i)


def _stealth_scan(s):
    for i, port in enumerate(range(100, 106)):
        s.tcp(1 + i * 0.1, LOCAL, 40000 + i, "192.168.1.50", port, 3)  # SYN+FIN


def _udp_scan(s):
    for i in range(14):
        _icmp_unreachable_udp(s, 1 + i * 0.1, "192.168.1.50", LOCAL, 1000 + i)


def _host_sweep(s):
    for i in range(15):
        s.tcp(1 + i * 0.1, LOCAL, s.next_port(), f"192.168.1.{40 + i}", 22, 2,
              seq=2_000 + i)


def _host_discovery(s):
    for i in range(14):
        _icmp_echo(s, 1 + i * 0.1, LOCAL, f"192.168.1.{50 + i}")


def _brute_force(s):
    for i in range(14):
        s.session(1 + i * 0.6, LOCAL, "192.168.1.50", 22, 1800, 2400, b"SSH-2.0\r\n",
                  0.3)


def _lateral_movement(s):
    for i in range(6):
        s.session(1 + i * 0.5, LOCAL, f"192.168.1.{40 + i}", 3389, 1800, 2400, b"x",
                  0.2)


def _syn_flood(s):
    for i in range(175):
        s.tcp(1 + i * 0.01, LOCAL, 40000 + i, "192.168.1.50", 80, 2, seq=1_000_000 + i)


def _arp_spoof(s):
    router_ip, router_mac = "192.168.1.1", "24:a4:3c:10:20:01"
    pi_ip, pi_mac = "192.168.1.77", "b8:27:eb:77:77:77"
    _dhcp_ack_from(s, 0.1, router_ip)  # teaches the engine the gateway address
    s.arp(0.3, router_mac, router_ip, router_ip)  # the real owner announces itself
    s.arp(1.0, pi_mac, pi_ip, router_ip, op=1)
    for i in range(30):
        s.arp(2 + i * 2, pi_mac, router_ip, "192.168.1.21")
        if i % 5 == 0:
            s.arp(2.8 + i * 2, router_mac, router_ip, "192.168.1.21")


def _rogue_dhcp(s):
    _dhcp_ack_from(s, 1.0, "192.168.1.1")
    _dhcp_ack_from(s, 2.0, "192.168.1.77", client_ip="192.168.1.81",
                   mac="de:ad:be:ef:00:01")


def _name_poisoning(s):
    for i in range(4):
        _llmnr_response(s, 1 + i * 0.1, "192.168.1.66", f"fileserver{i}")


def _beaconing(s):
    for i in range(12):
        s.tcp(1 + i * 20.0, LOCAL, s.next_port(), REMOTE, 8443, 2, seq=5_000 + i)


def _dns_tunnel(s):
    letters = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(35):
        label = "".join(s.random.choice(letters) for _ in range(44))
        s.dns(1 + i * 0.3, "192.168.1.50", f"{label}.sync-cache.example",
              rcode=3 * (i % 9 == 0))


def _dga(s):
    for i in range(22):
        s.dns(1 + i * 0.1, "192.168.1.50", f"host.nxd{i}.test", rcode=3)


def _icmp_tunnel(s):
    for i in range(30):
        _icmp_echo(s, 1 + i * 0.1, LOCAL, REMOTE, seq=i, payload=bytes([i & 0xFF]) * 150)


def _cryptomining(s):
    port = s.next_port()
    s.tcp(1.0, LOCAL, port, REMOTE, 4444, 2, seq=2000)
    s.tcp(1.01, REMOTE, 4444, LOCAL, port, 18)
    s.tcp(1.02, LOCAL, port, REMOTE, 4444, 16)
    s.tcp(1.03, LOCAL, port, REMOTE, 4444, 24,
          b'{"id":1,"method":"mining.subscribe","params":["cpuminer/2.5"]}\n')


def _exfiltration(s):
    s.session(1.0, LOCAL, REMOTE, 8443, 61_000_000, 240_000, seconds=70)


def _cleartext_login(s):
    s.session(1.0, LOCAL, "198.51.100.40", 80, 500, 9_000,
              b"GET /admin HTTP/1.1\r\nHost: site.example\r\n"
              b"Authorization: Basic ZGVtbzpkZW1v\r\n\r\n")


def _legacy_tls(s):
    _tls_session(s, 1.0, LOCAL, "203.0.113.70", 0x0301)  # TLS 1.0


def _wifi_deauth(s):
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    for i in range(25):
        s.air(1 + i * 0.1, 12, "ff:ff:ff:ff:ff:ff", "24:a4:3c:10:20:30",
              "24:a4:3c:10:20:30", b"\x07\0")


def _evil_twin(s):
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    s.beacon(1.0, "00:c0:ca:66:66:66", "Hearth", False)  # same name, open


def _wifi_karma(s):
    for i in range(6):
        _probe_response(s, 1 + i * 0.1, "66:66:66:66:66:66", f"FreeWifi{i}")


def _wifi_beacon_flood(s):
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    for i in range(105):
        bssid = "02:00:00:%02x:%02x:%02x" % (i >> 16 & 0xFF, i >> 8 & 0xFF, i & 0xFF)
        s.beacon(31 + i * 0.1, bssid, f"Flood{i}", False)


# -- negative / near-threshold builders ------------------------------------- #

def _benign_browsing(s):
    """Ordinary HTTPS browsing and a steady IoT check-in -- no attack."""
    for i in range(6):
        site = ["github.com", "en.wikipedia.org", "api.spotify.com"][i % 3]
        ip = f"198.51.100.{10 + i % 3}"
        s.dns(1 + i * 3, LOCAL, site, ip)
        s.session(1.2 + i * 3, LOCAL, ip, 443, 3000, 200_000,
                  client_hello(site), 1.5)


def _benign_dhcp_mdns(s):
    for i, who in enumerate(("laptop", "phone", "tv", "printer")):
        s.dhcp(0.5 + i * 0.6, who)


def _port_scan_below(s):
    for i, port in enumerate(range(10000, 10010)):  # 10 ports < 15
        s.tcp(1 + i * 0.1, LOCAL, s.next_port(), "192.168.1.50", port, 2, seq=70 + i)


def _port_scan_answered(s):
    """15 ports, but the host answers every one -- a client, not a scanner."""
    for i, port in enumerate(range(10000, 10016)):
        port_ = s.next_port()
        s.tcp(1 + i * 0.1, LOCAL, port_, "192.168.1.50", port, 2, seq=90 + i)
        s.tcp(1.02 + i * 0.1, "192.168.1.50", port, LOCAL, port_, 18)


def _host_sweep_below(s):
    for i in range(10):  # 10 hosts < 12
        s.tcp(1 + i * 0.1, LOCAL, s.next_port(), f"192.168.1.{40 + i}", 22, 2,
              seq=60 + i)


def _brute_force_below(s):
    for i in range(10):  # 10 logins < 12
        s.session(1 + i * 0.6, LOCAL, "192.168.1.50", 22, 1800, 2400, b"SSH\r\n", 0.3)


def _stealth_below(s):
    for i, port in enumerate(range(100, 104)):  # 4 ports < 5
        s.tcp(1 + i * 0.1, LOCAL, 40000 + i, "192.168.1.50", port, 3)


def _udp_scan_below(s):
    for i in range(10):  # 10 unreachables < 12
        _icmp_unreachable_udp(s, 1 + i * 0.1, "192.168.1.50", LOCAL, 1000 + i)


def _host_discovery_below(s):
    for i in range(10):  # 10 echoes < 12
        _icmp_echo(s, 1 + i * 0.1, LOCAL, f"192.168.1.{50 + i}")


def _icmp_echo_replies(s):
    """Replies, not requests -- a reachable network, not a sweep."""
    for i in range(14):
        segment = struct.pack("!BBHHH", 0, 0, 0, 1, 1)  # type 0 = echo reply
        s.ip(1 + i * 0.1, f"192.168.1.{50 + i}", LOCAL, 1, segment)


def _syn_flood_below(s):
    for i in range(100):  # 100 SYNs < 150
        s.tcp(1 + i * 0.01, LOCAL, 40000 + i, "192.168.1.50", 80, 2, seq=3_000 + i)


def _dns_tunnel_benign(s):
    """Many short CDN-style lookups under one domain -- not tunnelling."""
    for i in range(40):
        s.dns(1 + i * 0.3, LOCAL, f"img{i}.cdn.example", f"198.51.100.{i % 200}")


def _dga_below(s):
    for i in range(15):  # 15 NXDOMAIN < 20
        s.dns(1 + i * 0.1, "192.168.1.50", f"host.nxd{i}.test", rcode=3)


def _dga_reverse(s):
    """NXDOMAIN on reverse (.arpa) lookups is ignored by the rule."""
    for i in range(25):
        s.dns(1 + i * 0.1, "192.168.1.50", f"{i}.1.168.192.in-addr.arpa", rcode=3)


def _icmp_tunnel_small(s):
    """Normal fixed-size pings repeating the same payload."""
    for i in range(30):
        _icmp_echo(s, 1 + i * 0.1, LOCAL, REMOTE, seq=i, payload=b"\x00" * 32)


def _beaconing_jittery(s):
    gaps = [20, 3, 41, 7, 33, 2, 55, 9, 18, 4, 60]
    t = 1.0
    for i, gap in enumerate(gaps):
        s.tcp(t, LOCAL, s.next_port(), REMOTE, 8443, 2, seq=6_000 + i)
        t += gap


def _exfiltration_balanced(s):
    """A big transfer that also downloads a lot -- a sync, not exfiltration."""
    s.session(1.0, LOCAL, REMOTE, 443, 61_000_000, 40_000_000, seconds=70)


def _lateral_below(s):
    for i in range(3):  # 3 admin hosts < 5
        s.session(1 + i * 0.5, LOCAL, f"192.168.1.{40 + i}", 3389, 1800, 2400, b"x",
                  0.2)


def _name_poisoning_below(s):
    for i in range(2):  # 2 names < 3
        _llmnr_response(s, 1 + i * 0.1, "192.168.1.66", f"fileserver{i}")


def _single_dhcp(s):
    _dhcp_ack_from(s, 1.0, "192.168.1.1")


def _arp_handover(s):
    """A device takes over an address the old owner stopped using -- not spoofing."""
    s.arp(0.3, "24:a4:3c:10:20:01", "192.168.1.1", "192.168.1.1")
    # The original owner is silent for over two minutes before the new claim.
    for i in range(5):
        s.arp(200 + i * 2, "b8:27:eb:77:77:77", "192.168.1.90", "192.168.1.90")


def _wifi_deauth_below(s):
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    for i in range(15):  # 15 deauths < 20 (an AP reboot burst)
        s.air(1 + i * 0.1, 12, "ff:ff:ff:ff:ff:ff", "24:a4:3c:10:20:30",
              "24:a4:3c:10:20:30", b"\x07\0")


def _evil_twin_benign(s):
    """Two radios advertise the same name, both properly secured."""
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    s.beacon(1.0, "24:a4:3c:10:20:31", "Hearth", True)


def _wifi_karma_below(s):
    for i in range(4):  # 4 names < 5
        _probe_response(s, 1 + i * 0.1, "66:66:66:66:66:66", f"FreeWifi{i}")


def _wifi_beacon_flood_below(s):
    s.beacon(0.0, "24:a4:3c:10:20:30", "Hearth", True)
    for i in range(40):  # 40 new APs < 100
        bssid = "02:00:01:%02x:%02x:%02x" % (i >> 16 & 0xFF, i >> 8 & 0xFF, i & 0xFF)
        s.beacon(31 + i * 0.1, bssid, f"Nearby{i}", True)


def _legacy_tls_modern(s):
    _tls_session(s, 1.0, LOCAL, "203.0.113.70", 0x0304)  # TLS 1.3


def _cryptomining_benign(s):
    port = s.next_port()
    s.tcp(1.0, LOCAL, port, REMOTE, 8080, 2, seq=2000)
    s.tcp(1.01, REMOTE, 8080, LOCAL, port, 18)
    s.tcp(1.02, LOCAL, port, REMOTE, 8080, 16)
    s.tcp(1.03, LOCAL, port, REMOTE, 8080, 24,
          b'{"id":1,"method":"status.query","params":[]}\n')


def _cleartext_login_https(s):
    s.session(1.0, LOCAL, "198.51.100.40", 443, 3000, 9_000,
              client_hello("site.example"), 1.0)


def _blocklist_clean(s):
    s.dns(1.0, LOCAL, "login.good.example", answer="203.0.113.5")


# -- full-capture integration scenarios (the shipped demo) ------------------ #

DEMO_ATTACKS = frozenset({
    "host_sweep", "port_scan", "brute_force", "beaconing", "dns_tunnel",
    "exfiltration", "arp_spoof", "evil_twin", "wifi_deauth", "cleartext_login",
})


def build_scenarios() -> list[Scenario]:
    attacks = [
        _s("port_scan", "attack", {"port_scan"},
           "One host probes 20 unanswered TCP ports on another.", _port_scan),
        _s("stealth_scan", "attack", {"stealth_scan"},
           "SYN+FIN probes to six ports, which normal software never sends.",
           _stealth_scan),
        _s("udp_scan", "attack", {"udp_scan"},
           "Fourteen closed-UDP-port replies come back to one host.", _udp_scan),
        _s("host_sweep", "attack", {"host_sweep"},
           "One host tries SSH on fifteen addresses, none answering.", _host_sweep),
        _s("host_discovery", "attack", {"host_discovery"},
           "One host pings fourteen addresses on the LAN.", _host_discovery),
        _s("brute_force", "attack", {"brute_force"},
           "Fourteen short SSH sessions to one server.", _brute_force),
        _s("lateral_movement", "attack", {"lateral_movement"},
           "Remote-desktop logins to six machines from one host.", _lateral_movement),
        _s("syn_flood", "attack", {"syn_flood"},
           "175 half-open connections to one port from one source.", _syn_flood),
        _s("arp_spoof", "attack", {"arp_spoof"},
           "A device repeatedly claims the router's address while it is alive.",
           _arp_spoof),
        _s("rogue_dhcp", "attack", {"rogue_dhcp"},
           "A second DHCP server hands out settings.", _rogue_dhcp),
        _s("name_poisoning", "attack", {"name_poisoning"},
           "One device answers LLMNR for four names that are not its own.",
           _name_poisoning),
        _s("beaconing", "attack", {"beaconing"},
           "Clockwork 20-second check-ins to one remote port.", _beaconing),
        _s("dns_tunnel", "attack", {"dns_tunnel"},
           "Long random labels under one domain.", _dns_tunnel),
        _s("dga", "attack", {"dga"},
           "Lookups for 22 domains that do not exist.", _dga),
        _s("icmp_tunnel", "attack", {"icmp_tunnel"},
           "Thirty pings carrying changing data to a remote host.", _icmp_tunnel),
        _s("cryptomining", "attack", {"cryptomining"},
           "A Stratum mining handshake to a remote pool.", _cryptomining),
        _s("exfiltration", "attack", {"exfiltration"},
           "A 61 MB upload to a remote host with little download.", _exfiltration),
        _s("cleartext_login", "attack", {"cleartext_login"},
           "HTTP Basic credentials sent without encryption.", _cleartext_login),
        _s("legacy_tls", "attack", {"legacy_tls"},
           "A server negotiates TLS 1.0.", _legacy_tls),
        _s("wifi_deauth", "attack", {"wifi_deauth"},
           "Twenty-five forged disconnect frames hit one access point.",
           _wifi_deauth),
        _s("evil_twin", "attack", {"evil_twin"},
           "An open access point copies a secured network's name.", _evil_twin),
        _s("wifi_karma", "attack", {"wifi_karma"},
           "One access point answers to six different network names.", _wifi_karma),
        _s("wifi_beacon_flood", "attack", {"wifi_beacon_flood"},
           "Over a hundred new access points appear at once.", _wifi_beacon_flood),
    ]
    benign = [
        _s("benign_browsing", "benign", set(),
           "Ordinary HTTPS browsing.", _benign_browsing),
        _s("benign_dhcp_mdns", "benign", set(),
           "Devices joining the network over DHCP.", _benign_dhcp_mdns),
        _s("port_scan_below", "boundary", set(),
           "Ten ports, below the distinct-port threshold.", _port_scan_below),
        _s("port_scan_answered", "boundary", set(),
           "Fifteen ports that all answer -- a client, not a scan.",
           _port_scan_answered),
        _s("host_sweep_below", "boundary", set(),
           "Ten hosts, below the distinct-host threshold.", _host_sweep_below),
        _s("brute_force_below", "boundary", set(),
           "Ten SSH logins, below the attempt threshold.", _brute_force_below),
        _s("stealth_below", "boundary", set(),
           "Four odd-flag probes, below the port threshold.", _stealth_below),
        _s("udp_scan_below", "boundary", set(),
           "Ten unreachable replies, below the port threshold.", _udp_scan_below),
        _s("host_discovery_below", "boundary", set(),
           "Ten pings, below the host threshold.", _host_discovery_below),
        _s("icmp_echo_replies", "boundary", set(),
           "Echo replies from the network, not requests.", _icmp_echo_replies),
        _s("syn_flood_below", "boundary", set(),
           "A hundred half-open connections, below the flood threshold.",
           _syn_flood_below),
        _s("dns_tunnel_benign", "benign", set(),
           "Many short CDN lookups under one domain.", _dns_tunnel_benign),
        _s("dga_below", "boundary", set(),
           "Fifteen missing domains, below the threshold.", _dga_below),
        _s("dga_reverse", "boundary", set(),
           "Missing reverse-DNS lookups, which the rule ignores.", _dga_reverse),
        _s("icmp_tunnel_small", "benign", set(),
           "Normal pings repeating a fixed payload.", _icmp_tunnel_small),
        _s("beaconing_jittery", "benign", set(),
           "Connections at irregular intervals.", _beaconing_jittery),
        _s("exfiltration_balanced", "benign", set(),
           "A large upload matched by a large download -- a sync.",
           _exfiltration_balanced),
        _s("lateral_below", "boundary", set(),
           "Admin logins to three hosts, below the threshold.", _lateral_below),
        _s("name_poisoning_below", "boundary", set(),
           "LLMNR answers for two names, below the threshold.",
           _name_poisoning_below),
        _s("single_dhcp", "benign", set(),
           "A single, legitimate DHCP server.", _single_dhcp),
        _s("arp_handover", "benign", set(),
           "An address reused after the old owner went silent.", _arp_handover),
        _s("wifi_deauth_below", "boundary", set(),
           "Fifteen disconnect frames, an access-point reboot burst.",
           _wifi_deauth_below),
        _s("evil_twin_benign", "benign", set(),
           "Two radios share a name, both properly secured.", _evil_twin_benign),
        _s("wifi_karma_below", "boundary", set(),
           "Probe answers for four names, below the threshold.", _wifi_karma_below),
        _s("wifi_beacon_flood_below", "boundary", set(),
           "Forty new access points, below the flood threshold.",
           _wifi_beacon_flood_below),
        _s("legacy_tls_modern", "benign", set(),
           "A server negotiates TLS 1.3.", _legacy_tls_modern),
        _s("cryptomining_benign", "benign", set(),
           "Ordinary JSON with no mining protocol.", _cryptomining_benign),
        _s("cleartext_login_https", "benign", set(),
           "A login carried inside TLS.", _cleartext_login_https),
        _s("blocklist_clean", "benign", set(),
           "A lookup for a domain that is not on the blocklist.", _blocklist_clean,
           blocklist=["evil.example"]),
        _s("blocklist", "attack", {"blocklist"},
           "A lookup for a blocked domain.",
           lambda s: s.dns(1.0, LOCAL, "login.evil.example", answer="203.0.113.5"),
           blocklist=["evil.example"]),
    ]
    integration = [
        Scenario("demo_full_attacks", "attack", DEMO_ATTACKS,
                 "The shipped demo break-in: ten attacks in one capture.",
                 lambda s: None),
        Scenario("demo_full_benign", "benign", frozenset({"cleartext_login"}),
                 "The demo's background traffic only (a printer uses HTTP Basic auth).",
                 lambda s: None),
    ]
    scenarios = attacks + benign + integration
    names = [scenario.name for scenario in scenarios]
    if len(names) != len(set(names)):
        raise ValueError("scenario names must be unique")
    for scenario in scenarios:
        unknown = scenario.expected - set(RULES)
        if unknown:
            raise ValueError(f"{scenario.name}: unknown categories {unknown}")
    return scenarios


# Integration scenarios reuse the real demo scene rather than a Studio build.
_DEMO_FRAMES = {
    "demo_full_attacks": lambda: scene(attacks=True),
    "demo_full_benign": lambda: scene(attacks=False),
}


def _scenario_frames(scenario: Scenario) -> list[Frame]:
    if scenario.name in _DEMO_FRAMES:
        return _DEMO_FRAMES[scenario.name]()
    return scenario.frames()


# --------------------------------------------------------------------------- #
# Running and scoring
# --------------------------------------------------------------------------- #

def detected_types(frames: list[Frame], engine_kwargs: dict | None = None) -> set:
    engine = Engine(simulated=True, **(engine_kwargs or {}))
    engine.feed_many(frames)
    engine.finished = True
    report = engine.snapshot()
    return {alert["type"] for alert in report["alerts"]
            if isinstance(alert.get("type"), str)}


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def metrics_from_counts(tp, fp, fn, tn) -> dict:
    return {
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
    }


def evaluate(samples: list[tuple[str, str, frozenset, set]]) -> dict:
    """``samples`` is (name, kind, expected, observed) per capture."""
    per_capture = [
        {
            "name": name,
            "kind": kind,
            "expected": sorted(expected),
            "observed": sorted(observed),
            # The capture matches when the categories it was labelled with are
            # exactly those detected (restricted to the ones we score).
            "match": expected == observed & _SCORED,
        }
        for name, kind, expected, observed in samples
    ]
    rules = []
    for category in CATEGORIES:
        tp = fp = fn = tn = 0
        for _name, _kind, expected, observed in samples:
            want = category in expected
            got = category in observed
            if want and got:
                tp += 1
            elif got:
                fp += 1
            elif want:
                fn += 1
            else:
                tn += 1
        rules.append({
            "category": category,
            "title": RULES[category].title,
            "confusion": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
            "metrics": metrics_from_counts(tp, fp, fn, tn),
        })
    totals = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for rule in rules:
        for key in totals:
            totals[key] += rule["confusion"][key]
    return {
        "basis": "synthetic" if not any(s[1] == "external" for s in samples)
        else "external",
        "capture_count": len(samples),
        "category_count": len(CATEGORIES),
        "unexercised": UNEXERCISED,
        "rules": rules,
        "overall": {"confusion": totals, "metrics": metrics_from_counts(
            totals["TP"], totals["FP"], totals["FN"], totals["TN"])},
        "captures": per_capture,
    }


def evaluate_synthetic(scenarios: list[Scenario] | None = None) -> dict:
    scenarios = build_scenarios() if scenarios is None else scenarios
    samples = [
        (scenario.name, scenario.kind, scenario.expected,
         detected_types(_scenario_frames(scenario), scenario.engine_kwargs))
        for scenario in scenarios
    ]
    return evaluate(samples)


def evaluate_external(directory: Path) -> dict:
    """Score a directory of real captures labelled by a ``labels.json`` manifest.

    ``labels.json`` maps each capture's file name to a list of expected category
    names (``[]`` for a clean benign capture). Captures are read as data; nothing
    from the directory is imported or executed.
    """
    directory = Path(directory)
    manifest_path = directory / "labels.json"
    if not manifest_path.is_file():
        raise SystemExit(f"no labels.json in {directory}")
    manifest = json.loads(manifest_path.read_text("utf-8"))
    samples = []
    for file_name, labels in manifest.items():
        path = directory / file_name
        if not path.is_file():
            raise SystemExit(f"labelled capture missing: {path}")
        expected = frozenset(labels)
        unknown = expected - set(RULES)
        if unknown:
            raise SystemExit(f"{file_name}: unknown categories {sorted(unknown)}")
        frames = list(CaptureReader(path))
        samples.append((file_name, "external", expected, detected_types(frames)))
    if not samples:
        raise SystemExit(f"labels.json in {directory} is empty")
    return evaluate(samples)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def _rate(value: float | None) -> str:
    return "  N/A" if value is None else f"{value:5.3f}"


def format_text(report: dict) -> str:
    lines = [
        f"Airwire detection evaluation ({report['basis']} corpus)",
        f"Captures: {report['capture_count']}   "
        f"Categories scored: {report['category_count']}",
        "Metrics describe this corpus only, not operational accuracy.",
        "",
        f"{'category':22} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3}  "
        f"{'prec':>5} {'recall':>6} {'FPR':>5}",
    ]
    for rule in report["rules"]:
        confusion, metrics = rule["confusion"], rule["metrics"]
        lines.append(
            f"{rule['category']:22} "
            f"{confusion['TP']:>3} {confusion['FP']:>3} {confusion['FN']:>3} "
            f"{confusion['TN']:>3}  "
            f"{_rate(metrics['precision'])} {_rate(metrics['recall'])} "
            f"{_rate(metrics['false_positive_rate'])}"
        )
    overall = report["overall"]
    confusion, metrics = overall["confusion"], overall["metrics"]
    lines += [
        "",
        f"{'OVERALL':22} {confusion['TP']:>3} {confusion['FP']:>3} "
        f"{confusion['FN']:>3} {confusion['TN']:>3}  "
        f"{_rate(metrics['precision'])} {_rate(metrics['recall'])} "
        f"{_rate(metrics['false_positive_rate'])}",
    ]
    if report["unexercised"]:
        lines += ["", "Not scored offline:"]
        for category, reason in report["unexercised"].items():
            lines.append(f"  {category}: {reason}")
    mismatches = [capture for capture in report["captures"] if not capture["match"]]
    if mismatches:
        lines += ["", "Capture mismatches (findings, not auto-tuned away):"]
        for capture in mismatches:
            lines.append(
                f"  {capture['name']}: expected {capture['expected']}, "
                f"observed {capture['observed']}"
            )
    return "\n".join(lines)


def export_captures(scenarios: list[Scenario], directory: Path) -> list[Path]:
    """Write each synthetic capture as a PCAPNG for inspection in Wireshark."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for scenario in scenarios:
        path = directory / f"{scenario.name}.pcapng"
        with path.open("xb"):
            pass
        path.unlink()
        write_pcapng(path, _scenario_frames(scenario))
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--captures", type=Path, metavar="DIR",
                        help="score real captures from DIR using DIR/labels.json")
    parser.add_argument("--export-dir", type=Path, metavar="DIR",
                        help="write the synthetic captures as PCAPNG for inspection")
    args = parser.parse_args(argv)

    if args.captures is not None:
        report = evaluate_external(args.captures)
    else:
        scenarios = build_scenarios()
        if args.export_dir is not None:
            export_captures(scenarios, args.export_dir)
        report = evaluate_synthetic(scenarios)

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_text(report))
    # Non-zero exit when any capture's observed categories differ from its labels,
    # so the harness is usable as a regression check.
    return int(any(not capture["match"] for capture in report["captures"]))


if __name__ == "__main__":
    raise SystemExit(main())
