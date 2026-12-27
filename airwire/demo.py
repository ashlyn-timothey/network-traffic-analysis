"""A fictional home network and a scripted break-in, built packet by packet.

Every frame is synthetic. Remote hosts use documentation-only address ranges, so the
demo can never point at a real machine. Bulk data is header-only with a true wire
length, like a capture taken with a short snap length.
"""

import random
import socket
import struct

from .pcapio import Frame

DURATION = 720.0
SSID = "Hearth"
AP = "24:a4:3c:10:20:30"
TWIN = "00:c0:ca:66:66:66"
C2 = "203.0.113.66"

DEVICES = {
    "router": ("192.168.1.1", "24:a4:3c:10:20:01", "home-router"),
    "laptop": ("192.168.1.21", "3c:07:54:21:21:21", "mayas-macbook"),
    "phone": ("192.168.1.22", "d2:44:10:22:22:22", "liams-iphone"),
    "tv": ("192.168.1.30", "b0:a7:37:30:30:30", "living-room-tv"),
    "hue": ("192.168.1.31", "00:17:88:31:31:31", "hue-bridge"),
    "printer": ("192.168.1.40", "00:80:77:40:40:40", "office-printer"),
    "nas": ("192.168.1.50", "00:11:32:50:50:50", "family-nas"),
    "camera": ("192.168.1.60", "2c:aa:8e:60:60:60", "doorbell-cam"),
    "pi": ("192.168.1.77", "b8:27:eb:77:77:77", "raspberrypi"),
}
SITES = {
    "github.com": "198.51.100.10", "en.wikipedia.org": "198.51.100.11",
    "video.netflix.com": "198.51.100.12", "api.spotify.com": "198.51.100.13",
    "gateway.icloud.com": "198.51.100.14", "news.ycombinator.com": "198.51.100.15",
    "www.bbc.co.uk": "198.51.100.16", "time.cloudflare.com": "198.51.100.17",
    "discovery.meethue.com": "198.51.100.18", "api.wyze.com": "198.51.100.19",
    "cdn.jsdelivr.net": "198.51.100.20", "mail.proton.me": "198.51.100.21",
}


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def client_hello(host: str, flavor: int = 0) -> bytes:
    def ext(kind, data):
        return struct.pack("!HH", kind, len(data)) + data

    name = host.encode()
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030][: 7 - flavor % 3]
    body = b"\x03\x03" + bytes(32) + b"\0"
    body += struct.pack("!H", 2 * len(ciphers)) + b"".join(
        struct.pack("!H", c) for c in ciphers) + b"\x01\0"
    extensions = (
        ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
        + ext(10, b"\0\x04\0\x1d\0\x17")
        + ext(13, b"\0\x06\x04\x03\x08\x04\x04\x01")
        + ext(16, b"\0\x0c\x02h2\x08http/1.1")
        + ext(43, b"\x04\x03\x04\x03\x03")
    )
    body += struct.pack("!H", len(extensions)) + extensions
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(shake)) + shake


class Studio:
    """Builds timestamped frames for the scripted scene."""

    def __init__(self, base: float, seed: int = 7):
        self.base, self.random = base, random.Random(seed)
        self.frames: list[Frame] = []
        self.port = 49152
        self.macs = {ip: _mac(mac) for ip, mac, _ in DEVICES.values()}
        self.router_mac = _mac(DEVICES["router"][1])

    def next_port(self) -> int:
        self.port = 49152 + (self.port - 49151) % 16000
        return self.port

    def add(self, t, link, raw, wire=None):
        self.frames.append(Frame(self.base + t, link, raw, wire or len(raw)))

    def ip(self, t, src, dst, proto, segment, extra=0, dmac=None):
        size = 20 + len(segment) + extra
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size, 0, 0x4000, 64, proto, 0,
                             socket.inet_aton(src), socket.inet_aton(dst))
        raw = ((dmac or self.macs.get(dst, self.router_mac))
               + self.macs.get(src, self.router_mac) + b"\x08\0" + header + segment)
        self.add(t, 1, raw, len(raw) + extra)

    def tcp(self, t, src, sport, dst, dport, flags, data=b"", extra=0, seq=1):
        self.ip(t, src, dst, 6, struct.pack(
            "!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 64240, 0, 0) + data, extra)

    def udp(self, t, src, sport, dst, dport, data, extra=0, dmac=None):
        self.ip(t, src, dst, 17, struct.pack(
            "!HHHH", sport, dport, 8 + len(data) + extra, 0) + data, extra, dmac)

    def dns(self, t, client, name, answer=None, rcode=0):
        qname = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
        ident, port = self.random.randrange(65536), self.next_port()
        router = DEVICES["router"][0]
        question = qname + b"\0\x01\0\x01"
        self.udp(t, client, port, router, 53,
                 struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question)
        record = (b"\xc0\x0c\0\x01\0\x01\0\0\x01\x2c\0\x04" + socket.inet_aton(answer)
                  if answer else b"")
        self.udp(t + 0.02, router, 53, client, port, struct.pack(
            "!6H", ident, 0x8180 | rcode, 1, bool(answer), 0, 0) + question + record)

    def session(self, t, src, dst, dport, up=2000, down=20000, first=b"", seconds=1.0):
        """A completed connection. Bulk segments keep headers and a real length."""
        port = self.next_port()
        self.tcp(t, src, port, dst, dport, 2, seq=self.random.randrange(1, 1 << 32))
        self.tcp(t + 0.015, dst, dport, src, port, 18)
        self.tcp(t + 0.02, src, port, dst, dport, 16)
        if first:
            self.tcp(t + 0.03, src, port, dst, dport, 24, first)
        for total, a, ap, b, bp in ((up, src, port, dst, dport),
                                    (down, dst, dport, src, port)):
            pieces = max(1, total // 60000 + 1, min(400, total // 1400))
            for i in range(pieces):
                self.tcp(t + 0.05 + seconds * i / pieces, a, ap, b, bp, 16,
                         extra=min(60000, total // pieces))
        self.tcp(t + 0.1 + seconds, src, port, dst, dport, 17)

    def browse(self, t, who, site, down=80000):
        ip = DEVICES[who][0]
        self.dns(t, ip, site, SITES[site])
        self.session(t + 0.05, ip, SITES[site], 443, 3000, down,
                     client_hello(site, len(who)), self.random.uniform(0.5, 4))

    def arp(self, t, mac, ip, target, op=2):
        raw = (b"\xff" * 6 + _mac(mac) + b"\x08\x06"
               + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _mac(mac)
               + socket.inet_aton(ip) + bytes(6) + socket.inet_aton(target))
        self.add(t, 1, raw)

    def dhcp(self, t, who):
        ip, mac, name = DEVICES[who]
        router = DEVICES["router"][0]

        def packet(op, kind, assigned, options):
            return (struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, 1, 0, 0, bytes(4),
                                socket.inet_aton(assigned), bytes(4), bytes(4))
                    + _mac(mac) + bytes(10 + 64 + 128) + b"\x63\x82\x53\x63"
                    + bytes([53, 1, kind]) + options + b"\xff")

        encoded = name.encode()
        self.macs["0.0.0.0"] = _mac(mac)
        self.udp(t, "0.0.0.0", 68, "255.255.255.255", 67, packet(
            1, 3, "0.0.0.0", bytes([12, len(encoded)]) + encoded), dmac=b"\xff" * 6)
        self.udp(t + 0.05, router, 67, ip, 68, packet(
            2, 5, ip, b"\x36\x04" + socket.inet_aton(router)
            + b"\x03\x04" + socket.inet_aton(router)))

    # 802.11 with a radiotap header carrying channel and signal
    def air(self, t, subtype, a1, a2, a3, body, channel=6, signal=-50):
        tap = struct.pack("<BBHIHHb", 0, 0, 13, 1 << 3 | 1 << 5,
                          2407 + 5 * channel, 0x00A0, signal)
        self.add(t, 127, tap + bytes([subtype << 4, 0, 0, 0]) + _mac(a1) + _mac(a2)
                 + _mac(a3) + b"\0\0" + body)

    def beacon(self, t, bssid, ssid, secure, channel=6, signal=-50):
        name = ssid.encode()
        body = bytes(8) + b"\x64\0" + (b"\x11\0" if secure else b"\x01\0")
        body += bytes([0, len(name)]) + name + bytes([3, 1, channel])
        if secure:
            rsn = bytes.fromhex("0100000fac040100000fac040100000fac020000")
            body += bytes([48, len(rsn)]) + rsn
        self.air(t, 8, "ff:ff:ff:ff:ff:ff", bssid, bssid, body, channel, signal)


def quiet_life(s: Studio, until: float) -> None:
    """Ordinary traffic, including patterns that naive detectors get wrong."""
    rnd = s.random
    joined = ("laptop", "phone", "tv", "hue", "printer", "nas", "camera")
    for i, who in enumerate(joined):
        s.dhcp(0.5 + i * 0.6, who)
        s.arp(0.8 + i * 0.6, DEVICES[who][1], DEVICES[who][0], "192.168.1.1", 1)
    s.arp(0.2, DEVICES["router"][1], "192.168.1.1", "192.168.1.1")
    habits = {
        "laptop": (9, ["github.com", "en.wikipedia.org", "news.ycombinator.com",
                       "www.bbc.co.uk", "cdn.jsdelivr.net", "mail.proton.me"]),
        "phone": (16, ["gateway.icloud.com", "api.spotify.com", "www.bbc.co.uk"]),
        "tv": (11, ["video.netflix.com"]),
        "hue": (70, ["discovery.meethue.com"]),
        "camera": (45, ["api.wyze.com"]),
        "nas": (95, ["time.cloudflare.com"]),
    }
    for who, (every, sites) in habits.items():
        t = 5 + rnd.random() * every
        while t < until:
            down = 6_000_000 if who == "tv" else rnd.randint(20_000, 900_000)
            s.browse(t, who, rnd.choice(sites), down)
            t += rnd.expovariate(1 / every) + 1.5
    # The laptop copies photos to the NAS and prints a page.
    s.session(60, DEVICES["laptop"][0], DEVICES["nas"][0], 445, 18_000_000, 90_000,
              seconds=12)
    s.session(96, DEVICES["laptop"][0], DEVICES["printer"][0], 631, 400_000, 4_000)
    s.session(110, DEVICES["laptop"][0], DEVICES["printer"][0], 80, 500, 9_000,
              b"GET /status HTTP/1.1\r\nHost: 192.168.1.40\r\n"
              b"Authorization: Basic ZGVtbzpkZW1v\r\n\r\n")
    t = 0.0
    while t < until:
        s.beacon(t, AP, SSID, True, 6, rnd.randint(-52, -46))
        s.beacon(t + 0.1, "50:c7:bf:44:55:66", "Flat 12", True, 11,
                 rnd.randint(-79, -72))
        s.beacon(t + 0.2, "14:cc:20:77:88:99", "CoffeeCorner Guest", False, 1,
                 rnd.randint(-84, -78))
        t += 2


def break_in(s: Studio) -> None:
    rnd = s.random
    camera, nas = DEVICES["camera"][0], DEVICES["nas"][0]
    # 1. The camera looks for SSH across the network.
    for i, host in enumerate(range(2, 80)):
        target = f"192.168.1.{host}"
        t, port = 150 + i * 0.25, s.next_port()
        if target != camera:
            s.tcp(t, camera, port, target, 22, 2, seq=rnd.randrange(1, 1 << 32))
            if target == nas:
                s.tcp(t + 0.01, nas, 22, camera, port, 18)
    # 2. It finds the NAS and scans it.
    ports = [*range(1, 400), 445, 548, 5000, 5001, 8080]
    rnd.shuffle(ports)
    for i, dport in enumerate(ports):
        t, port = 186 + i * 0.05, s.next_port()
        s.tcp(t, camera, port, nas, dport, 2, seq=rnd.randrange(1, 1 << 32))
        s.tcp(t + 0.004, nas, dport, camera, port,
              18 if dport in (22, 80, 139, 445, 548, 5000) else 20)
    # 3. Password guessing, then one session that stays.
    for i in range(64):
        s.session(222 + i * 0.7, camera, nas, 22, 1800, 2400, b"SSH-2.0-Go\r\n", 0.3)
    s.session(270, camera, nas, 22, 90_000, 400_000, b"SSH-2.0-Go\r\n", 20)
    # 4. The NAS starts reporting to an address nobody looked up.
    t = 300.0
    while t < DURATION - 4:
        s.session(t, nas, C2, 8443, 700, 500, client_hello("", 2)[:0], 0.2)
        t += 20 + rnd.uniform(-0.6, 0.6)
    # 5. A second channel hides in DNS.
    letters = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(140):
        label = "".join(rnd.choice(letters) for _ in range(44))
        s.dns(420 + i * 0.35, nas, f"{label}.sync-cache.example", rcode=3 * (i % 9 == 0))
    # 6. The photos leave.
    s.session(540, nas, C2, 8443, 61_000_000, 240_000, seconds=70)


def in_the_air(s: Studio) -> None:
    rnd = s.random
    for i in range(160):
        s.air(340 + i * 0.09, 12, "ff:ff:ff:ff:ff:ff", AP, AP, b"\x07\0", 6,
              rnd.randint(-42, -38))
    t = 352.0
    while t < 560:
        s.beacon(t, TWIN, SSID, False, 1, rnd.randint(-40, -36))
        t += 1.0
    # Later, a new device joins and poses as the router.
    pi_ip, pi_mac, _ = DEVICES["pi"]
    router_ip, router_mac, _ = DEVICES["router"]
    s.dhcp(455, "pi")
    s.arp(456, pi_mac, pi_ip, router_ip, 1)
    for i in range(60):
        s.arp(470 + i * 2, pi_mac, router_ip, DEVICES["laptop"][0])
        if i % 5 == 0:
            s.arp(470.8 + i * 2, router_mac, router_ip, DEVICES["laptop"][0])


def scene(base: float = 1_790_000_000.0, attacks: bool = True) -> list[Frame]:
    studio = Studio(base)
    quiet_life(studio, DURATION)
    if attacks:
        break_in(studio)
        in_the_air(studio)
    studio.frames.sort(key=lambda frame: frame.ts)
    return [f for f in studio.frames if f.ts <= base + DURATION]
