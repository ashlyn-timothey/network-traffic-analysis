"""Asks every device on the local network who it is.

Unlike the rest of Airwire this sends traffic, so it only runs when someone asks for
it, and only on private address ranges. It never tries to sign in to anything. The
replies come from devices nobody has vouched for, so they're treated as hostile text.
"""

import concurrent.futures as futures
import html
import http.client
import ipaddress
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import nearby
from .apps import parse_dns
from .names import clean, device_name, service_name

PORTS = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 587,
         631, 993, 995, 1883, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 5984, 6379,
         7000, 8008, 8009, 8080, 8081, 8123, 8443, 8883, 9000, 9100, 9200, 11211,
         27017, 32400, 49152, 62078)
_LABELS = {5000: "Web page or AirPlay", 7000: "AirPlay", 8008: "Cast", 8009: "Cast",
           8123: "Home Assistant", 62078: "iPhone or iPad sync", 2375: "Docker",
           49152: "UPnP", 32400: "Plex", 9100: "Printer control", 5984: "CouchDB"}
# Web ports where a bare HTTP HEAD is safe. TLS ports are read passively, never probed.
_HTTP_PROBE = {80, 631, 3000, 5000, 7000, 8008, 8080, 8081, 8123, 9000, 32400, 49152}
# Open ports worth a plain-language note. These are observations, never proof of a hole.
_EXPOSED = {
    23: ("high", "Telnet is open",
         "Telnet controls this device with no encryption, so anyone on the network can "
         "read the password. Turn it off and use SSH instead."),
    21: ("medium", "FTP is open",
         "FTP sends files and passwords without encryption. Use SFTP, or turn it off if "
         "nothing needs it."),
    3389: ("medium", "Remote Desktop is open",
           "Windows Remote Desktop (RDP) can be reached. Give it a strong password and "
           "never forward it to the internet."),
    5900: ("medium", "Screen sharing is open",
           "VNC lets someone see and control the screen. Check it has a password and is "
           "meant to be on."),
    445: ("medium", "Windows file sharing is open",
          "Make sure shared folders need a password and aren't reachable from outside "
          "your network."),
    139: ("low", "Old Windows networking is open",
          "NetBIOS is dated and leaks device names. Turn it off if nothing old needs it."),
    6379: ("high", "A database (Redis) is open",
           "Redis often starts with no password. Check it can't be read without one."),
    3306: ("medium", "A database (MySQL) is open",
           "Make sure it needs a password and isn't reachable from the internet."),
    5432: ("medium", "A database (PostgreSQL) is open",
           "Make sure it needs a password and isn't reachable from the internet."),
    27017: ("high", "A database (MongoDB) is open",
            "MongoDB has shipped with no password by default. Check it isn't open to all."),
    11211: ("medium", "A cache (memcached) is open",
            "memcached has no password and has been abused to amplify attacks. Keep it on "
            "localhost."),
    2375: ("high", "Docker control is open",
           "An open Docker port usually means full control of the machine with no "
           "password. Close it."),
    9200: ("medium", "A search database (Elasticsearch) is open",
           "These have leaked data when left open. Check it needs a password."),
    1883: ("low", "Smart-home messaging (MQTT) is open",
           "Check that your smart-home hub needs a password here."),
    9100: ("low", "Printer control is open",
           "Raw printing is normal for a printer, but odd on anything else."),
}
_ASK = (
    "_services._dns-sd._udp", "_airplay._tcp", "_raop._tcp", "_googlecast._tcp",
    "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_hap._tcp",
    "_spotify-connect._tcp", "_smb._tcp", "_ssh._tcp", "_workstation._tcp",
    "_http._tcp", "_companion-link._tcp", "_device-info._tcp",
    "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_sonos._tcp", "_rtsp._tcp")
_FEATURES = {
    "_airplay": "AirPlay", "_raop": "AirPlay audio", "_googlecast": "Google Cast",
    "_ipp": "Printing", "_ipps": "Printing", "_printer": "Printing",
    "_pdl-datastream": "Printing", "_hap": "HomeKit", "_smb": "File sharing",
    "_spotify-connect": "Spotify Connect", "_ssh": "SSH", "_http": "Web page",
    "_sonos": "Sonos", "_androidtvremote2": "Android TV", "_amzn-wplay": "Fire TV",
    "_rtsp": "Video stream"}
# These carry a name people gave the device. Others often hold serial numbers.
_FRIENDLY = ("_airplay", "_googlecast", "_ipp", "_ipps", "_hap", "_smb",
             "_companion-link", "_androidtvremote2")


@dataclass
class Found:
    ip: str
    mac: str | None = None
    names: dict = field(default_factory=dict)
    hints: set = field(default_factory=set)
    maker: str | None = None
    model: str | None = None
    ports: dict = field(default_factory=dict)
    banners: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    features: set = field(default_factory=set)
    ms: int | None = None


def _add_name(found: Found, source: str, text) -> None:
    if name := device_name(text):
        found.names[source] = name


def _question(name: str, kind=12, unicast=True) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return labels + b"\0" + struct.pack("!HH", kind, 0x8001 if unicast else 1)


def _query(names) -> bytes:
    return struct.pack("!6H", 0, 0, len(names), 0, 0, 0) + b"".join(
        _question(name) for name in names)


def reverse_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def read_mdns(data: bytes, found: Found) -> None:
    message = parse_dns(data)
    if message is None or not message.response:
        return
    for owner, kind, value in message.answers:
        if kind in (1, 28) and value == found.ip and owner.endswith(".local"):
            _add_name(found, "mdns", owner[:-6])
        elif kind == 12 and value and owner == reverse_name(found.ip):
            _add_name(found, "mdns", value.removesuffix(".local"))
        elif kind == 12 and value and owner.startswith("_"):
            service = value if owner.startswith("_services.") else owner
            head = service.split(".")[0]
            found.hints.add(clean(service).lower())
            if head in _FEATURES:
                found.features.add(_FEATURES[head])
            if head in _FRIENDLY and not owner.startswith("_services."):
                given = value.split("._")[0]
                # Cast names end in a long identifier that means nothing to people.
                given = re.sub(r"-[0-9a-f]{12,}$", "", given)
                if "given" not in found.names:
                    _add_name(found, "given", given)
        elif kind == 16 and value:
            facts = dict(part.split("=", 1) for part in value if "=" in part)
            if name := facts.get("fn"):
                _add_name(found, "given", name)
            model = facts.get("md") or facts.get("ty") or facts.get("model") \
                or facts.get("am")
            if model and not found.model and re.search("[A-Za-z]", model):
                found.model = clean(model)


def read_netbios(data: bytes) -> str | None:
    """The computer name from a NetBIOS node status reply."""
    if len(data) < 57 or not data[2] & 0x80:
        return None
    for index in range(min(data[56], 30)):
        entry = data[57 + index * 18 : 75 + index * 18]
        if len(entry) == 18 and entry[15] == 0 and not entry[16] & 0x80:
            return device_name(entry[:15].decode("ascii", "replace"))
    return None


def read_description(text: str) -> dict:
    """Pick a few fields out of a UPnP description without a full XML parser."""
    result = {}
    for tag in ("friendlyName", "manufacturer", "modelName", "modelNumber"):
        match = re.search(rf"<{tag}>([^<]{{1,300}})</{tag}>", text)
        if match and (value := clean(html.unescape(match[1]))):
            result[tag] = value
    return result


def _describe(location: str, found: Found) -> None:
    url = urlsplit(location)
    # A reply may point anywhere. Only ever follow it back to the device that sent it.
    if url.scheme != "http" or url.hostname != found.ip:
        return
    link = http.client.HTTPConnection(found.ip, url.port or 80, timeout=2)
    try:
        link.request("GET", (url.path or "/") + (f"?{url.query}" if url.query else ""))
        text = link.getresponse().read(200_000).decode("utf-8", "replace")
    finally:
        link.close()
    facts = read_description(text)
    if "friendlyName" in facts:
        _add_name(found, "ssdp", facts["friendlyName"])
    found.maker = facts.get("manufacturer") or found.maker
    model = " ".join(dict.fromkeys(
        facts[k] for k in ("modelName", "modelNumber") if k in facts))
    found.model = found.model or model or None
    found.hints.update(value.lower() for value in facts.values())


def _multicast(address: str, devices, lock, stop_at: float) -> list[tuple[str, str]]:
    """Ask the whole network at once by mDNS and SSDP, then collect the replies."""
    places, search = [], (
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n').encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                        socket.inet_aton(address))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind((address, 0))
        sock.settimeout(0.2)
        asked = 0
        while time.monotonic() < stop_at:
            if asked < 2 and time.monotonic() > stop_at - (4.5 - asked * 1.5):
                asked += 1
                for start in range(0, len(_ASK), 5):
                    names = [f"{name}.local" for name in _ASK[start : start + 5]]
                    sock.sendto(_query(names), ("224.0.0.251", 5353))
                sock.sendto(search, ("239.255.255.250", 1900))
            try:
                data, (ip, port) = sock.recvfrom(9000)
            except (TimeoutError, ConnectionError):
                continue
            if ip == address:
                continue
            if port == 5353:
                with lock:
                    if len(devices) < 1024:
                        read_mdns(data, devices.setdefault(ip, Found(ip)))
            elif match := re.search(rb"(?im)^location:\s*(\S+)", data):
                place = (ip, match[1].decode("ascii", "replace"))
                if place not in places and len(places) < 200:
                    places.append(place)
    return places


def _ping(ip: str) -> int | None:
    windows = sys.platform == "win32"
    command = ["ping", "-n", "1", "-w", "900", ip] if windows else [
        "ping", "-c", "1", "-W", "900" if sys.platform == "darwin" else "1", ip]
    options = {"creationflags": 0x08000000} if windows else {}
    try:
        out = subprocess.run(command, capture_output=True, timeout=4, **options).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    # Works in every language: only a real reply has both a TTL and a time.
    match = re.search(rb"[=<]\s*([\d.,]+)\s*ms", out)
    if not match or b"ttl=" not in out.lower():
        return None
    return round(float(match[1].replace(b",", b".")))


def _ask_directly(ip: str) -> tuple[str | None, bytes | None]:
    """NetBIOS name, and a reverse mDNS lookup sent straight to the device."""
    status = struct.pack("!6H", 0x4157, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 \
        + b"\0" + struct.pack("!HH", 33, 1)
    name = reply = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.2)
        sock.sendto(status, (ip, 137))
        sock.sendto(_query([reverse_name(ip)]), (ip, 5353))
        for _ in range(4):
            try:
                data, (sender, port) = sock.recvfrom(9000)
            except ConnectionError:
                continue  # Windows reports a closed port this way
            except OSError:
                break
            if sender == ip and port == 137:
                name = read_netbios(data)
            elif sender == ip and port == 5353:
                reply = data
    return name, reply


def read_banner(port: int, raw: bytes) -> str:
    """One short, printable line naming a service. Device-controlled, so untrusted."""
    if not raw:
        return ""
    text = raw.decode("latin-1", "replace")
    if port in _HTTP_PROBE or text.startswith("HTTP/"):
        match = re.search(r"(?im)^server:[ \t]*(.+)$", text)
        line = match[1] if match else ""
    else:
        line = text.splitlines()[0] if text.strip() else ""
    return "".join(c for c in line if c.isprintable()).strip()[:60]


def _scan_port(ip: str, port: int) -> str | None:
    """A banner (maybe empty) if the TCP port is open, else None.

    It only reads what a service offers on its own, plus a bare HTTP HEAD on web ports.
    Nothing is sent that could change anything on the device.
    """
    try:
        with socket.create_connection((ip, port), timeout=0.8) as sock:
            sock.settimeout(0.7)
            try:
                if port in _HTTP_PROBE:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode()
                                 + b"\r\nUser-Agent: Airwire\r\nConnection: close\r\n\r\n")
                raw = sock.recv(512)
            except OSError:
                raw = b""
            return read_banner(port, raw)
    except OSError:
        return None


def security_notes(found: "Found") -> list[tuple[str, str, str]]:
    """Plain-language things worth checking, read off the open ports."""
    notes = [note for port, note in _EXPOSED.items() if port in found.ports]
    web = found.ports.keys() & {80, 8080, 8081, 8008}
    if web and not found.ports.keys() & {443, 8443}:
        notes.append((
            "low", "Web page without encryption",
            "This device has a web page on " + ", ".join(f"port {p}" for p in sorted(web))
            + " with no secure (HTTPS) version. Don't type a password into it."))
    if len(found.ports) >= 10:
        notes.append((
            "low", f"Many open ports ({len(found.ports)})",
            "A device offering this many services is worth a closer look, especially if "
            "you don't recognise it."))
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(notes, key=lambda note: order[note[0]])


def _router_name(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        return None
    return None if name == ip else device_name(name.split(".")[0])


def find(address: str, ports=PORTS, wait=5.0) -> list[Found]:
    """Look for every device in the /24 around ``address``. Takes about 15 seconds."""
    network = ipaddress.ip_network(f"{address}/24", strict=False)
    if not network.is_private:
        raise nearby.NearbyError("refusing to search a public address range")
    devices: dict[str, Found] = {}
    lock, places = threading.Lock(), []

    def listen():
        try:
            places.extend(_multicast(address, devices, lock, time.monotonic() + wait))
        except OSError:
            pass  # some networks and VPNs don't allow multicast

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    # Sleeping phones often miss the first call, so ask more than once.
    for _ in range(3):
        nearby.probe_lan(address)
        time.sleep(max(0.1, wait / 3 - 0.2))
    listener.join(wait + 2)
    with lock:
        for ip, mac in nearby.neighbours():
            if ipaddress.ip_address(ip) in network and ip != address:
                devices.setdefault(ip, Found(ip)).mac = mac
        for ip in [ip for ip in devices if ipaddress.ip_address(ip) not in network]:
            del devices[ip]
        found = dict(devices)

    pool = futures.ThreadPoolExecutor(64)
    try:
        jobs = {}
        for ip, device in found.items():
            jobs[pool.submit(_ping, ip)] = ("ping", device, None)
            jobs[pool.submit(_ask_directly, ip)] = ("ask", device, None)
            jobs[pool.submit(_router_name, ip)] = ("router", device, None)
            for port in ports:
                jobs[pool.submit(_scan_port, ip, port)] = ("port", device, port)
        for ip, location in places:
            if ip in found:
                jobs[pool.submit(_describe, location, found[ip])] = ("", None, None)
        done, _ = futures.wait(jobs, timeout=12)
        for job in done:
            what, device, port = jobs[job]
            if job.exception() is not None or (result := job.result()) is None:
                continue
            if what == "ping":
                device.ms = result
            elif what == "router":
                device.names["router"] = result
            elif what == "port":
                device.ports[port] = _LABELS.get(port) or service_name(port, "TCP")
                if result:
                    device.banners[port] = result
            elif what == "ask":
                if result[0]:
                    device.names["netbios"] = result[0]
                    device.hints.add("windows pc")
                if result[1]:
                    read_mdns(result[1], device)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for device in found.values():
        if 62078 in device.ports:
            device.hints.add("iphone or ipad")
        if device.model:
            device.hints.add(device.model.lower())
        device.notes = security_notes(device)
    return sorted(found.values(), key=lambda d: ipaddress.ip_address(d.ip))
