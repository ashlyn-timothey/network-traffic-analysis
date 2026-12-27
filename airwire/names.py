"""Small, honest lookups: services, vendors, site names and device types."""

import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

_SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
    68: "DHCP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "RPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "Printing",
    548: "AFP", 554: "RTSP", 587: "SMTP", 631: "Printing", 636: "LDAPS", 853: "DoT",
    993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server", 1883: "MQTT",
    1900: "SSDP", 2049: "NFS", 3306: "MySQL", 3389: "Remote Desktop", 3478: "STUN",
    5060: "SIP", 5228: "Google push", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 8009: "Cast", 8080: "HTTP",
    8443: "HTTPS", 8883: "MQTT", 9100: "Printing", 27017: "MongoDB", 32400: "Plex",
    51820: "WireGuard"}


def service_name(port: int, proto: str) -> str:
    if port == 443 and proto == "UDP":
        return "QUIC"
    return _SERVICES.get(port, f"{proto}/{port}")


_VENDORS = {
    "Raspberry Pi": "b827eb dca632 e45f01 d83add 28cdc1 2ccf67",
    "VMware": "005056 000c29 000569", "VirtualBox": "080027", "Parallels": "001c42",
    "Hyper-V": "00155d", "QEMU": "525400",
    "Espressif": "240ac4 30aea4 246f28 a4cf12 84f3eb 5ccf7f 18fe34 600194 2cf432",
    "Apple": "000393 001b63 3c0754", "Sonos": "000e58 b8e937 5caafd",
    "Philips Hue": "001788", "Nest": "18b430 641666", "Google": "f4f5d8 546009",
    "Amazon": "44650d fc65de 6837e9 74c246",
    "Ubiquiti": "24a43c 0418d6 788a20 fcecda 802aa8", "TP-Link": "50c7bf 14cc20",
    "Synology": "001132", "QNAP": "245ebe", "Cisco": "00000c",
    "Intel": "001b21 a0369f", "Amcrest": "9c8ecd", "Hikvision": "4419b6 2857be",
    "Dahua": "3cef8c", "Wyze": "2caa8e", "LIFX": "d073d5", "Roku": "b0a737 dc3a5e",
    "Nvidia": "00044b", "Nintendo": "98b6e9 7cbb8a", "Sony Interactive": "00d9d1",
    "Microsoft": "281878", "Brother": "008077 30055c", "Epson": "0026ab",
    "Canon": "001e8f", "HP": "3cd92b", "PC Engines": "000db9", "Alfa": "00c0ca"}
_PREFIXES = {prefix: name for name, text in _VENDORS.items() for prefix in text.split()}
_DATABASES = (
    "/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes",
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
    "C:/Program Files (x86)/Nmap/nmap-mac-prefixes")


_SUFFIX = re.compile(
    r"[\s,.]+(inc|corp|corporate|corporation|co|ltd|limited|llc|gmbh|sas|sa|ag|bv|"
    r"technologies|technology|international|electronics)\.?$", re.I)


def short_maker(name: str) -> str:
    """'Amazon Technologies Inc.' is just Amazon to most people."""
    while (shorter := _SUFFIX.sub("", name).rstrip(" ,.")) != name and shorter:
        name = shorter
    return name


def _from_wireshark() -> dict[str, str]:
    program = shutil.which("tshark") or next((p for p in (
        "C:/Program Files/Wireshark/tshark.exe",
        "/Applications/Wireshark.app/Contents/MacOS/tshark") if Path(p).is_file()), None)
    if program is None:
        return {}
    options = {"creationflags": 0x08000000} if sys.platform == "win32" else {}
    try:
        text = subprocess.run([program, "-G", "manuf"], capture_output=True, timeout=10,
                              **options).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return {}
    makers = {}
    for line in text.splitlines():
        prefix, _, rest = line.partition("\t")
        prefix, name = prefix.strip(), rest.split("\t")[-1].strip()
        if len(prefix) == 8 and name:  # longer ones split a block between makers
            makers[prefix.replace(":", "").lower()] = short_maker(name)
    return makers


@lru_cache(maxsize=1)
def _installed() -> dict[str, str]:
    """Use a full vendor list when Nmap or Wireshark already put one on this machine."""
    for path in _DATABASES:
        try:
            text = Path(path).read_text("utf-8", "replace")
        except OSError:
            continue
        rows = (line.split(" ", 1) for line in text.splitlines() if line[:1] != "#")
        return {row[0].lower(): short_maker(row[1].strip())
                for row in rows if len(row) == 2}
    return _from_wireshark()


def vendor(mac: str | None) -> str | None:
    if not mac:
        return None
    prefix = mac.replace(":", "")[:6]
    known = _PREFIXES.get(prefix) or _installed().get(prefix)
    if known:
        return known
    return "Private address" if int(mac[:2], 16) & 2 else None


def clean(text, limit=80) -> str:
    """One printable line. Device replies can contain anything."""
    text = "".join(c if c.isprintable() else " " for c in str(text))
    return " ".join(text.split())[:limit]


def device_name(text) -> str | None:
    """A usable name, or None for the placeholders some devices send."""
    text = re.sub(r"\\(\d{3})", lambda m: chr(min(int(m[1]), 255)), str(text))
    text = clean(text)
    junk = {"", "none", "null", "unknown", "localhost", "(none)", "android", "default"}
    return None if text.lower() in junk else text


_SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or", "go"}


@lru_cache(maxsize=65536)
def base_domain(name: str) -> str:
    parts = name.lower().rstrip(".").split(".")
    if len(parts) <= 2 or all(part.isdigit() for part in parts):
        return ".".join(parts)
    keep = 3 if len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL else 2
    return ".".join(parts[-keep:])


_KINDS = (
    ("router", r"router|gateway|openwrt|fritz|unifi|freebox|livebox"),
    ("camera", r"\bcam|camera|doorbell|hikvision|dahua|amcrest|wyze|_axis-video"),
    ("printer", r"printer|_ipp|_printer|_pdl|brother|epson|canon|laserjet"),
    ("tv", r"\btv\b|-tv|tv-|roku|chromecast|_googlecast|appletv|bravia|"
           r"firetv|fire tv|android tv|smart ?tv"),
    ("nas", r"\bnas\b|nas-|-nas|synology|qnap|diskstation"),
    ("speaker", r"sonos|homepod|echo|speaker|_spotify-connect"),
    ("phone", r"iphone|android|pixel|galaxy|phone"),
    ("tablet", r"ipad|tablet"),
    ("console", r"nintendo|playstation|xbox|sony interactive"),
    ("smart home", r"_hap|hue|lifx|nest|espressif|thermostat|bulb|plug"),
    ("computer", r"\bmac\b|macbook|laptop|desktop|thinkpad|msft|\bpc\b|\bpc-|imac|raspberry"),
    ("virtual machine", r"vmware|virtualbox|hyper-v|qemu|parallels"),
)


def guess_kind(node, router: bool) -> str | None:
    if not node.local:
        return None
    if router:
        return "router"
    text = " ".join([*node.names.values(), *node.hints, vendor(node.mac) or ""]).lower()
    for kind, pattern in _KINDS:
        if re.search(pattern, text):
            return kind
    return None
