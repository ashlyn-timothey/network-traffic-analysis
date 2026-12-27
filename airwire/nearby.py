"""What the operating system already knows: visible Wi-Fi networks and LAN neighbours.

Nothing here needs special hardware or a packet driver. Reading is passive. Only
``probe_lan`` sends anything, and callers must ask for it explicitly.
"""

import ipaddress
import re
import shutil
import socket
import subprocess
import sys
from typing import NamedTuple

MAC = r"[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5}"


class NearbyError(RuntimeError):
    pass


class SeenAp(NamedTuple):
    bssid: str
    ssid: str
    channel: int | None
    signal: int | None
    security: str | None


def _run(*command: str) -> str:
    if shutil.which(command[0]) is None:
        raise NearbyError(f"{command[0]} isn't installed")
    options = {"creationflags": 0x08000000} if sys.platform == "win32" else {}
    try:
        result = subprocess.run(command, capture_output=True, timeout=20, **options)
    except subprocess.TimeoutExpired as exc:
        raise NearbyError(f"{command[0]} didn't answer") from exc
    text = result.stdout.decode("utf-8", "replace")
    if result.returncode:
        detail = (text + result.stderr.decode("utf-8", "replace")).strip()
        raise NearbyError(detail.splitlines()[0] if detail else f"{command[0]} failed")
    return text


def normal_mac(text: str) -> str:
    return ":".join(part.zfill(2) for part in re.split("[:-]", text.lower()))


def wifi_networks() -> list[SeenAp]:
    if sys.platform == "win32":
        return parse_netsh(_run("netsh", "wlan", "show", "networks", "mode=bssid"))
    if sys.platform.startswith("linux"):
        return parse_nmcli(_run(
            "nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi",
            "list"))
    raise NearbyError(
        "macOS hides nearby access points from command-line tools. Use "
        "'airwire live --monitor' there instead.")


def _security(text: str) -> str | None:
    upper = text.upper()
    if not upper or upper in ("--", "OPEN"):
        return "Open"
    if "OWE" in upper or "ENHANCED OPEN" in upper:
        return "OWE"
    if "ENTERPRISE" in upper or "802.1X" in upper:
        return "WPA-Enterprise"
    if "WPA3" in upper and "WPA2" in upper:
        return "WPA2/WPA3"
    for name in ("WPA3", "WPA2", "WPA", "WEP"):
        if name in upper:
            return name
    return None


def parse_netsh(text: str) -> list[SeenAp]:
    found: list[SeenAp] = []
    ssid, security, current = "", None, None
    labels = 0

    def flush():
        if current:
            found.append(SeenAp(current["bssid"], ssid, current.get("channel"),
                                current.get("signal"), security))

    for line in text.splitlines():
        key, colon, value = line.partition(":")
        if not colon:
            continue
        key, value = key.strip(), value.strip()
        if re.fullmatch(r"SSID \d+", key):
            flush()
            ssid, security, current, labels = value, None, None, 0
        elif re.fullmatch(r"BSSID \d+", key):
            flush()
            current = {"bssid": normal_mac(value)}
        elif current is None:
            labels += 1
            if key == "Authentication":
                security = _security(value)
            elif key == "Encryption" and value.upper() == "WEP":
                security = "WEP"
        elif "signal" not in current and (match := re.fullmatch(r"(\d+)%", value)):
            # Windows reports quality; Microsoft defines it as linear in dBm.
            current["signal"] = int(match[1]) // 2 - 100
        elif key == "Channel" and value.isdigit():
            current["channel"] = int(value)
    flush()
    return found


def parse_nmcli(text: str) -> list[SeenAp]:
    found = []
    for line in text.splitlines():
        fields = [f.replace("\0", ":").replace("\\\\", "\\")
                  for f in line.replace("\\:", "\0").split(":")]
        if len(fields) != 5 or not re.fullmatch(MAC, fields[0]):
            continue
        found.append(SeenAp(
            normal_mac(fields[0]), fields[1],
            int(fields[2]) if fields[2].isdigit() else None,
            int(fields[3]) // 2 - 100 if fields[3].isdigit() else None,
            _security(fields[4])))
    return found


def neighbours() -> list[tuple[str, str]]:
    """(ip, mac) pairs from the ARP cache, without multicast entries."""
    if sys.platform.startswith("linux"):
        text = _run("ip", "neigh", "show")
    else:
        text = _run("arp", "-a")
    return parse_neighbours(text)


def parse_neighbours(text: str) -> list[tuple[str, str]]:
    found = {}
    for line in text.splitlines():
        match = re.search(rf"(\d+\.\d+\.\d+\.\d+)\)?.*?\s({MAC})(?:\s|$)", line)
        if not match:
            continue
        mac = normal_mac(match[2])
        address = ipaddress.ip_address(match[1])
        if int(mac[:2], 16) & 1 or address.is_multicast or mac == "00:00:00:00:00:00":
            continue
        found[match[1]] = mac
    return sorted(found.items(), key=lambda item: ipaddress.ip_address(item[0]))


def probe_lan(address: str) -> int:
    """Nudge every address in the local /24 so the system resolves its MAC.

    Sends one empty UDP datagram per address to the discard port.
    """
    network = ipaddress.ip_network(f"{address}/24", strict=False)
    if not network.is_private:
        raise NearbyError("refusing to probe a public address range")
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for host in network.hosts():
            if str(host) == address:
                continue
            try:
                sock.sendto(b"", (str(host), 9))
                sent += 1
            except OSError:
                continue
    return sent


def default_gateway() -> str | None:
    """The router's IPv4 address."""
    if sys.platform == "win32":
        text = _run("powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object "
                    "{ $_.RouteMetric + $_.InterfaceMetric } | "
                    "Select-Object -First 1 -ExpandProperty NextHop")
    elif sys.platform == "darwin":
        text = _run("route", "-n", "get", "default")
    else:
        text = _run("ip", "-4", "route", "show", "default")
    found = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    return found[0] if found and found[0] != "0.0.0.0" else None


def lasting_ipv6(addresses) -> list[str]:
    """Of this machine's IPv6 addresses, those that don't change every day."""
    if sys.platform == "win32":
        text = _run("powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "Get-NetIPAddress -AddressFamily IPv6 | Where-Object SuffixOrigin "
                    "-ne Random | ForEach-Object { $_.IPAddress }")
    elif sys.platform == "darwin":
        text = "\n".join(line for line in _run("ifconfig").splitlines()
                         if "temporary" not in line)
    else:
        text = "\n".join(line for line in _run("ip", "-6", "-o", "addr").splitlines()
                         if "temporary" not in line)
    lasting = set(re.split(r"[\s/%]+", text.lower()))
    return [a for a in addresses if ":" in a and not a.startswith("fe80:")
            and a in lasting]
