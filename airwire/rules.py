"""What each detection means, in words. Logic lives in ``detectors.py``.

``why`` and ``story`` are format strings. ``{actor}`` and ``{target}`` are filled in
with the best device names known when the report is rendered.
"""

from typing import NamedTuple

STAGES = ("Reconnaissance", "Interception", "Access", "Command and control",
          "Exfiltration", "Exposure")
SEVERITIES = ("low", "medium", "high", "critical")


class Rule(NamedTuple):
    title: str
    stage: str
    technique: str
    why: str
    story: str
    benign: str
    steps: tuple[str, ...]


RULES = {
    "port_scan": Rule(
        "Port scan", "Reconnaissance", "T1046 Network Service Discovery",
        "{actor} tried {ports} different ports on {target} within {window}. "
        "{unanswered}% of the attempts were refused or ignored.",
        "{actor} probed {ports} ports on {target}",
        "Vulnerability scanners, asset inventory and some games do this.",
        ("Ask whether anyone is running a scanner from this device.",
         "Check which ports on the target answered, and close the ones you don't need."),
    ),
    "stealth_scan": Rule(
        "Stealth scan", "Reconnaissance", "T1046 Network Service Discovery",
        "{actor} sent {flavor} packets to {ports} ports on {target} without opening a "
        "connection. Normal software never does this.",
        "{actor} probed {ports} ports on {target} with {flavor} packets built to slip "
        "past simple firewalls",
        "Security testing tools, and occasionally a broken middlebox.",
        ("Find out who controls the source device.",
         "Look for a port scan or login attempts from the same device."),
    ),
    "udp_scan": Rule(
        "UDP port scan", "Reconnaissance", "T1046 Network Service Discovery",
        "{target} told {actor} that {ports} different UDP ports were closed within "
        "{window}.",
        "{actor} probed UDP ports on {target}",
        "Network monitoring, or a peer-to-peer app with stale addresses.",
        ("Ask whether anyone is running a scanner from this device.",),
    ),
    "host_sweep": Rule(
        "Network sweep", "Reconnaissance", "T1018 Remote System Discovery",
        "{actor} tried port {port} on {hosts} different addresses within {window}. "
        "{unanswered}% never answered.",
        "{actor} searched {hosts} addresses for {service}",
        "Inventory and monitoring tools sweep networks on purpose.",
        ("Check whether this device has a reason to look for {service}.",
         "If it's a camera, TV or other gadget, isolate it. Gadgets shouldn't sweep."),
    ),
    "host_discovery": Rule(
        "Device discovery", "Reconnaissance", "T1018 Remote System Discovery",
        "{actor} asked for {hosts} different addresses by {method} within {window}.",
        "{actor} mapped the network by {method}",
        "Phone apps such as Fing, printers setup tools and routers do this routinely.",
        ("Usually harmless alone. Look for scans from the same device afterwards.",),
    ),
    "brute_force": Rule(
        "Password guessing", "Access", "T1110 Brute Force",
        "{actor} opened {attempts} separate {service} connections to {target} within "
        "{window}.{success}",
        "{actor} hammered {service} on {target} with {attempts} connections{outcome}",
        "Automation such as Ansible or a misconfigured client can reconnect this fast.",
        ("Check the login log on the target for failures and for a success.",
         "Block the source, then change that account's password and use keys or MFA."),
    ),
    "lateral_movement": Rule(
        "Lateral movement", "Access", "T1021 Remote Services",
        "{actor} opened remote-administration sessions to {hosts} machines within "
        "{window}.",
        "{actor} connected to admin services on {hosts} machines",
        "Admin workstations, backup servers and file browsing do this.",
        ("Confirm that this device is used for administration.",),
    ),
    "syn_flood": Rule(
        "SYN flood", "Access", "T1498 Network Denial of Service",
        "{target} received {attempts} connection requests on port {port} within "
        "{window}, from {sources} source(s). {unanswered}% were never completed.",
        "{target} was flooded with half-open connections on port {port}",
        "A crashed service with many clients retrying looks similar.",
        ("Turn on SYN cookies or rate limiting on the target.",
         "Check whether the service is still reachable."),
    ),
    "arp_spoof": Rule(
        "ARP spoofing", "Interception", "T1557.002 ARP Cache Poisoning",
        "{actor} ({mac}) repeatedly claimed to own {ip}{gateway}, while the original "
        "owner ({original}) is still using it.",
        "{actor} impersonated {target} to put itself in the middle of other devices' "
        "traffic",
        "Failover pairs, some Wi-Fi extenders and duplicate static addresses.",
        ("Disconnect the device with MAC {mac}.",
         "Treat passwords sent over unencrypted pages during this time as exposed.",
         "Turn on dynamic ARP inspection if your switch supports it."),
    ),
    "rogue_dhcp": Rule(
        "Second DHCP server", "Interception", "T1557.003 DHCP Spoofing",
        "{actor} handed out network settings, but {other} already does that here.",
        "{actor} started handing out network settings as if it were the router",
        "A second router plugged in the wrong way round is the usual cause.",
        ("Find the device and turn off its DHCP server.",
         "Reconnect devices that joined recently."),
    ),
    "name_poisoning": Rule(
        "Name-lookup poisoning", "Interception",
        "T1557.001 LLMNR/NBT-NS Poisoning",
        "{actor} answered local lookups for {names} different names. A device should "
        "only answer to its own.",
        "{actor} answered to {names} names that aren't its own, which can trick "
        "Windows into sending it password hashes",
        "A WINS server answers for many names.",
        ("Isolate the device. This is how the Responder tool works.",
         "Turn off LLMNR and NetBIOS name resolution on Windows machines."),
    ),
    "beaconing": Rule(
        "Clockwork check-ins", "Command and control",
        "T1071 Application Layer Protocol",
        "{actor} contacted {target} on port {port} {count} times, every {interval} "
        "with only {jitter}% variation.{unnamed}",
        "{actor} began checking in with {target} every {interval}",
        "Update checkers, monitoring agents and smart-home hubs also run on timers.",
        ("Find which program on the device makes this connection.",
         "Look up the destination's reputation before blocking it."),
    ),
    "dns_tunnel": Rule(
        "DNS tunnelling", "Command and control", "T1071.004 DNS",
        "{actor} looked up {names} unique, random-looking names under {domain} within "
        "{window}. They average {length} characters.",
        "{actor} smuggled data out inside DNS lookups for {domain}",
        "Some antivirus and email-reputation services encode queries this way.",
        ("Block {domain} at your DNS resolver.",
         "Find the program making the lookups."),
    ),
    "dga": Rule(
        "Hunting for a hidden server", "Command and control",
        "T1568.002 Domain Generation Algorithms",
        "{actor} looked up {names} different domains that don't exist within {window}.",
        "{actor} tried {names} made-up domains, as malware does to find its controller",
        "A misconfigured DNS suffix or an offline app can cause this.",
        ("Scan the device for malware.",),
    ),
    "icmp_tunnel": Rule(
        "Data hidden in pings", "Command and control",
        "T1095 Non-Application Layer Protocol",
        "{actor} exchanged {count} pings carrying changing data with {target} within "
        "{window}. Normal pings repeat the same bytes.",
        "{actor} exchanged data with {target} inside ping packets",
        "Some path-monitoring tools send large, varying pings.",
        ("Block outbound ping from this device and find the program sending it.",),
    ),
    "cryptomining": Rule(
        "Cryptocurrency mining", "Command and control", "T1496 Resource Hijacking",
        "{actor} spoke the Stratum mining protocol to {target}.",
        "{actor} started mining cryptocurrency for a pool at {target}",
        "Only expected if you run a miner.",
        ("Stop the miner and find out how it was installed.",),
    ),
    "exfiltration": Rule(
        "Large upload", "Exfiltration", "T1048 Exfiltration Over Alternative Protocol",
        "{actor} sent {sent} to {target} within {window} and received only "
        "{received}.{unnamed}",
        "{actor} uploaded {sent} to {target}",
        "Cloud backup, photo sync and video calls upload a lot too.",
        ("Check whether a backup or sync was running.",
         "If not, disconnect the device and find out which files were read."),
    ),
    "blocklist": Rule(
        "Known-bad destination", "Command and control",
        "T1071 Application Layer Protocol",
        "{actor} contacted {indicator}, which is on your blocklist.",
        "{actor} contacted {indicator}, which is on your blocklist",
        "Blocklists go stale. Check when the entry was added.",
        ("Find which program made the connection.",),
    ),
    "cleartext_login": Rule(
        "Password sent in the clear", "Exposure", "T1040 Network Sniffing",
        "{actor} logged in to {target} over {service}, which has no encryption. "
        "Airwire didn't store the password.",
        "{actor} sent a password to {target} over unencrypted {service}",
        "Common with old devices on a trusted network. It's still readable by others.",
        ("Switch the service to an encrypted version.", "Change that password."),
    ),
    "legacy_tls": Rule(
        "Outdated encryption", "Exposure", "T1040 Network Sniffing",
        "{target} negotiated {version} with {actor}. It was retired in 2021.",
        "{actor} used outdated encryption with {target}",
        "Old printers and appliances often support nothing newer.",
        ("Update the server, or keep it off untrusted networks.",),
    ),
    "wifi_deauth": Rule(
        "Wi-Fi disconnect attack", "Interception",
        "T1499 Endpoint Denial of Service",
        "{count} forged-looking disconnect messages hit {target} within {window}. "
        "Devices are kicked off when they receive these.",
        "Someone knocked devices off {target} with {count} disconnect messages",
        "A restarting access point sends a short burst of these.",
        ("Turn on WPA3 or Protected Management Frames, which block this attack.",
         "Watch for a look-alike network appearing at the same time."),
    ),
    "evil_twin": Rule(
        "Look-alike Wi-Fi network", "Interception", "T1557.004 Evil Twin",
        'Access point {bssid} advertises "{ssid}" with {security}, but {other} uses '
        "{expected} for the same name.",
        'A look-alike "{ssid}" network appeared with {security}',
        "A badly configured extender or a guest network reusing the name.",
        ('Don\'t join "{ssid}" until you\'ve found access point {bssid}.',
         "Remove saved open networks from your devices."),
    ),
    "wifi_karma": Rule(
        "Wi-Fi trap", "Interception", "T1557.004 Evil Twin",
        "Access point {bssid} answered to {names} different network names. Real access "
        "points answer only to their own.",
        "Access point {bssid} pretended to be {names} different networks",
        "Rare in normal equipment.",
        ("Turn off auto-join for old networks on your devices.",
         "Locate the access point by its signal strength."),
    ),
    "wifi_beacon_flood": Rule(
        "Fake network flood", "Interception", "T1499 Endpoint Denial of Service",
        "{count} new access points appeared within {window}.",
        "{count} fake Wi-Fi networks appeared at once",
        "Driving past a dense area while capturing looks the same.",
        ("Look for a nearby Wi-Fi testing gadget.",),
    ),
}
