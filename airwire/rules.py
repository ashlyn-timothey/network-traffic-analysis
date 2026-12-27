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
        "Security scanners, network inventory tools and some games do this.",
        ("Ask whether anyone is running a scanner from this device.",
         "Check which ports on the target answered, and close the ones you don't need."),
    ),
    "stealth_scan": Rule(
        "Stealth scan", "Reconnaissance", "T1046 Network Service Discovery",
        "{actor} sent {flavor} packets to {ports} ports on {target} without opening a "
        "connection. Normal software never does this.",
        "{actor} probed {ports} ports on {target} with {flavor} packets built to slip "
        "past simple firewalls",
        "A security test does this. Faulty network equipment occasionally does too.",
        ("Find out who controls the source device.",
         "Look for a port scan or login attempts from the same device."),
    ),
    "udp_scan": Rule(
        "UDP port scan", "Reconnaissance", "T1046 Network Service Discovery",
        "{target} told {actor} that {ports} different UDP ports were closed within "
        "{window}.",
        "{actor} probed UDP ports on {target}",
        "Network monitoring or a file-sharing app can look like this.",
        ("Ask whether anyone is running a scanner from this device.",),
    ),
    "host_sweep": Rule(
        "Network sweep", "Reconnaissance", "T1018 Remote System Discovery",
        "{actor} tried port {port} on {hosts} different addresses within {window}. "
        "{unanswered}% never answered.",
        "{actor} searched {hosts} addresses for {service}",
        "Tools that list or monitor the devices on a network do this on purpose.",
        ("Check whether this device has a reason to look for {service}.",
         "If it's a camera, TV or other gadget, isolate it. Gadgets shouldn't sweep."),
    ),
    "host_discovery": Rule(
        "Device discovery", "Reconnaissance", "T1018 Remote System Discovery",
        "{actor} asked for {hosts} different addresses by {method} within {window}.",
        "{actor} mapped the network by {method}",
        "Phone apps such as Fing, printer setup tools and routers do this routinely.",
        ("Usually harmless alone. Look for scans from the same device afterwards.",),
    ),
    "brute_force": Rule(
        "Password guessing", "Access", "T1110 Brute Force",
        "{actor} opened {attempts} separate {service} connections to {target} within "
        "{window}.{success}",
        "{actor} hammered {service} on {target} with {attempts} connections{outcome}",
        "A backup or sync program with an old saved password can retry this fast.",
        ("Check the login log on the target for failures and for a success.",
         "Block the source, then change that account's password and use keys or MFA."),
    ),
    "lateral_movement": Rule(
        "Lateral movement", "Access", "T1021 Remote Services",
        "{actor} opened remote-administration sessions to {hosts} machines within "
        "{window}.",
        "{actor} connected to admin services on {hosts} machines",
        "IT computers, backup servers and people opening shared folders do this.",
        ("Confirm that this device is used for administration.",),
    ),
    "syn_flood": Rule(
        "SYN flood", "Access", "T1498 Network Denial of Service",
        "{target} received {attempts} connection requests on port {port} within "
        "{window}, from {sources} source(s). {unanswered}% were never completed.",
        "{target} was flooded with half-open connections on port {port}",
        "A crashed service looks similar when many devices keep retrying it.",
        ("Turn on SYN cookies or rate limiting on the target.",
         "Check whether the service is still reachable."),
    ),
    "arp_spoof": Rule(
        "ARP spoofing", "Interception", "T1557.002 ARP Cache Poisoning",
        "{actor} ({mac}) repeatedly claimed to own {ip}{gateway}, while the original "
        "owner ({original}) is still using it.",
        "{actor} impersonated {target} to put itself in the middle of other devices' "
        "traffic",
        "Some Wi-Fi extenders do this, and so do two devices set to the same address.",
        ("Disconnect the device with MAC {mac}.",
         "Treat passwords sent over unencrypted pages during this time as exposed.",
         "Turn on dynamic ARP inspection if your switch supports it."),
    ),
    "rogue_dhcp": Rule(
        "Second DHCP server", "Interception", "T1557.003 DHCP Spoofing",
        "{actor} handed out network settings, but {other} already does that here.",
        "{actor} started handing out network settings as if it were the router",
        "The usual cause is a second router that was plugged in the wrong way round.",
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
        "Some older office servers answer for many names on purpose.",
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
        "Some antivirus and email-filtering services send lookups like this.",
        ("Block {domain} at your DNS resolver.",
         "Find the program making the lookups."),
    ),
    "dga": Rule(
        "Hunting for a hidden server", "Command and control",
        "T1568.002 Domain Generation Algorithms",
        "{actor} looked up {names} different domains that don't exist within {window}.",
        "{actor} tried {names} made-up domains, as malware does to find its controller",
        "A wrong network setting or an app that is offline can cause this.",
        ("Scan the device for malware.",),
    ),
    "icmp_tunnel": Rule(
        "Data hidden in pings", "Command and control",
        "T1095 Non-Application Layer Protocol",
        "{actor} exchanged {count} pings carrying changing data with {target} within "
        "{window}. Normal pings repeat the same bytes.",
        "{actor} exchanged data with {target} inside ping packets",
        "Some network-monitoring tools send large, varying pings.",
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
        "Old devices often work this way. Others on the network can still read it.",
        ("Switch the service to an encrypted version.", "Change that password."),
    ),
    "legacy_tls": Rule(
        "Outdated encryption", "Exposure", "T1040 Network Sniffing",
        "{target} negotiated {version} with {actor}. It was retired in 2021.",
        "{actor} used outdated encryption with {target}",
        "Old printers and appliances often support nothing newer.",
        ("Update the server, or keep it off untrusted networks.",),
    ),
    "new_device": Rule(
        "New device", "Exposure", "T1200 Hardware Additions",
        "{actor} has the hardware address {mac}, which Airwire hasn't seen on this "
        "network before.",
        "{actor} joined your network for the first time",
        "It's usually a guest or something you just bought. Phones can also change their "
        "hardware address, so one you own may look new.",
        ("Ask the people you live or work with whether it's theirs.",
         "If nobody knows it, change the Wi-Fi password and block it in your router."),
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
        "It could be a badly set up Wi-Fi extender, or a guest network with the same name.",
        ('Don\'t join "{ssid}" until you\'ve found access point {bssid}.',
         "Remove saved open networks from your devices."),
    ),
    "wifi_karma": Rule(
        "Wi-Fi trap", "Interception", "T1557.004 Evil Twin",
        "Access point {bssid} answered to {names} different network names. Real access "
        "points answer only to their own.",
        "Access point {bssid} pretended to be {names} different networks",
        "This is rare in normal equipment.",
        ("Turn off auto-join for old networks on your devices.",
         "Locate the access point by its signal strength."),
    ),
    "wifi_beacon_flood": Rule(
        "Fake network flood", "Interception", "T1499 Endpoint Denial of Service",
        "{count} new access points appeared within {window}.",
        "{count} fake Wi-Fi networks appeared at once",
        "Passing through a crowded area while recording looks the same.",
        ("Look for a nearby Wi-Fi testing gadget.",),
    ),
}


class Plain(NamedTuple):
    """The same finding for someone who has never opened a packet capture."""

    title: str
    impact: str
    first_step: str
    verb: str = "contacted"  # labels the arrow between two devices


PLAIN = {
    "port_scan": Plain(
        "{actor} is looking for a way into {target}",
        "It checked which doors are open. That alone doesn't mean it got in.",
        "Find out why {actor} would do this. Disconnect it if you can't explain it.",
        "looked for openings"),
    "stealth_scan": Plain(
        "{actor} is secretly probing {target}",
        "This kind of probing is built to go unnoticed, so it's rarely an accident.",
        "Disconnect {actor} until you know who controls it.", "secretly probed"),
    "udp_scan": Plain(
        "{actor} is looking for a way into {target}",
        "It checked which doors are open. That alone doesn't mean it got in.",
        "Find out why {actor} would do this.", "looked for openings"),
    "host_sweep": Plain(
        "{actor} is searching your network for devices to get into",
        "It tried {hosts} addresses, looking for any that accept {service} connections.",
        "Disconnect {actor} if it has no reason to do this.", "searched for devices"),
    "host_discovery": Plain(
        "{actor} listed the devices on your network",
        "This is often harmless. Many phone apps, printers and routers do it.",
        "Nothing to do unless you see more from {actor}.", "listed devices"),
    "brute_force": Plain(
        "{actor} is guessing passwords on {target}",
        "It tried {attempts} times. No guess seems to have worked so far.",
        "Disconnect {actor} and find out who controls it.", "guessed passwords"),
    "brute_force_success": Plain(
        "{target} was probably broken into",
        "{actor} guessed passwords until one seems to have worked. Whoever controls "
        "{actor} may now control {target} too.",
        "Disconnect {actor} and {target} from the network now.", "guessed the password"),
    "lateral_movement": Plain(
        "{actor} opened the admin controls of {hosts} devices",
        "That's normal for an IT computer and unusual for anything else.",
        "Check that {actor} is used to manage other devices.", "opened admin controls"),
    "syn_flood": Plain(
        "{target} is being flooded with requests",
        "It may become slow or stop responding.",
        "Check whether {target} still works.", "flooded"),
    "arp_spoof": Plain(
        "{actor} may be spying on your network",
        "It pretends to be {target}, so other devices may send their traffic through it.",
        "Disconnect {actor} if you don't recognise it.", "pretended to be"),
    "rogue_dhcp": Plain(
        "{actor} is acting as a second router",
        "It tells your devices how to reach the internet, so it could redirect them.",
        "Find {actor} and unplug it."),
    "name_poisoning": Plain(
        "{actor} is answering in other devices' names",
        "This can trick Windows computers into handing over sign-in secrets.",
        "Disconnect {actor} until you know who controls it."),
    "beaconing": Plain(
        "{actor} contacts the same server like clockwork",
        "Hidden malware checks in this way. So do update checkers and smart-home hubs.",
        "Find out which program on {actor} does this.", "checks in with"),
    "dns_tunnel": Plain(
        "{actor} may be sneaking data out",
        "It hides information inside website lookups, which most firewalls let through.",
        "Disconnect {actor} from the internet and scan it for malware."),
    "dga": Plain(
        "{actor} may be infected",
        "It keeps trying made-up web addresses, as some malware does to find its owner.",
        "Scan {actor} for malware."),
    "icmp_tunnel": Plain(
        "{actor} may be hiding data in pings",
        "A ping is a simple \"are you there?\" message. These carry changing data.",
        "Disconnect {actor} from the internet and scan it for malware.",
        "hid data in pings"),
    "cryptomining": Plain(
        "{actor} is mining cryptocurrency",
        "Mining slows the device and uses your electricity, often for someone else.",
        "Stop the mining program on {actor}, unless you installed it.", "mines for"),
    "exfiltration": Plain(
        "{actor} sent a lot of data to {target}",
        "{sent} left your network. It could be a backup, or someone taking your files.",
        "Check whether {actor} was running a backup. If not, disconnect it.",
        "sent {sent}"),
    "blocklist": Plain(
        "{actor} contacted an address on your blocklist",
        "You marked {indicator} as dangerous.",
        "Find out which program on {actor} did this."),
    "cleartext_login": Plain(
        "A password was sent where others could read it",
        "{actor} signed in to {target} without encryption. Anyone listening on the same "
        "network could have copied the password.",
        "Change that password, and don't use it anywhere else.",
        "sent a readable password"),
    "legacy_tls": Plain(
        "{target} uses outdated encryption",
        "Its connections are easier to break into than they should be.",
        "Look for an update for {target}.", "used old encryption"),
    "new_device": Plain(
        "{actor} is new on your network",
        "Airwire hasn't seen it here before. It could be a guest's phone, or someone who "
        "has your Wi-Fi password.",
        "Check whether it belongs to you or a guest. If not, change your Wi-Fi password."),
    "wifi_deauth": Plain(
        "Someone is kicking devices off Wi-Fi",
        "{target} was hit {count} times. Attackers do this to push people onto a fake "
        "network.",
        "If your Wi-Fi drops, don't join any network you haven't used before."),
    "evil_twin": Plain(
        "There may be a fake \"{ssid}\" Wi-Fi network nearby",
        "It copies the name but has {security}. If you join it, its owner can watch what "
        "you do online.",
        "Don't connect to the \"{ssid}\" that has {security}."),
    "wifi_karma": Plain(
        "There may be a Wi-Fi trap nearby",
        "One access point claims to be {names} different networks, hoping your phone joins "
        "by itself.",
        "Turn off automatic joining for old Wi-Fi networks."),
    "wifi_beacon_flood": Plain(
        "A burst of fake Wi-Fi networks appeared",
        "It's mostly a nuisance, but it can hide a real attack.",
        "Only join Wi-Fi networks you already know."),
}
