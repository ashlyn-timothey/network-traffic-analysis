# Airwire

[![ci](https://github.com/ashlyn-timothey/network-traffic-analysis/actions/workflows/ci.yml/badge.svg)](https://github.com/ashlyn-timothey/network-traffic-analysis/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)
![license](https://img.shields.io/badge/license-MIT-blue)

**See every device your machine can hear, wired and wireless, and get attacks
explained as a story instead of a pile of alerts.**

![A simulated break-in replayed on the Airwire map](docs/images/replay.gif)

> doorbell-cam hammered SSH on family-nas with 65 connections, and one login looks
> successful. Then family-nas uploaded 61 MB to 203.0.113.66

That's one incident, joined from six separate detections across three machines.

## Try it in ten seconds

You need Python 3.10 or later. The demo needs no admin rights, no packet driver and no
network. It plays a simulated break-in on a fictional home network.

```sh
pip install git+https://github.com/ashlyn-timothey/network-traffic-analysis
airwire demo
```

## Then point it at something real

```sh
airwire live                          # watch your network
airwire live --monitor -i wlan0       # raw Wi-Fi frames, with a capable adapter
airwire open capture.pcapng           # explore a recording
airwire scan capture.pcap --report report.html --fail-on high   # for scripts and CI
airwire wifi                          # nearby networks and their security
airwire devices                       # devices your system already knows about
```

`live` needs [Npcap](https://npcap.com) on Windows, or libpcap with `sudo` on Linux and
macOS. Only watch networks you own or have permission to monitor.

## What makes it different

- **It tells you what happened.** When the victim of one attack starts causing trouble
  itself, Airwire links the two and shows the whole chain in order.
- **You can rewind.** Drag the timeline or press Play to see who was talking to whom at
  any moment.
- **Every finding shows its reasoning.** You get the numbers behind it, the most likely
  innocent explanation, the MITRE ATT&CK technique, what to do next, and the evidence
  packets as a PCAP.
- **It checks whether anyone answered.** Browsing 40 sites gets 40 replies, while a
  scanner mostly gets silence. That difference removes a classic false alarm.
- **It's private.** The interface listens only on your own machine and nothing is
  uploaded. Passwords are detected but never stored, and evidence is cut down to packet
  headers, plus the contents of DNS lookups and Wi-Fi management frames.
- **It has no dependencies.** It's all Python's standard library, including the packet
  capture. The interface is one HTML file with no external requests.

![An incident open in the Story panel](docs/images/story.png)

## What it detects

| Stage | Detections |
|---|---|
| Reconnaissance | Port scans (including slow, UDP, FIN, NULL and Xmas), network sweeps, device discovery |
| Access | Password guessing and likely successful logins, lateral movement, SYN floods |
| Interception | ARP spoofing, second DHCP server, LLMNR/NetBIOS poisoning |
| Wi-Fi | Disconnect attacks, look-alike networks, Wi-Fi traps (KARMA), fake network floods |
| Command and control | Timed check-ins, DNS tunnelling, generated domains, ping tunnels, cryptomining, your own blocklist |
| Exfiltration | Large one-sided uploads |
| Exposure | Passwords sent without encryption, outdated TLS |

`airwire rules` prints the full list. Tune it with `--sensitivity`, silence your own
scanner with `--trust`, and add indicators with `--blocklist`.

## What it can and can't see

Read this before you rely on it.

- **Switches hide other devices' traffic.** On a normal network you see your own
  machine, plus broadcasts from everyone else. To see everything, run Airwire on the
  router or connect it to a mirror port.
- **Wi-Fi attacks need monitor mode.** Without it you still get the list of nearby
  networks (Windows and Linux) and look-alike warnings. Disconnect attacks and traps
  need an adapter that supports monitor mode.
- **Encrypted content stays encrypted.** Airwire works from names, timing, volume and
  TLS fingerprints (JA4). It doesn't decrypt anything, and it can't read the site name
  inside QUIC.
- **It handles home and small-office speeds.** It processes roughly 30,000 packets a
  second on a laptop. If it falls behind, the interface tells you.
- **It's a young project.** Detections are tested on simulated attacks and ordinary
  traffic. They haven't been measured against a large labelled set of real attacks. A
  finding is a reason to look, not proof.

For deep packet inspection use [Wireshark](https://www.wireshark.org). For
enterprise-scale monitoring use [Zeek](https://zeek.org) or
[Suricata](https://suricata.io). For dedicated wireless surveys use
[Kismet](https://www.kismetwireless.net).

## Development

```sh
pip install -r requirements-dev.txt
python -m pytest -q
```

| Module | Job |
|---|---|
| `pcapio.py`, `live.py` | Read files, capture live through libpcap or Npcap |
| `decode.py`, `wifi.py`, `apps.py` | Decode wired, 802.11, DNS, TLS, HTTP and DHCP |
| `engine.py` | Track devices, connections and the timeline |
| `detectors.py`, `air.py` | Detection logic |
| `rules.py`, `story.py` | What each finding means, and how findings join up |
| `server.py`, `ui.html` | Local interface and standalone reports |
| `demo.py` | The simulated network |

Good first contributions are a new detector with a test for what must stay quiet, or a
false alarm you hit on a real network.

This repository also contains the [investigation workspace](docs/investigation-workspace.md),
a Streamlit dashboard with analyst notes and PDF reports, and a set of
[case-study exercises](cases/).

## License

[MIT](LICENSE)
