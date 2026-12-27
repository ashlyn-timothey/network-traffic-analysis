# Airwire

[![ci](https://github.com/ashlyn-timothey/network-traffic-analysis/actions/workflows/ci.yml/badge.svg)](https://github.com/ashlyn-timothey/network-traffic-analysis/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)
![license](https://img.shields.io/badge/license-MIT-blue)

**See every device your machine can hear, wired and wireless, and get attacks
explained as a story instead of a pile of alerts.**

![A simulated break-in replayed on the Airwire map](docs/images/replay.gif)

> **family-nas was probably broken into.** doorbell-cam guessed passwords until one seems
> to have worked. After that, family-nas sent a lot of data to 203.0.113.66.

That's one incident, joined from six separate detections across three machines.

[Quick start](#quick-start) · [Usage](#usage) · [Linux](#running-on-linux) · [Features](#features) · [Detections](#detections) · [DNS mode](#dns-mode) · [Privacy](#privacy) · [Scope & limitations](#scope-and-limitations) · [What's in this repo](#whats-in-this-repo) · [Development](#development)

## Quick start

You need Python 3.10 or later. The demo needs no admin rights, no packet driver and no
network. It plays a simulated break-in on a fictional home network.

```sh
pip install git+https://github.com/ashlyn-timothey/network-traffic-analysis
airwire demo
```

## Usage

```sh
airwire live                          # watch your network
airwire live --monitor -i wlan0       # raw Wi-Fi frames, with a capable adapter
airwire open capture.pcapng           # explore a recording
airwire scan capture.pcap --report report.html --fail-on high   # for scripts and CI
airwire wifi                          # nearby networks and their security
airwire devices --find                # every device: name, IP, type, maker, services
```

`live` needs [Npcap](https://npcap.com) on Windows, or libpcap with `sudo` on Linux and
macOS. Only watch networks you own or have permission to monitor.

## Running on Linux

Airwire is pure Python with no dependencies, so there is nothing to build. Clone it and
run the demo, which needs no privileges and no packet driver:

```sh
git clone https://github.com/ashlyn-timothey/network-traffic-analysis
cd network-traffic-analysis
python3 -m airwire demo
```

Watching a live network needs **root** (for raw capture) and **libpcap**, which most
distributions already ship:

```sh
sudo python3 -m airwire live --find
```

If Airwire reports that libpcap is missing, install it with your package manager:
`sudo apt install libpcap0.8` (Debian/Ubuntu), `sudo dnf install libpcap` (Fedora) or
`sudo pacman -S libpcap` (Arch). No virtualenv or `pip install` is needed, because there
are no third-party packages — the system `python3` is enough.

DNS mode and the ad blocker also need root, because port 53 is privileged:

```sh
sudo python3 -m airwire live --dns --block-ads
```

Pick an interface with `-i` (for example `-i wlan0`), then open the interface at
http://127.0.0.1:8477. To let other devices reach DNS mode, allow port 53 from your own
network, for example `sudo ufw allow from 192.168.0.0/16 to any port 53`.

## Features

- **Anyone can read it.** The first screen says whether something is wrong, what happened
  and what to do first, in plain language. Technical detail is one click away.
- **It tells you what happened.** When the victim of one attack starts causing trouble
  itself, Airwire links the two and shows the whole chain in order.
- **It lists every device.** Press Find all devices to get each one's name, IP and
  hardware address, maker, model and open services, and save the list as a spreadsheet.
  It never tries to sign in anywhere. Apart from DNS mode, nothing else sends traffic.
- **It checks each device for weak spots.** The same scan reads the plain greeting each
  open service sends and points out things worth checking in plain language: Telnet or
  FTP without encryption, a database or remote desktop left open, a web page with no
  HTTPS. It only reports what it sees; it never tries to break in.
- **It notices strangers.** Airwire remembers the devices on your network and points out
  a new one, with a browser notification if you like. Give devices your own names.
- **It shows where devices go.** See the websites each device contacted, when, and how
  much data moved. HTTPS hides the page, so full links appear only for unencrypted sites.
- **It can include every device's websites.** Turn on DNS mode and point your phone, TV
  or whole network at this machine. [How it works](#dns-mode).
- **It can block ads and trackers.** With DNS mode on, one switch answers known ad and
  tracker domains with nowhere, so they never load, for every device that uses Airwire
  for DNS. It ships with a built-in list and counts what it stopped, per device. Off
  until you turn it on.
- **You can rewind.** Drag the timeline or press Replay to see who was talking to whom at
  any moment.
- **Every finding shows its reasoning.** You get the numbers behind it, the most likely
  innocent explanation, the MITRE ATT&CK technique, what to do next, and the evidence
  packets as a PCAP.
- **It checks whether anyone answered.** Browsing 40 sites gets 40 replies, while a
  scanner mostly gets silence. That difference removes a classic false alarm.
- **It's private.** The interface listens only on your own machine and nothing is
  uploaded. Browsing activity stays in memory and out of saved reports. Only the list of
  known devices is kept, in `~/.airwire` (turn it off with `--no-memory`). Passwords are
  detected but never stored, and evidence is cut down to packet headers, plus the
  contents of DNS lookups and Wi-Fi management frames.
- **Airwire has no dependencies.** The `airwire` package is all Python's standard
  library, including the packet capture, and the interface is one HTML file with no
  external requests. (The optional Streamlit workspace in this repo is separate — see
  [What's in this repo](#whats-in-this-repo).)

![The overview: three problems, the worst one first, with the path the attack took](docs/images/overview.png)

## Detections

| Stage | Detections |
|---|---|
| Reconnaissance | Port scans (including slow, UDP, FIN, NULL and Xmas), network sweeps, device discovery |
| Your own check | Open services and weak spots on your devices (Find all devices) |
| Access | Password guessing and likely successful logins, lateral movement, SYN floods |
| Interception | ARP spoofing, second DHCP server, LLMNR/NetBIOS poisoning |
| Wi-Fi | Disconnect attacks, look-alike networks, Wi-Fi traps (KARMA), fake network floods |
| Command and control | Timed check-ins, DNS tunnelling, generated domains, ping tunnels, cryptomining, your own blocklist |
| Exfiltration | Large one-sided uploads |
| Exposure | New devices on your network, passwords sent without encryption, outdated TLS |

`airwire rules` prints the full list. Tune it with `--sensitivity`, silence your own
scanner with `--trust`, and add indicators with `--blocklist`.

## DNS mode

```sh
airwire live --dns
```

Before a device opens a website, it asks a DNS server for the address. In DNS mode it can
ask Airwire, which records the site name for that device, passes the question to your
router and returns the answer unchanged. The Activity page walks you through the setup:
allow port 53 in your firewall, try one phone, then change your router's DHCP settings if
you want the whole network. On Linux and macOS it needs `sudo` for port 53.

- **The machine must stay on.** Devices that use it can't open websites while it sleeps or
  Airwire is closed. Put their DNS back to automatic before you stop using it.
- **You can block ads and trackers** from the Activity page once DNS mode is on, or start
  with `airwire live --dns --block-ads`. Add a bigger hosts-format blocklist with
  `--block-ads-list FILE`. Blocking is off until you ask for it, and it changes nothing
  for devices that don't use Airwire for DNS.
- **You get site names from now on**, not pages and not past history.
- **Some lookups go around it:** VPNs, iCloud Private Relay, Android's Private DNS and
  browsers with secure DNS. Airwire doesn't try to block them.
- **Only your own network gets answers.** Questions from outside are ignored.
- **Get consent.** Tell the people who use your network that you log site names.

## Privacy

Your data stays on the computer that runs Airwire. There is no account, server, telemetry
or update check, and the authors never receive anything. Someone who clones this
repository gets the code and a made-up demo network, and their data stays with them.

| Data | Where it lives |
|---|---|
| Websites, links and times | Memory only. Gone when Airwire stops |
| Traffic and evidence | Memory only, unless you download an evidence file |
| Known devices and the names you give them | `~/.airwire/devices.json` in your home folder |
| Reports and device lists | Only where you save them |
| Investigations from the separate Streamlit workspace | `data/` in your copy, ignored by git |

- Saved reports leave out websites and links, but they do contain device names and
  addresses. Read one before you share it.
- In DNS mode, lookups go to your router and on to your internet provider, as they did
  before. `--dns-upstream` sends them to a server you choose instead.
- To forget everything, stop Airwire and delete the `.airwire` folder.

## Scope and limitations

Read this before you rely on it.

- **Switches hide other devices' traffic.** On a normal network you see your own
  machine, plus broadcasts from everyone else. To see everything, run Airwire on the
  router or connect it to a mirror port.
- **You mostly see your own browsing.** For the same reason, other devices' websites only
  appear when they use [DNS mode](#dns-mode), or when Airwire runs where their traffic
  passes. Tell the people who share your network before you do either.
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

## What's in this repo

This repository holds two separate projects. **Airwire is the main one and the subject of
this README.** The other is older and optional.

- **Airwire** (`airwire/`) — the dependency-free live threat detector. It needs nothing but
  Python 3.10+; every "no dependencies / standard library only" claim above is about this
  package. Installing or running Airwire pulls in no third-party code.
- **Investigation workspace** (`app.py` + `network_traffic_analysis/`) — a separate,
  optional [Streamlit dashboard](docs/investigation-workspace.md) for saving captures as
  investigations with analyst notes and PDF reports. It is **the only part of the repo with
  third-party dependencies**, listed in its own [`requirements.txt`](requirements.txt)
  (Streamlit, ReportLab). It has its own, simpler detection rules and does not share code
  with Airwire. You never need it to use Airwire.

### Project layout

| Path | What it is |
|---|---|
| `airwire/` | Airwire: the dependency-free detector and its local interface (`ui.html`) |
| `app.py`, `network_traffic_analysis/`, `.streamlit/` | The optional Streamlit investigation workspace |
| `requirements.txt` | Dependencies for the Streamlit workspace **only** — Airwire needs none |
| `requirements-dev.txt` | Test dependencies (pytest, plus the workspace's packages for its tests) |
| `tests/` | Tests for both projects (`test_airwire_*` cover Airwire) |
| `tools/` | Offline helpers: detection evaluation, PCAP fixtures and summaries |
| `cases/` | [Case-study exercises](cases/) |
| `docs/` | Longer docs, including the [investigation workspace](docs/investigation-workspace.md) and [detection evaluation](docs/detection-evaluation.md) |

## Development

```sh
pip install -r requirements-dev.txt
python -m pytest -q
```

`requirements-dev.txt` installs pytest plus the Streamlit workspace's packages, so the full
test suite can run. Airwire's own tests (`tests/test_airwire_*`) and the `airwire` package
import nothing beyond the standard library.

| Module | Job |
|---|---|
| `pcapio.py`, `live.py` | Read files, capture live through libpcap or Npcap |
| `decode.py`, `wifi.py`, `apps.py` | Decode wired, 802.11, DNS, TLS, HTTP and DHCP |
| `engine.py` | Track devices, connections and the timeline |
| `detectors.py`, `air.py` | Detection logic |
| `rules.py`, `story.py` | What each finding means, and how findings join up |
| `server.py`, `ui.html` | Local interface and standalone reports |
| `finder.py`, `nearby.py` | Find devices, and read what the system already knows |
| `resolver.py` | DNS mode: pass questions on and record who asked |
| `activity.py`, `known.py` | Websites contacted, and devices seen before |
| `demo.py` | The simulated network |

Good first contributions are a new detector with a test for what must stay quiet, or a
false alarm you hit on a real network.

## License

[MIT](LICENSE)
