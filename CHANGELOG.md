# Changelog

All notable changes to Airwire are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are ISO 8601.

This file tracks **Airwire**, the dependency-free detector in `airwire/`. Its origin is
noted under [Project history](#project-history) below.

## [0.3.0] - 2026-12-28

### Removed
- **The separate Streamlit investigation workspace** (`app.py`, `network_traffic_analysis/`,
  `.streamlit/`, `requirements.txt`, and its tests and docs). The repository is now the
  Airwire tool only, so the "no third-party dependencies" guarantee holds for the whole
  repository rather than one package. The workspace stays in git history.

### Added
- **Fuzz harness for the packet decoders** (`tools/fuzz_decoders.py`) that throws random and
  mutated inputs at every decoder and parser; 100,000 iterations across seeds found no
  crashes. Backed by robustness tests in `tests/test_airwire_fuzz.py`.
- **Detection-accuracy evaluation** (`tools/evaluate_airwire.py`) scoring the real engine
  over a labelled corpus, with an honest write-up of its limits in
  [`docs/detection-evaluation.md`](docs/detection-evaluation.md).

### Changed
- Hardened the DNS resolver so a malformed query can never crash a listener thread.
- Bumped `airwire.__version__` to `0.3.0`.

## [0.2.0] - 2026-12-27

### Added
- **Device finder with read-only reconnaissance.** `airwire devices --find` lists every
  device's name, IP and hardware address, maker, model and open services, and can save the
  list as a spreadsheet. It reads the greeting each open service sends and flags weak spots
  (cleartext Telnet/FTP, exposed databases or remote desktop, missing HTTPS) without ever
  attempting to sign in or break in.
- **Website activity.** Shows the sites each device contacted, when, and how much data
  moved, kept in memory and out of saved reports.
- **DNS mode.** `airwire live --dns` lets other devices point their DNS at Airwire, which
  records the site name, forwards the question to your router and returns the answer
  unchanged — so you can see activity for a whole network, with consent.
- **DNS ad and tracker blocker.** With DNS mode on, one switch answers known ad and tracker
  domains with nowhere and counts what it stopped, per device. Ships with a built-in list;
  extend it with `--block-ads-list FILE`. Off until enabled.
- **Dark security-console interface.** Restyled the local interface into a dark operations
  console.
- **Running on Linux** section in the README, and conventional README sections with a
  navigation bar.

### Changed
- Bumped `airwire.__version__` to `0.2.0`.

## [0.1.0] - 2026-12-27

### Added
- **Initial Airwire release:** a live wired and Wi-Fi threat detector written entirely in
  the Python standard library, with no third-party dependencies.
- Reads PCAP/PCAPNG files and captures live through libpcap (Linux/macOS) or Npcap
  (Windows), including raw 802.11 in monitor mode.
- Detections across reconnaissance, access, interception, Wi-Fi, command-and-control,
  exfiltration and exposure, each with its reasoning, the likely innocent explanation, the
  MITRE ATT&CK technique and evidence packets.
- Story view that joins separate detections across machines into a single incident.
- Local web interface (one self-contained HTML file) and standalone HTML reports, a
  rewindable timeline, and a no-privilege `airwire demo` on a simulated network.

## Project history

Airwire was added to this repository on 2026-12-27. Before that, the repository was a
Streamlit **SOC investigation workspace** (`app.py` + `network_traffic_analysis/`), removed
in 0.3.0 to focus the repository solely on Airwire. It remains in git history:

- 2026-11-26 — Offline detection-evaluation baseline; investigation search and pagination.
- 2026-11-10 — SOC investigation and reporting platform integrated and improved.
- 2026-11-08 — Initial commit.
