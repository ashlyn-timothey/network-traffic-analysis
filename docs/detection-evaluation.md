# Detection evaluation

Airwire's thresholds were hand-tuned against traffic its author wrote. This page
scores the detectors against captures whose contents are known, so the behaviour
is measured rather than asserted. It reports precision, recall and
false-positive rate for each detection category.

**Read the [limitations](#limitations-of-this-evaluation) first.** The headline
numbers below are on *synthetic* traffic and are close to meaningless as an
estimate of real-world accuracy. They are published anyway, honestly labelled,
because "unmeasured" was worse than "measured on a corpus with known limits",
and because the harness is a drop-in for real labelled captures when they exist.

There are two evaluators in this repository:

* [`tools/evaluate_airwire.py`](../tools/evaluate_airwire.py) runs the real
  `airwire` engine over a labelled corpus and scores all 25 detection
  categories. This is the current evaluator and the subject of this page.
* [`tools/evaluate_detections.py`](../tools/evaluate_detections.py) is an older
  evaluator for the seven single-pattern rules in the `network_traffic_analysis`
  package. It is kept for continuity and described [at the end](#legacy-single-pattern-evaluator).

## Running it

From the repository root, with the project interpreter:

```powershell
python tools/evaluate_airwire.py
python tools/evaluate_airwire.py --format json
```

The harness builds a corpus of small captures in memory, feeds each through a
fresh `airwire.engine.Engine`, reads the alerts from `engine.snapshot()`, and
compares the alert categories against the capture's label. It needs no network,
no extra packages, and writes nothing by default. To inspect the generated
packets in Wireshark, write them out as PCAPNG:

```powershell
python tools/evaluate_airwire.py --export-dir .\generated-captures
```

The command exits non-zero if any capture's observed categories differ from its
label, so it doubles as a regression check and is covered by
[`tests/test_airwire_evaluation.py`](../tests/test_airwire_evaluation.py).

## The corpus

55 captures: 25 single-attack captures, 14 clearly-benign captures, and 16
boundary captures that sit just below a rule's threshold or deliberately
resemble an attack without being one. Every attack capture is built to contain
exactly one attack; every benign and boundary capture is labelled with no
attack. Two of the captures are the full shipped demo scene — once with its
break-in (`demo_full_attacks`) and once with only its background traffic
(`demo_full_benign`) — so the detectors are also exercised on realistic
multi-signal traffic rather than only isolated patterns.

The boundary captures are the interesting ones, because they are where a naive
detector produces false positives. They include: a port scan whose every port
is answered (a client, not a scan); a 61 MB upload matched by a 40 MB download
(a sync, not exfiltration); `NXDOMAIN` responses to reverse-DNS lookups (which
the DGA rule ignores); an access-point reboot burst of 15 disconnect frames
(below the deauth threshold); a TLS 1.3 handshake (not legacy); two radios
advertising the same SSID both properly secured (a band pair, not an evil twin);
and each numeric rule exercised one event below its trigger.

## Results

Synthetic corpus, 55 captures, `normal` sensitivity. `TP`/`FP`/`FN`/`TN` are
capture counts for that category across the whole corpus.

| Category | Rule | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `port_scan` | Port scan | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `stealth_scan` | Stealth scan | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `udp_scan` | UDP port scan | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `host_sweep` | Network sweep | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `host_discovery` | Device discovery | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `brute_force` | Password guessing | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `lateral_movement` | Lateral movement | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `syn_flood` | SYN flood | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `arp_spoof` | ARP spoofing | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `rogue_dhcp` | Second DHCP server | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `name_poisoning` | Name-lookup poisoning | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `beaconing` | Clockwork check-ins | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `dns_tunnel` | DNS tunnelling | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `dga` | Hunting for a hidden server | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `icmp_tunnel` | Data hidden in pings | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `cryptomining` | Cryptocurrency mining | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `exfiltration` | Large upload | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `blocklist` | Known-bad destination | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `cleartext_login` | Password sent in the clear | 3 | 0 | 0 | 52 | 1.00 | 1.00 | 0.00 |
| `legacy_tls` | Outdated encryption | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `wifi_deauth` | Wi-Fi disconnect attack | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `evil_twin` | Look-alike Wi-Fi network | 2 | 0 | 0 | 53 | 1.00 | 1.00 | 0.00 |
| `wifi_karma` | Wi-Fi trap | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| `wifi_beacon_flood` | Fake network flood | 1 | 0 | 0 | 54 | 1.00 | 1.00 | 0.00 |
| **Overall** | | **35** | **0** | **0** | **1285** | **1.00** | **1.00** | **0.00** |

`new_device` (the 25th category) is **not scored**: it fires when a device seen
on an earlier day reappears, which needs cross-session memory that a single
capture cannot provide. It is a live-mode feature, exercised by the engine tests,
not here.

### How to read this result

Every detector fired on the pattern it was built to catch, and none fired on any
of the 31 benign or boundary captures. That is a **necessary** result — a
detector that failed here would be broken — but it is not a **sufficient** one,
and the perfect scores should not be read as "the detectors are accurate".

They are what self-authored synthetic traffic almost always produces. The same
person wrote the rules and the captures, so the captures encode the same
assumptions as the rules. The honest content of this table is narrow:

* All 24 offline-reachable detectors are wired up and fire end to end, through
  the real decoder, engine and alert pipeline — not just in theory.
* On 16 crafted near-miss cases, including the common benign look-alikes listed
  above, the thresholds hold and produce no false positive.
* No detector fires spuriously on another detector's attack capture (no capture
  produced an unexpected extra category).

Everything else about real-world accuracy is still unknown.

### One honest wrinkle

In `demo_full_benign` — the demo's background traffic with no attack —
`cleartext_login` fires once. It is correct: the demo's office printer is polled
over HTTP with `Authorization: Basic`, which genuinely sends a reusable
credential in the clear. The rule reports exposure, not malice, so this is a true
positive by its own definition. But it is also the kind of finding a user may
consider benign (a legitimate device on their own LAN), and it is a concrete
example of why "a finding fired" and "something bad happened" are not the same.
The capture is labelled with `cleartext_login` for that reason.

## Limitations of this evaluation

This is the most important section.

* **The corpus is synthetic and author-written.** It cannot establish real-world
  precision or recall. It shares the blind spots of the detectors because the
  same author produced both.
* **The false-positive rate here is not a real false-positive rate.** FPR is
  measured over 31 hand-built negatives. A real home or office network carries
  millions of benign packets an hour; even a per-flow false-positive probability
  far below anything this corpus could detect would still raise alerts in
  practice. A `0.00` here means "none of these 31 crafted cases tripped a rule",
  not "this detector is quiet in the field". Treat the real FPR as unknown and
  very likely non-zero.
* **Attack realism is shallow.** Each attack is the minimal traffic that matches
  a rule. Real attacks are slower, noisier, mixed with cover traffic, and often
  spread across tools and hosts; evasion (timing, fragmentation, distribution
  across sources) is not modelled. Recall against evasive or real malware is not
  measured.
* **One sample per pattern.** A category's recall of `1.00` rests on one or two
  captures. This measures "does the happy path fire", not a rate.
* **Protocol fidelity is limited.** Frames are minimal fixtures for the fields
  the decoders read. They do not carry valid checksums or model full sessions,
  retransmits, reordering or loss, all of which real captures contain.
* **No base-rate or alert-volume measurement.** This says nothing about how many
  alerts an hour a real deployment would raise, which is what determines whether
  the tool is usable.
* **`normal` sensitivity only**, IPv4-centric scenarios, and no evaluation of the
  severity, confidence, actor/target attribution or incident grouping that the
  alerts also carry — only the category.

## Scoring real labelled captures

The harness is built to score real captures too, so these numbers can be
replaced with ones that mean more. Point it at a directory of `.pcap` /
`.pcapng` files plus a `labels.json` manifest:

```powershell
python tools/evaluate_airwire.py --captures .\labelled-pcaps
```

`labels.json` maps each capture's file name to the categories it contains
(`[]` for a clean benign capture):

```json
{
  "2021-05-03-trickbot.pcap": ["beaconing", "dns_tunnel"],
  "nmap-syn-scan.pcapng": ["port_scan", "host_sweep"],
  "office-monday-morning.pcap": []
}
```

The same precision/recall/FPR table is produced over those captures.

**Treat every downloaded capture as untrusted.** Put it in its own new, empty
directory, pass the directory as an argument, and do not run any interpreter from
inside it. The harness only reads the bytes; it never imports or executes
anything from the capture directory.

### Why the shipped numbers are not on public attack captures

Public labelled attack captures exist (malware-traffic-analysis.net, Wireshark
sample captures, IDS datasets such as CIC-IDS2017). They were not used for the
headline numbers because the hard part is not obtaining them — it is producing
*trustworthy per-category ground truth* for Airwire's 25 fine-grained
categories. A malware capture labelled "Trickbot C2" does not tell you, without
careful manual analysis, whether Airwire *should* report `beaconing`,
`dns_tunnel`, `exfiltration`, some combination, or none within the captured
window. Publishing precision and recall against labels guessed from a capture's
title would be less honest than publishing synthetic numbers with the limits
stated plainly. The `--captures` path above is the intended route to real
numbers once captures with reliable per-category labels are in hand, and doing
that is the clear next step for this evaluation.

## Reproducibility

Packet builders, timestamps, addresses, ports and scenario ordering are fixed;
the corpus is deterministic. Captures use documentation-only address ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), private ranges for the
simulated LAN, reserved `.test`/`.example` names and locally administered MAC
addresses. No real capture data is embedded or written unless `--export-dir` is
given.

Run the focused checks and the full suite with:

```powershell
python tools/evaluate_airwire.py
python -m pytest -q tests/test_airwire_evaluation.py
python -m pytest -q
```

---

## Legacy single-pattern evaluator

[`tools/evaluate_detections.py`](../tools/evaluate_detections.py) predates the
`airwire` engine and evaluates the seven single-pattern rules in the
`network_traffic_analysis` package against a deterministic 21-scenario corpus.
It is retained for continuity and covered by
[`tests/test_detection_evaluation.py`](../tests/test_detection_evaluation.py).

```powershell
python tools/evaluate_detections.py
python tools/evaluate_detections.py --format json
python tools/evaluate_detections.py --export-dir .\generated-captures
```

It reports per-rule TP/FP/FN/TN and corpus-scoped precision, recall and
false-positive rate, with exact expected and observed finding types per
scenario. The seven rules are `vertical_syn_scan`, `horizontal_syn_sweep`,
`repeated_connection_attempts`, `possible_icmp_sweep`, `high_dns_query_volume`,
`arp_ip_claimed_by_multiple_macs` and `unusual_tcp_flag_combination`. Its corpus
includes exact-threshold and immediately-below cases and benign hard negatives;
labels describe whether the observable pattern should cause a finding, not
whether the activity is malicious. The same limitations apply: the cases are
synthetic, few, and close to the rule predicates, and do not represent
production traffic distributions or establish real-world efficacy.
