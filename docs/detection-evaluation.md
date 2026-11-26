# Detection evaluation baseline

The offline evaluator exercises the seven existing detection rules against a
small, deterministic corpus generated in Python. It does not change production
detectors or thresholds, require additional packages, connect to a network, or
store capture files by default.

Run from the repository root:

```powershell
python tools/evaluate_detections.py
python tools/evaluate_detections.py --format json
```

The report includes exact expected and observed finding types for each
scenario, per-rule TP/FP/FN/TN counts, and corpus-scoped precision, recall, and
false-positive rate. Rates with zero denominators are `N/A` in text and `null`
in JSON. To inspect generated packets in Wireshark, choose an export directory:

```powershell
python tools/evaluate_detections.py --export-dir .\generated-captures
```

The exporter writes deterministic classic-PCAP files only to the selected
directory and refuses to overwrite a file with the same scenario name.

## Scenario coverage

The corpus has 21 scenarios. Numeric rules include exact-threshold and
immediately-below cases; hard negatives check nearby traffic that should not
meet a rule's predicate. The single-packet TCP flag rule is checked with each
flag combination and ordinary-flag controls.

| Rule | Positive and boundary scenarios | Benign hard negatives |
|---|---|---|
| `vertical_syn_scan` | 15 distinct ports; 14 distinct ports | 15 SYNs to one port |
| `horizontal_syn_sweep` | 15 distinct hosts; 14 distinct hosts | 15 hosts split across two sources, neither reaching 15 |
| `repeated_connection_attempts` | 20 SYN packets to one destination/port; 19 packets | 20 attempts split across two sources |
| `possible_icmp_sweep` | 10 echo-request destinations; 9 destinations | 10 echo replies |
| `high_dns_query_volume` | 100 extractable UDP/53 queries; 99 queries | 100 DNS responses |
| `arp_ip_claimed_by_multiple_macs` | Two distinct MAC claims for one IP | Repeated claims by one MAC; distinct IPs claimed by distinct MACs |
| `unusual_tcp_flag_combination` | One SYN+FIN packet; one SYN+RST packet | Separate SYN, SYN+ACK, FIN, and RST packets |

Expected labels describe whether the observable pattern should cause a finding,
not whether the activity is malicious. Every case includes a benign-context
note because synthetic cases cannot establish malicious intent. A rule match
that is expected in a benign context is reported in
`benign_context_expected_matches`; it is not an algorithmic false positive.
Unexpected matches in a benign-context case are still included in FP and are
also broken out as `benign_context_unexpected_matches`, so that context is not
confused with a valid pattern match.

Confusion counts are scenario-level and computed independently for each rule.
TP means the expected rule type was present and observed; FP means it was
observed but not expected; FN means it was expected but absent; TN means it was
neither expected nor observed. A scenario can contribute to multiple rules'
counts. Metrics describe this specific curated corpus only. The cases are
synthetic, few in number, and intentionally close to rule predicates; they do
not represent production traffic distributions or establish real-world
precision, recall, false-positive rates, or detection efficacy.

## Reproducibility and validation

Packet builders, timestamps, addresses, and scenario ordering are fixed. The
corpus uses documentation-only IPv4 ranges (`192.0.2.0/24` and
`198.51.100.0/24`), the reserved `.test` DNS suffix, and locally administered
MAC addresses. No real capture data is embedded or written unless the optional
export flag is supplied. Frames are minimal fixtures for the fields consumed by
the current decoders; they do not model full TCP sessions or validate protocol
checksums.

Run the focused checks and complete project suites with:

```powershell
python -m pytest -q tests/test_detection_evaluation.py
python tools/evaluate_detections.py
python tools/evaluate_detections.py --format json
python -m pytest -q
python -m unittest discover -s tests -v
```

The evaluator test also verifies deterministic PCAP bytes, exact expected
finding sets, zero-denominator formatting, and safe export behavior.
