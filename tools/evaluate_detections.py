#!/usr/bin/env python3
"""Evaluate the existing detection rules against deterministic offline scenarios."""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from network_traffic_analysis.analysis import analyze_bytes  # noqa: E402

if __package__:
    from .pcap_fixtures import arp_reply, build_pcap, dns_frame, icmp_frame, tcp_frame
else:
    from pcap_fixtures import arp_reply, build_pcap, dns_frame, icmp_frame, tcp_frame

DETECTION_TYPES = (
    "vertical_syn_scan",
    "horizontal_syn_sweep",
    "repeated_connection_attempts",
    "possible_icmp_sweep",
    "high_dns_query_volume",
    "arp_ip_claimed_by_multiple_macs",
    "unusual_tcp_flag_combination",
)


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    frames: tuple[bytes, ...]
    expected_findings: tuple[str, ...]
    benign_context: str

    def capture_bytes(self) -> bytes:
        return build_pcap(self.frames)


def build_scenarios() -> tuple[Scenario, ...]:
    """Return a stable corpus whose labels describe rule patterns, not intent."""
    dns_queries = tuple(
        dns_frame(
            "example.test",
            source_ip="192.0.2.10",
            destination_ip="198.51.100.53",
            source_port=53000,
            destination_port=53,
        )
        for _ in range(100)
    )
    dns_queries_below_threshold = dns_queries[:99]
    dns_responses = tuple(
        dns_frame(
            "example.test",
            response=True,
            source_ip="198.51.100.53",
            destination_ip="192.0.2.10",
            source_port=53,
            destination_port=53000,
        )
        for _ in range(100)
    )
    scenarios = (
        Scenario(
            "vertical_scan_at_threshold",
            "One source sends SYNs to 15 ports on one host.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", port, 0x02)
                for port in range(10000, 10015)
            ),
            ("vertical_syn_scan",),
            "Authorized port scanning can match this pattern.",
        ),
        Scenario(
            "vertical_scan_below_threshold",
            "One source sends SYNs to 14 ports on one host.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", port, 0x02)
                for port in range(10000, 10014)
            ),
            (),
            "A scan below the configured distinct-port threshold.",
        ),
        Scenario(
            "vertical_scan_same_port",
            "One source sends 15 SYNs to the same port on one host.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", 443, 0x02)
                for _ in range(15)
            ),
            (),
            "Repeated service connections below the retry threshold.",
        ),
        Scenario(
            "horizontal_sweep_at_threshold",
            "One source sends SYNs to 15 distinct hosts.",
            tuple(
                tcp_frame(
                    "192.0.2.10",
                    f"198.51.100.{host}",
                    22,
                    0x02,
                )
                for host in range(1, 16)
            ),
            ("horizontal_syn_sweep",),
            "Authorized asset discovery can match this pattern.",
        ),
        Scenario(
            "horizontal_sweep_below_threshold",
            "One source sends SYNs to 14 distinct hosts.",
            tuple(
                tcp_frame(
                    "192.0.2.10",
                    f"198.51.100.{host}",
                    22,
                    0x02,
                )
                for host in range(1, 15)
            ),
            (),
            "A sweep below the configured distinct-host threshold.",
        ),
        Scenario(
            "horizontal_sweep_split_sources",
            "Two sources divide 15 SYN targets so neither reaches 15 hosts.",
            tuple(
                tcp_frame("192.0.2.10", f"198.51.100.{host}", 22, 0x02)
                for host in range(1, 9)
            )
            + tuple(
                tcp_frame("192.0.2.11", f"198.51.100.{host}", 22, 0x02)
                for host in range(9, 16)
            ),
            (),
            "Inventory activity distributed across two sources.",
        ),
        Scenario(
            "repeated_syn_at_threshold",
            "One source sends 20 SYNs to one destination port.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", 443, 0x02)
                for _ in range(20)
            ),
            ("repeated_connection_attempts",),
            "Client retries during a service outage can match this pattern.",
        ),
        Scenario(
            "repeated_syn_below_threshold",
            "One source sends 19 SYNs to one destination port.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", 443, 0x02)
                for _ in range(19)
            ),
            (),
            "Retries below the configured packet threshold.",
        ),
        Scenario(
            "repeated_syn_split_sources",
            "Two sources send 10 SYNs each to the same destination port.",
            tuple(
                tcp_frame("192.0.2.10", "198.51.100.10", 443, 0x02)
                for _ in range(10)
            )
            + tuple(
                tcp_frame("192.0.2.11", "198.51.100.10", 443, 0x02)
                for _ in range(10)
            ),
            (),
            "Retries from separate clients are separate source tuples.",
        ),
        Scenario(
            "icmp_sweep_at_threshold",
            "One source sends echo requests to 10 distinct hosts.",
            tuple(
                icmp_frame("192.0.2.10", f"198.51.100.{host}")
                for host in range(1, 11)
            ),
            ("possible_icmp_sweep",),
            "Approved network monitoring can match this pattern.",
        ),
        Scenario(
            "icmp_sweep_below_threshold",
            "One source sends echo requests to 9 distinct hosts.",
            tuple(
                icmp_frame("192.0.2.10", f"198.51.100.{host}")
                for host in range(1, 10)
            ),
            (),
            "Reachability checks below the configured host threshold.",
        ),
        Scenario(
            "icmp_echo_replies",
            "Echo replies are observed from 10 distinct hosts.",
            tuple(
                icmp_frame(
                    f"198.51.100.{host}",
                    "192.0.2.10",
                    icmp_type=0,
                )
                for host in range(1, 11)
            ),
            (),
            "Normal replies are not echo requests.",
        ),
        Scenario(
            "dns_volume_at_threshold",
            "One source sends 100 extractable UDP/53 queries.",
            dns_queries,
            ("high_dns_query_volume",),
            "A busy resolver can match this volume pattern.",
        ),
        Scenario(
            "dns_volume_below_threshold",
            "One source sends 99 extractable UDP/53 queries.",
            dns_queries_below_threshold,
            (),
            "Query volume below the configured packet threshold.",
        ),
        Scenario(
            "dns_responses",
            "One hundred UDP/53 DNS responses are observed.",
            dns_responses,
            (),
            "Responses are not DNS queries.",
        ),
        Scenario(
            "arp_two_macs_one_ip",
            "Two MAC addresses claim the same IPv4 address.",
            (
                arp_reply(
                    "192.0.2.20",
                    b"\x02\x00\x00\x00\x00\x0a",
                    target_ip="192.0.2.1",
                ),
                arp_reply(
                    "192.0.2.20",
                    b"\x02\x00\x00\x00\x00\x0c",
                    target_ip="192.0.2.1",
                ),
            ),
            ("arp_ip_claimed_by_multiple_macs",),
            "Documented failover can produce multiple claims.",
        ),
        Scenario(
            "arp_one_mac_repeated",
            "The same MAC address claims one IPv4 address twice.",
            (
                arp_reply(
                    "192.0.2.20",
                    b"\x02\x00\x00\x00\x00\x0a",
                    target_ip="192.0.2.1",
                ),
                arp_reply(
                    "192.0.2.20",
                    b"\x02\x00\x00\x00\x00\x0a",
                    target_ip="192.0.2.1",
                ),
            ),
            (),
            "Repeated claims from one address are not a conflict.",
        ),
        Scenario(
            "arp_macs_claim_different_ips",
            "Two MAC addresses each claim a different IPv4 address.",
            (
                arp_reply(
                    "192.0.2.20",
                    b"\x02\x00\x00\x00\x00\x0a",
                    target_ip="192.0.2.1",
                ),
                arp_reply(
                    "192.0.2.21",
                    b"\x02\x00\x00\x00\x00\x0c",
                    target_ip="192.0.2.1",
                ),
            ),
            (),
            "Distinct address ownership is not an IP claim conflict.",
        ),
        Scenario(
            "tcp_syn_fin",
            "One TCP SYN+FIN packet is observed.",
            (tcp_frame("192.0.2.10", "198.51.100.10", 80, 0x03),),
            ("unusual_tcp_flag_combination",),
            "Diagnostic traffic may use unusual TCP flags.",
        ),
        Scenario(
            "tcp_syn_rst",
            "One TCP SYN+RST packet is observed.",
            (tcp_frame("192.0.2.10", "198.51.100.10", 443, 0x06),),
            ("unusual_tcp_flag_combination",),
            "Diagnostic traffic may use unusual TCP flags.",
        ),
        Scenario(
            "tcp_ordinary_flags",
            "Separate SYN, SYN+ACK, FIN, and RST packets are observed.",
            (
                tcp_frame("192.0.2.10", "198.51.100.10", 80, 0x02),
                tcp_frame("198.51.100.10", "192.0.2.10", 80, 0x12),
                tcp_frame("192.0.2.10", "198.51.100.10", 81, 0x01),
                tcp_frame("198.51.100.10", "192.0.2.10", 82, 0x04),
            ),
            (),
            "Ordinary TCP flags do not form the flagged combination.",
        ),
    )
    names = [scenario.name for scenario in scenarios]
    if len(names) != len(set(names)):
        raise ValueError("scenario names must be unique")
    if any(
        not set(scenario.expected_findings).issubset(DETECTION_TYPES)
        for scenario in scenarios
    ):
        raise ValueError("scenario labels contain an unknown finding type")
    return scenarios


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def metrics_from_counts(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | None]:
    return {
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
    }


def evaluate_scenarios(
    scenarios: tuple[Scenario, ...] | None = None,
) -> dict:
    scenarios = build_scenarios() if scenarios is None else scenarios
    scenario_results = []
    for scenario in scenarios:
        report = analyze_bytes(
            scenario.capture_bytes(),
            source=f"{scenario.name}.pcap",
        )
        actual = tuple(
            sorted(
                {
                    finding["type"]
                    for finding in report["findings"]
                    if isinstance(finding.get("type"), str)
                }
            )
        )
        expected = tuple(sorted(scenario.expected_findings))
        scenario_results.append(
            {
                "name": scenario.name,
                "expected_findings": list(expected),
                "actual_findings": list(actual),
                "benign_context": scenario.benign_context,
            }
        )

    rules = []
    for finding_type in DETECTION_TYPES:
        tp = fp = fn = tn = 0
        benign_context_scenarios = 0
        benign_context_expected_matches = 0
        benign_context_unexpected_matches = 0
        for scenario, result in zip(scenarios, scenario_results):
            expected = finding_type in result["expected_findings"]
            actual = finding_type in result["actual_findings"]
            if expected and actual:
                tp += 1
            elif actual:
                fp += 1
            elif expected:
                fn += 1
            else:
                tn += 1
            if scenario.benign_context:
                benign_context_scenarios += 1
                benign_context_expected_matches += int(expected and actual)
                benign_context_unexpected_matches += int(not expected and actual)
        rules.append(
            {
                "finding_type": finding_type,
                "confusion": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
                "metrics": metrics_from_counts(tp, fp, fn, tn),
                "benign_context_expected_matches": benign_context_expected_matches,
                "benign_context_unexpected_matches": benign_context_unexpected_matches,
                "benign_context_scenarios": benign_context_scenarios,
            }
        )

    return {
        "label_basis": "Expected detection-pattern output, not maliciousness.",
        "scenario_count": len(scenarios),
        "rules": rules,
        "scenarios": scenario_results,
    }


def _format_rate(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.3f}"


def format_text_report(report: dict) -> str:
    lines = [
        "Detection evaluation (curated corpus; not operational accuracy)",
        f"Scenarios: {report['scenario_count']}",
        "Labels describe expected rule-pattern matches, not maliciousness.",
    ]
    for rule in report["rules"]:
        confusion = rule["confusion"]
        metrics = rule["metrics"]
        lines.extend(
            (
                "",
                rule["finding_type"],
                "  "
                + " ".join(
                    f"{name}={confusion[name]}"
                    for name in ("TP", "FP", "FN", "TN")
                ),
                "  "
                + " ".join(
                    (
                        f"precision={_format_rate(metrics['precision'])}",
                        f"recall={_format_rate(metrics['recall'])}",
                        "false_positive_rate="
                        f"{_format_rate(metrics['false_positive_rate'])}",
                    )
                ),
                "  "
                + "benign-context expected matches="
                + f"{rule['benign_context_expected_matches']}; "
                + "unexpected matches="
                + f"{rule['benign_context_unexpected_matches']}; "
                + "scenarios="
                + f"{rule['benign_context_scenarios']}",
            )
        )

    mismatches = [
        scenario
        for scenario in report["scenarios"]
        if scenario["expected_findings"] != scenario["actual_findings"]
    ]
    if mismatches:
        lines.extend(("", "Scenario mismatches:"))
        for scenario in mismatches:
            lines.append(
                f"  {scenario['name']}: expected "
                f"{scenario['expected_findings']}, observed "
                f"{scenario['actual_findings']}"
            )
    return "\n".join(lines)


def export_scenarios(
    scenarios: tuple[Scenario, ...],
    output_directory: str | Path,
) -> list[Path]:
    """Export PCAPs only when the caller supplies an output directory."""
    destination = Path(output_directory)
    destination.mkdir(parents=True, exist_ok=True)
    exported = []
    for scenario in scenarios:
        path = destination / f"{scenario.name}.pcap"
        with path.open("xb") as capture:
            capture.write(scenario.capture_bytes())
        exported.append(path)
    return exported


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate detection rules against deterministic offline scenarios."
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "--export-dir",
        type=Path,
        help="optional user-selected directory for generated PCAP inspection",
    )
    args = parser.parse_args(argv)

    scenarios = build_scenarios()
    report = evaluate_scenarios(scenarios)
    if args.export_dir is not None:
        export_scenarios(scenarios, args.export_dir)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_text_report(report))
    return int(
        any(
            rule["confusion"]["FP"] or rule["confusion"]["FN"]
            for rule in report["rules"]
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
