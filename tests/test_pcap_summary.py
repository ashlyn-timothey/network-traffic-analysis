import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from pcap_fixtures import (  # noqa: E402
    MAC_A,
    MAC_B,
    MAC_C,
    arp_reply,
    dns_frame,
    eth,
    ip4,
    ipv4,
    tcp,
    tcp_frame,
    write_pcap,
    write_pcapng,
)
import pcap_summary as ps  # noqa: E402


class AnalyseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_both(self, frames, **kw):
        """Analyse the same frames as classic pcap and as pcapng."""
        reports = []
        for name, writer in (("a.pcap", write_pcap), ("a.pcapng", write_pcapng)):
            path = os.path.join(self.tmp.name, name)
            writer(path, frames)
            reports.append(ps.analyse(path, **kw))
        return reports

    def test_vertical_syn_scan_detected(self):
        frames = [tcp_frame("10.0.0.9", "10.0.0.5", p, 0x02) for p in range(1, 31)]
        for report in self.run_both(frames):
            kinds = [f["type"] for f in report["findings"]]
            self.assertIn("vertical_syn_scan", kinds)
            finding = report["findings"][0]
            self.assertEqual((finding["source"], finding["target"], finding["distinct_ports"]),
                             ("10.0.0.9", "10.0.0.5", 30))

    def test_below_threshold_is_not_flagged(self):
        frames = [tcp_frame("10.0.0.9", "10.0.0.5", p, 0x02) for p in range(1, 6)]
        for report in self.run_both(frames):
            self.assertEqual(report["findings"], [])

    def test_syn_ack_is_not_counted_as_scan(self):
        frames = [tcp_frame("10.0.0.5", "10.0.0.9", p, 0x12) for p in range(1, 40)]
        for report in self.run_both(frames):
            self.assertEqual(report["findings"], [])

    def test_horizontal_sweep_detected(self):
        frames = [tcp_frame("10.0.0.9", f"10.0.1.{i}", 22, 0x02) for i in range(1, 21)]
        for report in self.run_both(frames):
            self.assertIn("horizontal_syn_sweep", [f["type"] for f in report["findings"]])

    def test_arp_conflict_detected(self):
        frames = [arp_reply("10.0.0.1", MAC_A), arp_reply("10.0.0.1", MAC_C)]
        for report in self.run_both(frames):
            finding = report["findings"][0]
            self.assertEqual(finding["type"], "arp_ip_claimed_by_multiple_macs")
            self.assertEqual(finding["ip"], "10.0.0.1")
            self.assertEqual(len(finding["macs"]), 2)

    def test_consistent_arp_is_not_flagged(self):
        frames = [arp_reply("10.0.0.1", MAC_A), arp_reply("10.0.0.1", MAC_A)]
        for report in self.run_both(frames):
            self.assertEqual(report["findings"], [])

    def test_dns_queries_counted_and_responses_ignored(self):
        frames = [dns_frame("Example.com"), dns_frame("example.com"),
                  dns_frame("other.org"), dns_frame("example.com", response=True)]
        for report in self.run_both(frames):
            self.assertEqual(report["top_dns_queries"][0], ("example.com", 2))
            self.assertEqual(dict(report["top_dns_queries"])["other.org"], 1)

    def test_summary_counts(self):
        frames = [tcp_frame("10.0.0.9", "10.0.0.5", 80, 0x02), dns_frame("a.test")]
        for report in self.run_both(frames):
            self.assertEqual(report["packets"], 2)
            self.assertEqual(report["protocols"]["TCP"], 1)
            self.assertEqual(report["protocols"]["UDP"], 1)

    def test_rejects_non_capture_file(self):
        path = os.path.join(self.tmp.name, "junk.bin")
        with open(path, "wb") as fh:
            fh.write(b"not a capture")
        self.assertEqual(ps.main([path]), 2)


if __name__ == "__main__":
    unittest.main()
