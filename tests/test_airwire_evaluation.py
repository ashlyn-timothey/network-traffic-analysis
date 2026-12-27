import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import evaluate_airwire as evaluation  # noqa: E402

from airwire.rules import RULES  # noqa: E402


class AirwireEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evaluation.evaluate_synthetic()

    def test_scored_categories_are_every_rule_minus_the_unexercised(self):
        self.assertEqual(
            set(evaluation.CATEGORIES),
            set(RULES) - set(evaluation.UNEXERCISED),
        )
        self.assertIn("new_device", evaluation.UNEXERCISED)

    def test_corpus_is_deterministic(self):
        first = {s.name: s.frames() for s in evaluation.build_scenarios()
                 if s.name not in evaluation._DEMO_FRAMES}
        second = {s.name: s.frames() for s in evaluation.build_scenarios()
                  if s.name not in evaluation._DEMO_FRAMES}
        self.assertEqual(first, second)

    def test_every_capture_matches_its_labels(self):
        # The detectors are not retuned to pass: a mismatch is a real finding and
        # must be investigated, not silenced. This guards that invariant.
        mismatches = [c for c in self.report["captures"] if not c["match"]]
        self.assertEqual(mismatches, [], f"unexpected mismatches: {mismatches}")

    def test_each_scored_category_has_a_positive_and_a_negative(self):
        for rule in self.report["rules"]:
            confusion = rule["confusion"]
            positives = confusion["TP"] + confusion["FN"]
            negatives = confusion["FP"] + confusion["TN"]
            self.assertGreaterEqual(positives, 1,
                                    f"{rule['category']} has no positive capture")
            self.assertGreaterEqual(negatives, 1,
                                    f"{rule['category']} has no negative capture")

    def test_confusion_rows_sum_to_the_capture_count(self):
        count = self.report["capture_count"]
        for rule in self.report["rules"]:
            self.assertEqual(sum(rule["confusion"].values()), count)

    def test_zero_denominator_metrics_are_none(self):
        metrics = evaluation.metrics_from_counts(0, 0, 0, 0)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["false_positive_rate"])

    def test_external_directory_is_scored_from_its_manifest(self):
        scenarios = {s.name: s for s in evaluation.build_scenarios()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("port_scan", "benign_browsing", "wifi_deauth"):
                evaluation.write_pcapng(
                    root / f"{name}.pcapng",
                    evaluation._scenario_frames(scenarios[name]),
                )
            (root / "labels.json").write_text(json.dumps({
                "port_scan.pcapng": ["port_scan"],
                "benign_browsing.pcapng": [],
                "wifi_deauth.pcapng": ["wifi_deauth"],
            }), "utf-8")
            report = evaluation.evaluate_external(root)
        self.assertEqual(report["basis"], "external")
        self.assertEqual(report["capture_count"], 3)
        self.assertEqual([c for c in report["captures"] if not c["match"]], [])

    def test_export_writes_one_capture_per_scenario(self):
        scenarios = evaluation.build_scenarios()
        with tempfile.TemporaryDirectory() as directory:
            written = evaluation.export_captures(scenarios, Path(directory))
            self.assertEqual(len(written), len(scenarios))
            for path in written:
                self.assertTrue(path.is_file())
                self.assertGreater(path.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
