import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import evaluate_detections as evaluation  # noqa: E402


class DetectionEvaluationTests(unittest.TestCase):
    def test_scenario_generation_is_deterministic(self):
        first = evaluation.build_scenarios()
        second = evaluation.build_scenarios()
        self.assertEqual(
            [(item.name, item.capture_bytes()) for item in first],
            [(item.name, item.capture_bytes()) for item in second],
        )

    def test_all_scenarios_match_their_exact_expected_findings(self):
        report = evaluation.evaluate_scenarios()
        mismatches = [
            item
            for item in report["scenarios"]
            if item["expected_findings"] != item["actual_findings"]
        ]
        self.assertEqual(mismatches, [])
        self.assertEqual(report["scenario_count"], len(report["scenarios"]))
        self.assertEqual(
            {rule["finding_type"] for rule in report["rules"]},
            set(evaluation.DETECTION_TYPES),
        )
        for rule in report["rules"]:
            self.assertEqual(
                sum(rule["confusion"].values()),
                report["scenario_count"],
            )

    def test_dns_query_and_response_scenarios_use_correct_udp_directions(self):
        scenarios = {item.name: item for item in evaluation.build_scenarios()}
        udp_header_offset = 14 + 20
        query_ports = struct.unpack(
            "!HH",
            scenarios["dns_volume_at_threshold"].frames[0][
                udp_header_offset : udp_header_offset + 4
            ],
        )
        response_ports = struct.unpack(
            "!HH",
            scenarios["dns_responses"].frames[0][
                udp_header_offset : udp_header_offset + 4
            ],
        )
        self.assertEqual(query_ports, (53000, 53))
        self.assertEqual(response_ports, (53, 53000))

    def test_metrics_and_zero_denominators(self):
        metrics = evaluation.metrics_from_counts(tp=3, fp=1, fn=1, tn=5)
        self.assertEqual(metrics["precision"], 0.75)
        self.assertEqual(metrics["recall"], 0.75)
        self.assertEqual(metrics["false_positive_rate"], 1 / 6)

        empty_report = evaluation.evaluate_scenarios(())
        self.assertIn("precision=N/A", evaluation.format_text_report(empty_report))
        json_report = json.dumps(empty_report, sort_keys=True)
        self.assertIn('"precision": null', json_report)
        self.assertIn('"recall": null', json_report)
        self.assertIn('"false_positive_rate": null', json_report)

    def test_text_and_json_cli_output(self):
        text_output = io.StringIO()
        with contextlib.redirect_stdout(text_output):
            self.assertEqual(evaluation.main([]), 0)
        self.assertIn("not operational accuracy", text_output.getvalue())
        self.assertIn("benign-context expected matches=", text_output.getvalue())
        self.assertIn("unexpected matches=", text_output.getvalue())

        json_output = io.StringIO()
        with contextlib.redirect_stdout(json_output):
            self.assertEqual(evaluation.main(["--format", "json"]), 0)
        report = json.loads(json_output.getvalue())
        self.assertEqual(report["scenario_count"], len(evaluation.build_scenarios()))
        self.assertEqual(len(report["rules"]), len(evaluation.DETECTION_TYPES))
        self.assertIn("benign_context_expected_matches", report["rules"][0])
        self.assertIn("benign_context_unexpected_matches", report["rules"][0])

    def test_export_requires_a_selected_directory_and_does_not_overwrite(self):
        scenarios = evaluation.build_scenarios()[:1]
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "generated"
            paths = evaluation.export_scenarios(scenarios, output_dir)
            self.assertEqual(paths[0].read_bytes(), scenarios[0].capture_bytes())
            with self.assertRaises(FileExistsError):
                evaluation.export_scenarios(scenarios, output_dir)


if __name__ == "__main__":
    unittest.main()
