"""Charts are drawn from the results files, so they must never disagree with them.

Each chart is rebuilt here and compared with the committed SVG. A chart whose
numbers drifted from eval/results.json, the alert timeline or the comparison
data fails this test instead of shipping.
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "docs"))

import build_charts  # noqa: E402


def committed(name):
    with open(os.path.join(ROOT, "docs", "charts", name), "r", encoding="utf-8") as handle:
        return handle.read()


class ChartTests(unittest.TestCase):
    def setUp(self):
        self.results = build_charts.load("eval/results.json")
        self.comparison = build_charts.load("docs/data/comparison.json")
        self.timeline = build_charts.load("docs/data/alert-timeline.json")

    def test_charts_are_current(self):
        expected = {
            "precision-recall.svg": build_charts.chart_precision_recall(self.results),
            "payload-recall.svg": build_charts.chart_payload_recall(self.results),
            "attack-coverage.svg": build_charts.chart_attack_coverage(self.results),
            "comparison.svg": build_charts.chart_comparison(self.comparison),
            "alerts-by-capture.svg": build_charts.chart_alerts_by_capture(self.timeline, build_charts.attack_suite(self.results)),
            "windows-benign.svg": build_charts.chart_windows_benign(self.results),
        }
        for name, content in expected.items():
            self.assertEqual(content, committed(name), "%s is out of date; run python docs/build_charts.py" % name)

    def test_alert_volume_in_the_chart_matches_the_results_file(self):
        attack = build_charts.attack_suite(self.results)
        svg = committed("alerts-by-capture.svg")
        self.assertIn("%d alerts, %.1f per 1,000 events" % (attack["counts"]["alerts"], attack["alerts_per_1000_events"]), svg)

    def test_timeline_agrees_with_the_results_file(self):
        attack = build_charts.attack_suite(self.results)
        self.assertEqual(self.timeline["alerts"], attack["counts"]["alerts"])
        self.assertEqual(self.timeline["events"], attack["counts"]["events"])
        self.assertEqual(sum(c["alerts"] for c in self.timeline["captures"]), attack["counts"]["alerts"])

    def test_windows_chart_matches_the_benign_suite(self):
        benign = next(suite for suite in self.results["suites"] if suite.get("rules_in_family"))
        svg = committed("windows-benign.svg")
        self.assertIn("%d alerts, %.2f per 1,000 events" % (benign["alerts"], benign["alerts_per_1000_events"]), svg)


if __name__ == "__main__":
    unittest.main()
