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
from temp_root import directory as temp_dir  # noqa: E402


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


class ChartCoverageTests(unittest.TestCase):
    """The directory check: a chart nothing redraws must be declared, not assumed.

    Each case is a directory the guard is run against, so the assertion is on the
    guard's own decision rather than on today's contents of docs/charts/.
    """

    def setUp(self):
        import tempfile
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import check_chart_coverage
        self.guard = check_chart_coverage
        self.dir = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_a_chart_no_builder_draws_is_reported(self):
        self.write("drawn.svg", "<svg/>")
        self.write("orphan.svg", "<svg/>")
        problems, counts = self.guard.coverage(
            self.dir, {"docs/build_charts.py": {"drawn.svg": "<svg/>"}}, {})
        self.assertEqual(counts["checked"], 1)
        self.assertEqual(len(problems), 1)
        self.assertIn("orphan.svg", problems[0])

    def test_a_chart_that_differs_from_its_builder_is_reported(self):
        self.write("stale.svg", "<svg>71 rules</svg>")
        problems, _counts = self.guard.coverage(
            self.dir, {"docs/build_charts.py": {"stale.svg": "<svg>72 rules</svg>"}}, {})
        self.assertEqual(len(problems), 1)
        self.assertIn("differs", problems[0])

    def test_a_hand_drawn_declaration_for_a_drawn_chart_is_stale(self):
        self.write("drawn.svg", "<svg/>")
        problems, _counts = self.guard.coverage(
            self.dir, {"docs/build_charts.py": {"drawn.svg": "<svg/>"}},
            {"drawn.svg": "declared by hand"})
        self.assertEqual(len(problems), 1)
        self.assertIn("drop the declaration", problems[0])

    def test_two_builders_writing_one_name_is_reported(self):
        self.write("shared.svg", "<svg/>")
        problems, _counts = self.guard.coverage(
            self.dir, {"a.py": {"shared.svg": "<svg/>"}, "b.py": {"shared.svg": "<svg/>"}}, {})
        self.assertEqual(len(problems), 1)
        self.assertIn("one of them wins", problems[0])

    def test_an_empty_directory_is_not_a_pass(self):
        problems, counts = self.guard.coverage(self.dir, {}, {})
        self.assertEqual(counts["files"], 0)
        self.assertEqual(len(problems), 1)
        self.assertIn("examined nothing", problems[0])

    def test_the_repository_directory_passes(self):
        maps = {name: function() for name, function in self.guard.builders()}
        problems, counts = self.guard.coverage(self.guard.CHARTS, maps, self.guard.HAND_DRAWN)
        self.assertEqual(problems, [])
        self.assertGreater(counts["checked"], 0)


if __name__ == "__main__":
    unittest.main()
