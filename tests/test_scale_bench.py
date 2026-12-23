"""The scale number in the README has to be the one the benchmark measured.

A throughput figure is the easiest number in a README to leave behind, because
nobody re-runs a million-line benchmark to check it. This compares the sentence
in the README with the committed measurement.
"""
from __future__ import annotations

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ScaleBenchmarkTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "bench", "scale.json"), encoding="utf-8") as fh:
            self.data = json.load(fh)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            self.readme = fh.read()

    def test_the_measurement_is_a_million_lines(self):
        self.assertGreaterEqual(self.data["lines"], 1_000_000)

    def test_the_readme_throughput_is_the_measured_one(self):
        stated = re.search(r"([0-9,]+) lines/s", self.readme)
        self.assertIsNotNone(stated, "README states no throughput")
        self.assertEqual(int(stated.group(1).replace(",", "")),
                         self.data["triage_lines_per_second"])

    def test_the_readme_memory_is_the_measured_one(self):
        stated = re.search(r"([0-9.]+) MB peak", self.readme)
        self.assertIsNotNone(stated, "README states no peak memory")
        self.assertEqual(float(stated.group(1)), self.data["peak_rss_mb"])


if __name__ == "__main__":
    unittest.main()
