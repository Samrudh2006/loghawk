"""Every published suite has a floor, and the floors actually bite.

A floor that nothing can break is decoration. These tests hold the committed
results to the floors, and then push a result over each kind of limit to prove
the check fails when it should.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest

from eval import check_floors

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FloorTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "eval", "results.json"), encoding="utf-8") as fh:
            self.results = json.load(fh)

    def _problems_with(self, mutate) -> list[str]:
        data = copy.deepcopy(self.results)
        mutate(data)
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(data, handle)
        handle.close()
        try:
            return check_floors.check(handle.name)
        finally:
            os.unlink(handle.name)

    def test_the_committed_results_are_inside_every_floor(self):
        self.assertEqual(check_floors.check(), [])

    def test_a_coverage_drop_fails(self):
        def mutate(data):
            for suite in data["suites"]:
                if suite["name"].startswith("MITRE"):
                    suite["coverage"] = 0.5
        self.assertTrue(any("below the floor" in p for p in self._problems_with(mutate)))

    def test_a_noisier_benign_run_fails(self):
        def mutate(data):
            for suite in data["suites"]:
                if suite["name"].startswith("Windows"):
                    suite["alerts_per_1000_events"] = 0.5
        self.assertTrue(any("above the ceiling" in p for p in self._problems_with(mutate)))

    def test_a_missing_suite_fails(self):
        def mutate(data):
            data["suites"] = [s for s in data["suites"] if not s["name"].startswith("HDFS")]
        self.assertTrue(any("no suite named" in p for p in self._problems_with(mutate)))


if __name__ == "__main__":
    unittest.main()
