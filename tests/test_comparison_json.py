"""docs/data/comparison.json is generated, not typed.

The README and the comparison chart publish per-capture numbers from this file.
It used to be hand-written: its source line named a commit that had stopped being
the latest run, and nothing checked its rows against the captures or against
Chainsaw's output. These tests hold the generator to the numbers both tools
actually produced.
"""
import json
import os
import unittest

from scripts import build_comparison_json as builder

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Generated(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "docs", "data", "comparison.json"), encoding="utf-8") as handle:
            self.committed = json.load(handle)
        self.built = builder.build()

    def test_the_committed_file_is_what_the_generator_produces(self):
        strip = lambda doc: {k: v for k, v in doc.items() if k != "source"}
        self.assertEqual(strip(self.built), strip(self.committed))

    def test_every_capture_carries_both_tools_numbers(self):
        self.assertEqual(6, len(self.built["captures"]))
        for row in self.built["captures"]:
            for field in ("capture", "events", "loghawk_alerts", "chainsaw_detections"):
                self.assertIn(field, row)
            self.assertGreater(row["events"], 0, row["capture"])

    def test_the_totals_are_the_sums_of_the_rows(self):
        rows = self.built["captures"]
        self.assertEqual(sum(row["events"] for row in rows), self.built["totals"]["events"])
        self.assertEqual(sum(row["loghawk_alerts"] for row in rows), self.built["totals"]["loghawk_alerts"])
        self.assertEqual(sum(row["chainsaw_detections"] for row in rows),
                         self.built["totals"]["chainsaw_detections"])

    def test_the_published_totals_are_the_ones_the_runs_recorded(self):
        """Read from results/comparison.json, not remembered.

        This test said 10 alerts until a rule was added and the run said 11: a typed
        total is the same fault as a typed pair, and it fails a day late.
        """
        source = json.load(open(os.path.join(ROOT, "results", "comparison.json"), encoding="utf-8"))
        self.assertEqual(source["loghawk"]["events"], self.built["totals"]["events"])
        self.assertEqual(source["loghawk"]["alerts"], self.built["totals"]["loghawk_alerts"])
        self.assertEqual(source["chainsaw"]["detections"], self.built["totals"]["chainsaw_detections"])

    def test_chainsaw_is_recorded_with_the_version_and_rule_count_it_ran_with(self):
        chainsaw = self.built["chainsaw"]
        self.assertEqual("2.18.1", chainsaw["version"])
        self.assertEqual(2349, chainsaw["rules_loaded"])
        self.assertEqual(chainsaw["detections_total"], self.built["totals"]["chainsaw_detections"])

    def test_check_mode_accepts_the_committed_file(self):
        self.assertEqual(0, builder.main(["--check"]))

    def test_the_source_names_a_digest_of_the_inputs_not_the_commit(self):
        """A commit name here fails --check in a fresh clone on the commit that adds it."""
        self.assertNotIn("commit", self.committed["source"])
        self.assertRegex(self.committed["source"], r"inputs digest [0-9a-f]{16}")


if __name__ == "__main__":
    unittest.main()
