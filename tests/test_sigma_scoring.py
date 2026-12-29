"""The scoring page has to be the measurement, and the check has to be able to fail.

docs/SIGMA-SCORING.md is generated from results/sigma-scoring.json. A page that
drifts from its file is the same failure as a hand-typed number, so the check
compares the whole document, and this test proves the comparison notices a change
rather than passing on anything.
"""
import copy
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PATH = os.path.join(ROOT, "scripts", "render_sigma_scoring.py")
spec = importlib.util.spec_from_file_location("render_sigma_scoring", PATH)
render_sigma_scoring = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_sigma_scoring)

PAGE = os.path.join(ROOT, "docs", "SIGMA-SCORING.md")
SOURCE = os.path.join(ROOT, "results", "sigma-scoring.json")


class SigmaScoringPageTests(unittest.TestCase):
    def setUp(self):
        with open(SOURCE, encoding="utf-8") as handle:
            self.document = json.load(handle)
        with open(PAGE, encoding="utf-8") as handle:
            self.page = handle.read()

    def test_check_mode_accepts_the_committed_page(self):
        self.assertEqual(0, render_sigma_scoring.main(["--check"]))

    def test_the_page_is_what_the_scoring_renders(self):
        self.assertEqual(render_sigma_scoring.render(self.document), self.page)

    def test_a_changed_alert_count_changes_the_page(self):
        # If this ever stops being true, the check above passes on anything.
        changed = copy.deepcopy(self.document)
        changed["benign"]["alerts"] = self.document["benign"]["alerts"] + 1
        self.assertNotEqual(render_sigma_scoring.render(changed), self.page)

    def test_the_page_carries_the_numbers_the_figures_file_publishes(self):
        benign = self.document["benign"]
        self.assertIn("{:,.2f}".format(benign["alerts_per_1000_events"]), self.page)
        self.assertIn("%d of %d" % (self.document["attack"]["captures_with_an_alert"],
                                    self.document["attack"]["captures"]), self.page)

    def test_every_rule_that_fired_is_on_the_page(self):
        for row in self.document["benign"]["per_rule"]:
            if row["alerts"]:
                self.assertIn(row["rule"], self.page, row["rule"])


if __name__ == "__main__":
    unittest.main()
