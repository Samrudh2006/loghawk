"""The Sigma figures on the landing page must match the committed measurement.

pySigma is optional, so the check that measures it skips in an environment
without it - and the page's figures were never compared with anything. They said
64 rules, 64 documents and 64 converted while the repository held 69 rules and
all 69 converted. This compares the page with interop/sigma/sigma-summary.json,
which is written by the measuring run and committed, so the claim is checked in
the environments that cannot re-measure it.
"""
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACT = os.path.join(ROOT, "interop", "sigma", "sigma-summary.json")
INDEX = os.path.join(ROOT, "index.html")
SCRIPT = os.path.join(ROOT, "scripts", "check_sigma_interop.py")


class SigmaPageTests(unittest.TestCase):
    def measured(self):
        with open(ARTIFACT, encoding="utf-8") as handle:
            return json.load(handle)

    def test_the_measurement_covers_every_rule(self):
        sys.path.insert(0, ROOT)
        from loghawk.rules import load_rules

        rules = load_rules([os.path.join(ROOT, "rules")])
        measured = self.measured()
        self.assertEqual(len(rules), measured["rules"], "the committed measurement is stale")
        self.assertEqual(measured["rules"], measured["documents"])
        self.assertEqual(measured["documents"], measured["converted"])

    def test_the_page_states_the_measured_numbers(self):
        measured = self.measured()
        with open(INDEX, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("Sigma &middot; %d/%d" % (measured["converted"], measured["rules"]), page)
        self.assertIn(
            "prints %d rules, %d documents, %d parsed, %d converted"
            % (measured["rules"], measured["documents"], measured["parsed"], measured["converted"]),
            page,
        )
        self.assertIn("check_sigma_interop.py &middot; %d rules" % measured["rules"], page)

    def test_the_page_states_the_rule_count_the_repository_holds(self):
        sys.path.insert(0, ROOT)
        from loghawk.rules import load_rules

        rules = load_rules([os.path.join(ROOT, "rules")])
        windows = sum(1 for rule in rules if rule.id.startswith("LH-WIN-"))
        with open(INDEX, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("<b>%d</b><span>rules, %d of them Windows</span>" % (len(rules), windows), page)


if __name__ == "__main__":
    unittest.main()
