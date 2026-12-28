"""The attack-class matrix has to be the one the rules and fixtures produce.

This is the page that answers "can it see a brute force, an SSRF" rather than
"which ATT&CK ids does a rule carry". It is only worth reading if it is derived:
a rule added or a fixture removed must change it, and a class with no rule must
be published as not covered rather than left off the page.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "CLASS-COVERAGE.md")


class ClassCoverageTests(unittest.TestCase):
    def test_the_committed_matrix_matches_the_rules_and_fixtures(self):
        run = subprocess.run([sys.executable, "scripts/build_class_coverage.py", "--check"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_rule_without_a_real_sample_is_not_counted_as_coverage(self):
        # Proved on a synthetic case rather than on whichever rule happens to be
        # unpinned today: LH-WEB-009 was the example until the Acunetix capture
        # gave it a real sample, at which point this test would have gone green
        # without testing anything.
        sys.path.insert(0, ROOT)
        from scripts.build_class_coverage import classify

        self.assertEqual(classify(["LH-WEB-009"], {"LH-WEB-009"}), "covered")
        self.assertEqual(classify(["LH-WEB-009"], set()), "covered, untested")
        self.assertEqual(classify([], set()), "not covered")

    def test_the_page_publishes_the_status_the_rules_produce(self):
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        row = next(line for line in text.splitlines() if "LDAP / XPath" in line)
        self.assertIn("LH-WEB-009", row)
        self.assertIn("covered", row)

    def test_every_uncovered_class_has_a_paragraph_and_every_paragraph_a_class(self):
        # This used to name the classes that were uncovered on the day it was
        # written, so it went red the moment one of them got a rule and a sample,
        # and would have gone green again - without testing anything - if that rule
        # were removed. It now checks the mechanism instead: every class the
        # generator marks "not covered" has a paragraph saying what would close it,
        # and no paragraph names a class that is not in the taxonomy.
        sys.path.insert(0, ROOT)
        from scripts.build_class_coverage import CLASSES, OPEN_NOTES, build

        rows, _counts = build()
        uncovered = {row["class"] for row in rows if row["status"] == "not covered"}
        self.assertTrue(uncovered, "no class is uncovered; this test would pass on nothing")
        self.assertLessEqual(uncovered, set(OPEN_NOTES),
                             "an uncovered class has no paragraph saying what would close it")
        self.assertLessEqual(set(OPEN_NOTES), {name for name, _t, _w in CLASSES},
                             "a paragraph names a class that is not in the taxonomy")

if __name__ == "__main__":
    unittest.main()
