"""The attack-class matrix has to be the one the rules and fixtures produce.

This is the page that answers "can it see a brute force, an SSRF" rather than
"which ATT&CK ids does a rule carry". It is only worth reading if it is derived:
a rule added or a fixture removed must change it, and a class with no rule must
be published as not covered rather than left off the page.
"""
from __future__ import annotations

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
        # LH-WEB-009 has no fixture: it must be published as untested, not as a
        # covered class, and the page must say which rule and why.
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        row = next(line for line in text.splitlines() if "LDAP / XPath" in line)
        self.assertIn("no real sample", row)
        self.assertIn("covered, untested", row)

    def test_the_uncovered_classes_are_named(self):
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        for name in ("Web: SSRF", "Web: insecure deserialization",
                     "Web: authentication bypass", "Web: open redirect",
                     "Lateral movement", "Exfiltration"):
            with self.subTest(cls=name):
                row = next(line for line in text.splitlines() if line.startswith("| " + name))
                self.assertIn("not covered", row)


if __name__ == "__main__":
    unittest.main()
