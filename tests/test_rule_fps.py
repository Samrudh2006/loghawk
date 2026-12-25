"""The per-rule false-positive page has to be the one the results produce.

The page is what a reader checks when they want to know whether a rule is noisy.
A stale page would either hide a noisy rule or accuse a quiet one.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class RuleFalsePositiveTests(unittest.TestCase):
    def test_the_committed_page_matches_the_rules_and_results(self):
        run = subprocess.run(
            [sys.executable, "scripts/build_rule_fps.py", "--check"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_every_rule_appears_somewhere_on_the_page(self):
        import glob
        import json

        with open(os.path.join(ROOT, "docs", "RULE-FALSE-POSITIVES.md"), encoding="utf-8") as fh:
            page = fh.read()
        ids = []
        for path in glob.glob(os.path.join(ROOT, "rules", "*.json")):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                # request-profile.json is data the rules read, not a rule.
                continue
            ids += [rule["id"] for rule in data]
        missing = [rid for rid in ids if rid not in page]
        self.assertEqual(missing, [], "rules missing from the false-positive page")


if __name__ == "__main__":
    unittest.main()
