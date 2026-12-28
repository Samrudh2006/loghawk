"""The unseen-corpus figures on the pages have to be the ones the run produced.

check_page.py sweeps four-decimal rates and percentages. The alerts-per-1,000
figures from the unseen-corpus run are three decimals, so they slipped past it
and were free to drift when eval/unseen.json was regenerated. This holds the
sweep for those phrases, and the counts a page quotes from the same run.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UnseenNumberTests(unittest.TestCase):
    def test_the_published_unseen_numbers_match_the_committed_run(self):
        run = subprocess.run([sys.executable, "scripts/check_unseen_numbers.py"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_guard_fails_on_a_number_the_run_does_not_produce(self):
        path = os.path.join(ROOT, "docs", "UNSEEN.md")
        with open(path, encoding="utf-8") as fh:
            original = fh.read()
        measurement = json.load(open(os.path.join(ROOT, "eval", "unseen.json"), encoding="utf-8"))
        profile_rate = str(measurement["with_csic_profile"]["alerts_per_1000_events"])
        # The profile-loaded rate is measured on a slice of its own, so the page has
        # to state that slice's number rather than a figure from an older run.
        self.assertIn(profile_rate, original)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original.replace(profile_rate, "95.999", 1))
            run = subprocess.run([sys.executable, "scripts/check_unseen_numbers.py"],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(0, run.returncode, "the guard accepted a number no run produced")
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)


if __name__ == "__main__":
    unittest.main()
