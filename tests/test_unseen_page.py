"""The unseen-data page has to be the one the measurements produce.

The page carries the least flattering number in the repository - 0 of 15 on
held-out techniques - next to the flattering one. A stale page could quietly
drop the first.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UnseenPageTests(unittest.TestCase):
    def test_the_committed_page_matches_the_measurements(self):
        run = subprocess.run([sys.executable, "scripts/build_unseen_page.py", "--check"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_page_states_the_held_out_zero(self):
        with open(os.path.join(ROOT, "docs", "UNSEEN.md"), encoding="utf-8") as fh:
            page = fh.read()
        # The old number stays on the page with its date, beside the new one.
        self.assertIn("0 of 15", page)
        import json as _json, os as _os
        results = _json.load(open(_os.path.join(ROOT, "eval", "results.json"), encoding="utf-8"))
        held = next(s for s in results["suites"] if s["name"].startswith("Held-out"))
        # The count is derived, not typed: a technique stops being held out the
        # moment a rule targets it, and the page has to follow the measurement.
        self.assertIn("0 of %d" % len(held["scenarios"]), page)

    def test_the_unseen_measurement_covers_a_named_slice(self):
        """The slice may be smaller than the corpus, but it has to be named.

        The full corpus takes longer to score than a single command in the build
        environment allows, so the measurement is a slice. What must not happen is
        a slice published as if it were the corpus: the size and the sha256 are on
        the page, beside the corpus they were taken from.
        """
        with open(os.path.join(ROOT, "eval", "unseen.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertGreaterEqual(data["lines"], 100_000)
        self.assertIn("no labels", data["ground_truth"])
        self.assertEqual(len(data["sha256"]), 64)
        with open(os.path.join(ROOT, "docs", "UNSEEN.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("{:,}".format(data["lines"]), page)
        self.assertIn(data["sha256"], page)


if __name__ == "__main__":
    unittest.main()
