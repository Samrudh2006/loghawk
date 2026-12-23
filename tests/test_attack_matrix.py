"""The coverage matrix has to be the one the rules produce.

The matrix is generated, and it is the page an interviewer reads when they ask
which techniques are covered and which are not. A rule added without
regenerating it would leave the page quietly claiming less than the tool does,
or more.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AttackMatrixTests(unittest.TestCase):
    def test_the_committed_matrix_matches_the_rules_and_results(self):
        run = subprocess.run(
            [sys.executable, "scripts/build_attack_matrix.py", "--check"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_matrix_names_the_held_out_techniques_and_says_they_are_not_covered(self):
        with open(os.path.join(ROOT, "docs", "ATTACK-MATRIX.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("Deliberately not covered", text)
        self.assertIn("Out of scope, and why", text)
        # A held-out technique from the results must appear in the not-covered table.
        self.assertIn("T1003.003", text)


if __name__ == "__main__":
    unittest.main()
