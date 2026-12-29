"""Scoring the converted Sigma rules has to fail loudly rather than publish a partial scan.

The scan over the benign corpus takes longer than a short command, so it resumes
from a cache. That makes one mistake easy: reporting the events scanned so far as
if they were the whole corpus. The result carries how many files were scanned out
of how many, and --write refuses to write a number until they are equal.
"""
import importlib.util
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PATH = os.path.join(ROOT, "scripts", "score_sigma.py")
spec = importlib.util.spec_from_file_location("score_sigma", PATH)
score_sigma = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score_sigma)

RULE = """
title: a converted test rule
id: 11111111-2222-3333-4444-555555555555
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: sekurlsa
  condition: selection
level: high
"""

REFUSED = """
title: a rule for a source this engine does not read
id: 99999999-8888-7777-6666-555555555555
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: Run
  condition: selection
"""


class ScoringTests(unittest.TestCase):
    def test_converted_rules_come_back_as_rules_with_their_sigma_id(self):
        with tempfile.TemporaryDirectory() as tree:
            os.makedirs(os.path.join(tree, "rules", "windows"))
            with open(os.path.join(tree, "rules", "windows", "a.yml"), "w") as handle:
                handle.write(RULE)
            with open(os.path.join(tree, "rules", "windows", "b.yml"), "w") as handle:
                handle.write(REFUSED)
            rules, result = score_sigma.converted_rules(tree)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].id, "SIGMA-11111111")
        self.assertEqual(result["expressible"], 1)
        self.assertEqual(result["sigma_rules"], 2)
        self.assertEqual(rules[0].sources, ["windows"])

    def test_a_partial_scan_is_not_written(self):
        from eval import suites
        from loghawk.rules import Rule
        original_suite = suites.suite_windows_benign
        original_rules = score_sigma.converted_rules
        original_attack = score_sigma.score_attack_captures
        written = os.path.join(ROOT, "results", "sigma-scoring.json")
        before = open(written, encoding="utf-8").read() if os.path.exists(written) else None
        try:
            score_sigma.converted_rules = lambda directory: (
                [Rule(id="SIGMA-TEST", title="t", match={"event_id": 1})],
                {"sigma_rules": 1, "expressible": 1})
            suites.suite_windows_benign = lambda *a, **k: {
                "files_scanned": 3, "files_total": 10, "events": 10, "alerts": 1,
                "alerts_per_1000_events": 100.0, "rules_fired": 1, "per_rule": []}
            score_sigma.score_attack_captures = lambda rules: {
                "captures": 0, "captures_with_an_alert": 0, "rules_that_fired": 0,
                "events": 0, "by_rule": {}}
            # The ATT&CK suite reads datasets/attack, which a clean clone does not
            # have. Stubbing it here is the difference between a test of the writer and
            # a test of whether this box has the corpora - the CI job found it.
            original_attack_suite = suites.suite_attack
            suites.suite_attack = lambda *a, **k: {
                "counts": {"scenarios": 0, "evaluable": 0, "detected": 0, "events": 0,
                           "alerts": 0},
                "coverage": 0.0, "scenarios": []}
            code = score_sigma.main(["--sigma", ROOT, "--write"])
        finally:
            suites.suite_windows_benign = original_suite
            suites.suite_attack = original_attack_suite
            score_sigma.converted_rules = original_rules
            score_sigma.score_attack_captures = original_attack
        self.assertEqual(code, 3)
        after = open(written, encoding="utf-8").read() if os.path.exists(written) else None
        self.assertEqual(before, after, "a partial scan overwrote the published numbers")


if __name__ == "__main__":
    unittest.main()
