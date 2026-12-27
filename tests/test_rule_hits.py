"""What the console shows per rule is the run the engine did, not a recount.

The console panel reads ``result.rule_hits`` from the run it just performed on
the visitor's file, and joins it to the rule's measured cost on labelled benign
traffic. Two properties have to hold for that to mean anything: the engine's
per-rule count is the count of that rule's firings (not a copy of some other
number), and a run with no alerts reports no rules instead of falling back to
the repository's own figures.
"""
from __future__ import annotations

import os
import unittest
from collections import Counter

from loghawk.engine import triage_files
from loghawk.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(name):
    return triage_files([os.path.join(ROOT, name)], load_rules([os.path.join(ROOT, "rules")]), fmt="auto")


class RuleHitTests(unittest.TestCase):
    def test_the_per_rule_count_is_the_count_of_firings(self):
        for name in ("samples/http-capture-sample.txt", "samples/openssh-sample.txt"):
            with self.subTest(sample=name):
                result = run(name)
                counted = Counter(alert.rule_id for alert in result.alerts)
                self.assertEqual(dict(counted), dict(result.rule_hits))

    def test_a_quiet_file_reports_no_rules(self):
        result = run("samples/windows-security-sample.txt")
        self.assertGreater(result.stats()["events"], 0)
        self.assertEqual({}, dict(result.rule_hits))

    def test_two_files_do_not_report_the_same_rules(self):
        http = set(run("samples/http-capture-sample.txt").rule_hits)
        ssh = set(run("samples/openssh-sample.txt").rule_hits)
        self.assertTrue(http and ssh)
        self.assertFalse(http & ssh, "the same rules fired on two unrelated captures")


if __name__ == "__main__":
    unittest.main()
