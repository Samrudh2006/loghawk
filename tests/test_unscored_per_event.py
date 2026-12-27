"""A rule the per-event pass cannot score must be named, not silently dropped."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eval.suites import unscored_per_event
from loghawk.rules import load_rules


class FakeRule:
    def __init__(self, rule_id, source=("weblog",), threshold=None, follows=None):
        self.id = rule_id
        self.source = list(source)
        self.threshold = threshold
        self.follows = follows

    def applies_to(self, source):
        return source in self.source


class UnscoredPerEvent(unittest.TestCase):
    def test_a_window_rule_is_named(self):
        rules = [FakeRule("LH-WEB-001"), FakeRule("LH-WEB-007", threshold=200)]
        self.assertEqual(unscored_per_event(rules, "weblog"), ["LH-WEB-007"])

    def test_a_precondition_rule_is_named(self):
        rules = [FakeRule("LH-WIN-009", source=("windows",), follows={"match": {}})]
        self.assertEqual(unscored_per_event(rules, "windows"), ["LH-WIN-009"])

    def test_a_rule_for_another_source_is_not_named(self):
        rules = [FakeRule("LH-WIN-001", source=("windows",), threshold=5)]
        self.assertEqual(unscored_per_event(rules, "weblog"), [])

    def test_the_real_tree_names_the_request_flood_rule(self):
        # The tree ships LH-WEB-007, a 200-request window rule. CSIC's per-event
        # pass cannot score it, and the result must say so.
        rules = load_rules([os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules")])
        self.assertEqual(unscored_per_event(rules, "weblog"), ["LH-WEB-007"])


if __name__ == "__main__":
    unittest.main()
