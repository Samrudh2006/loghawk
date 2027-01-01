"""A silent run must say how close it came, not that the traffic is clean.

The end-to-end lane pasted nine failed logins over eight minutes. LH-AUTH-001 wants eight inside 300
seconds, so no window held eight and nothing fired; the console then said "that is the expected result
for clean traffic". The engine was right in all three of its runs and the sentence was the defect.
"""
import os
import re
import unittest

from loghawk.engine import Engine
from loghawk.nearmiss import near_misses
from loghawk.parsers import parse_file
from loghawk.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "console.html")


def slow_brute_force(path):
    """Nine failures from one address over eight minutes: no 300s window holds eight."""
    lines = []
    for i in range(9):
        minutes, seconds = divmod(i * 53, 60)
        lines.append("Jan  1 10:%02d:%02d host sshd[%d]: Failed password for invalid user admin%d "
                     "from 10.0.0.5 port %d ssh2" % (minutes, seconds, 1000 + i, i, 4000 + i))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


class NearMisses(unittest.TestCase):
    def setUp(self):
        self.path = slow_brute_force("/tmp/near-miss-test.log")
        self.events = list(parse_file(self.path, fmt="sshd"))
        self.rules = load_rules([os.path.join(ROOT, "rules")])
        engine = Engine(self.rules)
        for event in self.events:
            engine.process(event)
        self.fired = sorted({alert.rule_id for alert in engine.run([]).alerts})

    def test_the_slow_brute_force_is_named_with_its_count_and_bar(self):
        rows = near_misses(self.events, self.rules, fired=self.fired)
        self.assertTrue(rows, "a capture that came within two of a threshold reported no near miss")
        nearest = rows[0]
        self.assertEqual("LH-AUTH-001", nearest["rule"])
        self.assertEqual(8, nearest["threshold"])
        self.assertEqual(300, nearest["window"])
        self.assertLess(nearest["closest"], nearest["threshold"])
        self.assertEqual(nearest["threshold"] - nearest["closest"], nearest["gap"])

    def test_a_rule_that_fired_is_never_called_a_near_miss(self):
        rows = near_misses(self.events, self.rules, fired=self.fired)
        self.assertNotIn("LH-AUTH-002", [row["rule"] for row in rows],
                         "a rule that fired was reported as a near miss")

    def test_a_follows_rule_is_described_as_a_sequence_not_a_window(self):
        accepted = "/tmp/near-miss-accepted.log"
        with open(accepted, "w", encoding="utf-8") as handle:
            for i in range(3):
                handle.write("Jan  1 10:0%d:00 host sshd[%d]: Accepted publickey for deploy from "
                             "10.0.0.20 port %d ssh2\n" % (i, 3000 + i, 6000 + i))
        events = list(parse_file(accepted, fmt="sshd"))
        rows = near_misses(events, self.rules)
        follows = [row for row in rows if row["follows"]]
        self.assertTrue(follows, "a follows rule was not reported for a capture of logins")
        self.assertIsNone(follows[0]["window"], "a follows rule reported a window it does not have")

    def test_the_sentence_has_no_window_words_for_a_follows_rule(self):
        page = open(PAGE, encoding="utf-8").read()
        start = page.index("function noAlertsSentence")
        body = page[start:page.index("\n}", start)]
        self.assertIn("near.follows", body)
        # The window phrase has to sit in the branch that is not the follows one.
        follows_branch = body[body.index("near.follows"):body.index(": \"it counted \"")]
        self.assertNotIn("inside ", follows_branch,
                         "a follows rule is described with window language")

    def test_the_empty_state_never_claims_clean_traffic(self):
        page = open(PAGE, encoding="utf-8").read()
        self.assertNotIn("expected result for clean traffic", page)
        self.assertIn("noAlertsSentence", page)
        # The sentence it prints has to name the rule, the count and the bar.
        self.assertRegex(page, r"near\.rule")
        self.assertRegex(page, r"near\.closest")
        self.assertRegex(page, r"near\.threshold")


if __name__ == "__main__":
    unittest.main()
