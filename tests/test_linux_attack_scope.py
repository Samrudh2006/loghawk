"""A committed result has to say which rules produced it.

results/linux-attack.json scores the Linux process_creation rules alone and reads "0 of 4 captures
alerted", while results/linux-comparison.json scores the full rule set on the same four captures and
alerts on two. A reader who opens the first file and finds only a `corpus` string has no way to tell
the two apart, and would be right to distrust the page.
"""
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK = os.path.join(ROOT, "results", "linux-attack.json")
COMPARISON = os.path.join(ROOT, "results", "linux-comparison.json")


class LinuxAttackScope(unittest.TestCase):
    def setUp(self):
        with open(ATTACK, encoding="utf-8") as handle:
            self.attack = json.load(handle)
        with open(COMPARISON, encoding="utf-8") as handle:
            self.comparison = json.load(handle)

    def test_the_file_names_the_rules_that_produced_it(self):
        scope = self.attack.get("scope", "")
        self.assertIn("process_creation", scope)
        self.assertIn("linux-comparison.json", scope)

    def test_the_scope_explains_the_difference_the_two_files_show(self):
        # The reason the sentence exists: the narrow rule set alerts on nothing here while the full
        # set alerts on some of the same files. If that ever stops being true, the sentence is stale.
        self.assertLess(self.attack["captures_alerted"], self.comparison["loghawk"]["captures_alerted"])


if __name__ == "__main__":
    unittest.main()
