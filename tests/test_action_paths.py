"""The action hands its paths to the CLI; it does not decide which files the tool can read.

The composite action used to expand a directory itself, matching only *.log, *.txt and *.json. That
silently dropped samples/evtx/*.evtx.xml - a format the parsers read - so the action reported 21
incidents where the same command run by hand reported 27, and the self-test's expectation of 3 had been
written against the weaker behaviour.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ActionPaths(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as handle:
            self.action = handle.read()

    def test_the_action_passes_the_paths_through(self):
        self.assertIn('loghawk triage --input "${entries[@]}"', self.action)

    def test_the_action_does_not_match_extensions_itself(self):
        self.assertNotRegex(self.action, r"-name '\*\.(log|txt|json)'",
                            "the action filters files by extension again, which is a second and "
                            "weaker definition of what the tool can read")

    def test_the_input_description_does_not_promise_an_extension_list(self):
        block = self.action[self.action.index("  paths:"):self.action.index("  format:")]
        self.assertNotIn("*.log", block)


if __name__ == "__main__":
    unittest.main()
