"""The publish job compares two counts of the same thing, and its log has one path.

The wheel-install step compared the wheel's rule count against the length of every JSON file in
rules/ - which includes request-profile.json, a vocabulary with 12 entries beside the 73 rules - so
it read 73 against 85 and could never pass. And it wrote its log to /tmp while the diagnostic and
the artifact read $RUNNER_TEMP, so the diagnostic said "failed before it wrote any output" about a
log that existed.
"""
import glob
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.rules import load_rules  # noqa: E402

PUBLISH = os.path.join(ROOT, ".github", "workflows", "publish.yml")


class TheRuleCountsAreTwoCountsOfTheSameThing(unittest.TestCase):
    def test_the_rules_the_engine_loads_are_the_rules_the_rule_files_hold(self):
        loaded = len(load_rules([os.path.join(ROOT, "rules")]))
        files = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "rules", "*.json"))):
            if os.path.basename(path) == "request-profile.json":
                continue
            with open(path, encoding="utf-8") as handle:
                files += len(json.load(handle))
        self.assertEqual(loaded, files,
                         "the engine and the rule files disagree, so a wheel comparison against "
                         "the files would compare two different things")

    def test_the_profile_is_not_counted_as_rules(self):
        with open(os.path.join(ROOT, "rules", "request-profile.json"), encoding="utf-8") as handle:
            profile = json.load(handle)
        self.assertTrue(profile, "the profile file is empty, so this case examined nothing")
        loaded = len(load_rules([os.path.join(ROOT, "rules")]))
        with open(os.path.join(ROOT, "rules", "request-profile.json"), encoding="utf-8") as handle:
            self.assertGreater(len(json.load(handle)), 0)
        everything = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "rules", "*.json"))):
            with open(path, encoding="utf-8") as handle:
                everything += len(json.load(handle))
        self.assertGreater(everything, loaded,
                           "counting every file in rules/ has to overcount, or the comparison the "
                           "publish job made would have been right")


class TheLogHasOnePath(unittest.TestCase):
    def test_the_step_and_the_diagnostic_read_the_same_log(self):
        with open(PUBLISH, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn('log="$RUNNER_TEMP/install-check.log"', text,
                      "the wheel step has to name the log once, in the variable the other steps read")
        # Only in prose: a line that names the old path as a command is the defect this pins.
        for line in text.splitlines():
            if "/tmp/install-check.log" in line:
                self.assertTrue(line.strip().startswith("#"),
                                "a second path for the same log is how the diagnostic came to say "
                                "the log did not exist: %r" % line.strip())
