"""The held-out benchmark must stay held out.

The published external number is measured on ATT&CK captures that no rule was
written against. A rule that maps to one of those techniques removes it from
the benchmark, so this test fails rather than letting the score improve by
adding a rule for the capture.
"""

import glob
import json
import os
import unittest

from datasets.fetch import HELDOUT_SCENARIOS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _rules():
    rules = []
    for path in sorted(glob.glob(os.path.join(ROOT, "rules", "*.json"))):
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        # The request profile lives in this directory and is data the engine reads,
        # not a rule: skip it the way load_rules does.
        if isinstance(payload, dict):
            continue
        rules.extend(payload)
    return rules


def _covers(rule_technique: str, held_out: str) -> bool:
    return (
        rule_technique == held_out
        or rule_technique.startswith(held_out + ".")
        or held_out.startswith(rule_technique + ".")
    )


class HoldoutTests(unittest.TestCase):
    def test_no_rule_targets_a_held_out_technique(self):
        held_out = {technique for technique, _relative, _fmt in HELDOUT_SCENARIOS}
        offenders = []
        for rule in _rules():
            for entry in rule.get("mitre", []):
                for technique in held_out:
                    if _covers(entry["id"], technique):
                        offenders.append("%s -> %s" % (rule["id"], technique))
        self.assertEqual(offenders, [], "rules now target held-out techniques: %s" % offenders)

    def test_the_benchmark_has_breadth(self):
        self.assertGreaterEqual(len(HELDOUT_SCENARIOS), 10, "the held-out set should cover at least ten techniques")


if __name__ == "__main__":
    unittest.main()
