"""An export has to describe the rule it came from, and the alert it fired on.

Sigma and STIX are how a detection leaves this repository, so an export that
drifts from the rule - a field renamed, a condition dropped, a pattern that no
longer mentions what the rule matches - is worse than no export: someone else
runs it and gets nothing.

These tests compare the exported text with the rule's own match, and take a real
alert from a committed capture to prove the STIX bundle carries it.
"""
from __future__ import annotations

import glob
import json
import os
import unittest

from loghawk import export
from loghawk import rules as rules_mod
from loghawk.engine import triage_files

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])

    def test_every_rule_exports_to_sigma_and_stix(self):
        for rule in self.rules:
            sigma = export.to_sigma(rule)
            self.assertIn("title:", sigma, rule.id)
            self.assertIn("detection:", sigma, rule.id)
            bundle = export.to_stix(rule)
            self.assertEqual(bundle["type"], "bundle", rule.id)
            self.assertTrue(any(o["type"] == "indicator" for o in bundle["objects"]), rule.id)

    def test_the_sigma_selection_carries_every_condition_in_the_rule(self):
        for rule in self.rules:
            sigma = export.to_sigma(rule)
            for field, _op, value in export.sigma_fields(rule):
                self.assertIn(field, sigma, "%s: %s missing from the sigma export" % (rule.id, field))
                rendered = export._scalar(value).strip("'")
                self.assertIn(rendered, sigma, "%s: value for %s missing" % (rule.id, field))

    def test_a_contains_condition_becomes_a_sigma_modifier(self):
        rule = next(r for r in self.rules if r.id == "LH-WIN-031")
        sigma = export.to_sigma(rule)
        self.assertIn("TargetObject|contains:", sigma)
        self.assertIn("Channel|contains:", sigma)

    def test_the_stix_pattern_mentions_what_the_rule_matches(self):
        rule = next(r for r in self.rules if r.id == "LH-WIN-028")
        pattern = export.stix_pattern(rule)
        self.assertIn("process:name", pattern)
        self.assertIn("regsvr32", pattern)
        self.assertIn("process:command_line", pattern)
        self.assertTrue(pattern.startswith("["), pattern)

    def test_a_changed_rule_changes_its_export(self):
        rule = next(r for r in self.rules if r.id == "LH-WIN-029")
        before = export.to_sigma(rule)
        original = dict(rule.match)
        try:
            rule.match = dict(original)
            rule.match["command_line:contains"] = "something else entirely"
            after = export.to_sigma(rule)
        finally:
            rule.match = original
        self.assertNotEqual(before, after)

    def test_a_real_alert_travels_with_its_stix_bundle(self):
        captures = sorted(glob.glob(os.path.join(ROOT, "datasets", "attack", "*.log")))
        if not captures:
            self.skipTest("no committed attack capture to raise an alert from")
        result = None
        for path in captures:
            result = triage_files([path], self.rules, fmt="windows")
            if result.alerts:
                break
        if result is None or not result.alerts:
            self.skipTest("the committed captures raised no alert")
        alert = result.alerts[0]
        rule = next(r for r in self.rules if r.id == alert.rule_id)
        bundle = export.to_stix(rule, alert)
        observed = [o for o in bundle["objects"] if o["type"] == "observed-data"]
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["x_loghawk_alert"]["rule"], alert.rule_id)
        self.assertEqual(observed[0]["number_observed"], 1)
        json.dumps(bundle)  # the bundle has to be serialisable as it stands


if __name__ == "__main__":
    unittest.main()
