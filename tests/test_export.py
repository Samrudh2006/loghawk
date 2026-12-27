"""An export has to describe the rule it came from, and the alert it fired on.

Sigma and STIX are how a detection leaves this repository, so an export that
drifts from the rule - a field renamed, a condition dropped, a pattern that no
longer mentions what the rule matches - is worse than no export: someone else
runs it and gets nothing.

These tests compare the exported text with the rule's own match, and take a real
alert from a committed capture to prove the STIX bundle carries it.
"""
from __future__ import annotations

import json
import os
import tempfile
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
        """One event, written here, that the rule is supposed to catch.

        This used to scan datasets/attack/*.log and skip when the directory was
        empty - which it always is in the unit job, because that job does not
        download the corpora. So the STIX path was skipped on every push, and a
        skip that is permanent is a test that does not exist. The event below is
        the shape the parser reads (winlogbeat), and vssadmin deleting shadow
        copies is exactly what LH-WIN-029 is for, so if the rule or the export
        breaks this fails instead of skipping.
        """
        event = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
    <EventID>1</EventID>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>WS01</Computer>
    <TimeCreated SystemTime="2026-12-27T01:02:03.000Z"/>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\vssadmin.exe</Data>
    <Data Name="CommandLine">vssadmin delete shadows /all /quiet</Data>
    <Data Name="ProcessId">4242</Data>
  </EventData>
</Event>
"""
        with tempfile.TemporaryDirectory() as workdir:
            path = os.path.join(workdir, "one-event.xml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(event)
            result = triage_files([path], self.rules, fmt="windows")
        self.assertTrue(result.alerts, "the vssadmin event raised no alert; LH-WIN-029 should have")
        self.assertIn("LH-WIN-029", [a.rule_id for a in result.alerts])
        alert = next(a for a in result.alerts if a.rule_id == "LH-WIN-029")
        rule = next(r for r in self.rules if r.id == alert.rule_id)
        bundle = export.to_stix(rule, alert)
        observed = [o for o in bundle["objects"] if o["type"] == "observed-data"]
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["x_loghawk_alert"]["rule"], alert.rule_id)
        self.assertEqual(observed[0]["number_observed"], 1)
        json.dumps(bundle)  # the bundle has to be serialisable as it stands


class NavigatorLayerTests(unittest.TestCase):
    """The layer is a coverage map, so it has to carry every technique the rules do.

    A layer that quietly drops a technique reads as "no rule here" on a heat map,
    which is the one wrong answer a coverage artefact can give. The committed
    ``docs/attack-layer.json`` is the same render, so a rule added without
    regenerating it fails here rather than shipping a stale map.
    """

    @classmethod
    def setUpClass(cls):
        cls.rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
        cls.layer = export.to_navigator(cls.rules)

    def test_every_technique_in_the_rules_is_in_the_layer(self):
        wanted = {entry["id"] for rule in self.rules
                  for entry in (getattr(rule, "mitre", None) or []) if entry.get("id")}
        got = {t["techniqueID"] for t in self.layer["techniques"]}
        self.assertEqual(wanted, got)

    def test_the_score_is_the_number_of_rules_behind_a_technique(self):
        counted = {}
        for rule in self.rules:
            for entry in (getattr(rule, "mitre", None) or []):
                if entry.get("id"):
                    counted[entry["id"]] = counted.get(entry["id"], 0) + 1
        for technique in self.layer["techniques"]:
            self.assertEqual(technique["score"], counted[technique["techniqueID"]])
            self.assertGreaterEqual(technique["score"], 1)

    def test_the_layer_says_what_the_score_means(self):
        # A heat map invites the reading "darker is better"; the description has to
        # refuse that reading in words, and the number it points at has to be the
        # one the repository measures.
        self.assertIn("how many rules", self.layer["description"])
        self.assertIn("1,026,289", self.layer["description"])
        self.assertEqual(self.layer["domain"], "enterprise-attack")
        for key in ("name", "versions", "techniques", "gradient", "domain"):
            self.assertIn(key, self.layer)

    def test_the_committed_layer_is_what_the_rules_render(self):
        committed = os.path.join(ROOT, "docs", "attack-layer.json")
        with open(committed, encoding="utf-8") as handle:
            on_disk = json.load(handle)
        self.assertEqual(on_disk, self.layer,
                         "docs/attack-layer.json is stale: python -m loghawk.cli export --rules rules --format navigator > docs/attack-layer.json")

    def test_an_unknown_format_is_refused(self):
        with self.assertRaises(ValueError):
            export.export_rules(self.rules, "navigator2")


if __name__ == "__main__":
    unittest.main()
