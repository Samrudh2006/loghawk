"""The MISP export has to be an event a MISP instance accepts, and one it can file.

The proof here is a consumer, not this repository's opinion: `pymisp` is the library MISP
itself ships, and it carries MISP's own attribute taxonomy in `data/describeTypes.json`.
So an export is checked three ways - it parses into a `MISPEvent`, every (type, category)
pair is one MISP's taxonomy allows, and the event's attributes still describe the rule's
own match - and each of those fails for a different reason than the others.

The taxonomy check is the one that catches a hand-written export: two category names that
read naturally are not the ones MISP files, "Artifact dropped" (it is "Artifacts dropped")
and "Targeting" (it is "Targeting data").
"""
from __future__ import annotations

import datetime
import json
import os
import re
import unittest

from loghawk import export
from loghawk import rules as rules_mod

try:
    import pymisp
    HAVE_PYMISP = True
except ImportError:                                   # pragma: no cover
    HAVE_PYMISP = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
NOW = datetime.datetime(2027, 1, 1, 10, 30, 0, tzinfo=datetime.timezone.utc)


def taxonomy():
    """MISP's own category -> allowed types, as the consumer library ships it."""
    path = os.path.join(os.path.dirname(pymisp.__file__), "data", "describeTypes.json")
    with open(path, encoding="utf-8") as fh:
        record = json.load(fh)
    record = record.get("result", record)
    return record["types"], record["category_type_mappings"]


@unittest.skipUnless(HAVE_PYMISP, "pymisp is not installed: pip install pymisp")
class MispExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
        cls.types, cls.categories = taxonomy()

    def test_every_rule_exports_to_an_event_pymisp_parses(self):
        for rule in self.rules:
            event = export.to_misp(rule, now=NOW)
            parsed = pymisp.MISPEvent()
            parsed.from_dict(**event)
            self.assertEqual(parsed.uuid, event["uuid"], rule.id)
            self.assertEqual(len(parsed.attributes), len(event["Attribute"]), rule.id)
            self.assertEqual(str(parsed.date), event["date"], rule.id)
            self.assertEqual(str(parsed.threat_level_id), event["threat_level_id"], rule.id)

    def test_every_type_and_category_is_one_misp_allows(self):
        for rule in self.rules:
            for attribute in export.to_misp(rule, now=NOW)["Attribute"]:
                self.assertIn(attribute["type"], self.types, "%s: %s" % (rule.id, attribute["type"]))
                allowed = self.categories.get(attribute["category"])
                self.assertIsNotNone(allowed, "%s: category %r is not one MISP files"
                                     % (rule.id, attribute["category"]))
                self.assertIn(attribute["type"], allowed,
                              "%s: %s is not allowed in %s" % (rule.id, attribute["type"], attribute["category"]))

    def test_the_event_carries_the_rules_own_match(self):
        for rule in self.rules:
            values = [a["value"] for a in export.to_misp(rule, now=NOW)["Attribute"]]
            self.assertIn("loghawk rule %s" % rule.id, values, rule.id)
            for key, value in rule.match.items():
                field, op = export._split(key)
                if field not in export.MISP_ATTRIBUTES:
                    continue
                self.assertIn(str(value), values, "%s: %s missing from the event" % (rule.id, key))

    def test_a_pattern_is_not_filed_as_an_observable(self):
        patterns = [(r, k) for r in self.rules for k in r.match if k.endswith(":regex")]
        self.assertTrue(patterns, "no rule in the set matches on a pattern, so this test proves nothing")
        for rule, key in patterns:
            for attribute in export.to_misp(rule, now=NOW)["Attribute"]:
                if attribute["comment"].startswith("loghawk match %s " % key):
                    self.assertEqual(attribute["type"], "text", rule.id)
                    self.assertEqual(attribute["category"], "Internal reference", rule.id)
                    self.assertFalse(attribute["to_ids"], rule.id)

    def test_to_ids_is_true_only_for_an_observable(self):
        for rule in self.rules:
            for attribute in export.to_misp(rule, now=NOW)["Attribute"]:
                if attribute["type"] == "text":
                    self.assertFalse(attribute["to_ids"], "%s: a text attribute claims to be an indicator" % rule.id)

    def test_the_date_is_the_timestamp_and_the_scales_are_misp_s(self):
        for rule in self.rules:
            event = export.to_misp(rule, now=NOW)
            self.assertTrue(DATE.match(event["date"]), event["date"])
            self.assertEqual(event["date"], NOW.strftime("%Y-%m-%d"), rule.id)
            self.assertEqual(int(event["timestamp"]), int(NOW.timestamp()), rule.id)
            self.assertIn(event["threat_level_id"], ("1", "2", "3", "4"), rule.id)
            self.assertIn(event["analysis"], ("0", "1", "2"), rule.id)
            self.assertIn(event["distribution"], ("0", "1", "2", "3", "4"), rule.id)

    def test_the_same_rule_is_the_same_event_every_time(self):
        for rule in self.rules:
            first = export.to_misp(rule, now=NOW)
            second = export.to_misp(rule, now=NOW)
            self.assertEqual(first, second, rule.id)
            later = export.to_misp(rule, now=NOW + datetime.timedelta(hours=2))
            self.assertEqual(first["uuid"], later["uuid"], rule.id)
            self.assertNotEqual(first["timestamp"], later["timestamp"], rule.id)

    def test_the_tags_name_the_rule_and_its_techniques(self):
        for rule in self.rules:
            names = [t["name"] for t in export.to_misp(rule, now=NOW)["Tag"]]
            self.assertIn("loghawk:rule=%s" % rule.id, names, rule.id)
            for entry in getattr(rule, "mitre", None) or []:
                if entry.get("id"):
                    self.assertIn("attack:%s" % entry["id"].lower(), names, rule.id)

    def test_the_cli_format_writes_what_the_function_returns(self):
        text = export.export_rules(self.rules[:2], "misp")
        events = json.loads(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["uuid"], export.to_misp(self.rules[0])["uuid"])


if __name__ == "__main__":
    unittest.main()
