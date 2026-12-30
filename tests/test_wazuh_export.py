"""A Wazuh rule must match the event ids its loghawk rule names, and nothing else.

The export used to accept only a scalar event id and silently skip the rest, which
turned one function's type handling into a published claim about the rules. Now
that a list is exported as an anchored alternation, the risk moves one layer down:
a rule that exports but matches the wrong events is worse than a rule that was
honestly skipped.

So this checks the generated rule against its source: every id the loghawk rule
names must match the Wazuh regex, and an id one digit longer must not, which is
what an unanchored alternation would let through.
"""
import json
import os
import re
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import build_wazuh

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class WazuhExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = json.load(open(os.path.join(ROOT, "rules", "windows.json"), encoding="utf-8"))
        cls.xml, cls.exported, cls.skipped = build_wazuh.build(cls.rules)
        cls.root = ET.fromstring(cls.xml)
        cls.by_id = {rule["id"]: rule for rule in cls.rules}

    def _regex_by_loghawk_id(self):
        found = {}
        for node in self.root.iter("rule"):
            description = (node.findtext("description") or "")
            field = node.find("field")
            if field is None or ":" not in description:
                continue
            found[description.split(":", 1)[0]] = field.text or ""
        return found

    def test_every_exported_rule_matches_every_id_it_names(self):
        regexes = self._regex_by_loghawk_id()
        self.assertEqual(sorted(regexes), sorted(self.exported),
                         "every exported rule must appear once, with its eventID field")
        for rule_id, pattern in sorted(regexes.items()):
            ids = build_wazuh.event_ids(self.by_id[rule_id])
            self.assertTrue(ids, "%s exported with no event ids" % rule_id)
            for event_id in ids:
                self.assertTrue(re.search(pattern, str(event_id)),
                                "%s names %s but its Wazuh pattern %r does not match it"
                                % (rule_id, event_id, pattern))

    def test_the_alternation_is_anchored(self):
        """An id one digit longer must not match, which an unanchored pattern allows."""
        for rule_id, pattern in sorted(self._regex_by_loghawk_id().items()):
            ids = build_wazuh.event_ids(self.by_id[rule_id])
            for event_id in ids:
                longer = str(event_id) + "0"
                self.assertFalse(re.search(pattern, longer),
                                 "%s: pattern %r also matches %s, so it is not anchored"
                                 % (rule_id, pattern, longer))

    def test_the_only_skipped_rule_names_no_event_id(self):
        for rule_id in self.skipped:
            self.assertIsNone(build_wazuh.event_ids(self.by_id[rule_id]),
                              "%s was skipped but names an event id" % rule_id)


if __name__ == "__main__":
    unittest.main()
