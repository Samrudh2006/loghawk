"""The Wazuh export: what it emits, and what it refuses to invent."""

import unittest
import xml.etree.ElementTree as ET

from scripts.build_wazuh import GROUP_FIELD, PARENT_SID, SEVERITY_LEVEL, build


def rule(rule_id, event_id=4625, severity="high", threshold=None, window=None, group_by=()):
    match = {} if event_id is None else {"event_id": event_id}
    return {"id": rule_id, "title": "a title", "severity": severity, "match": match,
            "threshold": threshold, "window": window, "group_by": list(group_by),
            "mitre": [{"id": "T1110.001"}]}


class WazuhExport(unittest.TestCase):
    def test_a_rule_with_an_event_id_becomes_a_wazuh_rule(self):
        body, exported, skipped = build([rule("LH-WIN-001", threshold=10, window=300,
                                              group_by=["target_user", "src_ip"])])
        node = ET.fromstring(body).find("rule")
        assert exported == ["LH-WIN-001"] and skipped == []
        assert node.findtext("if_sid") == str(PARENT_SID)
        assert node.findtext("field") == "^4625$"
        # Wazuh carries the burst threshold as attributes, not child elements
        assert node.get("frequency") == "10"
        assert node.get("timeframe") == "300"
        assert node.find("frequency") is None
        assert [f.text for f in node.findall("same_field")] == [GROUP_FIELD["target_user"], GROUP_FIELD["src_ip"]]
        assert node.findtext("mitre/id") == "T1110.001"


    def test_a_rule_without_an_event_id_is_skipped_not_guessed(self):
        body, exported, skipped = build([rule("LH-WIN-002", event_id=None)])
        assert exported == [] and skipped == ["LH-WIN-002"]
        assert ET.fromstring(body).findall("rule") == []


    def test_rule_ids_stay_inside_wazuhs_local_range(self):
        rules = [rule("LH-WIN-%03d" % i) for i in range(1, 60)]
        body, _, _ = build(rules)
        ids = [int(node.get("id")) for node in ET.fromstring(body).findall("rule")]
        assert ids == list(range(100000, 100000 + len(rules)))


    def test_severity_decides_the_level(self):
        body, _, _ = build([rule("LH-WIN-001", severity="critical"), rule("LH-WIN-002", severity="low")])
        levels = [node.get("level") for node in ET.fromstring(body).findall("rule")]
        assert levels == [str(SEVERITY_LEVEL["critical"]), str(SEVERITY_LEVEL["low"])]


if __name__ == "__main__":
    unittest.main()
