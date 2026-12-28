"""The explanation is generated from the finding, not from a template."""
import unittest
from datetime import datetime

from loghawk import explain
from loghawk.model import Alert, Incident


def alert(**overrides):
    data = dict(
        alert_id="A-1", rule_id="LH-AUTH-001", title="SSH password guessing from a single source",
        description="One source produced a burst of failed SSH authentications.",
        severity="high", confidence=0.8, risk=62.0, priority="P2", ts=None,
        first_seen=None, last_seen=None, count=8, entities={"src_ip": "5.188.10.180"},
        mitre=[{"id": "T1110.001"}], evidence=[],
        false_positives=["a jump host retrying with a stale key"],
        response=["Block the source address at the edge."],
    )
    data.update(overrides)
    return Alert(**data)


def incident(alerts, **overrides):
    data = dict(
        incident_id="INC-0002", title="SSH password guessing from a single source",
        severity="high", priority="P2", risk=max(a.risk for a in alerts), alerts=alerts,
        entities={"host": "LabSZ", "src_ip": "5.188.10.180"}, techniques=["T1110.001"],
        tactics=[], first_seen=datetime(2024, 12, 10, 8, 24, 32),
        last_seen=datetime(2024, 12, 10, 8, 26, 0), event_count=31, data_sources=["sshd"])
    data.update(overrides)
    return Incident(**data)


class ExplainTests(unittest.TestCase):
    def test_the_sentence_carries_the_arithmetic(self):
        text = explain.explain_alert(alert())
        # high starts at 70, confidence 0.8 -> 56.0, eight events add 6.0 -> 62.0
        for needle in ("starts at 70", "confidence 0.80", "multiplies that to 56.0",
                       "volume bonus of 6.0", "takes it to 62.0", "P2", "18.0 more would reach P1"):
            self.assertIn(needle, text)

    def test_the_sentence_changes_when_the_score_does(self):
        # The test the whole module exists for: if this paragraph could survive a
        # score change it would be a template that lies about the finding.
        low = explain.explain_alert(alert(risk=41.0, count=2, confidence=0.5))
        high = explain.explain_alert(alert(risk=88.0, count=40, confidence=0.95))
        self.assertNotEqual(low, high)
        self.assertIn("P3", low)
        self.assertIn("P1", high)
        self.assertNotIn("88.0", low)

    def test_it_says_what_would_make_it_benign_and_what_to_do(self):
        text = explain.explain_alert(alert())
        self.assertIn("a jump host retrying with a stale key", text)
        self.assertIn("Block the source address at the edge.", text)

    def test_an_alert_with_no_benign_explanation_says_so(self):
        text = explain.explain_alert(alert(false_positives=[]))
        self.assertIn("records no benign explanation", text)

    def test_the_incident_names_its_entities_and_its_strongest_alert(self):
        weak = alert(alert_id="A-2", rule_id="LH-AUTH-002", risk=48.7, severity="medium", confidence=0.9)
        strong = alert(risk=62.0)
        text = explain.explain_incident(incident([weak, strong]))
        self.assertIn("INC-0002", text)
        self.assertIn("LabSZ", text)
        self.assertIn("LH-AUTH-001", text)
        self.assertIn("The rest of the incident", text)
        self.assertIn("LH-AUTH-002", text)

    def test_one_event_is_singular_and_claims_no_volume_bonus(self):
        """'1 events add a volume bonus of 0.0' miscounts the noun and describes nothing."""
        text = explain.explain_alert(alert(count=1, risk=59.5))
        self.assertIn("fired on 1 event.", text)
        self.assertIn("1 event adds no volume bonus", text)
        self.assertNotIn("1 events", text)

    def test_several_events_stay_plural_and_carry_the_bonus(self):
        text = explain.explain_alert(alert(count=8))
        self.assertIn("fired on 8 events.", text)
        self.assertIn("8 events add a volume bonus", text)

    def test_a_capture_without_timestamps_says_so_instead_of_unknown(self):
        text = explain.explain_incident(incident([alert()], first_seen=None, last_seen=None))
        self.assertIn("no timestamps in this capture", text)
        self.assertNotIn("first at unknown", text)

    def test_one_alert_over_one_event_reads_as_one_of_each(self):
        text = explain.explain_incident(incident([alert(count=1)], event_count=1))
        self.assertIn("1 alert over 1 event,", text)

    def test_nothing_to_explain_says_what_the_capture_held(self):
        """The refusal must describe the data, not the correlation step it did not reach."""
        from loghawk.cli import nothing_to_explain
        self.assertIn("read no events", nothing_to_explain(0, 0, 3600))
        empty = nothing_to_explain(73, 0, 3600)
        self.assertIn("73 events parsed and no rule fired", empty)
        self.assertNotIn("correlation window", empty)
        lonely = nothing_to_explain(1, 1, 3600)
        self.assertIn("1 alert fired", lonely)
        self.assertIn("3600-second correlation window", lonely)
        self.assertIn("2 alerts fired", nothing_to_explain(9, 2, 600))

    def test_an_incident_names_the_events_source_not_the_rule_family(self):
        """A Suricata capture raises web rules; the incident must not say across weblog."""
        import os
        from loghawk.engine import triage_files
        from loghawk.rules import load_rules
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        result = triage_files([os.path.join(root, "samples", "suricata-sample.json")],
                              load_rules([os.path.join(root, "rules")]))
        self.assertTrue(result.incidents, "the suricata sample raises an incident")
        for incident in result.incidents:
            self.assertEqual(incident.data_sources, ["suricata"],
                             "the incident names the source the events came from")

    def test_two_alerts_from_one_rule_are_counted_not_listed_twice(self):
        """Same rule, same score, twice in a row reads as a duplicate alert."""
        first = alert(alert_id="A-1", risk=49.0)
        second = alert(alert_id="A-2", risk=49.0)
        strongest = alert(alert_id="A-3", risk=70.0, rule_id="LH-WEB-001", title="SQL injection")
        text = explain.explain_incident(incident([strongest, first, second]))
        line = [row for row in text.splitlines() if row.startswith("The rest of the incident")][0]
        self.assertEqual(line.count("LH-AUTH-001"), 1, line)
        self.assertIn("(2 alerts)", line)


if __name__ == "__main__":
    unittest.main()
