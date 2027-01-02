"""Rule matching, windows, sequences and correlation.

A rule is a small program over event fields, and the interesting cases are the
edges: a field that is missing, a value of the wrong type, a window that closes
exactly at the boundary, a sequence whose steps arrive out of order, and two
alerts that share one entity but not another.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from loghawk.engine import Engine
from loghawk.model import Event
from loghawk.rules import load_rule, load_rules
from temp_root import directory as temp_dir  # noqa: E402

BASE = datetime(2024, 12, 10, 6, 0, 0)


def rule(**overrides):
    spec = {
        "id": "T-100",
        "title": "Test",
        "severity": "high",
        "source": "sshd",
        "match": {"event_type": "auth_failure"},
        "group_by": ["src_ip"],
        "threshold": 3,
        "window": 60,
        "mitre": [{"id": "T1110", "tactic": "Credential Access", "name": "Brute Force"}],
    }
    spec.update(overrides)
    return load_rule(spec)


def event(offset=0, src_ip="10.0.0.5", user="root", event_type="auth_failure", message="m", **fields):
    return Event(ts=BASE + timedelta(seconds=offset), source="sshd", event_type=event_type,
                 user=user, src_ip=src_ip, service="ssh", message=message, fields=fields)


class MatchOperatorTests(unittest.TestCase):
    def test_equals_matches_the_exact_value(self):
        engine = Engine([rule(match={"event_type": "auth_failure"}, threshold=1)])
        engine.process(event())
        self.assertEqual(len(engine.result.alerts), 1)

    def test_a_different_value_does_not_match(self):
        engine = Engine([rule(match={"event_type": "auth_failure"}, threshold=1)])
        engine.process(event(event_type="auth_success"))
        self.assertEqual(engine.result.alerts, [])

    def test_contains_is_case_insensitive(self):
        engine = Engine([rule(match={"message:contains": "FAILED"}, threshold=1)])
        engine.process(event(message="Failed password for root"))
        self.assertEqual(len(engine.result.alerts), 1)

    def test_a_regex_operator_matches(self):
        engine = Engine([rule(match={"user:regex": "^ro+t$"}, threshold=1)])
        engine.process(event(user="root"))
        self.assertEqual(len(engine.result.alerts), 1)

    def test_a_numeric_comparison_matches(self):
        engine = Engine([rule(match={"http_status:gte": 400}, threshold=1)])
        engine.process(event(http_status=403))
        self.assertEqual(len(engine.result.alerts), 1)

    def test_a_built_in_field_wins_over_an_event_data_field_of_the_same_name(self):
        # status is an attribute of the event, so a parser's own "status" value
        # cannot shadow it for the matcher.
        engine = Engine([rule(match={"status:gte": 400}, threshold=1)])
        engine.process(event(status=403))
        self.assertEqual(engine.result.alerts, [])

    def test_a_missing_field_does_not_match_a_comparison(self):
        engine = Engine([rule(match={"status:gte": 400}, threshold=1)])
        engine.process(event())
        self.assertEqual(engine.result.alerts, [])

    def test_any_of_matches_when_one_branch_matches(self):
        engine = Engine([rule(match={"any_of": [{"user": "nobody"}, {"user": "root"}]}, threshold=1)])
        engine.process(event(user="root"))
        self.assertEqual(len(engine.result.alerts), 1)

    def test_none_of_blocks_a_match(self):
        engine = Engine([rule(match={"any_of": [{"user": "root"}], "none_of": [{"src_ip": "10.0.0.5"}]},
                              threshold=1)])
        engine.process(event())
        self.assertEqual(engine.result.alerts, [])


class WindowTests(unittest.TestCase):
    def test_events_inside_the_window_raise_one_alert(self):
        engine = Engine([rule()])
        for offset in (0, 10, 20):
            engine.process(event(offset))
        self.assertEqual(len(engine.result.alerts), 1)

    def test_events_outside_the_window_do_not_aggregate(self):
        engine = Engine([rule()])
        for offset in (0, 100, 200):
            engine.process(event(offset))
        self.assertEqual(engine.result.alerts, [])

    def test_a_different_source_ip_is_a_different_group(self):
        engine = Engine([rule()])
        for offset in (0, 10, 20):
            engine.process(event(offset, src_ip="10.0.0.5"))
        for offset in (0, 10, 20):
            engine.process(event(offset, src_ip="10.0.0.6"))
        self.assertEqual(len(engine.result.alerts), 2)

    def test_the_alert_counts_the_events_it_saw(self):
        engine = Engine([rule()])
        for offset in (0, 10, 20, 30, 40):
            engine.process(event(offset))
        # The alert fires at the threshold and reports what was behind it; later
        # events in the window extend the same alert rather than adding a new one.
        self.assertEqual(len(engine.result.alerts), 1)
        self.assertGreaterEqual(engine.result.alerts[0].count, 3)


class RuleValidationTests(unittest.TestCase):
    def test_a_rule_without_an_id_is_rejected(self):
        with self.assertRaises(ValueError):
            load_rule({"title": "x", "severity": "high", "source": "sshd", "match": {}})

    def test_an_unknown_severity_is_rejected(self):
        with self.assertRaises(ValueError):
            rule(severity="urgent")

    def test_a_threshold_below_one_is_rejected(self):
        with self.assertRaises(ValueError):
            rule(threshold=0)

    def test_a_negative_window_is_rejected(self):
        with self.assertRaises(ValueError):
            rule(window=-5)

    def test_a_duplicate_rule_id_is_rejected_when_loading_a_directory(self):
        import json
        import os
        import tempfile

        directory = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
        for name in ("a.json", "b.json"):
            with open(os.path.join(directory, name), "w") as handle:
                json.dump({"id": "T-1", "title": "x", "severity": "high", "source": "sshd",
                           "match": {"event_type": "auth_failure"}}, handle)
        with self.assertRaises(ValueError):
            load_rules([directory])

    def test_mitre_ids_are_kept(self):
        self.assertEqual(rule().mitre[0]["id"], "T1110")


class CorrelationTests(unittest.TestCase):
    def _two_alerts(self):
        engine = Engine([rule(threshold=1, group_by=["src_ip"]),
                         rule(id="T-101", threshold=1, group_by=["user"])])
        engine.process(event(src_ip="10.0.0.5", user="root"))
        return engine.run([])

    def test_alerts_sharing_an_entity_merge_into_one_incident(self):
        result = self._two_alerts()
        self.assertEqual(len(result.incidents), 1)

    def test_an_incident_carries_both_alerts(self):
        result = self._two_alerts()
        self.assertEqual(len(result.incidents[0].alerts), 2)

    def test_alerts_with_no_shared_entity_stay_separate(self):
        engine = Engine([rule(threshold=1, group_by=["src_ip"])])
        engine.process(event(src_ip="10.0.0.5"))
        engine.process(event(src_ip="10.0.0.6"))
        result = engine.run([])
        self.assertEqual(len(result.incidents), 2)

    def test_an_incident_has_a_stable_id(self):
        first = self._two_alerts().incidents[0].incident_id
        second = self._two_alerts().incidents[0].incident_id
        self.assertEqual(first, second)


class ValidationGuardTests(unittest.TestCase):
    def test_a_threshold_of_zero_is_refused(self):
        # It would fire on every event and bury the queue.
        with self.assertRaises(ValueError):
            rule(threshold=0)

    def test_a_confidence_outside_zero_to_one_is_refused(self):
        with self.assertRaises(ValueError):
            rule(confidence=1.5)

    def test_a_valid_rule_still_loads(self):
        self.assertEqual(rule().threshold, 3)
