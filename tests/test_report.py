"""Dashboard rendering tests."""
import json
import os
import tempfile
import unittest

from loghawk import report


def sample_run():
    alert = {
        "alert_id": "ALH-0001",
        "rule_id": "LH-WIN-003",
        "title": "Windows security log cleared",
        "description": "Event 1102 means the Security log was cleared.",
        "severity": "critical",
        "confidence": 0.9,
        "risk": 81.0,
        "priority": "P1",
        "ts": "2024-07-22T16:25:54",
        "first_seen": "2024-07-22T16:25:54",
        "last_seen": "2024-07-22T16:25:54",
        "count": 1,
        "entities": {"user": "Administrator", "host": "ar-win-dc"},
        "mitre": [{"id": "T1070.001", "tactic": "Defense Evasion", "name": "Clear Windows Event Logs"}],
        "evidence": [{"ts": "2024-07-22T16:25:54", "source": "windows", "host": "ar-win-dc", "message": "1102", "raw": "<Event>1102</Event>"}],
        "false_positives": ["documented maintenance"],
        "response": ["Recover the log from the forwarder."],
        "data_source": "windows",
    }
    incident = {
        "incident_id": "INC-0001",
        "title": "Windows security log cleared",
        "severity": "critical",
        "priority": "P1",
        "risk": 81.0,
        "entities": {"user": "Administrator", "host": "ar-win-dc"},
        "techniques": ["T1070.001"],
        "tactics": ["Defense Evasion"],
        "first_seen": "2024-07-22T16:25:54",
        "last_seen": "2024-07-22T16:25:54",
        "event_count": 1,
        "data_sources": ["windows"],
        "alerts": [alert],
    }
    return {
        "meta": {"rules": 38, "inputs": ["a.log"]},
        "stats": {"events": 1, "files": ["a.log"], "by_source": {"windows": 1}, "by_event_type": {"log_cleared": 1}, "alerts": 1, "incidents": 1, "rule_hits": {"LH-WIN-003": 1}, "elapsed_seconds": 0.1},
        "alerts": [alert],
        "incidents": [incident],
    }


class ReportTests(unittest.TestCase):
    def test_dashboard_renders_incident_and_eval(self):
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "run.json"), "w", encoding="utf-8") as handle:
                json.dump(sample_run(), handle)
            html = report.build(directory)
        self.assertIn("LogHawk", html)
        self.assertIn("INC-0001", html)
        self.assertIn("T1070.001", html)
        self.assertIn("detail-INC-0001", html)
        self.assertNotIn("http://cdn", html)
        self.assertNotIn("<script src", html)

    def test_dashboard_handles_empty_run(self):
        payload = {"meta": {}, "stats": {"events": 0}, "alerts": [], "incidents": []}
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "run.json"), "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            html = report.build(directory)
        self.assertIn("no alerts", html)


if __name__ == "__main__":
    unittest.main()
