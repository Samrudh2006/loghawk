"""The printable ticket: self-contained, escaped, and printable."""
import json
import os
import tempfile
import unittest
from datetime import datetime

from loghawk import engine, tickets
from loghawk.model import Alert, Incident


def incident(**overrides):
    alert = Alert(
        alert_id="A-1", rule_id="LH-0001", title="Beacon-like interval",
        description="24 events at a 60s interval", severity="high", confidence=0.9,
        risk=70.1, priority="P2", ts=datetime(2026, 12, 23, 10, 0, 0),
        first_seen=datetime(2026, 12, 23, 9, 0, 0), last_seen=datetime(2026, 12, 23, 10, 0, 0),
        count=24, entities={"host": "10.0.0.5", "dest": "203.0.113.9"},
        mitre=[{"id": "T1071.001", "name": "Web Protocols"}],
        evidence=[{"ts": "2026-12-23T09:00:00", "host": "10.0.0.5",
                   "message": "<script>alert(1)</script> and a \"quote\""}],
        response=["Block 203.0.113.9 at the edge", "Check the host for persistence"],
    )
    data = dict(
        incident_id="I-1", title="Beacon to 203.0.113.9", severity="high", priority="P2",
        risk=70.1, alerts=[alert], entities={"host": "10.0.0.5", "dest": "203.0.113.9"},
        techniques=["T1071.001"], tactics=["command-and-control"],
        first_seen=datetime(2026, 12, 23, 9, 0, 0), last_seen=datetime(2026, 12, 23, 10, 0, 0),
        event_count=24, data_sources=["sshd"],
    )
    data.update(overrides)
    return Incident(**data)


class PrintableTicketTests(unittest.TestCase):
    def test_it_is_one_self_contained_document(self):
        page = tickets.render_html(incident())
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("@page", page)
        self.assertIn("@media print", page)
        # No stylesheet to fetch, no font, no script, no image: printing works
        # from a file with no network, and nothing in an attacker-controlled
        # field can execute.
        for forbidden in ("<link", "<script", "<img", "@import", "src="):
            self.assertNotIn(forbidden, page)

    def test_attacker_controlled_fields_are_text(self):
        page = tickets.render_html(incident())
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&quot;quote&quot;", page)

    def test_it_carries_what_a_ticket_needs(self):
        page = tickets.render_html(incident())
        for needle in ("I-1", "Beacon to 203.0.113.9", "P2", "70.1", "T1071.001",
                       "10.0.0.5", "203.0.113.9", "24", "Block 203.0.113.9 at the edge",
                       "2026-12-23 09:00:00"):
            self.assertIn(needle, page)

    def test_the_run_writes_the_page_and_the_json_beside_the_markdown(self):
        result = engine.RunResult(alerts=[], incidents=[incident()])
        with tempfile.TemporaryDirectory() as out:
            engine.write_run(result, out)
            tickets_dir = os.path.join(out, "tickets")
            self.assertTrue(os.path.exists(os.path.join(tickets_dir, "I-1.md")))
            self.assertTrue(os.path.exists(os.path.join(tickets_dir, "I-1.html")))
            with open(os.path.join(tickets_dir, "I-1.json")) as handle:
                payload = json.load(handle)
        self.assertEqual(payload["incident_id"], "I-1")
        self.assertEqual(payload["risk"], 70.1)


if __name__ == "__main__":
    unittest.main()
