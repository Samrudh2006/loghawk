"""What the run writes has to survive being read back.

A triage run is evidence: run.json is what the console replays, the dashboard
is what a reviewer opens, and the ticket is what the analyst sends on. Each is
generated, so each has to carry hostile field values through without breaking
its own format.
"""
import json
import os
import unittest

from loghawk import report, scoring
from loghawk.engine import Engine, write_run
from loghawk.model import Event, priority_for
from loghawk.rules import load_rule
from loghawk.tickets import render_markdown
from temp_root import directory as temp_dir  # noqa: E402

HOSTILE = 'x"><script>alert(1)</script><b>&\''

RULE = load_rule(
    {
        "id": "T-900",
        "title": "Test rule",
        "severity": "high",
        "source": "sshd",
        "match": {"event_type": "auth_failure"},
        "group_by": ["src_ip"],
        "threshold": 1,
        "window": 60,
        "mitre": [{"id": "T1110", "tactic": "Credential Access", "name": "Brute Force"}],
    }
)


def event(message=HOSTILE, host=HOSTILE, user=HOSTILE):
    from datetime import datetime

    return Event(
        ts=datetime(2024, 12, 10, 6, 0, 0),
        source="sshd",
        event_type="auth_failure",
        user=user,
        src_ip="10.0.0.5",
        host=host,
        service="ssh",
        message=message,
    )


class RunFileTests(unittest.TestCase):
    def _run(self):
        engine = Engine([RULE])
        return engine.run([event()])

    def test_run_json_is_valid_json_with_the_alerts(self):
        out = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(out, ignore_errors=True))
        path = write_run(self._run(), out, meta={"note": "test"})
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(len(payload["alerts"]), 1)
        self.assertEqual(payload["alerts"][0]["rule_id"], "T-900")
        self.assertEqual(payload["meta"]["note"], "test")

    def test_a_hostile_field_value_survives_the_json_round_trip(self):
        out = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(out, ignore_errors=True))
        path = write_run(self._run(), out)
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["alerts"][0]["entities"]["host"], HOSTILE)

    def test_the_dashboard_escapes_a_hostile_field_value(self):
        out = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(out, ignore_errors=True))
        write_run(self._run(), out)
        html = report.build(out)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_the_ticket_escapes_a_hostile_field_value(self):
        result = self._run()
        self.assertTrue(result.incidents, "the run produced no incident to render")
        ticket = render_markdown(result.incidents[0])
        # Two contexts, two rules. Outside a fenced block the payload arrives
        # escaped, because it is rendered and would otherwise be markup. Inside
        # the fence it arrives literally, because CommonMark does not decode
        # entities there and escaping would corrupt the evidence.
        import re
        prose = re.sub(r"^`{3,}\n.*?^`{3,}$", "", ticket, flags=re.S | re.M)
        self.assertNotIn("<script>alert(1)</script>", prose)
        self.assertIn("&lt;script&gt;", prose)
        fenced = "".join(re.findall(r"^`{3,}\n(.*?)^`{3,}$", ticket, flags=re.S | re.M))
        self.assertIn("<script>alert(1)</script>", fenced)

    def test_the_ticket_keeps_unicode(self):
        engine = Engine([RULE])
        result = engine.run([event(message="Failed password for Jos\u00e9 \u2014 \u00fcn\u00efcode", host="\u30db\u30b9\u30c8")])
        self.assertTrue(result.incidents)
        ticket = render_markdown(result.incidents[0])
        self.assertIn("\u30db\u30b9\u30c8", ticket)

    def test_an_empty_run_still_writes_a_readable_file(self):
        out = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(out, ignore_errors=True))
        path = write_run(Engine([RULE]).run([]), out)
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["alerts"], [])


class PriorityTests(unittest.TestCase):
    def test_priority_never_improves_as_risk_rises(self):
        order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
        previous = -1
        for risk in range(0, 101, 5):
            rank = order[priority_for(risk)]
            # Higher risk may only improve the priority: the rank must never
            # go up as risk goes up.
            self.assertLessEqual(rank, previous if previous >= 0 else rank)
            previous = rank

    def test_the_bands_cover_every_risk_value(self):
        for risk in range(0, 101):
            self.assertIn(priority_for(risk), ("P1", "P2", "P3", "P4"))

    def test_the_top_band_is_reached_only_by_high_risk(self):
        self.assertEqual(priority_for(100), "P1")
        self.assertEqual(priority_for(0), "P4")


class ScoringTests(unittest.TestCase):
    def test_risk_is_monotone_in_confidence(self):
        low = scoring.score("medium", 0.5, 1)
        high = scoring.score("medium", 0.9, 1)
        self.assertLess(low, high)

    def test_risk_is_monotone_in_count(self):
        one = scoring.score("medium", 0.8, 1)
        many = scoring.score("medium", 0.8, 50)
        self.assertLessEqual(one, many)

    def test_a_critical_finding_outranks_a_low_one_at_equal_confidence(self):
        self.assertGreater(scoring.score("critical", 0.8, 1), scoring.score("low", 0.8, 1))

    def test_risk_stays_inside_the_band(self):
        self.assertLessEqual(scoring.score("critical", 1.0, 10000, asset_weight=5.0), 100.0)
        self.assertGreaterEqual(scoring.score("low", 0.0, 1, asset_weight=0.1), 0.0)

    def test_volume_bonus_grows_and_saturates(self):
        self.assertLess(scoring.volume_bonus(2), scoring.volume_bonus(50))
        self.assertEqual(scoring.volume_bonus(100000), scoring.volume_bonus(1000000))
