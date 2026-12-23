"""The streaming bound is a test, not a paragraph.

A batch run over a finite capture may keep everything: that is what it always
did and what the evaluation reads. The streaming path is the other promise - the
state stays bounded however long the traffic runs, and what leaves memory is
counted rather than forgotten. These tests hold the engine to the caps and to
the size formula in ``Engine.state_bytes``, including one run at the volume the
page quotes: two million events across fifty thousand hosts.
"""
import resource
import unittest
from datetime import datetime, timedelta

from loghawk.engine import (ALERT_BYTES, GROUP_ENTRY_BYTES, WINDOW_RECORD_BYTES, Engine)
from loghawk.model import Event
from loghawk.rules import load_rule

BURST = {
    "id": "LH-T-001",
    "title": "Failed logon burst from one host",
    "source": ["sshd"],
    "match": {"event_type": "auth_failure"},
    "group_by": ["host"],
    "window": 300,
    "threshold": 8,
    "mitre": [{"id": "T1110.001", "tactic": "Credential Access", "name": "Brute Force"}],
    "severity": "low",
    "confidence": 0.5,
}


def event(host="web-1", ts=None, event_type="auth_failure", raw="Jan  1 web-1 sshd[1]: Failed password"):
    return Event(ts=ts or datetime(2024, 3, 1, 10, 0, 0), source="sshd", host=host,
                 event_type=event_type, user="root", src_ip="203.0.113.9",
                 message="Failed password for root", raw=raw)


PER_EVENT = {
    "id": "LH-T-002",
    "title": "Accepted logon",
    "source": ["sshd"],
    "match": {"event_type": "login"},
    "mitre": [{"id": "T1078", "tactic": "Defense Evasion", "name": "Valid Accounts"}],
    "severity": "low",
    "confidence": 0.5,
}


def engine(rules=None, **kwargs):
    return Engine(rules or [load_rule(BURST)], **kwargs)


class Caps(unittest.TestCase):
    def test_live_groups_never_exceed_the_cap(self):
        eng = engine(max_groups=64)
        for i in range(5000):
            eng.process(event(host="h%d" % (i % 500)))
            self.assertLessEqual(len(eng._live), 64)
        self.assertEqual(eng.bounds()["groups_live"], 64)
        self.assertGreater(eng.bounds()["groups_evicted"], 0)

    def test_a_window_holds_at_most_its_threshold(self):
        eng = engine()
        peak = 0
        for i in range(500):
            eng.process(event(ts=datetime(2024, 3, 1, 10, 0, 0) + timedelta(seconds=i)))
            peak = max(peak, max((len(w) for w in eng._windows.values()), default=0))
        self.assertLessEqual(peak, BURST["threshold"])
        self.assertGreater(len(eng.result.alerts), 0)

    def test_a_group_idle_past_the_longest_window_is_swept(self):
        eng = engine(sweep_every=10)
        eng.process(event(host="old"))
        for i in range(80):
            eng.process(event(host="new", ts=datetime(2024, 3, 1, 12, 0, 0) + timedelta(seconds=i * 60)))
        self.assertGreater(eng.bounds()["groups_swept"], 0)
        self.assertNotIn("old", [key[1] for key in eng._live])

    def test_eviction_drops_the_window_and_the_last_fired_record(self):
        eng = engine(max_groups=1)
        for i in range(8):
            eng.process(event(host="a", ts=datetime(2024, 3, 1, 10, 0, 0) + timedelta(seconds=i)))
        self.assertEqual(len(eng._windows), 1)
        eng.process(event(host="b", ts=datetime(2024, 3, 1, 10, 1, 0)))
        self.assertEqual(eng.bounds()["groups_evicted"], 1)
        self.assertEqual(len(eng._windows), 1)


class Alerts(unittest.TestCase):
    def test_alerts_past_the_cap_leave_memory_and_still_reach_the_sink(self):
        seen = []
        eng = engine([load_rule(PER_EVENT)], max_alerts=50, alert_sink=seen.append)
        for i in range(400):
            eng.process(event(host="h%d" % (i % 40), event_type="login",
                              ts=datetime(2024, 3, 1, 10, 0, 0) + timedelta(seconds=i * 31)))
        self.assertGreater(len(seen), 50)
        self.assertLessEqual(len(eng.result.alerts), 50)
        self.assertGreater(eng.bounds()["alerts_not_retained"], 0)
        self.assertEqual(seen[-1].alert_id, "ALH-%04d" % len(seen))

    def test_without_bounds_a_batch_run_keeps_every_alert(self):
        eng = engine([load_rule(PER_EVENT)])
        for i in range(40):
            eng.process(event(host="h%d" % i, event_type="login",
                              ts=datetime(2024, 3, 1, 10, 0, 0) + timedelta(seconds=i * 4000)))
        self.assertEqual(len(eng.result.alerts), 40)
        self.assertEqual(eng.bounds()["alerts_not_retained"], 0)


@unittest.skipUnless(hasattr(resource, "getrusage"), "needs getrusage for a peak measurement")
class TheVolumeRun(unittest.TestCase):
    """Two million events across fifty thousand hosts, under the stated bound."""

    def test_two_million_events_stay_under_the_bound(self):
        eng = engine(max_groups=4096, max_alerts=2000)
        events, hosts = 2_000_000, 50_000
        start = datetime(2024, 3, 1)
        rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        for i in range(events):
            eng.process(Event(
                ts=start + timedelta(seconds=i // hosts),
                source="sshd", host="h%d" % (i % hosts), event_type="auth_failure",
                user="u%d" % (i % 17), src_ip="10.0.%d.%d" % ((i // 256) % 256, i % 256),
                message="Failed password for root", raw="Jan  1 host sshd[1]: Failed password",
            ))
            if i % 250_000 == 0:
                self.assertLessEqual(len(eng._live), 4096)
        growth_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss_before
        bound = 4096 * GROUP_ENTRY_BYTES * 2 + 4096 * 8 * WINDOW_RECORD_BYTES + 2000 * ALERT_BYTES
        self.assertLessEqual(eng.state_bytes(), bound)
        self.assertLessEqual(growth_kb * 1024, bound, "peak memory grew past the stated bound")
        self.assertGreater(eng.bounds()["groups_evicted"], 0)


if __name__ == "__main__":
    unittest.main()
