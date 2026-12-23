"""Per-host baselining: a host judged against its own history."""
import unittest
from datetime import datetime, timedelta

from loghawk.baseline import HostProfile, describe
from loghawk.engine import Engine
from loghawk.model import Event
from loghawk.rules import load_rule

START = datetime(2024, 3, 1, 10, 0, 0)

NEW_PROCESS = {
    "id": "LH-BASE-001",
    "title": "A process this host has never run",
    "kind": "baseline",
    "baseline": {"metric": "new_value", "field": "process", "min_history": 5},
    "source": ["windows"],
    "group_by": ["host", "process"],
    "mitre": [{"id": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter"}],
    "severity": "medium",
    "confidence": 0.5,
    "dedupe": 3600,
}

RATE_SPIKE = {
    "id": "LH-BASE-002",
    "title": "A burst against this host's own rate",
    "kind": "baseline",
    "baseline": {"metric": "rate_spike", "multiplier": 5.0, "window": 10, "min_history": 10},
    "source": ["windows"],
    "group_by": ["host"],
    "mitre": [{"id": "T1071", "tactic": "Command and Control", "name": "Application Layer Protocol"}],
    "severity": "medium",
    "confidence": 0.5,
    "dedupe": 60,
}


def proc(name, host="ws-1", offset=0):
    return Event(ts=START + timedelta(seconds=offset), source="windows", host=host,
                 event_type="process_create", user="alice", fields={"process": name},
                 message="process %s started" % name)


class NewValue(unittest.TestCase):
    def test_nothing_fires_while_the_host_has_no_history(self):
        eng = Engine([load_rule(NEW_PROCESS)])
        for i in range(5):
            eng.process(proc("p%d" % i, offset=i))
        self.assertEqual(eng.result.alerts, [])

    def test_a_process_the_host_has_never_run_fires_once_it_is_warm(self):
        eng = Engine([load_rule(NEW_PROCESS)])
        for i in range(5):
            eng.process(proc("notepad", offset=i))
        eng.process(proc("mimikatz", offset=6))
        self.assertEqual(len(eng.result.alerts), 1)
        alert = eng.result.alerts[0]
        self.assertEqual(alert.rule_id, "LH-BASE-001")
        self.assertEqual(alert.entities["process"], "mimikatz")

    def test_a_value_the_host_already_produced_never_fires(self):
        eng = Engine([load_rule(NEW_PROCESS)])
        for i in range(5):
            eng.process(proc("notepad", offset=i))
        for i in range(3):
            eng.process(proc("notepad", offset=10 + i))
        self.assertEqual(eng.result.alerts, [])

    def test_one_finding_per_host_and_value_within_the_dedupe_window(self):
        eng = Engine([load_rule(NEW_PROCESS)])
        for i in range(5):
            eng.process(proc("notepad", offset=i))
        eng.process(proc("mimikatz", offset=6))
        eng.process(proc("mimikatz", offset=7))
        self.assertEqual(len(eng.result.alerts), 1)

    def test_a_second_host_keeps_its_own_history(self):
        eng = Engine([load_rule(NEW_PROCESS)])
        for i in range(5):
            eng.process(proc("notepad", host="a", offset=i))
            eng.process(proc("build", host="b", offset=i))
        eng.process(proc("mimikatz", host="a", offset=10))
        eng.process(proc("mimikatz", host="b", offset=11))
        self.assertEqual(sorted(a.entities["host"] for a in eng.result.alerts), ["a", "b"])


class RateSpike(unittest.TestCase):
    def test_a_burst_against_a_quiet_host_fires(self):
        eng = Engine([load_rule(RATE_SPIKE)])
        for i in range(60):                 # ten minutes at one event every ten seconds
            eng.process(proc("idle", offset=i * 10))
        self.assertEqual(eng.result.alerts, [])
        for i in range(20):                 # then one a second for twenty seconds
            eng.process(proc("idle", offset=600 + i))
        self.assertGreaterEqual(len(eng.result.alerts), 1)

    def test_steady_traffic_never_fires(self):
        eng = Engine([load_rule(RATE_SPIKE)])
        for i in range(40):
            eng.process(proc("steady", offset=i * 10))
        self.assertEqual(eng.result.alerts, [])


class Refusals(unittest.TestCase):
    def test_a_baseline_rule_without_a_metric_is_refused(self):
        with self.assertRaises(ValueError):
            load_rule(dict(NEW_PROCESS, baseline={"min_history": 5}))

    def test_new_value_without_a_field_is_refused(self):
        with self.assertRaises(ValueError):
            load_rule(dict(NEW_PROCESS, baseline={"metric": "new_value", "min_history": 5}))

    def test_a_multiplier_of_one_is_not_a_spike(self):
        with self.assertRaises(ValueError):
            load_rule(dict(RATE_SPIKE, baseline={"metric": "rate_spike", "multiplier": 1,
                                                 "window": 60, "min_history": 5}))

    def test_a_rule_with_no_minimum_history_is_refused(self):
        with self.assertRaises(ValueError):
            load_rule(dict(NEW_PROCESS, baseline={"metric": "new_value", "field": "process",
                                                  "min_history": 0}))

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaises(ValueError):
            load_rule(dict(NEW_PROCESS, kind="anomaly"))


class Export(unittest.TestCase):
    def test_a_baseline_rule_is_refused_by_sigma_and_stix(self):
        from loghawk.export import to_sigma, to_stix
        rule = load_rule(NEW_PROCESS)
        for render in (to_sigma, to_stix):
            with self.assertRaises(ValueError) as caught:
                render(rule)
            self.assertIn("host's own history", str(caught.exception))


class Bounds(unittest.TestCase):
    def test_a_profile_is_evicted_with_its_group(self):
        eng = Engine([load_rule(NEW_PROCESS)], max_groups=1)
        for i in range(6):
            eng.process(proc("notepad", host="a", offset=i))
        self.assertEqual(len(eng._profiles), 1)
        eng.process(proc("notepad", host="b", offset=20))
        self.assertEqual(len(eng._profiles), 1)
        self.assertGreater(eng.bounds()["groups_evicted"], 0)

    def test_the_state_estimate_counts_profiles_and_their_values(self):
        empty = HostProfile()
        empty.record("process", "notepad")
        self.assertGreater(empty.bytes_held(), 0)
        self.assertGreater(HostProfile().bytes_held(), 0)
        eng = Engine([load_rule(NEW_PROCESS)])
        before = eng.state_bytes()
        for i in range(3):
            eng.process(proc("p%d" % i, offset=i))
        self.assertGreater(eng.state_bytes(), before)


class Description(unittest.TestCase):
    def test_a_rule_reads_as_a_sentence(self):
        self.assertIn("process", describe(NEW_PROCESS["baseline"]))
        self.assertIn("5.0x", describe(RATE_SPIKE["baseline"]))


if __name__ == "__main__":
    unittest.main()
