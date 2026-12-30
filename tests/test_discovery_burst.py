"""The discovery-burst rule: one parent, many different commands, inside a window.

The imported Sigma set cannot express this. Every rule in it matches one command,
so the T1082 enumeration capture - 95 executions, 15 distinct discovery commands
from one parent - alerts on nothing. This rule is the repo's own, and it is held to
a measurement rather than to plausibility: on the public captures the largest
benign set of distinct discovery commands from one parent is 2 and the enumeration
capture reaches 15, so the threshold of ten sits well above the benign side.

One caveat the rule's description carries and these tests show: a capture rewritten
by ausearch keeps only EXECVE records for some processes, and those carry no ppid.
Where a parent exists the rule groups by it; where none does, the events share one
group, so the rule measures per parent on a capture that has parents and per capture
on one that does not.
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

RULES = os.path.join(ROOT, "rules")
ATTACK = os.path.join(ROOT, "datasets", "raw", "linux-attack", "T1082-enumeration.log")
BENIGN = os.path.join(ROOT, "datasets", "raw", "linux-auditd-benign",
                      "linux_xmrig_style_miner_execution.log")


def engine():
    from loghawk.engine import Engine
    from loghawk.rules import load_rules

    return Engine(load_rules(RULES))


def burst_rule():
    with open(os.path.join(RULES, "linux.json"), encoding="utf-8") as handle:
        for rule in json.load(handle):
            if rule["id"] == "LH-LNX-007":
                return rule
    raise AssertionError("LH-LNX-007 is not in rules/linux.json")


def bursts(alerts):
    return [alert for alert in alerts if alert.rule_id == "LH-LNX-007"]


class BurstRuleShapeTests(unittest.TestCase):
    def test_the_rule_counts_distinct_commands_per_parent_in_a_window(self):
        rule = burst_rule()
        self.assertEqual(["ppid"], rule["group_by"])
        self.assertEqual("process_name", rule["distinct_field"])
        self.assertEqual(10, rule["threshold"])
        self.assertEqual(300, rule["window"])
        self.assertEqual(["auditd"], rule["source"])

    def test_the_rule_is_one_of_the_shipped_set(self):
        from loghawk.rules import load_rules

        self.assertIn("LH-LNX-007", {rule.id for rule in load_rules(RULES)})


class BurstDetectionTests(unittest.TestCase):
    def test_it_fires_once_on_the_enumeration_capture(self):
        if not os.path.exists(ATTACK):
            self.skipTest("datasets/raw/linux-attack is not fetched (datasets/fetch.py)")
        from loghawk.parsers import parse_file

        detections = engine()
        for event in parse_file(ATTACK):
            detections.process(event)
        self.assertEqual(1, len(bursts(detections.run([]).alerts)),
                         "the enumeration burst was not detected")

    def test_it_stays_silent_on_a_benign_capture(self):
        if not os.path.exists(BENIGN):
            self.skipTest("datasets/raw/linux-auditd-benign is not fetched")
        from loghawk.parsers import parse_file

        detections = engine()
        for event in parse_file(BENIGN):
            detections.process(event)
        self.assertEqual([], bursts(detections.run([]).alerts),
                         "a benign capture produced a discovery-burst alert")

    def test_nine_distinct_commands_do_not_fire_and_ten_do(self):
        from loghawk.model import Event

        names = ["uname", "hostname", "id", "whoami", "locale", "lsb_release", "lscpu",
                 "lsmod", "lspci", "dmidecode"]

        def run(count):
            detections = engine()
            for index in range(count):
                detections.process(Event(
                    seq=index + 1, ts=None, host="h", source="auditd",
                    event_type="process_create", user=None, service="auditd",
                    message=names[index], raw=names[index], dataset="synthetic",
                    fields={"process_name": "/usr/bin/" + names[index],
                            "command_line": "/usr/bin/" + names[index], "ppid": "42"}))
            return len(bursts(detections.run([]).alerts))

        self.assertEqual(0, run(9), "nine distinct commands fired the burst rule")
        self.assertEqual(1, run(10), "ten distinct commands did not fire the burst rule")

    def test_repeating_one_command_never_fires_however_many_times(self):
        from loghawk.model import Event

        detections = engine()
        for index in range(60):
            detections.process(Event(
                seq=index + 1, ts=None, host="h", source="auditd",
                event_type="process_create", user=None, service="auditd",
                message="uname", raw="uname", dataset="synthetic",
                fields={"process_name": "/usr/bin/uname",
                        "command_line": "/usr/bin/uname -a", "ppid": "7"}))
        self.assertEqual([], bursts(detections.run([]).alerts),
                         "sixty runs of one command were counted as a burst of discovery")


if __name__ == "__main__":
    unittest.main()
