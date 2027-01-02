"""The rule lab in the console.

A rule written in the browser has to behave the same way the engine would make it
behave once it is committed, or the lab is a toy. These tests pin the numbers the
lab reports to the engine's own: matches counted with the engine's matcher,
alerts counted with the engine's window and threshold, and an exported rule that
load_rules accepts when it is dropped into rules/.
"""
import json
import os
import shutil
import unittest
from datetime import datetime, timedelta

from loghawk.lab import evaluate, export_rule, run_on_text, template
from loghawk.model import Event
from loghawk.rules import load_rule, load_rules
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules")
BENIGN = os.path.join(ROOT, "samples", "benign", "http-normal-sample.txt")

BASE = {
    "id": "LH-LAB-001",
    "title": "Password guessing from one address",
    "description": "One address produced a burst of failed SSH authentications.",
    "source": ["sshd"],
    "match": {"event_type": "auth_failure", "service": "ssh"},
    "group_by": ["src_ip"],
    "window": 300,
    "threshold": 8,
    "mitre": [{"id": "T1110.001", "tactic": "Credential Access", "name": "Brute Force"}],
    "severity": "high",
    "confidence": 0.8,
    "entity": "src_ip",
    "false_positives": ["a jump host retrying with a stale key"],
    "response": ["Block the address at the edge if it is not a known host."],
}


def failures(count, start=0, src="203.0.113.9", service="ssh"):
    out = []
    for i in range(count):
        out.append(Event(
            ts=datetime(2024, 3, 1, 10, 0, 0) + timedelta(seconds=start + i),
            source="sshd", host="web-1", event_type="auth_failure",
            user="root", src_ip=src, service=service, message="Failed password for root",
        ))
    return out


class LabReport(unittest.TestCase):
    def test_counts_matches_with_the_engine_matcher_and_alerts_with_the_threshold(self):
        report = evaluate(BASE, failures(10))
        self.assertTrue(report["ok"])
        self.assertEqual(report["events"], 10)
        self.assertEqual(report["matched"], 10)
        self.assertEqual(report["alerts"], 1)
        self.assertEqual(report["per_1000"], 100.0)

    def test_a_burst_below_the_threshold_matches_but_does_not_fire(self):
        report = evaluate(BASE, failures(7))
        self.assertEqual(report["matched"], 7)
        self.assertEqual(report["alerts"], 0)

    def test_matches_from_separate_addresses_are_counted_per_group(self):
        report = evaluate(BASE, failures(8) + failures(8, src="198.51.100.4"))
        self.assertEqual(report["matched"], 16)
        self.assertEqual(report["alerts"], 2)

    def test_the_sample_events_show_the_values_that_matched(self):
        report = evaluate(BASE, failures(3))
        self.assertEqual(len(report["samples"]), 3)
        self.assertEqual(report["samples"][0]["values"], {
            "event_type": "auth_failure", "service": "ssh"})

    def test_a_refused_rule_says_which_field_is_wrong(self):
        broken = dict(BASE, severity="urgent")
        report = evaluate(broken, failures(3))
        self.assertFalse(report["ok"])
        self.assertIn("invalid severity", report["error"])

    def test_a_threshold_of_zero_is_refused_rather_than_flooding(self):
        report = evaluate(dict(BASE, threshold=0), failures(3))
        self.assertFalse(report["ok"])
        self.assertIn("at least 1", report["error"])

    def test_a_rule_whose_source_the_parsers_do_not_produce_is_warned_about(self):
        report = evaluate(dict(BASE, source=["netflow"]), failures(3))
        self.assertTrue(report["ok"])
        self.assertTrue(any("netflow" in w for w in report["warnings"]))
        self.assertEqual(report["matched"], 0)

    def test_an_id_that_already_ships_is_flagged_before_it_is_exported(self):
        report = evaluate(BASE, failures(3), known_ids=["LH-LAB-001"])
        self.assertTrue(any("already ships" in w for w in report["warnings"]))


class Export(unittest.TestCase):
    def test_exported_rule_loads_back_through_the_engine_loader(self):
        out = export_rule(BASE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["filename"], "LH-LAB-001.json")
        rule = load_rule(json.loads(out["text"]))
        self.assertEqual(rule.id, BASE["id"])
        self.assertEqual(rule.sources, ["sshd"])
        self.assertEqual(rule.threshold, 8)
        self.assertIn("git add rules/LH-LAB-001.json", out["command"])

    def test_export_keeps_the_key_order_the_repository_uses(self):
        out = export_rule(BASE)
        keys = list(json.loads(out["text"]))
        self.assertEqual(keys[:4], ["id", "title", "description", "source"])

    def test_a_refused_rule_exports_nothing(self):
        out = export_rule(dict(BASE, confidence=1.4))
        self.assertFalse(out["ok"])
        self.assertNotIn("text", out)

    def test_the_exported_file_is_loaded_into_a_rules_directory(self):
        out = export_rule(BASE)
        directory = temp_dir()
        try:
            shutil.copy(os.path.join(RULES, "auth.json"), directory)
            with open(os.path.join(directory, out["filename"]), "w", encoding="utf-8") as handle:
                handle.write(out["text"])
            rules = load_rules([directory])
            self.assertIn("LH-LAB-001", [rule.id for rule in rules])
        finally:
            shutil.rmtree(directory)


class OnCaptures(unittest.TestCase):
    def test_the_benign_capture_carries_no_web_rule(self):
        with open(BENIGN, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        with open(os.path.join(RULES, "web.json"), "r", encoding="utf-8") as handle:
            web = json.load(handle)
        for rule in web:
            report = run_on_text(rule, text, fmt="httpraw", name="benign-http.txt")
            self.assertTrue(report["ok"], report.get("error"))
            self.assertEqual(report["events"], 263)
            self.assertEqual(report["alerts"], 0, rule["id"])

    def test_a_capture_that_parses_to_nothing_is_refused_rather_than_called_quiet(self):
        report = run_on_text(BASE, "not a log line at all\n", fmt="weblog", name="junk.log")
        self.assertFalse(report["ok"])
        self.assertIn("parsed to 0 events", report["error"])

    def test_a_capture_of_another_source_is_reported_as_not_exercised(self):
        # The lab said "nothing matched" when the rule's source was absent from the
        # capture, which reads as a clean measurement of the rule. It is a
        # measurement of the input, and the report has to say which.
        windows = {
            "id": "LH-LAB-002",
            "title": "Scheduled task created",
            "description": "schtasks registered a task.",
            "source": ["windows"],
            "match": {"process_name:regex": "schtasks\\.exe$"},
            "mitre": [{"id": "T1053.005", "tactic": "Persistence", "name": "Scheduled Task"}],
            "severity": "high",
            "confidence": 0.7,
            "entity": "process_name",
            "false_positives": ["software deployment that registers tasks"],
            "response": ["Read the task action."],
        }
        web = [Event(ts=datetime(2024, 3, 1, 10, 0, 0), source="weblog", host="web-1",
                     event_type="http_request", src_ip="198.51.100.9",
                     message="GET /index.html HTTP/1.1")]
        report = evaluate(windows, web)
        self.assertTrue(report["ok"])
        self.assertFalse(report["exercised"])
        self.assertEqual(["weblog"], report["capture_sources"])
        self.assertEqual(0, report["alerts"])
        self.assertIn("the 0 above is the capture, not the rule", report["exercise_note"])
        self.assertEqual("source", report["exercise_gap"])
        # Printed once, under the counts. In `warnings` as well it said the same
        # sentence twice on one screen.
        self.assertNotIn("the 0 above is the capture, not the rule", " ".join(report["warnings"]))

    def test_a_capture_of_the_rules_own_source_is_exercised(self):
        windows = {
            "id": "LH-LAB-003",
            "title": "Scheduled task created",
            "description": "schtasks registered a task.",
            "source": ["windows"],
            "match": {"process_name:regex": "schtasks\\.exe$"},
            "mitre": [{"id": "T1053.005", "tactic": "Persistence", "name": "Scheduled Task"}],
            "severity": "high",
            "confidence": 0.7,
            "entity": "process_name",
            "false_positives": ["software deployment that registers tasks"],
            "response": ["Read the task action."],
        }
        events = [Event(ts=datetime(2024, 3, 1, 10, 0, 0), source="windows", host="dc-1",
                        event_type="process_create", fields={"process_name": "C:\\Windows\\schtasks.exe"})]
        report = evaluate(windows, events)
        self.assertTrue(report["exercised"])
        self.assertEqual(1, report["matched"])
        self.assertNotIn("the 0 is the capture, not the rule", " ".join(report["warnings"]))

    def test_a_capture_with_the_source_but_not_the_field_is_not_exercised(self):
        # Measured on the rule lab: the Kerberos 4771 capture holds 12 windows events
        # and not one carries process_name, and LH-WIN-019 reads it. 0 matched there
        # is the capture, not the rule.
        windows = {
            "id": "LH-LAB-004",
            "title": "Scheduled task created",
            "description": "schtasks registered a task.",
            "source": ["windows"],
            "match": {"event_id:in": [4688, 1], "process_name:regex": "schtasks\\.exe$"},
            "mitre": [{"id": "T1053.005", "tactic": "Persistence", "name": "Scheduled Task"}],
            "severity": "high",
            "confidence": 0.7,
            "entity": "process_name",
            "false_positives": ["software deployment that registers tasks"],
            "response": ["Read the task action."],
        }
        logons = [Event(ts=datetime(2024, 3, 1, 10, 0, 0), source="windows", host="dc-1",
                        event_type="auth_success", fields={"event_id": 4624})]
        report = evaluate(windows, logons)
        self.assertFalse(report["exercised"])
        # Only the field no event carries is named: the capture does carry event_id,
        # and saying otherwise would be the same mistake in the other direction.
        self.assertIn("carries process_name", report["exercise_note"])
        self.assertEqual("fields", report["exercise_gap"])
        self.assertNotIn("event_id", report["exercise_note"])

    def test_fields_split_across_events_are_reported_as_never_all_at_once(self):
        windows = {
            "id": "LH-LAB-005",
            "title": "Two fields, one event",
            "description": "reads two fields.",
            "source": ["windows"],
            "match": {"process_name:regex": "x", "command_line:regex": "y"},
            "mitre": [{"id": "T1053.005", "tactic": "Persistence", "name": "Scheduled Task"}],
            "severity": "high",
            "confidence": 0.7,
            "entity": "process_name",
            "false_positives": ["x"],
            "response": ["r"],
        }
        events = [
            Event(ts=datetime(2024, 3, 1, 10, 0, 0), source="windows", host="a",
                  event_type="process_create", fields={"process_name": "x.exe"}),
            Event(ts=datetime(2024, 3, 1, 10, 0, 1), source="windows", host="a",
                  event_type="process_create", fields={"command_line": "y"}),
        ]
        report = evaluate(windows, events)
        self.assertFalse(report["exercised"])
        self.assertIn("all of process_name, command_line at once", report["exercise_note"])

    def test_an_any_of_condition_is_not_called_unexercised(self):
        # any_of lets a branch match on its own fields; a simple intersection would
        # claim the rule cannot fire when it can.
        windows = {
            "id": "LH-LAB-006",
            "title": "Either field",
            "description": "any_of.",
            "source": ["windows"],
            "match": {"any_of": [{"process_name:regex": "x"}, {"command_line:regex": "y"}]},
            "mitre": [{"id": "T1053.005", "tactic": "Persistence", "name": "Scheduled Task"}],
            "severity": "high",
            "confidence": 0.7,
            "entity": "process_name",
            "false_positives": ["x"],
            "response": ["r"],
        }
        events = [Event(ts=datetime(2024, 3, 1, 10, 0, 0), source="windows", host="a",
                        event_type="process_create", fields={"process_name": "y.exe"})]
        report = evaluate(windows, events)
        self.assertIsNone(report["exercise_note"])
        self.assertTrue(report["exercised"])

    def test_the_template_the_page_teaches_with_fires_on_the_shipped_capture(self):
        # The template lived in console.html where nothing could measure it. A
        # template that stops matching, or that the loader refuses, would teach a
        # reader the wrong shape without anything noticing.
        rule = template()
        self.assertEqual(rule["id"], load_rule(rule, path="the template").id)
        with open(os.path.join(ROOT, "samples", "openssh-sample.txt"), encoding="utf-8") as handle:
            text = handle.read()
        report = run_on_text(rule, text, name="openssh-sample.txt")
        self.assertTrue(report["exercised"])
        self.assertGreater(report["matched"], 0)
        self.assertGreater(report["alerts"], 0)
        out = export_rule(rule)
        self.assertTrue(out["ok"])
        self.assertEqual("LH-LAB-001.json", out["filename"])

    def test_the_console_carries_no_second_copy_of_the_template(self):
        with open(os.path.join(ROOT, "console.html"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertNotIn("LAB_TEMPLATE", page)
        self.assertIn("loghawk_template()", page)

    def test_the_template_is_not_a_rule_the_repository_ships(self):
        # An id that already ships makes the engine refuse both files, and the page
        # would be teaching a duplicate.
        shipped = {rule.id for rule in load_rules([RULES])}
        self.assertNotIn(template()["id"], shipped)


if __name__ == "__main__":
    unittest.main()
