"""The auditd reader fills the process fields, and refuses what it cannot fill.

Linux process creation arrives as auditd records. The rules written for it are Sigma's
linux/process_creation set, and they match on Image, CommandLine and User - names this
engine already uses on the Windows side, which is why most of those rules convert with no
new fields at all. What this holds is the part that makes that true rather than hopeful:
the reader fills those names from a real record, an event without a field never matches a
condition on it, and a Linux category this engine does not read is still refused by name.

The lines in tests/fixtures/auditd-proctitle.txt are four records copied unchanged from the
public Splunk attack_data capture for T1003.008 (linux_auditd_access_credential.log, listed
in datasets/manifest.json): a process reading /etc/shadow, hex-encoded as auditd writes it.
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "auditd-proctitle.txt")


def importer():
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rule(detection, category="process_creation"):
    return {
        "title": "test rule",
        "id": "00000000-0000-4000-8000-00000000c001",
        "logsource": {"product": "linux", "category": category},
        "detection": detection,
        "level": "low",
    }


class AuditdReaderTests(unittest.TestCase):
    def test_a_real_record_fills_the_process_fields(self):
        from loghawk.parsers import parse_file

        events = list(parse_file(FIXTURE))
        self.assertTrue(events, "the fixture produced no events")
        created = [event for event in events if event.event_type == "process_create"]
        self.assertTrue(created, "the fixture produced no process creation event")
        names = {event.fields.get("process_name") for event in created}
        self.assertIn("cat", names, "the reader did not name the binary from the record")
        self.assertIn("sudo", names)
        commands = {event.fields.get("command_line") for event in created}
        self.assertIn("sudo cat /etc/shadow", commands,
                      "the reader did not join the argv values into a command line")

    def test_a_linux_process_rule_converts_to_the_auditd_source(self):
        converted = importer().convert(rule({
            "selection": {"Image|endswith": "/cat", "CommandLine|contains": "/etc/shadow"},
            "condition": "selection"}))
        self.assertEqual(["auditd"], converted["source"])
        self.assertEqual({"process_name:endswith": "/cat",
                          "command_line:contains": "/etc/shadow"}, converted["match"])

    def test_a_linux_category_this_engine_does_not_read_is_still_refused(self):
        sigma = importer()
        with self.assertRaises(sigma.Refused) as raised:
            sigma.convert(rule({"selection": {"Image": "/cat"}, "condition": "selection"},
                               category="file_event"))
        self.assertIn("log source linux/file_event", raised.exception.reason)


class NoSilentMatchTests(unittest.TestCase):
    def test_an_event_without_the_field_does_not_match(self):
        from loghawk.rules import matches

        spec = {"command_line:contains": "/etc/shadow"}
        self.assertFalse(matches({"process_name": "/bin/cat"}, spec),
                         "an event with no command_line matched a condition on it")
        self.assertTrue(matches({"process_name": "/bin/cat",
                                 "command_line": "cat /etc/shadow"}, spec))


if __name__ == "__main__":
    unittest.main()
