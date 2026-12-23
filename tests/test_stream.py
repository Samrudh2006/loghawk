"""Following a live sensor, and one engine fed by several of them."""
import json
import os
import shutil
import tempfile
import time
import unittest

from loghawk.model import Event
from loghawk.parsers import parse_text
from loghawk.rules import load_rule
from loghawk.stream import Sensor, StreamRunner, follow_file, parse_sensors

SSHD = "Jan  1 10:00:00 web-1 sshd[%d]: Failed password for root from 203.0.113.9 port 22 ssh2\n"

RULE = {
    "id": "LH-T-010",
    "title": "Failed logon burst from one host",
    "source": ["sshd"],
    "match": {"event_type": "auth_failure"},
    "group_by": ["host"],
    "window": 300,
    "threshold": 3,
    "mitre": [{"id": "T1110.001", "tactic": "Credential Access", "name": "Brute Force"}],
    "severity": "low",
    "confidence": 0.5,
}


class Sensors(unittest.TestCase):
    def test_name_equals_path_is_the_sensor_spec(self):
        sensors = parse_sensors(["web1=/var/log/auth.log", "web2=/var/log/syslog"],
                                formats={"web2": "syslog"})
        self.assertEqual([s.name for s in sensors], ["web1", "web2"])
        self.assertEqual(sensors[1].fmt, "syslog")
        self.assertEqual(sensors[0].fmt, "auto")

    def test_a_bad_spec_is_refused_rather_than_guessed(self):
        with self.assertRaises(ValueError):
            parse_sensors(["/var/log/auth.log"])
        with self.assertRaises(ValueError):
            parse_sensors(["web1=/a", "web1=/b"])


class Following(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "auth.log")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_lines_written_after_the_reader_started_are_read(self):
        open(self.path, "w").close()
        reader = follow_file(self.path, poll_seconds=0.01, stop_when_idle=0.3)
        with open(self.path, "a") as handle:
            handle.write(SSHD % 1)
        self.assertEqual(next(reader).strip(), (SSHD % 1).strip())
        reader.close()

    def test_a_rotated_file_is_reopened_at_the_new_inode(self):
        with open(self.path, "w") as handle:
            handle.write(SSHD % 1)
        reader = follow_file(self.path, poll_seconds=0.01, stop_when_idle=0.4)
        self.assertIn("sshd[1]", next(reader))
        os.rename(self.path, self.path + ".1")
        with open(self.path, "w") as handle:
            handle.write(SSHD % 2)
        self.assertIn("sshd[2]", next(reader))
        reader.close()

    def test_a_truncated_file_is_read_again_from_the_start(self):
        with open(self.path, "w") as handle:
            handle.write(SSHD % 1)
        reader = follow_file(self.path, poll_seconds=0.01, stop_when_idle=0.4)
        self.assertIn("sshd[1]", next(reader))
        with open(self.path, "w") as handle:
            handle.write("Jan  1 10:00:00 web-1 sshd[3]: x\n")
        self.assertIn("sshd[3]", next(reader))
        reader.close()


class Runner(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def runner(self, sensors):
        return StreamRunner([load_rule(RULE)], sensors, out_dir=self.dir,
                            max_groups=64, max_alerts=50)

    def test_a_sensor_names_every_event_it_feeds(self):
        path = os.path.join(self.dir, "auth.log")
        with open(path, "w") as handle:
            handle.write(SSHD % 1)
        runner = self.runner([Sensor("web1", path, "sshd")])
        parsed = runner.feed(runner.sensors[0], [SSHD % 2])
        self.assertEqual(parsed, 1)
        self.assertEqual(runner.engine.result.events, 1)

    def test_two_sensors_with_the_same_host_name_do_not_share_a_window(self):
        runner = self.runner([Sensor("a", "/a", "sshd"), Sensor("b", "/b", "sshd")])
        for sensor in runner.sensors:
            for i in range(2):
                event = parse_text(SSHD % i, fmt="sshd")[0]
                event.sensor = sensor.name
                runner.engine.process(event)
        # Two failures per sensor is below the threshold of three in each window.
        self.assertEqual(runner.engine.result.alerts, [])
        for i in range(2):
            event = parse_text(SSHD % i, fmt="sshd")[0]
            event.sensor = "a"
            runner.engine.process(event)
        self.assertEqual(len(runner.engine.result.alerts), 1)

    def test_every_alert_reaches_the_jsonl_even_past_the_memory_cap(self):
        runner = self.runner([Sensor("a", "/a", "sshd")])
        runner.engine.max_alerts = 1
        for host in range(2):               # two hosts, three failures each: two alerts
            for i in range(3):
                event = parse_text(SSHD % i, fmt="sshd")[0]
                event.sensor = "a"
                event.host = "h%d" % host
                runner.engine.process(event)
        with open(runner.alerts_path, "r", encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle]
        self.assertEqual(len(lines), 2)
        self.assertLessEqual(len(runner.engine.result.alerts), 1)

    def test_the_status_reports_the_bounds_not_just_the_counts(self):
        runner = self.runner([Sensor("a", "/a", "sshd")])
        runner.feed(runner.sensors[0], [SSHD % 1])
        status = runner.report()
        for key in ("events", "alerts", "sensors", "groups_live", "groups_evicted",
                    "alerts_not_retained", "state_bytes_estimate"):
            self.assertIn(key, status)


class TextParsing(unittest.TestCase):
    def test_a_single_record_parses_without_a_file(self):
        events = parse_text(SSHD % 1, fmt="sshd")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "auth_failure")

    def test_a_windows_event_record_parses_from_text(self):
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
               "<System><EventID>4625</EventID><Computer>host1</Computer>"
               "<TimeCreated SystemTime='2024-03-01T10:00:00.000Z'/></System>"
               "<EventData><Data Name='TargetUserName'>bob</Data></EventData></Event>")
        events = parse_text(xml, fmt="windows", suffix=".xml")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].host, "host1")


if __name__ == "__main__":
    unittest.main()
