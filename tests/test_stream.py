"""Following a live sensor, and one engine fed by several of them."""
import json
import os
import shutil
import time
import unittest

from loghawk.model import Event
from loghawk.parsers import parse_text
from loghawk.rules import load_rule
from loghawk.stream import Follower, Sensor, StreamRunner, follow_file, parse_sensors
from temp_root import directory as temp_dir  # noqa: E402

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
        self.dir = temp_dir()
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
        self.dir = temp_dir()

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

class DedupeUnderSensors(unittest.TestCase):
    """A rule's dedupe window has to hold in the stream, not only in a batch run.

    The group key includes the sensor name, and the window that fires kept a trimmed
    record with no sensor on it, so the key a rule stored its last-fired time under
    never matched the key the next event was checked under. Measured on
    samples/openssh-sample.txt: the stream reported 11 alerts where the batch engine
    reported 4, six of them one rule firing every ten seconds inside a 3,600-second
    dedupe window.
    """

    def test_the_stream_reports_what_the_batch_engine_reports(self):
        from loghawk.engine import Engine
        from loghawk.parsers import parse_file
        from loghawk.rules import load_rules

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        capture = os.path.join(root, "samples", "openssh-sample.txt")
        rules = load_rules([os.path.join(root, "rules")])

        batch = Engine(rules)
        for event in parse_file(capture):
            batch.process(event)
        batch_result = batch.run([])

        out = temp_dir()
        self.addCleanup(shutil.rmtree, out, True)
        sensor = Sensor("ssh", capture, "auto")
        runner = StreamRunner(rules, [sensor], out_dir=out)
        with open(capture, encoding="utf-8", errors="replace") as handle:
            runner.feed(sensor, handle.readlines())

        self.assertEqual(batch_result.events, runner.engine.result.events)
        self.assertEqual(len(batch_result.alerts), len(runner.engine.result.alerts))
        self.assertEqual(
            [(a.rule_id, a.count) for a in batch_result.alerts],
            [(a.rule_id, a.count) for a in runner.engine.result.alerts])
        self.assertEqual(4, len(runner.engine.result.alerts))


if __name__ == "__main__":
    unittest.main()


class FollowingMany(unittest.TestCase):
    """Several sensors through one loop, one engine and one ordering."""

    def setUp(self):
        self.dir = temp_dir()
        self.paths = {name: os.path.join(self.dir, name + ".log") for name in ("a", "b")}
        for path in self.paths.values():
            open(path, "w").close()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def sensors(self):
        return [Sensor("a", self.paths["a"], "sshd"), Sensor("b", self.paths["b"], "sshd")]

    def test_both_sensors_are_read_in_one_pass(self):
        follower = Follower(self.sensors(), poll_seconds=0.01)
        with open(self.paths["a"], "a") as handle:
            handle.write(SSHD % 1)
        with open(self.paths["b"], "a") as handle:
            handle.write(SSHD % 2)
        tagged = follower.poll()
        self.assertEqual([name for name, _ in tagged], ["a", "b"])
        self.assertIn("sshd[1]", tagged[0][1])
        self.assertIn("sshd[2]", tagged[1][1])

    def test_a_sensor_written_later_is_picked_up_without_losing_the_other(self):
        follower = Follower(self.sensors(), poll_seconds=0.01)
        reader = follower.follow(stop_when_idle=0.3)
        with open(self.paths["a"], "a") as handle:
            handle.write(SSHD % 1)
        self.assertEqual(next(reader)[0], "a")
        with open(self.paths["b"], "a") as handle:
            handle.write(SSHD % 2)
        self.assertEqual(next(reader)[0], "b")
        reader.close()

    def test_one_sensor_rotating_does_not_stop_the_loop(self):
        follower = Follower(self.sensors(), poll_seconds=0.01)
        with open(self.paths["a"], "a") as handle:
            handle.write(SSHD % 1)
        self.assertIn("sshd[1]", follower.poll()[0][1])
        os.rename(self.paths["a"], self.paths["a"] + ".1")
        with open(self.paths["a"], "a") as handle:
            handle.write(SSHD % 2)
        with open(self.paths["b"], "a") as handle:
            handle.write(SSHD % 3)
        tagged = follower.poll()
        self.assertIn("a", [name for name, _ in tagged])
        self.assertIn("b", [name for name, _ in tagged])

    def test_the_runner_takes_tagged_lines_and_names_each_event(self):
        runner = StreamRunner([load_rule(RULE)], self.sensors(), out_dir=self.dir)
        runner.feed_tagged([("a", SSHD % 1), ("b", SSHD % 2)])
        self.assertEqual(runner.engine.result.events, 2)
        self.assertEqual(runner.counts["a:lines"], 1)
        self.assertEqual(runner.counts["b:lines"], 1)


class BatchAgreesWithStream(unittest.TestCase):
    """The stream has to read what the batch reader reads, on every shipped capture.

    This is the gap the dedupe bug hid in: two surfaces, one input, two answers. Each
    capture below is read both ways and the events and (rule, count) pairs compared.
    Measured before the block-assembly fix: a 73-event Windows text capture streamed
    as 1 event and a 140-request raw HTTP capture as 1 event.
    """

    CAPTURES = [
        ("openssh-sample.txt", "auto"),
        ("syslog-sample.txt", "auto"),
        ("suricata-sample.json", "auto"),
        ("windows-security-sample.txt", "auto"),
        ("http-capture-sample.txt", "auto"),
        ("auditd-sample.txt", "auto"),
        ("nginx-kv-sample.txt", "auto"),
        (os.path.join("evtx", "rundll32_cmd_schtask.evtx.xml"), "windows"),
        (os.path.join("benign", "http-normal-sample.txt"), "auto"),
    ]

    def read_both(self, relative, fmt):
        from loghawk.engine import Engine
        from loghawk.parsers import parse_file
        from loghawk.rules import load_rules

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        capture = os.path.join(root, "samples", relative)
        rules = load_rules([os.path.join(root, "rules")])

        batch = Engine(rules)
        for event in parse_file(capture, fmt=fmt):
            batch.process(event)

        out = temp_dir()
        self.addCleanup(shutil.rmtree, out, True)
        sensor = Sensor("s", capture, fmt)
        runner = StreamRunner(rules, [sensor], out_dir=out)
        with open(capture, encoding="utf-8", errors="replace") as handle:
            runner.feed(sensor, handle.readlines())
        return batch.run([]), runner.engine.result

    def test_every_shipped_capture_reads_the_same_both_ways(self):
        for relative, fmt in self.CAPTURES:
            with self.subTest(capture=relative):
                batch, streamed = self.read_both(relative, fmt)
                self.assertEqual(batch.events, streamed.events, relative)
                self.assertEqual(
                    sorted((a.rule_id, a.count) for a in batch.alerts),
                    sorted((a.rule_id, a.count) for a in streamed.alerts), relative)

    def test_the_benign_http_capture_reads_every_request_both_ways(self):
        # This capture streamed 262 of the 263 requests until the block reader resolved
        # a sensor left on auto-detect: the request lines parsed alone and one block
        # starting with a blank line parsed to nothing. Both numbers are pinned.
        batch, streamed = self.read_both(os.path.join("benign", "http-normal-sample.txt"), "auto")
        self.assertEqual(263, batch.events)
        self.assertEqual(263, streamed.events)
        self.assertEqual(0, len(batch.alerts))
        self.assertEqual(0, len(streamed.alerts))
