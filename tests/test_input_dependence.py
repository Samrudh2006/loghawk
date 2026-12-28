"""The result has to be a function of the input, and the bundled samples prove it.

A triage engine that shows the same answer for two different logs is a demo, not
a tool. These tests run the real engine over the files the console offers and
require three things: every sample parses to events (an empty parse on a real
capture is a clean-looking lie), two different inputs produce different results,
and the format is detected from the file rather than declared by the caller -
`triage --input capture.txt` with no `--format` is the path an analyst takes.
"""
from __future__ import annotations

import os
import unittest

from loghawk.engine import triage_files
from loghawk.parsers import parse_file, sniff
from loghawk.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = [
    "samples/openssh-sample.txt",
    "samples/auditd-sample.txt",
    "samples/http-capture-sample.txt",
    "samples/windows-security-sample.txt",
    "samples/evtx/rundll32_cmd_schtask.evtx.xml",
    # The formats added on 28 Dec 2026 had no sample, so the property these tests
    # exist for - a different input gives a different result - was unproven for
    # three of the ten formats the engine claims to read.
    "samples/syslog-sample.txt",
    "samples/nginx-kv-sample.txt",
    "samples/suricata-sample.json",
]


def run(name):
    rules = load_rules([os.path.join(ROOT, "rules")])
    return triage_files([os.path.join(ROOT, name)], rules, fmt="auto")


class InputDependenceTests(unittest.TestCase):
    def test_a_raw_request_capture_is_detected_without_being_declared(self):
        path = os.path.join(ROOT, "samples/http-capture-sample.txt")
        self.assertEqual("httpraw", sniff(path))
        self.assertGreater(sum(1 for _ in parse_file(path, fmt="auto")), 100)

    def test_an_access_log_still_sniffs_as_weblog(self):
        # A raw capture and an access log carry the same request line, one
        # behind a client address and a pair of quotes. The new branch must not
        # take the log with it.
        import tempfile
        line = ('203.0.113.7 - - [27/Dec/2026:10:00:00 +0530] "GET /index.html HTTP/1.1" '
                '200 512 "-" "Mozilla/5.0"\n')
        handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        try:
            handle.write(line * 3)
            handle.close()
            self.assertEqual("weblog", sniff(handle.name))
        finally:
            os.unlink(handle.name)

    def test_no_bundled_sample_parses_to_nothing(self):
        for name in SAMPLES:
            if not os.path.exists(os.path.join(ROOT, name)):
                continue
            with self.subTest(sample=name):
                result = run(name)
                self.assertGreater(result.stats()["events"], 0,
                                   "%s parsed to zero events, so a run on it looks clean" % name)

    def test_two_different_inputs_produce_two_different_results(self):
        outcomes = {}
        for name in SAMPLES:
            if not os.path.exists(os.path.join(ROOT, name)):
                continue
            result = run(name)
            outcomes[name] = (len(result.alerts), len(result.incidents),
                              tuple(sorted({alert.rule_id for alert in result.alerts})))
        self.assertGreaterEqual(len(set(outcomes.values())), 3,
                                "different inputs collapsed to the same result: %r" % (outcomes,))

    def test_the_http_capture_is_actually_attacked(self):
        rules = {alert.rule_id for alert in run("samples/http-capture-sample.txt").alerts}
        self.assertIn("LH-WEB-001", rules)  # SQL injection
        self.assertTrue({"LH-WEB-002", "LH-WEB-006"} & rules)

    def test_each_new_format_parses_to_events_and_raises_something(self):
        # A sample that parses to nothing looks clean, which is the failure the
        # whole file is about. Each of these is a real capture slice.
        expected = {
            "samples/syslog-sample.txt": {"LH-AUTH-006"},
            "samples/nginx-kv-sample.txt": {"LH-WEB-005"},
            "samples/suricata-sample.json": {"LH-WEB-023"},
        }
        for name, rules in expected.items():
            with self.subTest(sample=name):
                result = run(name)
                self.assertGreater(result.stats()["events"], 0,
                                   "%s parsed to zero events" % name)
                fired = {alert.rule_id for alert in result.alerts}
                self.assertTrue(rules <= fired,
                                "%s raised %r, expected it to include %r"
                                % (name, sorted(fired), sorted(rules)))

    def test_an_auth_log_is_sniffed_as_syslog_not_sshd(self):
        # sudo, useradd and cron write to the same file as sshd. Sniffed as "sshd", the
        # narrower parser reads it and the account-creation and sudo rules never see
        # their events: 18 alerts and 10 incidents instead of 20 and 12 on the same 400
        # lines. The OpenSSH capture, which is sshd only, still sniffs as sshd.
        self.assertEqual("syslog", sniff(os.path.join(ROOT, "samples/syslog-sample.txt")))
        self.assertEqual("sshd", sniff(os.path.join(ROOT, "samples/openssh-sample.txt")))

    def test_the_ssh_sample_is_not_the_same_verdict(self):
        rules = {alert.rule_id for alert in run("samples/openssh-sample.txt").alerts}
        self.assertIn("LH-AUTH-001", rules)
        self.assertNotIn("LH-WEB-001", rules)


if __name__ == "__main__":
    unittest.main()
