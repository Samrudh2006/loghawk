"""Dedupe decides alert volume, not detection, and the CLI can turn it off."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk import cli
from loghawk.engine import Engine
from loghawk.parsers import parse_file
from loghawk.rules import Rule

REQUEST = "GET http://localhost/a.jsp?id=1 HTTP/1.1\nHost: localhost\n\n"


def three_requests(path):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(REQUEST * 3)
    return path


class DedupeOverride(unittest.TestCase):
    def rule(self):
        return Rule(id="LH-TEST-001", title="a test rule", sources=["weblog"],
                    match={"event_type": "http_request"}, dedupe=3600)

    def run_engine(self, rules, path):
        engine = Engine(rules)
        for event in parse_file(path, fmt="httpraw"):
            engine.process(event)
        return len(engine.result.alerts)

    def test_dedupe_swallows_repeats_and_zero_reports_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = three_requests(os.path.join(tmp, "a.log"))
            # One host, three identical detections: the hour-long dedupe window
            # reports the first and swallows the other two, which is what makes a
            # working rule set look blind on a single-host capture.
            self.assertEqual(self.run_engine([self.rule()], path), 1)
            off = self.rule()
            off.dedupe = 0
            self.assertEqual(self.run_engine([off], path), 3)

    def test_the_cli_accepts_the_override(self):
        args = cli.build_parser().parse_args(["triage", "--input", "x.log", "--dedupe-seconds", "0"])
        self.assertEqual(args.dedupe_seconds, 0)

    def test_the_cli_default_leaves_rules_alone(self):
        args = cli.build_parser().parse_args(["triage", "--input", "x.log"])
        self.assertIsNone(args.dedupe_seconds)


if __name__ == "__main__":
    unittest.main()
