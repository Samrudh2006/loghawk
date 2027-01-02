"""The Linux benign score is arithmetic over a corpus, and it refuses without one.

A false-positive figure is only worth publishing if the thing that computes it can
be shown to count what it says it counts, and if it says so when it has nothing to
count. These tests hold both: a two-event capture with one matching rule must give
one alert and the per-1,000 figure that follows from it, and a run with no corpus
must fail with the path it looked in rather than publishing a zero.
"""
import importlib.util
import os
import shutil
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def scorer():
    path = os.path.join(ROOT, "scripts", "score_linux.py")
    spec = importlib.util.spec_from_file_location("score_linux", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rule(match, name="test rule"):
    from loghawk.rules import Rule

    return Rule(id="SIGMA-test0001", title=name, match=match, sources=["auditd"],
                severity="low", mitre=[])


CAPTURE = (
    'type=SYSCALL msg=audit(1723042099.100:1): arch=c000003e syscall=59 success=yes exit=0 '
    'comm="cat" exe="/bin/cat" key="exec"\n'
    'type=EXECVE msg=audit(1723042099.100:1): argc=2 a0="cat" a1="/etc/shadow"\n'
    'type=SYSCALL msg=audit(1723042099.100:2): arch=c000003e syscall=59 success=yes exit=0 '
    'comm="ls" exe="/bin/ls" key="exec"\n'
    'type=EXECVE msg=audit(1723042099.100:2): argc=2 a0="ls" a1="/tmp"\n'
)


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.corpus = temp_dir("linux-benign-")
        self.addCleanup(shutil.rmtree, self.corpus)
        with open(os.path.join(self.corpus, "capture.log"), "w", encoding="utf-8") as handle:
            handle.write(CAPTURE)

    def test_a_matching_rule_counts_one_alert_and_the_rate_follows(self):
        result = scorer().score([rule({"command_line:contains": "/etc/shadow"})], self.corpus)
        self.assertEqual(2, result["events"], "one event per audit id")
        self.assertEqual(1, result["alerts"])
        self.assertEqual(500.0, result["alerts_per_1000_events"])
        self.assertEqual(1, result["rules_fired"])
        self.assertEqual({"SIGMA-test0001": 1}, result["by_rule"])

    def test_a_rule_that_never_fires_reports_zero_rather_than_missing_the_key(self):
        result = scorer().score([rule({"command_line:contains": "nothing-here"})], self.corpus)
        self.assertEqual(0, result["alerts"])
        self.assertEqual(0.0, result["alerts_per_1000_events"])
        self.assertEqual(0, result["rules_fired"])

    def test_the_denominator_is_measured_not_assumed(self):
        result = scorer().score([rule({"command_line:contains": "/etc/shadow"})], self.corpus)
        self.assertEqual(2, result["distinct_command_lines"])
        self.assertEqual(2, result["distinct_process_names"])
        self.assertEqual(2, result["events_with_a_name_and_a_command"])

    def test_a_run_without_the_corpus_says_which_path_is_missing(self):
        missing = os.path.join(self.corpus, "not-here")
        code = scorer().main(["--sigma", os.path.join(self.corpus, "no-sigma"),
                              "--corpus", missing])
        self.assertEqual(2, code, "a missing corpus must not read as a clean measurement")


if __name__ == "__main__":
    unittest.main()


class AttackScoreTests(unittest.TestCase):
    """A capture nothing alerts on is a miss, and it must be counted as one."""

    def setUp(self):
        self.corpus = temp_dir("linux-attack-")
        self.addCleanup(shutil.rmtree, self.corpus)
        with open(os.path.join(self.corpus, "T-test.log"), "w", encoding="utf-8") as handle:
            handle.write(CAPTURE)

    def test_a_matching_rule_alerts_on_the_capture(self):
        result = scorer().score_attack([rule({"command_line:contains": "/etc/shadow"})],
                                       self.corpus)
        self.assertEqual(1, result["capture_count"])
        self.assertEqual(1, result["captures_alerted"])
        self.assertEqual(1, result["alerts"])
        self.assertEqual(2, result["captures"][0]["events"])

    def test_a_capture_no_rule_alerts_on_is_counted_as_a_miss(self):
        result = scorer().score_attack([rule({"command_line:contains": "nothing-here"})],
                                       self.corpus)
        self.assertEqual(0, result["captures_alerted"])
        self.assertEqual(0, result["alerts"])
        self.assertEqual([], result["captures"][0]["rules_fired"])

    def test_the_census_reports_a_field_no_event_carries(self):
        census = scorer().census([rule({"parent_process:endswith": "/bash"})], [])
        self.assertEqual([{"field": "parent_process", "clauses": 1, "events_carrying_it": 0}],
                         census)
