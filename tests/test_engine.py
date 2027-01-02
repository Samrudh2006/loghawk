"""Engine tests: windowing, preconditions, scoring and correlation."""
import os
import unittest
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from loghawk import scoring
from loghawk.engine import Engine
from loghawk.model import Event, priority_for
from loghawk.rules import load_rule
from loghawk.tickets import render_markdown
from temp_root import directory as temp_dir  # noqa: E402

BASE = datetime(2024, 12, 10, 6, 0, 0)


def failure(offset, ip="10.0.0.5", user="root"):
    return Event(
        ts=BASE + timedelta(seconds=offset),
        source="sshd",
        event_type="auth_failure",
        user=user,
        src_ip=ip,
        service="ssh",
        message="Failed password for %s from %s" % (user, ip),
    )


def success(offset, ip="10.0.0.5", user="root"):
    return Event(
        ts=BASE + timedelta(seconds=offset),
        source="sshd",
        event_type="auth_success",
        user=user,
        src_ip=ip,
        service="ssh",
        message="Accepted password for %s from %s" % (user, ip),
    )


BRUTE = load_rule(
    {
        "id": "T-001",
        "title": "brute force",
        "description": "d",
        "source": ["sshd"],
        "match": {"event_type": "auth_failure"},
        "group_by": ["src_ip"],
        "window": 300,
        "threshold": 3,
        "mitre": [{"id": "T1110.001", "tactic": "Credential Access", "name": "Password Guessing"}],
        "severity": "high",
        "confidence": 0.8,
        "response": ["block it"],
    }
)

AFTER = load_rule(
    {
        "id": "T-002",
        "title": "success after failure",
        "description": "d",
        "source": ["sshd"],
        "match": {"event_type": "auth_success"},
        "follows": {"match": {"event_type": "auth_failure"}},
        "group_by": ["src_ip"],
        "window": 600,
        "threshold": 2,
        "mitre": [{"id": "T1078", "tactic": "Defense Evasion", "name": "Valid Accounts"}],
        "severity": "critical",
        "confidence": 0.9,
        "response": ["rotate the credential"],
    }
)


class ThresholdTests(unittest.TestCase):
    def test_fires_only_at_threshold(self):
        engine = Engine([BRUTE])
        engine.process(failure(0))
        engine.process(failure(10))
        self.assertEqual(len(engine.result.alerts), 0)
        engine.process(failure(20))
        self.assertEqual(len(engine.result.alerts), 1)
        self.assertEqual(engine.result.alerts[0].count, 3)

    def test_window_expiry_resets(self):
        engine = Engine([BRUTE])
        for offset in (0, 10, 400, 410):
            engine.process(failure(offset))
        self.assertEqual(len(engine.result.alerts), 0)

    def test_separate_groups_do_not_mix(self):
        engine = Engine([BRUTE])
        engine.process(failure(0, ip="10.0.0.1"))
        engine.process(failure(1, ip="10.0.0.1"))
        engine.process(failure(2, ip="10.0.0.2"))
        self.assertEqual(len(engine.result.alerts), 0)


class PreconditionTests(unittest.TestCase):
    def test_success_after_failures(self):
        engine = Engine([AFTER])
        engine.process(failure(0))
        engine.process(failure(10))
        engine.process(success(20))
        self.assertEqual(len(engine.result.alerts), 1)
        self.assertEqual(engine.result.alerts[0].rule_id, "T-002")

    def test_success_without_failures_is_quiet(self):
        engine = Engine([AFTER])
        engine.process(success(20))
        self.assertEqual(len(engine.result.alerts), 0)


class ScoringTests(unittest.TestCase):
    def test_risk_increases_with_confidence(self):
        low = scoring.score("high", 0.3)
        high = scoring.score("high", 0.9)
        self.assertLess(low, high)

    def test_risk_is_capped(self):
        self.assertLessEqual(scoring.score("critical", 1.0, count=10 ** 6, asset_weight=2.0), 100.0)

    def test_priority_bands(self):
        self.assertEqual(priority_for(95), "P1")
        self.assertEqual(priority_for(70), "P2")
        self.assertEqual(priority_for(50), "P3")
        self.assertEqual(priority_for(10), "P4")


class CorrelationTests(unittest.TestCase):
    def test_alerts_on_same_source_merge(self):
        engine = Engine([BRUTE, AFTER])
        for offset in range(4):
            engine.process(failure(offset * 10))
        engine.process(success(50))
        result = engine.run([])
        self.assertEqual(len(result.alerts), 2)
        self.assertEqual(len(result.incidents), 1)

    def test_different_hosts_with_shared_account_do_not_merge(self):
        a = Event(ts=BASE, source="windows", host="host-a", event_type="log_cleared", user="admin")
        b = Event(ts=BASE + timedelta(seconds=30), source="windows", host="host-b", event_type="log_cleared", user="admin")
        rule = load_rule(
            {
                "id": "T-003",
                "title": "log cleared",
                "source": ["windows"],
                "match": {"event_type": "log_cleared"},
                "mitre": [{"id": "T1070.001", "tactic": "Defense Evasion", "name": "Clear Logs"}],
                "severity": "critical",
                "confidence": 0.9,
            }
        )
        engine = Engine([rule])
        engine.process(a)
        engine.process(b)
        result = engine.run([])
        self.assertEqual(len(result.incidents), 2)


class TicketTests(unittest.TestCase):
    def test_ticket_contains_required_sections(self):
        engine = Engine([BRUTE])
        for offset in range(3):
            engine.process(failure(offset))
        result = engine.run([])
        markdown = render_markdown(result.incidents[0])
        for heading in ("## Entities", "## ATT&CK", "## Timeline", "## Evidence", "## Recommended actions"):
            self.assertIn(heading, markdown)
        self.assertIn("T1110.001", markdown)
        self.assertIn("P", markdown)


if __name__ == "__main__":
    unittest.main()


class DirectoryInput(unittest.TestCase):
    """A directory is the documented way in; it must not raise IsADirectoryError."""

    def setUp(self):
        import os
        from loghawk.rules import load_rules
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.rules = load_rules([os.path.join(self.root, "rules")])

    def test_a_directory_expands_to_its_files_in_a_stable_order(self):
        import os
        from loghawk.engine import expand_paths
        path = os.path.join(self.root, "samples", "evtx")
        found = expand_paths([path])
        self.assertEqual(len(found), 6, found)
        self.assertEqual(found, sorted(found), "the order must not depend on the filesystem")

    def test_a_note_beside_the_captures_is_not_read_as_a_log(self):
        """samples/evtx/PROVENANCE.md is documentation, not a capture."""
        directory = os.path.join(ROOT, "samples", "evtx")
        with open(os.path.join(directory, "README.md"), "w", encoding="utf-8") as handle:
            handle.write("# not a log\n")
        self.addCleanup(os.remove, os.path.join(directory, "README.md"))
        from loghawk.engine import expand_paths
        found = expand_paths([directory])
        self.assertEqual(6, len(found), found)
        self.assertFalse(any(path.endswith(".md") for path in found), found)

    def test_triage_reads_every_file_in_a_directory(self):
        import os
        from loghawk.engine import triage_files
        result = triage_files([os.path.join(self.root, "samples", "evtx")], self.rules)
        self.assertEqual(len(result.files), 6)
        self.assertEqual(result.stats()["events"], 69)
        self.assertEqual(result.stats()["by_source"], {"windows": 69})

    def test_an_empty_directory_says_so_instead_of_raising(self):
        import tempfile
        from loghawk.engine import NoInputFiles, triage_files
        with tempfile.TemporaryDirectory() as empty:
            with self.assertRaises(NoInputFiles) as caught:
                triage_files([empty], self.rules)
        self.assertIn("directory with nothing in it", str(caught.exception))


class SniffOncePerFile(unittest.TestCase):
    """The pre-pass already sniffed each file; the stream must not sniff it again.

    Measured on 50,000 single-line files: a directory took 5.47 s against 2.41 s for
    the same 50,000 events in one file, and every file was opened for sniffing twice.
    Carrying the detection over took the directory to 4.87 s. This holds the reuse in
    place, because the second sniff is invisible in the output and easy to reintroduce.
    """

    def test_each_file_is_sniffed_once(self):
        import shutil
        import tempfile
        from unittest import mock

        from loghawk import parsers
        from loghawk.engine import triage_files
        from loghawk.rules import load_rules

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        rules = load_rules([os.path.join(root, "rules")])
        calls = []
        real = parsers.sniff

        def counting(path):
            calls.append(path)
            return real(path)

        directory = temp_dir()
        self.addCleanup(shutil.rmtree, directory, True)
        for index in range(3):
            shutil.copy(os.path.join(root, "samples", "openssh-sample.txt"),
                        os.path.join(directory, "host%d.log" % index))
        with mock.patch.object(parsers, "sniff", counting):
            result = triage_files([directory], rules)
        self.assertEqual(3, len(calls), calls)
        self.assertEqual(900, result.stats()["events"])
