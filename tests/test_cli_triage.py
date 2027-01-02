"""The command a user actually runs, and the run directory it leaves behind.

These pin the queue contract: the counts printed are the counts in run.json,
the threshold is reached at the number the rule names and not one earlier, and
an empty rule directory is an error rather than a clean run.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest

from loghawk.cli import main
from temp_root import directory as temp_dir  # noqa: E402

FAILURE = "Dec 10 06:55:%02d h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
ROOT_OK = "Dec 10 07:00:00 h sshd[1]: Accepted password for root from 5.6.7.8 port 22 ssh2\n"


class TriageCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir()
        self.log = os.path.join(self.tmp, "auth.log")
        self.out = os.path.join(self.tmp, "run")

    def triage(self, payload: str, *extra: str):
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(payload)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["triage", "--input", self.log, "--format", "sshd", "--out", self.out, *extra])
        return rc, buf.getvalue()

    def run_json(self) -> dict:
        with open(os.path.join(self.out, "run.json"), "r", encoding="utf-8") as handle:
            return json.load(handle)

    def test_the_printed_counts_are_the_counts_in_the_run_file(self):
        rc, printed = self.triage("".join(FAILURE % i for i in range(8)))
        self.assertEqual(rc, 0)
        stats = self.run_json()["stats"]
        self.assertIn("events: %d" % stats["events"], printed)
        self.assertIn("alerts: %d" % stats["alerts"], printed)
        self.assertIn("incidents: %d" % stats["incidents"], printed)

    def test_the_run_directory_holds_the_run_and_the_queue(self):
        self.triage(FAILURE % 0)
        for name in ("run.json", "queue.md"):
            self.assertTrue(os.path.exists(os.path.join(self.out, name)), name)

    def test_seven_failures_are_below_the_eight_the_rule_names(self):
        self.triage("".join(FAILURE % i for i in range(7)))
        self.assertEqual(self.run_json()["stats"]["alerts"], 0)

    def test_eight_failures_reach_it(self):
        self.triage("".join(FAILURE % i for i in range(8)))
        self.assertEqual(self.run_json()["stats"]["alerts"], 1)

    def test_a_direct_root_login_fires_on_the_one_event(self):
        self.triage(ROOT_OK)
        hits = self.run_json()["stats"]["rule_hits"]
        self.assertIn("LH-AUTH-004", hits)

    def test_an_incident_reaches_the_queue_with_its_id(self):
        _, printed = self.triage("".join(FAILURE % i for i in range(8)))
        run = self.run_json()
        self.assertTrue(run["incidents"])
        with open(os.path.join(self.out, "queue.md"), "r", encoding="utf-8") as handle:
            queue = handle.read()
        self.assertIn(run["incidents"][0]["incident_id"], queue)
        self.assertIn(run["incidents"][0]["incident_id"], printed)

    def test_an_empty_rule_directory_is_an_error_not_an_empty_run(self):
        empty = os.path.join(self.tmp, "norules")
        os.makedirs(empty)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = main(["triage", "--input", self.log, "--format", "sshd",
                       "--out", self.out, "--rules", empty])
        self.assertEqual(rc, 2)
        self.assertIn("no rules loaded", err.getvalue())

    def test_two_inputs_are_both_parsed(self):
        second = os.path.join(self.tmp, "auth2.log")
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(FAILURE % 0)
        with open(second, "w", encoding="utf-8") as handle:
            handle.write(FAILURE % 1)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["triage", "--input", self.log, second, "--format", "sshd", "--out", self.out])
        self.assertEqual(rc, 0)
        self.assertEqual(self.run_json()["stats"]["events"], 2)
        self.assertEqual(len(self.run_json()["stats"]["files"]), 2)


class RulesListingTests(unittest.TestCase):
    def test_the_listing_names_the_rules_that_shipped(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["rules", "--json"])
        self.assertEqual(rc, 0)
        listed = json.loads(buf.getvalue())
        ids = {rule["id"] for rule in listed}
        self.assertIn("LH-AUTH-001", ids)
        self.assertIn("LH-AUTH-004", ids)

    def test_every_listed_rule_carries_a_title_and_a_severity(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["rules", "--json"])
        for rule in json.loads(buf.getvalue()):
            self.assertTrue(rule.get("title"), rule["id"])
            self.assertTrue(rule.get("severity"), rule["id"])


if __name__ == "__main__":
    unittest.main()


class FormatRefusal(unittest.TestCase):
    """A refusal has to fit the command line it was given."""

    def run_cli(self, argv):
        import io
        import contextlib
        from loghawk import cli
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(argv)
        return code, err.getvalue()

    def test_a_named_format_that_reads_nothing_does_not_ask_for_a_format(self):
        import os
        import tempfile
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sample = os.path.join(root, "samples", "http-capture-sample.txt")
        with tempfile.TemporaryDirectory() as tmp:
            code, err = self.run_cli(["triage", "--input", sample, "--format", "weblog",
                                      "--out", os.path.join(tmp, "out")])
        self.assertEqual(code, 2)
        self.assertIn("the weblog parser read 0 events", err)
        self.assertNotIn("pass --format <name> if you know what this file is", err)

    def test_an_unrecognised_shape_still_asks_for_one(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "vendor.log")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("nova-api 2024-01-01 nothing a parser knows\n" * 40)
            code, err = self.run_cli(["triage", "--input", path, "--out", os.path.join(tmp, "out")])
        self.assertEqual(code, 2)
        self.assertIn("pass --format <name> if you know what this file is", err)


class TheCommandAStrangerTypes(unittest.TestCase):
    """`loghawk triage auth.log` is the command a person types; it has to work as typed.

    The files were a --input flag only, so the positional form exited 2 with argparse usage - the
    first thing a stranger tries against the tool, and the answer they got was a usage message.
    """

    def setUp(self):
        self.tmp = temp_dir()
        self.log = os.path.join(self.tmp, "auth.log")
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(FAILURE % 1 + FAILURE % 2 + ROOT_OK)

    def run_cli(self, *argv):
        from loghawk.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(list(argv))
        if getattr(args, "files", None):
            args.input = list(args.input or []) + list(args.files)
        return args

    def test_the_file_is_a_positional_argument(self):
        args = self.run_cli("triage", self.log)
        self.assertEqual(args.input, [self.log])

    def test_the_flag_still_works_as_an_alias(self):
        args = self.run_cli("triage", "--input", self.log)
        self.assertEqual(args.input, [self.log])

    def test_both_forms_together_triage_both_files(self):
        second = os.path.join(self.tmp, "second.log")
        args = self.run_cli("triage", self.log, "--input", second)
        self.assertEqual(args.input, [second, self.log])

    def test_the_positional_form_writes_a_run(self):
        out = os.path.join(self.tmp, "run")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["triage", self.log, "--format", "sshd", "--out", out])
        self.assertEqual(code, 0, buffer.getvalue())
        with open(os.path.join(out, "run.json"), encoding="utf-8") as handle:
            run = json.load(handle)
        self.assertEqual(run["meta"]["inputs"], [self.log])

    def test_no_file_at_all_is_a_usage_error_and_says_so(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                main(["triage"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("needs at least one log file", stderr.getvalue())
        self.assertIn("loghawk triage FILE", stderr.getvalue())


class ExplainTakesTheSameShape(unittest.TestCase):
    """A stranger who meets the same usage error one command later learns the fix was narrow."""

    def test_explain_takes_a_positional_file(self):
        from loghawk.cli import build_parser
        args = build_parser().parse_args(["explain", "auth.log"])
        self.assertEqual(args.files, ["auth.log"])
        self.assertEqual(args.input, [])

    def test_explain_still_takes_the_flag(self):
        from loghawk.cli import build_parser
        args = build_parser().parse_args(["explain", "--input", "auth.log"])
        self.assertEqual(args.input, ["auth.log"])

    def test_explain_with_no_file_says_what_to_type(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                main(["explain"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("loghawk explain FILE", stderr.getvalue())

    def test_explain_by_positional_says_what_a_finding_means(self):
        tmp = temp_dir()
        log = os.path.join(tmp, "auth.log")
        with open(log, "w", encoding="utf-8") as handle:
            handle.write("".join(FAILURE % index for index in range(1, 11)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["explain", log, "--format", "sshd"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("What it touches", out.getvalue())


class NoAlertIsNotCleanTraffic(unittest.TestCase):
    """The CLI said "no rule fired" and left the reader to conclude the capture was clean."""

    def test_the_plain_sentence_claims_nothing_about_the_traffic(self):
        from loghawk.cli import nothing_to_explain
        sentence = nothing_to_explain(73, 0, 3600, [])
        self.assertIn("no rule fired", sentence)
        self.assertNotIn("under the bar", sentence)
        self.assertNotIn("clean", sentence)

    def test_the_nearest_threshold_rule_says_what_would_have_been_needed(self):
        from loghawk.cli import nothing_to_explain
        near = [{"rule": "LH-AUTH-002", "title": "SSH username enumeration from a single source",
                 "closest": 1, "window": 600, "threshold": 5, "gap": 4, "group_by": ["user"],
                 "group": "root|1.2.3.4", "follows": False}]
        sentence = nothing_to_explain(2, 0, 3600, near)
        self.assertIn("LH-AUTH-002", sentence)
        self.assertIn("inside 600s", sentence)
        self.assertIn("needs 5", sentence)
        self.assertIn("4 short of firing", sentence)
        self.assertIn("not a clean capture, it is a capture under the bar", sentence)

    def test_a_follows_rule_is_described_as_a_sequence_and_not_a_window(self):
        from loghawk.cli import nothing_to_explain
        near = [{"rule": "LH-AUTH-001", "title": "success after failures", "closest": 2,
                 "window": 1800, "threshold": 3, "gap": 1, "group_by": ["user"],
                 "group": "root|1.2.3.4", "follows": True}]
        sentence = nothing_to_explain(9, 0, 3600, near)
        self.assertIn("before one that would complete the sequence", sentence)
        self.assertNotIn("inside 1800s", sentence,
                         "a follows rule reads a sequence, not a window")

    def test_explain_over_a_below_threshold_capture_says_so(self):
        tmp = temp_dir()
        log = os.path.join(tmp, "auth.log")
        with open(log, "w", encoding="utf-8") as handle:
            handle.write(FAILURE % 1 + FAILURE % 2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["explain", log, "--format", "sshd"])
        self.assertEqual(code, 0)
        self.assertIn("under the bar", out.getvalue())
        self.assertIn("needs", out.getvalue())


class TheCommandOnThePage(unittest.TestCase):
    """The landing page shows `loghawk detect ./logs --rules rules/ --ticket` as the first thing a
    visitor copies. None of it existed: no `detect` subcommand, no --ticket flag."""

    def test_detect_is_the_same_command_as_triage(self):
        from loghawk.cli import build_parser
        args = build_parser().parse_args(["detect", "auth.log"])
        self.assertEqual(args.files, ["auth.log"])
        self.assertTrue(args.ticket)

    def test_detect_with_no_file_says_what_to_type(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                main(["detect"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("loghawk detect FILE", stderr.getvalue())

    def test_no_ticket_writes_the_run_and_not_the_tickets(self):
        tmp = temp_dir()
        log = os.path.join(tmp, "auth.log")
        with open(log, "w", encoding="utf-8") as handle:
            handle.write("".join(FAILURE % index for index in range(1, 11)))
        out = os.path.join(tmp, "run")
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(["detect", log, "--format", "sshd", "--no-ticket", "--out", out])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(out, "run.json")))
        self.assertFalse(os.path.exists(os.path.join(out, "tickets")),
                         "--no-ticket still wrote a tickets directory")

    def test_ticket_writes_them(self):
        tmp = temp_dir()
        log = os.path.join(tmp, "auth.log")
        with open(log, "w", encoding="utf-8") as handle:
            handle.write("".join(FAILURE % index for index in range(1, 11)))
        out = os.path.join(tmp, "run")
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(["detect", log, "--format", "sshd", "--ticket", "--out", out])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isdir(os.path.join(out, "tickets")))
