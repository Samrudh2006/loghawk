"""A line the parser could not read must be counted, not dropped in silence.

The tool already refuses a file whose format it cannot identify at all. This is
the quieter case: the format is identified, and some of the lines still produce
no event. On a 1,000-line file where one line parses, the old behaviour was
"events: 1, alerts: 0" and exit 0 - a read that failed reading as a quiet host.

Only one-line-per-event formats are measured. A Windows capture is about 31
lines per event, so "lines minus events" there would flag every real capture
(this was measured: 10 of the 18 ATT&CK captures sit under a 4% line rate).
"""
import json
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk import cli  # noqa: E402
from loghawk import engine as engine_mod  # noqa: E402
from loghawk.engine import triage_files  # noqa: E402
from loghawk.rules import load_rules  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

RULES = os.path.join(ROOT, "rules")
SSHD_LINE = (
    "Jan  1 00:00:00 host sshd[1234]: Failed password for root from 203.0.113.9 port 22 ssh2\n"
)


def rules():
    return load_rules([RULES])


class ParseGapTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, lines):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("".join(lines))
        return path

    def test_lines_that_produce_no_event_are_reported(self):
        lines = [SSHD_LINE] + [
            json.dumps({"event": "unreadable-shape", "n": i}) + "\n" for i in range(999)
        ]
        path = self.write("partial.log", lines)
        result = triage_files([path], rules())
        gaps = result.stats()["parse_gaps"]
        self.assertEqual(1, len(gaps), gaps)
        self.assertEqual(999, gaps[0]["dropped"])
        self.assertEqual(1000, gaps[0]["lines"])
        self.assertEqual("sshd", gaps[0]["format"])
        self.assertEqual(999, result.stats()["dropped_lines"])

    def test_a_file_that_parses_completely_reports_no_gap(self):
        path = self.write("clean.log", [SSHD_LINE] * 40)
        result = triage_files([path], rules())
        self.assertEqual([], result.stats()["parse_gaps"])
        self.assertEqual(40, result.stats()["events"])

    def test_a_short_file_is_counted_but_not_warned_about(self):
        # Below the 20-line floor: a trailing banner or a two-line fixture is not
        # evidence that the read failed, so it does not warn. It is still counted,
        # because "dropped 0" over a file with three unreadable lines is a false
        # number in the run record, and the floor is an editorial call about noise.
        path = self.write("tiny.log", [SSHD_LINE] * 5 + ["garbage %d\n" % i for i in range(3)])
        result = triage_files([path], rules())
        gaps = result.stats()["parse_gaps"]
        self.assertEqual(1, len(gaps), gaps)
        self.assertEqual(3, gaps[0]["dropped"])
        self.assertFalse(gaps[0]["warn"])
        self.assertEqual(3, result.stats()["dropped_lines"])

    def test_a_counted_gap_below_the_floor_does_not_fail_the_run(self):
        path = self.write("tiny2.log", [SSHD_LINE] * 5 + ["garbage\n"])
        out = os.path.join(self.dir, "tiny-run")
        code = cli.main(["triage", "--input", path, "--out", out])
        self.assertEqual(0, code)
        with open(os.path.join(out, "run.json"), encoding="utf-8") as handle:
            run = json.load(handle)
        self.assertEqual(1, run["stats"]["dropped_lines"])
        self.assertFalse(run["stats"]["parse_gaps"][0]["warn"])

    def test_one_dropped_line_in_a_large_capture_is_counted_and_quiet(self):
        # The case the floor exists for, in the direction it was never measured:
        # 300 good lines and one unreadable one. dropped_lines used to read 0.
        lines = [SSHD_LINE] * 300 + ["\x00garbage\x00line\n"]
        path = self.write("mostly-good.log", lines)
        result = triage_files([path], rules())
        self.assertEqual(300, result.stats()["events"])
        self.assertEqual(1, result.stats()["dropped_lines"])
        self.assertFalse(result.stats()["parse_gaps"][0]["warn"])

    def test_a_windows_capture_is_not_measured_by_line_count(self):
        # A committed Windows sample with many lines per event: 2,473 non-empty
        # lines, 73 events. The line count must not be compared with the event
        # count here, or every real capture would be flagged.
        path = os.path.join(ROOT, "samples", "windows-security-sample.txt")
        result = triage_files([path], rules())
        self.assertEqual([], result.stats()["parse_gaps"])
        self.assertLess(result.stats()["events"], 200)

    def test_the_gap_changes_the_exit_code_and_reaches_the_run_file(self):
        lines = [SSHD_LINE] + [
            json.dumps({"event": "unreadable-shape", "n": i}) + "\n" for i in range(999)
        ]
        path = self.write("partial.log", lines)
        out = os.path.join(self.dir, "run")
        code = cli.main(["triage", "--input", path, "--out", out])
        self.assertEqual(3, code)
        with open(os.path.join(out, "run.json"), encoding="utf-8") as handle:
            run = json.load(handle)
        self.assertEqual(999, run["stats"]["dropped_lines"])
        self.assertEqual(path, run["stats"]["parse_gaps"][0]["file"])

    def test_a_complete_run_still_exits_zero(self):
        path = self.write("clean.log", [SSHD_LINE] * 40)
        code = cli.main(["triage", "--input", path, "--out", os.path.join(self.dir, "run2")])
        self.assertEqual(0, code)

    def test_a_file_that_shrinks_during_the_read_is_reported_and_fails(self):
        # Measured: a 17.6 MB capture truncated to 0 bytes mid-read gave 3,817 events,
        # dropped_lines 0 and exit 0 - a partial read reported as a clean one. The size
        # is compared around the read; the test pins the comparison rather than racing
        # a real truncation.
        path = self.write("live.log", [SSHD_LINE] * 40)
        from unittest import mock
        sizes = iter([17_600_000, 0])
        with mock.patch.object(engine_mod, "_size", lambda _path: next(sizes)):
            result = triage_files([path], rules())
        changed = result.stats()["changed_inputs"]
        self.assertEqual(1, len(changed), changed)
        self.assertEqual(path, changed[0]["file"])
        self.assertEqual(17_600_000, changed[0]["bytes_at_open"])
        self.assertEqual(0, changed[0]["bytes_after"])

    def test_a_stable_file_reports_no_change(self):
        path = self.write("steady.log", [SSHD_LINE] * 40)
        result = triage_files([path], rules())
        self.assertEqual([], result.stats()["changed_inputs"])

    def test_the_console_refuses_a_file_it_read_nothing_out_of(self):
        # The same guard on the page that runs in the browser. Measured there: the
        # Suricata sample with the selector forced to Windows Security gave "0 events,
        # 0 alerts" and the page called it the expected result for clean traffic.
        from loghawk.parsers import empty_read_message

        message = empty_read_message(5, "windows")
        self.assertIn("5 non-empty line(s)", message)
        self.assertIn("0 events parsed as windows", message)
        self.assertIn("format selector does not match", message)
        with open(os.path.join(ROOT, "console.html"), encoding="utf-8") as handle:
            page = handle.read()
        # The harness calls the same sentence and the page refuses on it, so the two
        # surfaces cannot drift into different answers for the same file.
        self.assertIn("empty_read_message(lines, fmt)", page)
        self.assertIn("if (payload.refused)", page)
        # A loaded sample has to stay the runnable input, or the format selector
        # cannot be applied to it: "Run engine" reads pendingText and toasted
        # "drop a file or paste some lines first" after every sample load.
        self.assertIn("pendingName = sample.path.split(\"/\").pop();", page)
        # A refusal must not sit above the previous run's counters: the page dropped
        # the old run and says the panel is empty because this attempt read nothing.
        self.assertIn("state.run = null;", page)
        self.assertIn('$("results").style.display = "none";', page)
        self.assertIn("the previous run was cleared rather than left beside this message", page)

    def test_the_refusal_sentence_states_the_lines_and_the_format(self):
        from loghawk.parsers import empty_read_message

        self.assertEqual(
            "23 non-empty line(s) in this input and 0 events parsed as weblog: the format "
            "selector does not match the file, so a zero-alert result would mean nothing. "
            "Choose the format the file is in, or auto-detect.",
            empty_read_message(23, "weblog"))


if __name__ == "__main__":
    unittest.main()
