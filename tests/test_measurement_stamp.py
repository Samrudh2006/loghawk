"""The date on a measurement comes from its inputs, not from the clock.

A clock stamp makes the same measurement produce different files at different
times, so a re-render after an unrelated change can carry a date that disagrees
with the numbers beside it, and no build is reproducible. The stamp is the newest
modification among the inputs now, and SOURCE_DATE_EPOCH pins it when a build needs
a fixed date.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.stamp import measurement_stamp  # noqa: E402


class MeasurementStamp(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.input = os.path.join(self.directory, "input.log")
        with open(self.input, "w", encoding="utf-8") as handle:
            handle.write("one line\n")

    def tearDown(self):
        for name in os.listdir(self.directory):
            os.unlink(os.path.join(self.directory, name))
        os.rmdir(self.directory)

    def test_two_reads_of_the_same_input_are_the_same_stamp(self):
        first = measurement_stamp([self.directory], environ={})
        time.sleep(1.1)
        second = measurement_stamp([self.directory], environ={})
        self.assertEqual(first, second, "the stamp moved without its input moving")

    def test_the_stamp_moves_when_the_input_moves(self):
        first = measurement_stamp([self.directory], environ={})
        later = time.time() + 3600
        os.utime(self.input, (later, later))
        self.assertNotEqual(first, measurement_stamp([self.directory], environ={}))

    def test_source_date_epoch_pins_the_stamp(self):
        stamp = measurement_stamp([self.directory], environ={"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertEqual("2023-11-14 22:13 UTC", stamp)

    def test_a_malformed_source_date_epoch_is_carried_into_the_stamp(self):
        result = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, %r); from loghawk.stamp import measurement_stamp;"
             " print(measurement_stamp([%r]))" % (ROOT, self.directory)],
            env=dict(os.environ, SOURCE_DATE_EPOCH="yesterday"),
            capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("SOURCE_DATE_EPOCH=yesterday (malformed)", result.stdout)
        self.assertIn("not a whole number of seconds", result.stderr,
                      "a malformed value was ignored instead of being reported")

    def test_no_input_is_said_rather_than_invented(self):
        missing = os.path.join(self.directory, "not-there")
        self.assertEqual("unrecorded (no input file to date)",
                         measurement_stamp([missing], environ={}))


class TheWritersUseIt(unittest.TestCase):
    def test_eval_and_the_sigma_measurement_both_read_their_inputs(self):
        for relative, key in (("eval/run_eval.py", "generated_at"),
                              ("scripts/check_sigma_interop.py", "measured_at")):
            with open(os.path.join(ROOT, relative), encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn('"%s": measurement_stamp(' % key, text,
                          "%s still stamps %s from something other than its inputs"
                          % (relative, key))
            self.assertNotIn("date.today()", text, relative)
            self.assertNotIn("datetime.now(", text, relative)

    def test_rendering_twice_produces_the_same_file(self):
        """The whole chain, proved by hashing rather than by reading the stamp."""
        path = os.path.join(ROOT, "results", "figures.json")
        subprocess.run([sys.executable, "scripts/render_figures.py", "--write"],
                       cwd=ROOT, check=True, capture_output=True)
        first = open(path, "rb").read()
        time.sleep(1.1)
        subprocess.run([sys.executable, "scripts/render_figures.py", "--write"],
                       cwd=ROOT, check=True, capture_output=True)
        second = open(path, "rb").read()
        self.assertEqual(first, second, "two renders of one tree disagree")
        self.assertEqual(json.loads(first)["measurement_generated"],
                         json.loads(open(os.path.join(ROOT, "eval", "results.json"),
                                         encoding="utf-8").read())["generated_at"])


if __name__ == "__main__":
    unittest.main()
