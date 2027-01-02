"""A path that is not there has to stop the run with a sentence, not a traceback.

Measured: `loghawk triage --input datasets/csic/*.txt` with no shell match raised
FileNotFoundError from inside the HTTP parser - Python internals, no statement of
which file was missing, and nothing said about whether anything was read.
"""
import contextlib
import io
import os
import shutil
import unittest

from loghawk import cli
from temp_root import directory as temp_dir  # noqa: E402


class MissingInput(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def _run(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(list(args))
        return code, err.getvalue()

    def test_a_missing_file_is_named_and_nothing_is_written(self):
        out = os.path.join(self.dir, "run")
        missing = os.path.join(self.dir, "not-here.log")
        code, err = self._run("triage", "--input", missing, "--out", out)
        self.assertEqual(2, code)
        self.assertIn("no such file", err)
        self.assertIn("not-here.log", err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.exists(os.path.join(out, "run.json")))

    def test_one_missing_file_stops_a_run_that_has_good_ones(self):
        good = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "samples", "openssh-sample.txt")
        out = os.path.join(self.dir, "run2")
        code, err = self._run("triage", "--input", good, os.path.join(self.dir, "gone.log"), "--out", out)
        self.assertEqual(2, code)
        self.assertIn("gone.log", err)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
