"""A pipe is not a log file, and the run has to say so instead of waiting.

Measured: `triage --input some.fifo` hung with no output at all - reading a named pipe
with no writer blocks forever - so a stranger who pointed the tool at the wrong path
got a silent hang. The refusal names the kind, and the advice fits it: only a pipe can
be said to wait, because reading /dev/null returns at once.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _triage(path, timeout=60):
    return subprocess.run(
        [sys.executable, "-m", "loghawk.cli", "triage", "--input", path,
         "--out", os.path.join(temp_dir(), "run")],
        cwd=ROOT, capture_output=True, text=True, timeout=timeout)


class NonRegular(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this platform")
    def test_a_named_pipe_is_refused_instead_of_hanging(self):
        pipe = os.path.join(self.dir, "capture.fifo")
        os.mkfifo(pipe)
        run = _triage(pipe, timeout=30)
        self.assertEqual(2, run.returncode, run.stderr)
        self.assertIn("a named pipe is not a regular file", run.stderr)
        self.assertIn("would wait on a pipe forever", run.stderr)
        self.assertIn("capture.log", run.stderr)

    def test_a_character_device_is_refused_without_a_wait_claim(self):
        run = _triage("/dev/null", timeout=30)
        self.assertEqual(2, run.returncode, run.stderr)
        self.assertIn("a character device is not a regular file", run.stderr)
        self.assertNotIn("wait on a pipe", run.stderr)
        self.assertIn("loghawk reads files, and this is not one", run.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this platform")
    def test_a_pipe_inside_a_directory_is_skipped_by_name_not_silently(self):
        # A capture writing into a directory leaves a fifo there. The walk left it out
        # without a word, so a directory that was only partly read looked fully read.
        directory = os.path.join(self.dir, "logs")
        os.makedirs(directory)
        shutil.copy(os.path.join(ROOT, "samples", "openssh-sample.txt"),
                    os.path.join(directory, "auth.log"))
        os.mkfifo(os.path.join(directory, "live.pipe"))
        run = _triage(directory, timeout=60)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn("skipped", run.stderr)
        self.assertIn("live.pipe", run.stderr)
        self.assertIn("it is a named pipe, not a regular file", run.stderr)

    def test_a_permission_denied_file_is_named_not_a_traceback(self):
        # Measured: chmod 000 on one file in a directory raised a bare PermissionError
        # traceback from inside the sniffer - Python internals and no file named.
        path = os.path.join(self.dir, "locked.log")
        shutil.copy(os.path.join(ROOT, "samples", "openssh-sample.txt"), path)
        os.chmod(path, 0o000)
        self.addCleanup(os.chmod, path, 0o600)
        run = _triage(path, timeout=60)
        self.assertEqual(2, run.returncode, run.stderr)
        self.assertIn("permission denied", run.stderr)
        self.assertIn("locked.log", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_an_empty_file_in_a_directory_is_named_and_the_run_continues(self):
        # A rotated log left at 0 bytes beside real captures used to stop the whole
        # scan. An empty file cannot hide an attack, so it is named and the run goes on.
        directory = os.path.join(self.dir, "rotated")
        os.makedirs(directory)
        shutil.copy(os.path.join(ROOT, "samples", "openssh-sample.txt"),
                    os.path.join(directory, "auth.log"))
        open(os.path.join(directory, "auth.log.1"), "w").close()
        run = _triage(directory, timeout=60)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn("auth.log.1", run.stderr)
        self.assertIn("the file is empty (0 bytes)", run.stderr)
        self.assertIn("events: 300", run.stdout)

    def test_an_empty_file_named_by_hand_still_stops_the_run(self):
        # Asked for by name, an empty file is the file the user meant to read.
        path = os.path.join(self.dir, "wanted.log")
        open(path, "w").close()
        run = _triage(path, timeout=60)
        self.assertEqual(2, run.returncode, run.stderr)
        self.assertIn("the file is empty (0 bytes)", run.stderr)

    def test_a_regular_file_beside_nothing_odd_still_runs(self):
        path = os.path.join(self.dir, "auth.log")
        shutil.copy(os.path.join(ROOT, "samples", "openssh-sample.txt"), path)
        run = _triage(path)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertNotIn("regular file", run.stderr)


if __name__ == "__main__":
    unittest.main()
