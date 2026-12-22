"""Two guards that keep the measured numbers honest.

* an unrecognised input file must fail loudly, not parse to zero events
* the HDFS train/validation/test split must be the same in every process
"""
import os
import subprocess
import sys
import tempfile
import unittest

from loghawk.parsers import UnknownFormat, parse_file, sniff

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UNRECOGNISED = (
    "this file is not any known log shape\n"
    "it is prose, not a log line\n"
    "no timestamps, no event ids, nothing to parse\n"
)


class UnknownFormatTests(unittest.TestCase):
    def _write(self, text, suffix=".log"):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_sniff_returns_none_instead_of_guessing_syslog(self):
        self.assertIsNone(sniff(self._write(UNRECOGNISED)))

    def test_parse_file_raises_with_the_shapes_it_tried(self):
        path = self._write(UNRECOGNISED)
        with self.assertRaises(UnknownFormat) as caught:
            list(parse_file(path))
        message = str(caught.exception)
        self.assertIn(path, message)
        self.assertIn("no parser shape matched", message)
        for shape in ("windows", "sshd", "weblog", "auditd", "syslog", "hdfs"):
            self.assertIn(shape, message)
        self.assertIn("this file is not any known log shape", message)

    def test_generic_syslog_still_sniffs(self):
        cron = self._write(
            "Jan  1 00:00:01 web01 CRON[1234]: (root) CMD (/usr/bin/backup.sh)\n"
            "Jan  1 00:00:02 web01 kernel: [ 1.234] eth0 link up\n"
        )
        self.assertEqual(sniff(cron), "syslog")

    def test_known_shapes_still_sniff(self):
        sshd = self._write(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user "
            "webmaster from 173.234.31.186 port 38926 ssh2\n"
        )
        self.assertEqual(sniff(sshd), "sshd")


class SplitIsReproducibleTests(unittest.TestCase):
    def test_bucket_is_a_fixed_value_for_a_fixed_key(self):
        from eval.suites import split_bucket

        # Pinned so a change to the split shows up as a failing test rather
        # than as a quietly different published number.
        self.assertEqual(split_bucket("BlockId_000001"), "train")
        self.assertEqual(split_bucket("BlockId_000003"), "test")
        self.assertEqual(split_bucket("BlockId_000004"), "validation")

    def test_bucket_does_not_move_between_processes(self):
        script = (
            "import sys; sys.path.insert(0, %r)\n"
            "from eval.suites import split_bucket\n"
            "print(' '.join(split_bucket('BlockId_%%06d' %% i) for i in range(1, 21)))\n"
            % REPO
        )
        runs = set()
        for seed in ("0", "1", "12345"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            out = subprocess.run(
                [sys.executable, "-c", script], env=env, cwd=REPO,
                capture_output=True, text=True, check=True,
            )
            runs.add(out.stdout.strip())
        self.assertEqual(len(runs), 1, "split changed with PYTHONHASHSEED")


if __name__ == "__main__":
    unittest.main()
