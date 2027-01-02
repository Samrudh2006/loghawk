"""Two guards that keep the measured numbers honest.

* an unrecognised input file must fail loudly, not parse to zero events
* the HDFS train/validation/test split must be the same in every process
"""
import os
import subprocess
import sys
import tempfile
import unittest

from loghawk.parsers import ParseError, UnknownFormat, parse_file, sniff
from temp_root import directory as temp_dir  # noqa: E402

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


class PreviewIsBoundedTests(unittest.TestCase):
    """A preview must stay one printable line, whatever the file contains."""

    def _write_bytes(self, payload, suffix=".log"):
        handle = tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False)
        handle.write(payload)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _message(self, path):
        with self.assertRaises(UnknownFormat) as caught:
            list(parse_file(path))
        return str(caught.exception)

    def test_one_enormous_line_does_not_print_itself(self):
        # A JSON export written without newlines is a single 5 MB line. The
        # error message used to carry all of it.
        path = self._write_bytes(b"A" * 5_000_000)
        message = self._message(path)
        self.assertLess(len(message), 1000)
        self.assertIn("line continues past 120 characters", message)
        self.assertNotIn("A" * 200, message)

    def test_binary_input_prints_no_raw_control_bytes(self):
        payload = bytes(range(1, 32)) * 20 + b"\n"
        message = self._message(self._write_bytes(payload))
        self.assertLess(len(message), 1000)
        for character in message:
            self.assertTrue(" " <= character <= "~" or character in "\n", repr(character))

    def test_undecodable_bytes_are_escaped(self):
        message = self._message(self._write_bytes(b"\xff\xfe\x00bad bytes\n"))
        self.assertIn("\\x00", message)
        self.assertNotIn("\x00", message)

    def test_a_short_line_is_printed_whole(self):
        message = self._message(self._write_bytes(b"this is not a log line\n"))
        self.assertIn("this is not a log line", message)
        self.assertNotIn("line continues past", message)

    def test_empty_file_previews_as_empty(self):
        message = self._message(self._write_bytes(b""))
        self.assertIn("(empty)", message)

    def test_a_long_line_still_sniffs_as_windows_json(self):
        # Detection reads fields that sit far into a JSON event, so the head
        # keeps whole lines: capping a line would blind the sniffer.
        event = ('{"Event":{"System":{"Provider Name":"Microsoft-Windows-Sysmon",'
                 '"Channel":"Microsoft-Windows-Sysmon/Operational",'
                 + '"Padding":"%s",' % ("x" * 4000)
                 + '"EventID":1,"Computer":"host"}}}\n')
        path = self._write_bytes(event.encode("utf-8"))
        self.assertEqual(sniff(path), "windows")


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


def _evtx_reader_available() -> bool:
    try:
        import evtx  # noqa: F401
        return True
    except ImportError:
        pass
    try:
        import Evtx  # noqa: F401
        return True
    except ImportError:
        return False


class DamagedEvtxTests(unittest.TestCase):
    """A corrupt .evtx is a failed read, not a host with nothing in its logs."""

    def test_a_truncated_evtx_raises_a_parse_error(self):
        handle = tempfile.NamedTemporaryFile("wb", suffix=".evtx", delete=False)
        handle.write(b"ElfFile\x00" + b"\x00\x01\x02" * 500)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaises(ParseError) as caught:
            list(parse_file(handle.name))
        message = str(caught.exception)
        self.assertIn("evtx", message)
        if _evtx_reader_available():
            # With a reader installed the message names the file and the
            # damage; without one it names the missing package.
            self.assertIn(handle.name, message)

    def test_the_cli_reports_it_without_a_traceback(self):
        handle = tempfile.NamedTemporaryFile("wb", suffix=".evtx", delete=False)
        handle.write(b"ElfFile\x00" + b"\x00" * 200)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        out_dir = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(out_dir, ignore_errors=True))
        proc = subprocess.run(
            [sys.executable, "-m", "loghawk.cli", "triage", "--input", handle.name, "--out", out_dir],
            cwd=REPO, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("evtx", proc.stderr)
