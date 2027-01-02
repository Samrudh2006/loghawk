"""Every file the tool cannot read is named, in one message, before anything parses.

Measured: a directory of three unrecognised files stopped at the first one, so the
same batch took three runs to diagnose. The run still stops - skipping unreadable
files would report a clean host for files nobody read - but it now says which ones.
"""
import contextlib
import io
import os
import shutil
import unittest

from loghawk import cli, engine, parsers, rules as rules_mod
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(*args):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(list(args))
    return code, err.getvalue()


class Unreadable(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])

    def _file(self, name, payload):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as handle:
            handle.write(payload)
        return path

    def test_three_unknown_files_are_named_together(self):
        for name in ("a.zip", "b.bin", "c.dat"):
            self._file(name, b"PK\x03\x04 not a log\n")
        with self.assertRaises(parsers.UnknownInputs) as caught:
            engine.triage_files([self.dir], self.rules)
        message = str(caught.exception)
        for name in ("a.zip", "b.bin", "c.dat"):
            self.assertIn(name, message)
        self.assertIn("3 of the 3", message)

    def test_an_unknown_file_beside_a_good_one_stops_the_run(self):
        self._file("stray.zip", b"PK\x03\x04 not a log\n")
        shutil.copy(os.path.join(ROOT, "samples", "openssh-sample.txt"),
                    os.path.join(self.dir, "auth.log"))
        with self.assertRaises(parsers.UnknownInputs) as caught:
            engine.triage_files([self.dir], self.rules)
        self.assertIn("stray.zip", str(caught.exception))
        self.assertIn("1 of the 2", str(caught.exception))

    def test_an_empty_file_says_it_is_empty_not_to_pass_a_format(self):
        path = self._file("empty.log", b"")
        code, message = _run("triage", "--input", path, "--out", os.path.join(self.dir, "run"))
        self.assertEqual(2, code)
        self.assertIn("empty", message)
        self.assertNotIn("pass --format", message)

    def test_a_binary_file_says_it_looks_binary(self):
        path = self._file("blob.log", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 40)
        code, message = _run("triage", "--input", path, "--out", os.path.join(self.dir, "run2"))
        self.assertEqual(2, code)
        self.assertIn("binary", message)

    def test_a_binary_file_is_counted_not_printed_as_replacement_characters(self):
        # Decoding the bytes as text printed a wall of U+FFFD, which says nothing a
        # reader can act on. The reason counts printable bytes instead.
        payload = bytes(range(0, 32)) * 5
        path = self._file("blob2.log", payload)
        code, message = _run("triage", "--input", path, "--out", os.path.join(self.dir, "run3"))
        self.assertEqual(2, code)
        self.assertNotIn("\ufffd", message)
        self.assertIn("printable characters", message)

    def test_the_single_file_path_counts_printable_bytes_too(self):
        path = self._file("blob3.log", bytes(range(0, 64)))
        with self.assertRaises(parsers.UnknownFormat) as caught:
            list(parsers.parse_file(path))
        message = str(caught.exception)
        self.assertNotIn("\ufffd", message)
        self.assertIn("printable characters", message)

    def test_an_empty_single_file_gets_empty_advice_not_a_format_ask(self):
        path = self._file("nothing.log", b"")
        with self.assertRaises(parsers.UnknownFormat) as caught:
            list(parsers.parse_file(path))
        message = str(caught.exception)
        self.assertIn("empty (0 bytes)", message)
        self.assertNotIn("pass --format", message)


if __name__ == "__main__":
    unittest.main()
