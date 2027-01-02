"""A compressed log is read, not parsed as compressed bytes.

Measured before this: `triage --input auth.log.gz` opened the gzip stream as UTF-8
text and reported 29 events parsed from a 300-line capture - a plausible-looking run
over data the tool never understood, with no warning, because 29 is a number and the
file was not empty. Compression is detected from the file's own magic now, so a
rotated log reads the same whether it was rotated or not.
"""
import bz2
import gzip
import lzma
import os
import shutil
import unittest

from loghawk import engine, rules as rules_mod
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "openssh-sample.txt")


class Compressed(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
        with open(SAMPLE, "rb") as handle:
            self.raw = handle.read()

    def _write(self, name, payload):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as handle:
            handle.write(payload)
        return path

    def _counts(self, path):
        result = engine.triage_files([path], self.rules)
        return result.stats()["events"], len(result.alerts)

    def test_gzip_reads_the_same_capture_as_the_plain_file(self):
        plain = self._counts(SAMPLE)
        packed = self._counts(self._write("auth.log.gz", gzip.compress(self.raw)))
        self.assertEqual(plain, packed)
        self.assertEqual(300, packed[0])
        self.assertEqual(4, packed[1])

    def test_bzip2_and_xz_read_the_same_capture(self):
        plain = self._counts(SAMPLE)
        self.assertEqual(plain, self._counts(self._write("auth.log.bz2", bz2.compress(self.raw))))
        self.assertEqual(plain, self._counts(self._write("auth.log.xz", lzma.compress(self.raw))))

    def test_a_compressed_file_is_not_read_as_its_compressed_bytes(self):
        path = self._write("rotated.log", gzip.compress(self.raw))
        events, _alerts = self._counts(path)
        self.assertNotEqual(29, events, "the compressed bytes were parsed as text again")
        self.assertEqual(300, events)

    def test_the_magic_decides_not_the_extension(self):
        path = self._write("auth.log", gzip.compress(self.raw))
        self.assertEqual(300, self._counts(path)[0])


if __name__ == "__main__":
    unittest.main()
