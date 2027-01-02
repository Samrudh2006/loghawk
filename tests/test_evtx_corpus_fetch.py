"""The EVTX corpus is fetched, checked and refused when it does not match.

The Chainsaw comparison in docs/COMPARISON.md cannot be re-run from this
repository alone: Chainsaw reads `.evtx`, and the repository carries the six
captures converted to XML. The originals are GPL-3.0 and are not redistributed
here, so `scripts/fetch_evtx_corpus.py` fetches them at a pinned commit and
checks each one against the MD5 it had there. These tests cover the checking and
the refusal; the fetch itself needs the network and is not run here.
"""
import os
import shutil
import unittest

from scripts import fetch_evtx_corpus as corpus
from temp_root import directory as temp_dir  # noqa: E402


class Pinned(unittest.TestCase):
    def test_six_captures_with_hex_hashes_and_sizes(self):
        self.assertEqual(6, len(corpus.CAPTURES))
        for name, (path, md5, size) in corpus.CAPTURES.items():
            self.assertTrue(name.endswith(".evtx"), name)
            self.assertTrue(path.endswith(name), name)
            self.assertRegex(md5, r"^[0-9a-f]{32}$", name)
            self.assertGreater(size, 0, name)

    def test_the_commit_is_a_full_sha(self):
        self.assertRegex(corpus.PINNED_COMMIT, r"^[0-9a-f]{40}$")

    def test_the_licence_is_named_in_the_module_and_the_provenance_note(self):
        self.assertEqual("GPL-3.0", corpus.LICENCE)
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "samples", "evtx", "PROVENANCE.md"), encoding="utf-8") as handle:
            note = handle.read()
        self.assertIn("GPL", note)
        self.assertIn(corpus.PINNED_COMMIT, note)
        self.assertIn("EVTX-ATTACK-SAMPLES", note)
        self.assertIn("fetch_evtx_corpus.py", note)


class Refusal(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_a_file_of_the_wrong_size_is_refused(self):
        name = "CA_DCSync_4662.evtx"
        path = os.path.join(self.dir, name)
        with open(path, "wb") as handle:
            handle.write(b"x" * 10)
        with self.assertRaises(corpus.CorpusMismatch) as caught:
            corpus.verify_file(path, name)
        self.assertIn("bytes", str(caught.exception))

    def test_a_file_of_the_right_size_and_wrong_bytes_is_refused(self):
        name = "CA_DCSync_4662.evtx"
        path = os.path.join(self.dir, name)
        with open(path, "wb") as handle:
            handle.write(b"x" * corpus.CAPTURES[name][2])
        with self.assertRaises(corpus.CorpusMismatch) as caught:
            corpus.verify_file(path, name)
        self.assertIn("MD5", str(caught.exception))

    def test_a_missing_capture_is_reported_by_name(self):
        problems = corpus.verify_dir(self.dir)
        self.assertEqual(6, len(problems))
        self.assertTrue(any("CA_DCSync_4662.evtx" in problem for problem in problems))

    def test_check_mode_exits_non_zero_when_a_capture_is_missing(self):
        self.assertEqual(2, corpus.main(["--dest", self.dir, "--check"]))


if __name__ == "__main__":
    unittest.main()
