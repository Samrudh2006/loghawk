"""A capture the manifest does not pin cannot be scored as part of the corpus."""
import json
import os
import tempfile
import unittest

from eval.suites import assert_pinned


class ManifestGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = self.tmp.name
        os.mkdir(os.path.join(self.data, "attack"))
        self.pin("attack/T1003.001-sysmon.log")
        self.write("attack/T1003.001-sysmon.log")

    def tearDown(self):
        self.tmp.cleanup()

    def pin(self, *paths):
        manifest = {"files": [{"path": path, "sha256": "0" * 64} for path in paths]}
        with open(os.path.join(self.data, "manifest.json"), "w") as handle:
            json.dump(manifest, handle)

    def write(self, name):
        with open(os.path.join(self.data, name), "w") as handle:
            handle.write("event\n")

    def test_a_pinned_capture_passes(self):
        assert_pinned(os.path.join(self.data, "attack"), self.data)

    def test_an_unpinned_capture_is_refused_and_named(self):
        # The 23 Dec near miss: three captures left in datasets/attack that the
        # manifest never described would have republished 15 of 15 and 65
        # alerts from a corpus nobody had defined.
        self.write("attack/T1490.log")
        with self.assertRaises(ValueError) as caught:
            assert_pinned(os.path.join(self.data, "attack"), self.data)
        message = str(caught.exception)
        self.assertIn("T1490.log", message)
        self.assertIn("manifest.json", message)
        self.assertIn("add it to the manifest", message)

    def test_no_manifest_means_nothing_to_check(self):
        os.unlink(os.path.join(self.data, "manifest.json"))
        self.write("attack/T1490.log")
        assert_pinned(os.path.join(self.data, "attack"), self.data)


if __name__ == "__main__":
    unittest.main()
