"""The two Linux columns are the same captures and the same benign corpus, not two claims."""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))


class Comparison(unittest.TestCase):
    def setUp(self):
        path = os.path.join(ROOT, "results", "linux-comparison.json")
        if not os.path.exists(path):
            self.skipTest("no committed comparison")
        with open(path, encoding="utf-8") as handle:
            self.document = json.load(handle)

    def test_both_columns_are_measured_on_the_same_files(self):
        own, imported = self.document["loghawk"], self.document["imported_sigma"]
        self.assertEqual(own["captures"], imported["captures"])
        self.assertEqual(own["benign_events"], imported["benign_events"])

    def test_the_committed_numbers_are_what_the_script_produces(self):
        import compare_linux_detection
        if not (os.path.isdir(compare_linux_detection.ATTACK)
                and os.path.isdir(compare_linux_detection.BENIGN)):
            self.skipTest("the Linux corpora are not fetched here")
        self.assertEqual(compare_linux_detection.measure(), self.document)

    def test_loghawk_is_not_worse_than_the_imported_set_on_either_column(self):
        own, imported = self.document["loghawk"], self.document["imported_sigma"]
        self.assertGreaterEqual(own["captures_alerted"], imported["captures_alerted"])
        self.assertLessEqual(own["benign_alerts"], imported["benign_alerts"])
