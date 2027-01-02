"""A dead source is a named absence, and a mirror that serves other bytes is a failure.

The nightly guard run went red for five attempts on the NASA capture's origin and its archived copy.
Retrying is not the answer to a host that has stopped serving, and neither is dropping the dataset:
the answer is a record that says which dataset, which URL, when it was checked and what is not being
checked as a result - with exit 3, so it never reads as a green fetch.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fetch_module():
    path = os.path.join(ROOT, "datasets", "fetch.py")
    spec = importlib.util.spec_from_file_location("fetch_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Absence(unittest.TestCase):
    def setUp(self):
        self.module = fetch_module()
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_a_mirror_that_serves_the_wrong_bytes_is_refused(self):
        good = self.write("good.gz", "the real bytes")
        wrong = self.write("wrong.gz", "some other bytes")
        expected = hashlib.sha256(open(good, "rb").read()).hexdigest()
        self.module.MIRRORS = {"file:///nowhere.gz": ["file://" + wrong]}
        self.module.RETRY_ATTEMPTS = 1
        dest = os.path.join(self.dir, "dest.gz")
        with self.assertRaises(SystemExit) as caught:
            self.module.download("file:///nowhere.gz", dest, expected_sha=expected)
        self.assertIn("served sha256", str(caught.exception))
        self.assertFalse(os.path.exists(dest), "bytes that failed their digest were kept")

    def test_a_mirror_with_the_right_bytes_is_kept(self):
        good = self.write("good.gz", "the real bytes")
        expected = hashlib.sha256(open(good, "rb").read()).hexdigest()
        self.module.MIRRORS = {"file:///nowhere.gz": ["file://" + good]}
        self.module.RETRY_ATTEMPTS = 1
        dest = os.path.join(self.dir, "dest.gz")
        size = self.module.download("file:///nowhere.gz", dest, expected_sha=expected)
        self.assertEqual(len("the real bytes"), size)
        self.assertTrue(os.path.exists(dest))

    def test_a_failed_fetch_falls_back_to_the_stored_copy_and_says_its_age(self):
        """The bytes are the same bytes; the freshness is the date the copy was taken."""
        good = self.write("cached.gz", "the stored bytes")
        expected = hashlib.sha256(open(good, "rb").read()).hexdigest()
        self.module.MIRRORS = {}
        self.module.LAST_GOOD = {"file:///nowhere.gz": {"url": "file://" + good,
                                                       "sha256": expected, "fetched_at": "2027-01-02"}}
        self.module.RETRY_ATTEMPTS = 1
        dest = os.path.join(self.dir, "dest.gz")
        size = self.module.download("file:///nowhere.gz", dest, expected_sha=expected)
        self.assertEqual(len("the stored bytes"), size)
        self.assertEqual(expected, hashlib.sha256(open(dest, "rb").read()).hexdigest())

    def test_a_stored_copy_with_the_wrong_bytes_is_refused(self):
        good = self.write("cached.gz", "the stored bytes")
        wrong = self.write("wrong.gz", "someone else's bytes")
        expected = hashlib.sha256(open(good, "rb").read()).hexdigest()
        self.module.MIRRORS = {}
        self.module.LAST_GOOD = {"file:///nowhere.gz": {"url": "file://" + wrong,
                                                       "sha256": expected, "fetched_at": "2027-01-02"}}
        self.module.RETRY_ATTEMPTS = 1
        dest = os.path.join(self.dir, "dest.gz")
        with self.assertRaises(SystemExit):
            self.module.download("file:///nowhere.gz", dest, expected_sha=expected)
        self.assertFalse(os.path.exists(dest))

    def test_the_stored_copy_is_pinned_to_the_manifest_hash(self):
        import json as _json
        manifest = _json.load(open(os.path.join(ROOT, "datasets", "manifest.json"), encoding="utf-8"))
        pinned = {item["url"]: item["sha256"] for item in manifest.get("files", [])}
        for url, entry in self.module.LAST_GOOD.items():
            self.assertEqual(pinned.get(url), entry["sha256"],
                             "the stored copy's hash is not the hash the manifest pins")
            self.assertRegex(entry["url"], r"^https://github\.com/Samrudh2006/loghawk/releases/download/",
                             "the stored copy is not on this repository")
            self.assertRegex(entry["fetched_at"], r"^\d{4}-\d{2}-\d{2}$")

    def test_a_recorded_absence_exits_three_and_prints_its_record(self):
        absences = os.path.join(self.dir, "absences.json")
        with open(absences, "w", encoding="utf-8") as handle:
            json.dump({"absences": [{
                "dataset": "probe-set",
                "url": "file:///nowhere.gz",
                "date": "2027-01-02",
                "reason": "the origin stopped serving it",
                "unchecked": "the probe analysis",
            }]}, handle)
        self.module.ABSENCES = absences
        self.module.RETRY_ATTEMPTS = 1
        self.module.all_sources = lambda: [("probe-set", "file:///nowhere.gz", "raw/probe.gz", "weblog", "")]
        code = self.module.main(["--data", self.dir, "--only", "probe-set"])
        self.assertEqual(3, code, "a recorded absence has to be cannot-decide, never a silent pass")

    def test_an_unrecorded_failure_still_fails(self):
        absences = os.path.join(self.dir, "absences.json")
        with open(absences, "w", encoding="utf-8") as handle:
            json.dump({"absences": []}, handle)
        self.module.ABSENCES = absences
        self.module.RETRY_ATTEMPTS = 1
        self.module.all_sources = lambda: [("probe-set", "file:///nowhere.gz", "raw/probe.gz", "weblog", "")]
        with self.assertRaises(SystemExit):
            self.module.main(["--data", self.dir, "--only", "probe-set"])


if __name__ == "__main__":
    unittest.main()
