"""Every capture the manifest pins must be one the fetcher can download.

datasets/manifest.json is written from datasets/fetch.py's SOURCES, so a row added
to the manifest by hand is a claim nothing can reproduce: `datasets/fetch.py` does
not know the URL, a reader who clones the repository never gets the file, and the
next `--update-manifest` deletes the row without a word. This holds the two lists
together in both directions.
"""
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "datasets", "manifest.json")


def fetcher():
    path = os.path.join(ROOT, "datasets", "fetch.py")
    spec = importlib.util.spec_from_file_location("dataset_fetch", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def manifest():
    with open(MANIFEST, encoding="utf-8") as handle:
        return json.load(handle)


class ManifestMatchesTheFetcherTests(unittest.TestCase):
    def test_every_pinned_capture_is_one_the_fetcher_downloads(self):
        fetchable = {row[2] for row in fetcher().all_sources()}
        orphans = sorted({row["path"] for row in manifest()["files"]} - fetchable)
        self.assertEqual([], orphans,
                         "pinned in the manifest but no SOURCES row to download it: %s"
                         % ", ".join(orphans))

    def test_every_capture_on_disk_is_pinned(self):
        present = set()
        for name, url, rel, fmt, label in fetcher().all_sources():
            if os.path.exists(os.path.join(ROOT, "datasets", rel)):
                present.add(rel)
        pinned = {row["path"] for row in manifest()["files"]}
        missing = sorted(present - pinned)
        self.assertEqual([], missing,
                         "on disk but not in the manifest: %s" % ", ".join(missing))

    def test_every_pinned_capture_names_a_url_and_a_hash(self):
        for row in manifest()["files"]:
            self.assertTrue(row["url"].startswith("https://"), row["path"])
            self.assertEqual(64, len(row["sha256"]), row["path"])
            self.assertGreater(row["bytes"], 0, row["path"])


if __name__ == "__main__":
    unittest.main()
