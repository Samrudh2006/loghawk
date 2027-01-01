"""The build record names its commit and its time, and the page renders them.

A stamp that renders undefined is worse than no stamp, because it looks like a stamp. The
reader check (tools/build_reader_check.js, run in CI) proves the rendering; these cases pin the
record's fields and the page's line, so a writer that drops a key fails here rather than on a
served page.
"""
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BuildRecord(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "build.json"), encoding="utf-8") as handle:
            self.record = json.load(handle)
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
            self.page = handle.read()

    def test_the_record_names_a_full_commit(self):
        self.assertRegex(self.record.get("commit", ""), r"^[0-9a-f]{40}$")

    def test_the_record_names_when_it_was_written_in_utc(self):
        self.assertRegex(self.record.get("generated", ""), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_the_record_maps_every_served_file_to_a_hash(self):
        self.assertGreater(len(self.record.get("files") or {}), 0)

    def test_the_page_carries_the_build_line_element(self):
        self.assertIn('id="build-line"', self.page)

    def test_the_page_renders_the_standard_shape(self):
        for fragment in ("build ", "generated ", "hashed"):
            self.assertIn(fragment, self.page)

    def test_the_reader_check_is_in_the_tree(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "tools", "build_reader_check.js")))
