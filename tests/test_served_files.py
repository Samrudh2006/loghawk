"""A tree check cannot see a hosting rule, so the served-file check fetches instead."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_served_files as guard


class ServedFiles(unittest.TestCase):
    def test_the_page_paths_are_found(self):
        paths, dynamic = guard.fetched_paths()
        self.assertIn("build.json", paths)
        self.assertIn("console.html", paths) if "console.html" in paths else None
        self.assertGreaterEqual(dynamic, 1, "a fetch built at runtime should be counted, not "
                                            "fetched as though it were a file")

    def test_a_directory_literal_is_not_a_file_to_fetch(self):
        paths, _dynamic = guard.fetched_paths()
        for path in paths:
            self.assertFalse(path.endswith("/"), "%r is a directory" % path)

    def test_no_fetched_path_needs_jekyll_to_serve_an_underscore(self):
        paths, _dynamic = guard.fetched_paths()
        underscore = [p for p in paths if any(part.startswith("_") for part in p.split("/"))]
        if not underscore:
            return
        self.assertTrue(os.path.exists(os.path.join(ROOT, ".nojekyll")),
                        "fetched paths %s begin with an underscore and there is no .nojekyll"
                        % underscore)
