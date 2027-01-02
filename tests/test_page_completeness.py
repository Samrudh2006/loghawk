"""A truncated page must not pass, and every exemption must name something real.

The guard's whole value is that it fails on a page that lost its footer, so it is
tested by cutting a real page and by taking the closing tag off one. The harness
declarations are tested too: a declaration that cannot be checked is a claim, and a
claim that nothing verifies is how a broken guard stays green.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts import check_page_completeness as guard  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

GUARD = os.path.join(ROOT, "scripts", "check_page_completeness.py")


class PageCompleteness(unittest.TestCase):
    def tree(self):
        """A copy of the pages and data the guard reads, small enough to cut up."""
        root = temp_dir()
        self.addCleanup(shutil.rmtree, root, True)
        for name in guard.PAGES + list(guard.HARNESSES):
            source = os.path.join(ROOT, name)
            target = os.path.join(root, name)
            os.makedirs(os.path.dirname(target), exist_ok=True) if os.path.dirname(target) else None
            shutil.copy(source, target)
        for pattern in guard.DATA:
            for path in __import__("glob").glob(os.path.join(ROOT, pattern)):
                target = os.path.join(root, os.path.relpath(path, ROOT))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy(path, target)
        return root

    def test_the_repository_passes(self):
        self.assertEqual([], guard.check(ROOT))

    def test_a_page_cut_at_sixty_percent_fails(self):
        root = self.tree()
        page = os.path.join(root, "index.html")
        text = open(page, encoding="utf-8").read()
        open(page, "w", encoding="utf-8").write(text[: int(len(text) * 0.6)])
        failures = guard.check(root)
        self.assertTrue(failures, "a page truncated to 60% passed")
        self.assertTrue(any("</html>" in failure for failure in failures), failures)

    def test_a_page_without_its_closing_tag_fails(self):
        root = self.tree()
        page = os.path.join(root, "facts.html")
        text = open(page, encoding="utf-8").read()
        open(page, "w", encoding="utf-8").write(text.replace("</html>", ""))
        self.assertTrue(any("</html>" in failure for failure in guard.check(root)))

    def test_a_page_that_lost_its_trailing_newline_fails(self):
        root = self.tree()
        page = os.path.join(root, "privacy.html")
        text = open(page, encoding="utf-8").read()
        open(page, "w", encoding="utf-8").write(text.rstrip("\n"))
        self.assertTrue(any("newline" in failure for failure in guard.check(root)))

    def test_data_that_no_longer_parses_fails(self):
        root = self.tree()
        path = os.path.join(root, "results", "figures.json")
        open(path, "w", encoding="utf-8").write('{"figures": [')
        self.assertTrue(any("does not parse" in failure for failure in guard.check(root)))

    def test_a_harness_declaration_that_stops_being_true_fails(self):
        root = self.tree()
        path = os.path.join(root, "dbg2.html")
        open(path, "a", encoding="utf-8").write("</body></html>\n")
        self.assertTrue(any("ends like a served page" in failure for failure in guard.check(root)))

    def test_a_harness_that_a_served_page_links_to_fails(self):
        root = self.tree()
        page = os.path.join(root, "index.html")
        text = open(page, encoding="utf-8").read()
        open(page, "w", encoding="utf-8").write(text.replace("</body>", '<a href="dbg2.html">x</a></body>'))
        self.assertTrue(any("links to it" in failure for failure in guard.check(root)))

    def test_every_tracked_page_is_either_served_or_declared(self):
        listed = set(guard.PAGES) | set(guard.HARNESSES)
        tracked = subprocess.run(["git", "ls-files", "*.html"], cwd=ROOT,
                                 capture_output=True, text=True).stdout.split()
        self.assertEqual(sorted(listed), sorted(tracked),
                         "an .html in the tree is neither a served page nor a declared harness")


if __name__ == "__main__":
    unittest.main()
