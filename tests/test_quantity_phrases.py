"""A quantity phrase on the landing page must match the artifact that owns it.

check_page.py accounts a number when any committed artifact contains the same
value, so a stale count that coincides with another real number passes. That is
how "40 techniques have a rule" survived on a matrix that says 42, and how "64
rules" survived on a repository of 69. This check reads each "<number> <thing>"
phrase and compares it with the artifact that counts that thing.

These tests use a page written on the fly, so they keep working when the landing
page's wording changes.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_quantity_phrases.py")
sys.path.insert(0, os.path.join(ROOT, "scripts"))


def run(page):
    return subprocess.run([sys.executable, SCRIPT, "--page", page],
                          capture_output=True, text=True)


class QuantityPhraseTests(unittest.TestCase):
    def write(self, body):
        handle = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
        handle.write("<html><body>%s</body></html>" % body)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def truth(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("quantities", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.owners()

    def test_the_right_numbers_pass(self):
        truth = self.truth()
        page = self.write(
            "%d rules, %d of them Windows, %d techniques have a rule, %d tests"
            % (truth["rules"], truth["windows rules"], truth["techniques"], truth["tests"]))
        result = run(page)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_a_stale_rule_count_fails_by_name(self):
        truth = self.truth()
        page = self.write("Each of the %d rules ships with a count" % (truth["rules"] - 5))
        result = run(page)
        self.assertEqual(1, result.returncode)
        self.assertIn("rules is %d" % truth["rules"], result.stderr)

    def test_a_stale_technique_count_fails_by_name(self):
        truth = self.truth()
        page = self.write("coverage, not breadth: %d techniques have a rule" % (truth["techniques"] - 2))
        result = run(page)
        self.assertEqual(1, result.returncode)
        self.assertIn("techniques is %d" % truth["techniques"], result.stderr)

    def test_a_page_with_no_quantity_phrase_is_not_a_pass(self):
        page = self.write("nothing to count here")
        result = run(page)
        self.assertEqual(1, result.returncode)
        self.assertIn("would pass on nothing", result.stderr)

    def test_the_fired_count_and_the_family_size_are_both_checked(self):
        truth = self.truth()
        page = self.write("%d of %d rules fired"
                          % (truth["rules fired"], truth["windows rules"] + 1))
        result = run(page)
        self.assertEqual(1, result.returncode)
        self.assertIn("windows rules is %d" % truth["windows rules"], result.stderr)


if __name__ == "__main__":
    unittest.main()
