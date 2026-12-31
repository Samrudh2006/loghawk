"""The test count on every surface comes from a committed file, not from a live pytest.

A clone without pytest used to fail the page check outright, which meant the number
was only checked on machines that could run the suite - the same fault as a number
that no committed file produces, one step removed. results/test-count.json is the
source; pytest, where it exists, proves the source still matches the suite.
"""
import importlib.util
import json
import os
import unittest
from loghawk.testing import run_main  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COUNT_FILE = os.path.join(ROOT, "results", "test-count.json")


def load(name):
    path = os.path.join(ROOT, "scripts", name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CommittedCountTests(unittest.TestCase):
    def test_the_committed_file_is_the_source_the_page_reads(self):
        with open(COUNT_FILE, encoding="utf-8") as handle:
            recorded = int(json.load(handle)["collected"])
        page = load("check_page")
        self.assertEqual(recorded, page.committed_tests())

    def test_the_number_on_the_page_is_the_committed_one(self):
        import re
        page = load("check_page")
        recorded = page.committed_tests()
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
            text = handle.read()
        stated = re.findall(r"<b>(\d+)</b><span>tests", text)
        self.assertTrue(stated, "the page states no test count")
        for value in stated:
            self.assertEqual(str(recorded), value.replace(",", ""))

    def test_without_pytest_the_surfaces_are_still_checked(self):
        import sys
        module = load("check_test_count")
        original, original_argv = module.collected, sys.argv
        module.collected = lambda: None
        sys.argv = ["check_test_count.py"]
        try:
            code, out, err = run_main(module, [])
            self.assertEqual(0, code, out + err)
        finally:
            module.collected, sys.argv = original, original_argv


if __name__ == "__main__":
    unittest.main()
