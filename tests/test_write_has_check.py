"""The census reads the code, not a string: a docstring mentioning --write is not a generator.

dangle's version counted a `--write` mention and reported the matcher's eyesight rather than
the repository's contents. These cases pin the two things that decides: what a write call is,
and where its path points.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scripts.check_write_has_check as census
from temp_root import directory as temp_dir  # noqa: E402


class Census(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)

    def script(self, body, name="a.py"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        return path

    def test_a_string_replace_is_not_a_write(self):
        path = self.script('x = "a>b".replace(">", "&gt;")\n')
        self.assertEqual([], census.writes(path))

    def test_a_handle_write_is_not_a_path_write(self):
        path = self.script("with open('/tmp/x', 'w') as f:\n    f.write('y')\n")
        self.assertEqual([(1, "/tmp/x", False)], census.writes(path))

    def test_a_docstring_naming_write_is_not_a_generator(self):
        path = self.script('"""Run with --write to regenerate the page."""\n')
        self.assertEqual([], census.writes(path))

    def test_a_committed_literal_is_counted_as_a_committed_write(self):
        path = self.script('with open("docs/SCALE.md", "w", encoding="utf-8") as f:\n'
                           '    f.write("x")\n')
        self.assertEqual([(1, "docs/SCALE.md", True)], census.writes(path))

    def test_a_root_joined_constant_is_recognised(self):
        path = self.script('import os\nROOT = os.path.dirname(os.path.abspath(__file__))\n'
                           'OUT = os.path.join(ROOT, "results", "x.json")\n'
                           'with open(OUT, "w", encoding="utf-8") as f:\n    f.write("x")\n')
        self.assertEqual([(4, "results/x.json", True)], census.writes(path))

    def test_the_check_argument_is_read_from_the_ast(self):
        path = self.script('import argparse\np = argparse.ArgumentParser()\n'
                           'p.add_argument("--check", action="store_true")\n'
                           'p.add_argument("--write", action="store_true")\n')
        import ast
        tree = ast.parse(open(path, encoding="utf-8").read())
        self.assertTrue(census.has_check(tree))

    def test_the_repository_census_accounts_for_every_writer(self):
        committed, scratch, exempted, unaccounted, stale = census.census()
        self.assertGreater(len(committed), 0)
        self.assertEqual([], unaccounted)
        self.assertEqual([], stale)
