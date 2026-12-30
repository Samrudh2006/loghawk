"""A test that restates a published figure is a test with an expiry date.

The sweep exists because seven hand-typed copies of a measurement went stale in one
night and two of them were in tests: they fail late, in CI, on a commit that has
nothing to do with the number.
"""
import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def module():
    path = os.path.join(ROOT, "scripts", "check_test_literals.py")
    spec = importlib.util.spec_from_file_location("check_test_literals", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class LiteralTests(unittest.TestCase):
    def test_a_planted_literal_that_is_a_published_figure_is_caught(self):
        guard = module()
        figure = sorted(guard.figure_numbers())[0]
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "test_probe.py"), "w", encoding="utf-8") as handle:
                handle.write("import unittest\nclass T(unittest.TestCase):\n"
                             "    def test_x(self):\n        self.assertEqual(%s, %s)\n"
                             % (figure, figure))
            saved = guard.TESTS
            guard.TESTS = tmp
            try:
                found = guard.offenders()
            finally:
                guard.TESTS = saved
        self.assertEqual(1, len(found), "a planted literal went unnoticed")
        self.assertEqual(figure, found[0][2])

    def test_a_literal_that_is_no_published_figure_passes(self):
        guard = module()
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "test_probe.py"), "w", encoding="utf-8") as handle:
                handle.write("import unittest\nclass T(unittest.TestCase):\n"
                             "    def test_x(self):\n        self.assertEqual(987654, 987654)\n")
            saved = guard.TESTS
            guard.TESTS = tmp
            try:
                self.assertEqual([], guard.offenders())
            finally:
                guard.TESTS = saved
