"""The Sigma pair is one fact in four shapes, and the guard must bite on any of them.

When the rule set grew to 72 the first three shapes were corrected by hand and the
fourth was found by CI a commit later. The stamp now writes all four from the summary.
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def module():
    path = os.path.join(ROOT, "scripts", "check_sigma_pair.py")
    spec = importlib.util.spec_from_file_location("check_sigma_pair", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class SigmaPairTests(unittest.TestCase):
    def setUp(self):
        self.guard = module()
        self.page = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()

    def test_a_stale_pair_in_any_shape_is_stamped_back(self):
        stale = self.page
        for shape, _ in self.guard.SHAPES:
            match = shape.search(stale)
            self.assertIsNotNone(match, "a shape is missing from index.html")
            # Move the first number in the shape by one, the way a rule change would.
            start = match.start(2) if match.lastindex and match.lastindex >= 2 else match.end()
            stale = stale[:start] + "1" + stale[start + 1:]
        self.assertNotEqual(self.page, stale)
        stamped = self.guard.stamp(stale, *self.guard.measured())
        self.assertEqual(self.page, stamped, "the stamp did not restore all four shapes")

    def test_the_current_page_already_matches(self):
        rules, converted = self.guard.measured()
        self.assertEqual(self.page, self.guard.stamp(self.page, rules, converted))
