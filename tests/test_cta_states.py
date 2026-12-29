"""The call-to-action guard has to be able to fail, and its mutations have to still match.

Driving a browser is slow and needs chrome, so the guard itself runs in check_all rather
than in the suite. What the suite can hold cheaply is the two things that make the guard
worth running: its transform reading, and that every mutation it uses still names a rule
the page actually has - a mutation that matches nothing proves nothing.
"""
import importlib.util
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def guard():
    path = os.path.join(ROOT, "scripts", "check_cta_states.py")
    spec = importlib.util.spec_from_file_location("check_cta_states", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiftTests(unittest.TestCase):
    def test_a_translation_is_a_lift(self):
        module = guard()
        self.assertTrue(module.lift("matrix(1, 0, 0, 1, 0, -1)"))

    def test_an_identity_matrix_is_not_a_lift(self):
        module = guard()
        self.assertFalse(module.lift("matrix(1, 0, 0, 1, 0, 0)"))

    def test_none_is_not_a_lift(self):
        module = guard()
        self.assertFalse(module.lift("none"))
        self.assertFalse(module.lift(""))


class MutationTests(unittest.TestCase):
    def test_every_mutation_matches_a_rule_on_the_page(self):
        module = guard()
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
            page = handle.read()
        for state, pattern in module.MUTATIONS:
            with self.subTest(state=state):
                self.assertEqual(1, len(re.findall(pattern, page)),
                                 "the mutation for %r no longer matches one rule on the page"
                                 % state)


if __name__ == "__main__":
    unittest.main()
