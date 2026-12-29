"""A skip is its own outcome, and it has to say why.

The sweep prints the number of guards that examined the repository. If a guard that
cannot find its corpus were counted as a pass, the printed ratio would be true on the
machine with the corpus and a lie everywhere else; if a guard could skip silently, the
sweep could not tell a missing dataset from a guard that stopped working.
"""
import importlib.util
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def check_all():
    path = os.path.join(ROOT, "scripts", "check_all.py")
    spec = importlib.util.spec_from_file_location("check_all", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def result(returncode, stdout=""):
    return subprocess.CompletedProcess(args=["guard"], returncode=returncode,
                                       stdout=stdout, stderr="")


class SkipTests(unittest.TestCase):
    def test_a_guard_that_skips_gives_its_reason(self):
        module = check_all()
        self.assertEqual("the corpus is not here",
                         module._skip_reason(result(3, "skip the corpus is not here\n")))

    def test_a_pass_is_not_a_skip(self):
        module = check_all()
        self.assertIsNone(module._skip_reason(result(0, "ok everything matches\n")))

    def test_a_skip_without_a_reason_is_not_accepted_silently(self):
        module = check_all()
        self.assertIn("no reason given", module._skip_reason(result(3, "nothing to say\n")))

    def test_a_failure_is_not_a_skip(self):
        module = check_all()
        self.assertIsNone(module._skip_reason(result(1, "FAIL the page is stale\n")))

    def test_the_run_floor_is_below_the_guard_floor(self):
        module = check_all()
        self.assertLess(module._run_floor(), module._guard_floor(),
                        "every guard cannot be required to run on a machine with no corpora")


if __name__ == "__main__":
    unittest.main()
