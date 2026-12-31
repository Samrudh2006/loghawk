"""2 belongs to argparse. A cannot-decide is 3, and a drift is 1.

Two generators answered 2 for both "I could not read the file I compare against" and "the
file disagrees with the files that own its numbers". A caller cannot tell those apart, and
2 is reserved for a usage error, which is a mistake in the command line rather than in the
repository. The cases below pin both codes where they can be reached without a corpus.
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExitCodes(unittest.TestCase):
    def test_an_unreadable_artefact_is_cannot_decide_not_a_usage_error(self):
        for name in ("build_comparison_json", "render_figures"):
            module = load(name, os.path.join(ROOT, "scripts", name + ".py"))
            module.OUT = os.path.join(ROOT, "does-not-exist-%s.json" % name)
            self.assertEqual(3, module.main(["--check"]),
                             "%s reported an unreadable artefact as something other than "
                             "cannot-decide" % name)

    def test_a_drift_is_wrong_and_nameable(self):
        module = load("build_comparison_json", os.path.join(ROOT, "scripts",
                                                            "build_comparison_json.py"))
        module.OUT = os.path.join(ROOT, "README.md")
        self.assertEqual(1, module.main(["--check"]),
                         "a committed file that disagrees with its sources is a failure, not a "
                         "usage error")


if __name__ == "__main__":
    unittest.main()
