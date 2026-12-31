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
from loghawk.testing import run_main  # noqa: E402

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
            code, out, err = run_main(module, ["--check"])
            self.assertEqual(3, code, "%s reported an unreadable artefact as something "
                                       "other than cannot-decide: %s" % (name, err))
            self.assertIn("skip", out, "a cannot-decide has to say what it could not read")

    def test_a_drift_is_wrong_and_nameable(self):
        module = load("build_comparison_json", os.path.join(ROOT, "scripts",
                                                            "build_comparison_json.py"))
        module.OUT = os.path.join(ROOT, "README.md")
        code, out, err = run_main(module, ["--check"])
        self.assertEqual(1, code, "a committed file that disagrees with its sources is a "
                                  "failure, not a usage error: %s" % err)
        self.assertIn("does not match", err)


if __name__ == "__main__":
    unittest.main()
