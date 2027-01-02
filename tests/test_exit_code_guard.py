"""The exit-code guard fires both ways, and a site it examined nothing of is a failure."""
import os
import subprocess
import sys
import textwrap
import unittest
from loghawk.testing import run_main  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_exit_codes.py")


class Guard(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, True))
        os.makedirs(os.path.join(self.root, "scripts"))
        self.module = None

    def write(self, name, body):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(body))

    def load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("check_exit_codes", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.ROOT = self.root
        return module

    def test_an_unregistered_site_outside_argparse_fails(self):
        self.write("scripts/thing.py", """
            def main():
                print("cannot read the file")
                return 2
        """)
        module = self.load()
        code, out, err = run_main(module, [])
        self.assertEqual(1, code, "the planted failure must not print into the log")
        self.assertIn("2 belongs to argparse", err)

    def test_a_site_inside_argparse_passes(self):
        self.write("scripts/thing.py", """
            import argparse
            def main(argv=None):
                parser = argparse.ArgumentParser()
                parser.add_argument("--check")
                args = parser.parse_args(argv)
                if not args.check:
                    parser.error("pass --check")
                    return 2
                return 0
        """)
        module = self.load()
        module.EXCEPTIONS = {}
        code, out, err = run_main(module, [])
        self.assertEqual(0, code, err)
        self.assertIn("from argparse", out)

    def test_a_register_entry_for_a_site_that_is_gone_fails(self):
        self.write("scripts/thing.py", """
            def main():
                return 0
        """)
        module = self.load()
        module.EXCEPTIONS = {("scripts/thing.py", "main"): "gone"}
        code, out, err = run_main(module, [])
        self.assertEqual(1, code)
        self.assertIn("no longer returns 2", err)

    def test_a_guard_that_examined_nothing_fails(self):
        self.write("scripts/thing.py", "def main():\n    return 0\n")
        module = self.load()
        module.EXCEPTIONS = {}
        code, out, err = run_main(module, [])
        self.assertEqual(1, code)
        self.assertIn("zero is not a pass", err)


if __name__ == "__main__":
    unittest.main()
