"""The browser console runs the engine from a bundle generated at build time.

Two things have to stay true, and both are checked here: the committed bundle
matches the source it claims to come from, and the engine imports from the
bundle alone, so a module the console needs cannot be missing.
"""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts import bundle_engine  # noqa: E402


class EngineBundleTests(unittest.TestCase):
    def test_bundle_is_current_and_importable(self):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "bundle_engine.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bundle_carries_every_engine_module_and_rule_file(self):
        with open(bundle_engine.BUNDLE, "r", encoding="utf-8") as handle:
            bundle = json.load(handle)
        files = bundle["files"]
        for directory, _dirs, names in os.walk(os.path.join(ROOT, "loghawk")):
            for name in names:
                if name.endswith(".py"):
                    rel = os.path.relpath(os.path.join(directory, name), ROOT).replace(os.sep, "/")
                    self.assertIn(rel, files)
        for name in sorted(os.listdir(os.path.join(ROOT, "rules"))):
            if name.endswith(".json"):
                self.assertIn("rules/" + name, files)
        # A rule file that is present but empty would pass a file check and
        # still detect nothing.
        self.assertTrue(json.loads(files["rules/windows.json"]))

    def test_console_loads_the_bundle_before_any_per_file_fetch(self):
        # The console lives on its own page; the landing page links to it. This
        # checked index.html until the console moved, which made the test assert
        # something about a page that no longer carries the bootstrap.
        with open(os.path.join(ROOT, "console.html"), "r", encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn('fetch("./engine-bundle.json"', page)
        self.assertLess(page.index('fetch("./engine-bundle.json"'), page.index('fetch("./loghawk/"'))

    def test_the_landing_page_links_to_the_console(self):
        with open(os.path.join(ROOT, "index.html"), "r", encoding="utf-8") as handle:
            landing = handle.read()
        self.assertIn('href="./console.html"', landing)


if __name__ == "__main__":
    unittest.main()
