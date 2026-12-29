"""One --write has to fix every surface that states the test count.

The guard updated the badge, returned early, and left the README prose stale, so
a single --write still came back red and the next run was needed to notice. The
surfaces are independent now, and this proves each is found on its own and all
of them are repaired in one pass.
"""

from __future__ import annotations

import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "check_test_count", os.path.join(ROOT, "scripts", "check_test_count.py"))
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

README = (
    "# loghawk\n"
    '[![tests](https://img.shields.io/badge/tests-303%20checked%20in%20CI-brightgreen)]'
    '(https://example.invalid) alt="tests: 303"\n'
    "**460 tests**, CI green - `python -m pytest` runs them.\n")
INDEX = '<div><b>303</b><span>tests, count checked in CI</span></div>'


class Repair(unittest.TestCase):
    def test_every_stale_surface_is_repaired_in_one_pass(self):
        text, index, changes = guard.repair(README, INDEX, 479)
        self.assertIn("**479 tests**, CI green", text)
        self.assertIn('alt="tests: 479"', text)
        self.assertIn("badge/tests-479%20checked%20in%20CI", text)
        self.assertIn("<b>479</b><span>tests, count checked in CI</span>", index)
        self.assertEqual(len(changes), 4, changes)

    def test_a_single_stale_surface_is_still_found(self):
        fresh = README.replace("303", "479").replace("460", "479")
        _, _, changes = guard.repair(fresh, INDEX, 479)
        self.assertEqual(len(changes), 1, changes)
        self.assertIn("index.html", changes[0])

    def test_a_correct_tree_reports_no_change(self):
        fresh = README.replace("303", "479").replace("460", "479")
        good_index = INDEX.replace("303", "479")
        text, index, changes = guard.repair(fresh, good_index, 479)
        self.assertEqual(changes, [])
        self.assertEqual((text, index), (fresh, good_index))

    def test_the_badge_url_and_alt_text_are_read_separately(self):
        split = README.replace('alt="tests: 303"', 'alt="tests: 460"')
        _, _, changes = guard.repair(split, None, 479)
        self.assertEqual(len(changes), 3, changes)
        self.assertTrue(any("alt text" in change for change in changes), changes)


if __name__ == "__main__":
    unittest.main()
