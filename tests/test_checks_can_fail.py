"""The meta-guard must notice a modified artefact, and leave none behind."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.check_checks_can_fail import PAIRS, ROOT, digest, tree_is_clean


class MetaGuard(unittest.TestCase):
    def test_a_clean_artefact_reads_clean(self):
        self.assertTrue(tree_is_clean([artefact for _, artefact in PAIRS]))

    def test_a_modified_artefact_reads_dirty_and_the_restore_reads_clean(self):
        artefact = PAIRS[0][1]
        path = os.path.join(ROOT, artefact)
        original = open(path, encoding="utf-8").read()
        before = digest(original)
        try:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write("\nbroken by a test\n")
            self.assertFalse(tree_is_clean([artefact]),
                             "a modified artefact must read as dirty")
        finally:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(original)
        self.assertEqual(digest(open(path, encoding="utf-8").read()), before)
        self.assertTrue(tree_is_clean([artefact]))


if __name__ == "__main__":
    unittest.main()
