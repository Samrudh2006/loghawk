"""The gate may read the repository; it may not write it.

A check that mutates the tree it is checking is not idempotent, so two runs of the
same gate on the same commit can disagree and the second run's green says nothing
about the first run's red. The mutation harness here backs its artefacts up outside
the tree and restores them at the start of the next full run, which is the fallback
shape; this test is the measurement that the rest of the gate is read-only, and that
the harness leaves nothing behind even when it is killed.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def blob_hashes():
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    hashes = {}
    for path in tracked:
        full = os.path.join(ROOT, path)
        if os.path.isfile(full):
            hashes[path] = subprocess.run(["git", "hash-object", full], cwd=ROOT,
                                          capture_output=True, text=True).stdout.strip()
    return hashes


class ReadOnly(unittest.TestCase):
    def test_the_mutation_harness_leaves_the_tree_clean_when_it_is_killed(self):
        before = blob_hashes()
        for seconds in ("1.2", "1.6", "2.0"):
            subprocess.run(["timeout", seconds, sys.executable,
                            os.path.join(ROOT, "scripts", "check_checks_can_fail.py")],
                           cwd=ROOT, capture_output=True)
            changed = [path for path, blob in blob_hashes().items() if before.get(path) != blob]
            self.assertEqual([], changed, "a killed audit left %s changed after %ss"
                             % (changed, seconds))
            from scripts.check_checks_can_fail import restore_before_anything
            restore_before_anything()
        self.assertEqual(before, blob_hashes())

    def test_the_gate_passes_a_mode_to_a_guard_that_requires_one(self):
        """check_sigma_pair exits 2 with neither --write nor --check: a usage error is
        not a verdict, and the gate was counting it as the guard's failure."""
        from scripts import check_all
        extra = {os.path.basename(path): flags for path, flags in check_all.guards()}
        self.assertEqual(["--check"], extra.get("check_sigma_pair.py"))
        self.assertEqual([], extra.get("check_page.py"))


if __name__ == "__main__":
    unittest.main()
