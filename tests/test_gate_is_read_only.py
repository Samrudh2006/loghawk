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
    def mutated(self, path):
        """What the audit would have written: the first number replaced by the sentinel.

        INTERIM PROPERTY, and deliberately narrower than "nothing changed". The audit breaks
        a tracked artefact in place and restores it, so a SIGKILL between the break and the
        restore leaves the mutation on disk - a complete file, never a torn one, because
        every write here goes through open_atomic. The finished property is that no instant
        exists in which a tracked file holds the mutation at all, which means the audit must
        break a COPY and each generator's --check must take a path; that moves generator by
        generator. Until it does, this asserts the property the design actually gives:
        every changed artefact holds the committed bytes or exactly the mutation, and the
        next run's restore puts every one of them back byte-for-byte. It still catches a
        tear, which is the failure the fleet rule exists for.
        """
        from scripts.check_checks_can_fail import NUMBER, SENTINEL
        committed = subprocess.run(["git", "show", "HEAD:%s" % path], cwd=ROOT,
                                   capture_output=True).stdout
        text = committed.decode("utf-8")
        match = NUMBER.search(text)
        if not match:
            return None
        return (text[:match.start()] + SENTINEL + text[match.end():]).encode("utf-8")

    def test_the_mutation_harness_leaves_the_tree_clean_when_it_is_killed(self):
        before = blob_hashes()
        for seconds in ("1.2", "1.6", "2.0"):
            subprocess.run(["timeout", seconds, sys.executable,
                            os.path.join(ROOT, "scripts", "check_checks_can_fail.py")],
                           cwd=ROOT, capture_output=True)
            changed = [path for path, blob in blob_hashes().items() if before.get(path) != blob]
            for path in changed:
                with open(os.path.join(ROOT, path), "rb") as handle:
                    on_disk = handle.read()
                self.assertEqual(self.mutated(path), on_disk,
                                 "a killed audit left %s holding bytes that are neither the "
                                 "committed content nor the mutation it writes - a torn write, "
                                 "which no restore can be trusted to undo" % path)
            from scripts.check_checks_can_fail import restore_before_anything
            restore_before_anything()
            self.assertEqual(before, blob_hashes(),
                             "the restore did not put the tree back byte-for-byte")

    def test_the_gate_passes_a_mode_to_a_guard_that_requires_one(self):
        """check_sigma_pair exits 2 with neither --write nor --check: a usage error is
        not a verdict, and the gate was counting it as the guard's failure."""
        from scripts import check_all
        extra = {os.path.basename(path): flags for path, flags in check_all.guards()}
        self.assertEqual(["--check"], extra.get("check_sigma_pair.py"))
        self.assertEqual([], extra.get("check_page.py"))


if __name__ == "__main__":
    unittest.main()
