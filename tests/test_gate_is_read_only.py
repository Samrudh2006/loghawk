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
from temp_root import directory as temp_dir  # noqa: E402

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


def torn_paths(contents, allowed):
    """Paths whose bytes are neither the committed content nor the mutation the audit writes.

    Split out so the property can be proved on a deliberately torn file rather than trusted
    because the suite is green: a check that has never rejected anything is the thing this
    whole day has been about.
    """
    return sorted(path for path, data in contents.items()
                  if path not in allowed or data not in allowed[path])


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
            contents, allowed = {}, {}
            for path in changed:
                with open(os.path.join(ROOT, path), "rb") as handle:
                    contents[path] = handle.read()
                committed = subprocess.run(["git", "show", "HEAD:%s" % path], cwd=ROOT,
                                           capture_output=True).stdout
                allowed[path] = {committed, self.mutated(path)}
            self.assertEqual([], torn_paths(contents, allowed),
                             "a killed audit left a tracked file holding bytes that are neither "
                             "the committed content nor the mutation it writes - a torn write, "
                             "which no restore can be trusted to undo")
            from scripts.check_checks_can_fail import restore_before_anything
            restore_before_anything()
            self.assertEqual(before, blob_hashes(),
                             "the restore did not put the tree back byte-for-byte")

    def test_a_torn_file_is_named(self):
        """The property is worth nothing unless it rejects the thing it exists to catch."""
        import tempfile
        directory = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, True))
        committed, mutation = b"21 of 21 guards\n", b"424242 of 21 guards\n"
        paths = {}
        for name, data in (("intact", committed), ("mutated", mutation),
                           ("torn", committed[:6])):
            path = os.path.join(directory, name)
            with open(path, "wb") as handle:
                handle.write(data)
            paths[name] = path
        contents = {name: open(path, "rb").read() for name, path in paths.items()}
        allowed = {name: {committed, mutation} for name in paths}
        self.assertEqual(["torn"], torn_paths(contents, allowed),
                         "a file holding a prefix of the committed content was accepted")

    def test_the_gate_passes_a_mode_to_a_guard_that_requires_one(self):
        """check_sigma_pair exits 2 with neither --write nor --check: a usage error is
        not a verdict, and the gate was counting it as the guard's failure."""
        from scripts import check_all
        extra = {os.path.basename(path): flags for path, flags in check_all.guards()}
        self.assertEqual(["--check"], extra.get("check_sigma_pair.py"))
        self.assertEqual([], extra.get("check_page.py"))


if __name__ == "__main__":
    unittest.main()
