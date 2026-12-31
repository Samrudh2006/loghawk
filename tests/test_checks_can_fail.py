"""The meta-guard must notice a modified artefact, and leave none behind."""

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scripts.check_checks_can_fail as audit
from scripts.check_checks_can_fail import PAIRS, ROOT, digest, tree_is_clean


class MetaGuard(unittest.TestCase):
    def test_a_clean_artefact_reads_clean(self):
        artefacts = [artefact for _, artefact in PAIRS]
        dirty = audit.dirty_paths(artefacts)
        if dirty:
            # Not a failure: git status cannot tell an uncommitted edit from a
            # broken artefact, so on a dirty tree this check has nothing to say.
            self.skipTest("the tree has uncommitted changes to %d artefact(s) (%s), so this "
                          "check cannot run: it reads git status, which reports an uncommitted "
                          "edit and a broken artefact the same way"
                          % (len(dirty), ", ".join(dirty[:3])))
        self.assertTrue(tree_is_clean(artefacts))

    def test_a_modified_artefact_reads_dirty_and_the_restore_reads_clean(self):
        artefact = PAIRS[0][1]
        if audit.dirty_paths([artefact]):
            self.skipTest("%s already has uncommitted changes, so restoring it cannot be told "
                          "apart from the edit this test makes" % artefact)
        path = os.path.join(ROOT, artefact)
        # Bytes in, bytes out. Reading the artefact as text and writing it back through a
        # binary handle truncated it to nothing when this ran: open(..., "wb") empties the
        # file before the write, the write raised on a str, and the repository's own
        # ATTACK-MATRIX.md was left at zero bytes for the next run to find. A test that
        # edits the tree it runs in has to put it back byte-exactly, or the next run checks
        # a tree the last one wrote.
        with open(path, "rb") as handle:
            original = handle.read()
        before = hashlib.sha256(original).hexdigest()
        try:
            with open(path, "ab") as handle:
                handle.write(b"\nbroken by a test\n")
            self.assertFalse(tree_is_clean([artefact]),
                             "a modified artefact must read as dirty")
        finally:
            with open(path, "wb") as handle:
                handle.write(original)
        with open(path, "rb") as handle:
            restored = handle.read()
        self.assertEqual(before, hashlib.sha256(restored).hexdigest(),
                         "the test did not put %s back byte for byte" % artefact)
        self.assertTrue(tree_is_clean([artefact]))


    def test_a_generator_registered_as_path_taking_accepts_its_flag(self):
        """The audit breaks a copy for these, so the flag has to work.

        A registry entry whose flag the generator does not accept would make the audit's
        copy case pass for the wrong reason - the generator would exit 2 on an unknown
        argument, which reads as a rejection.
        """
        from scripts.check_checks_can_fail import CHECK_ACCEPTS_PATH
        self.assertTrue(CHECK_ACCEPTS_PATH, "no generator takes a path, so the copy case is "
                                            "not exercised anywhere")
        for script, flag in sorted(CHECK_ACCEPTS_PATH.items()):
            # The pair may come from the hand-written list or from the derived one: the
            # audit derives a pair from each script's OUT declaration, and render_figures is
            # derived rather than listed.
            artefact = dict(PAIRS).get(script) or dict(audit.declared_pairs()).get(script)
            self.assertIsNotNone(artefact, "%s takes a path but owns no artefact in PAIRS"
                                 % script)
            copy = os.path.join(tempfile.mkdtemp(), os.path.basename(artefact))
            self.addCleanup(lambda path=copy: os.path.exists(path) and os.unlink(path))
            import shutil as _shutil
            _shutil.copyfile(os.path.join(ROOT, artefact), copy)
            result = subprocess.run([sys.executable, os.path.join(ROOT, script), "--check",
                                     flag, copy], cwd=ROOT, capture_output=True, text=True)
            # 3 is a generator that cannot examine anything here (a fetched corpus is
            # absent). That is not a pass, but it is not this case's failure either: the
            # audit skips it, and a skip carries its reason.
            self.assertIn(result.returncode, (0, 3),
                          "%s %s %s did not pass on an unmodified copy: %s"
                          % (script, "--check", flag, (result.stdout + result.stderr)[-300:]))
            if result.returncode == 3:
                self.assertIn("skip", result.stdout,
                              "%s skipped without saying what is missing" % script)

    def _sandbox(self):
        """Point the audit's backup at a throwaway tree so no test touches the repo."""
        root = tempfile.mkdtemp()
        saved = (audit.ROOT, audit.BACKUP_DIR, audit.MANIFEST)
        audit.ROOT = root
        audit.BACKUP_DIR = os.path.join(root, ".backup")
        audit.MANIFEST = os.path.join(audit.BACKUP_DIR, "manifest.json")
        return root, saved

    def test_a_killed_audit_restores_its_artefact_on_the_next_run(self):
        root, saved = self._sandbox()
        try:
            path = os.path.join(root, "page.md")
            original = b"21 of 21 guards\n"
            with open(path, "wb") as handle:
                handle.write(original)
            audit.backup("page.md", original)
            # The audit writes the number it broke on purpose, then the process is
            # killed: no finally runs, and the file stays wrong until next start.
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("22 of 21 guards\n")
            self.assertEqual(audit.restore_leftovers(), ["page.md"])
            self.assertEqual(open(path, "rb").read(), original)
            self.assertFalse(os.path.exists(os.path.join(root, ".backup")))
        finally:
            audit.ROOT, audit.BACKUP_DIR, audit.MANIFEST = saved

    def test_a_finished_audit_leaves_no_backup_to_restore(self):
        root, saved = self._sandbox()
        try:
            path = os.path.join(root, "page.md")
            original = b"21 of 21 guards\n"
            with open(path, "wb") as handle:
                handle.write(original)
            audit.backup("page.md", original)
            audit.drop_backup("page.md")
            self.assertEqual(audit.restore_leftovers(), [],
                             "a restored artefact must not be restored again")
            self.assertEqual(open(path, "rb").read(), original)
        finally:
            audit.ROOT, audit.BACKUP_DIR, audit.MANIFEST = saved

    def test_a_backup_older_than_head_is_not_restored(self):
        """A stale backup must not revert a commit that landed after it was taken."""
        import subprocess
        root, saved = self._sandbox()
        try:
            path = os.path.join(root, "page.md")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("F1 0.9810\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "page.md"], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a",
                            "commit", "-qm", "the fixed number"], cwd=root, check=True)
            audit.backup("page.md", b"F1 0.981\n")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("F1 0.982\n")
            audit.restore_leftovers()
            self.assertEqual(open(path, encoding="utf-8").read(), "F1 0.9810\n",
                             "a stale backup reverted the committed number")
        finally:
            audit.ROOT, audit.BACKUP_DIR, audit.MANIFEST = saved


if __name__ == "__main__":
    unittest.main()
