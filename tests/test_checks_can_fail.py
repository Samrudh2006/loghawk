"""The meta-guard must notice a modified artefact, and leave none behind."""

import hashlib
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scripts.check_checks_can_fail as audit
from scripts.check_checks_can_fail import PAIRS, ROOT, digest, tree_is_clean
from temp_root import directory as temp_dir  # noqa: E402



class UndecidedInCi(unittest.TestCase):
    """3 is honest on a box; in CI it means the instrument is missing from where it should be."""

    def test_a_local_undecided_case_does_not_fail_the_audit(self):
        self.assertEqual(audit.undecided_verdict(["build_sbom.py (no validator)"], False)[0], 0)

    def test_an_undecided_case_fails_when_instruments_are_required(self):
        code, message = audit.undecided_verdict(["build_sbom.py (no validator)"], True)
        self.assertEqual(code, 1)
        self.assertIn("build_sbom.py", message, "the failure has to name what was missing")
        self.assertIn("never proved to fail", message)

    def test_no_undecided_case_passes_either_way(self):
        self.assertEqual(audit.undecided_verdict([], True), (0, ""))
        self.assertEqual(audit.undecided_verdict([], False), (0, ""))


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
            copy = os.path.join(temp_dir(), os.path.basename(artefact))
            self.addCleanup(lambda path=copy: os.path.exists(path) and os.unlink(path))
            import shutil as _shutil
            _shutil.copyfile(os.path.join(ROOT, artefact), copy)
            result = subprocess.run([sys.executable, os.path.join(ROOT, script), "--check",
                                     flag, copy], cwd=ROOT, capture_output=True, text=True)
            # 3 is a generator that cannot decide here: a fetched corpus is absent, or the
            # instrument that would examine the file (the CycloneDX validator) cannot run. That
            # is not a pass, but it is not this case's failure either: the audit reports it as
            # undecided, with its reason.
            self.assertIn(result.returncode, (0, 3),
                          "%s %s %s did not pass on an unmodified copy: %s"
                          % (script, "--check", flag, (result.stdout + result.stderr)[-300:]))
            if result.returncode == 3:
                self.assertTrue("skip " in result.stdout or "undecided " in result.stdout,
                                "%s exited 3 without saying what is missing: %s"
                                % (script, (result.stdout or result.stderr)[-200:]))

    def _sandbox(self):
        """Point the audit's backup at a throwaway tree so no test touches the repo."""
        root = temp_dir()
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


class MutationSites(unittest.TestCase):
    """Where the fault is planted decides what a green proves.

    eval/unseen.json opens with "NASA Kennedy Space Center HTTP access logs, July 1995".
    The audit planted its fault over that 1995 - the first standalone number in the file and
    a sentence the guard never reads - and reported a guard that passed with its evidence
    altered. The case proved nothing; the guard was fine.
    """

    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)

    def write(self, text, name="a.json"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_a_number_inside_a_json_string_is_marked_as_prose(self):
        text = '{"corpus": "logs from July 1995", "lines": 900000}'
        sites = audit.number_sites(text)
        marked = [(text[start:end], inside) for start, end, inside in sites]
        self.assertEqual(marked, [("1995", True), ("900000", False)])

    def test_the_break_lands_on_a_value_before_prose(self):
        path = self.write('{"corpus": "logs from July 1995", "lines": 900000}')
        self.assertTrue(audit.break_one(path))
        with open(path, encoding="utf-8") as handle:
            broken = handle.read()
        self.assertIn("1995", broken, "the description was altered instead of the measurement")
        self.assertIn(audit.SENTINEL, broken)

    def test_a_value_is_altered_before_the_prose_that_precedes_it(self):
        # A guard that reads only "lines", which is the shape measure_unseen.py --check has.
        # The prose 1995 comes first in the file; the audit alters the value instead, so the
        # guard is shown to reject on the first attempt rather than on a sentence.
        path = self.write('{"corpus": "logs from July 1995", "lines": 900000}')
        import json
        def run():
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            return subprocess.CompletedProcess([], 0 if data["lines"] == 900000 else 1)
        verdict, _detail, tried = audit.rejects_every_site(path, run)
        self.assertEqual("rejected", verdict)
        self.assertEqual(1, tried, "the value is tried first, so one attempt is enough")

    def test_a_guard_that_passes_everywhere_is_reported_after_trying_several_sites(self):
        path = self.write('{"corpus": "logs from July 1995", "lines": 900000, "bytes": 4242}')
        verdict, _detail, tried = audit.rejects_every_site(
            path, lambda: subprocess.CompletedProcess([], 0), limit=3)
        self.assertEqual("passed", verdict)
        self.assertEqual(3, tried, "a pass has to be shown at more than the first number")

    def test_a_cannot_decide_is_returned_with_its_reason(self):
        path = self.write('{"lines": 900000}')
        verdict, detail, _tried = audit.rejects_every_site(
            path, lambda: subprocess.CompletedProcess([], 3, "skip the corpus is not here\n", ""))
        self.assertEqual("cannot", verdict)
        self.assertEqual("the corpus is not here", detail)

    def test_the_artefact_is_byte_identical_after_every_attempt(self):
        path = self.write('{"corpus": "July 1995", "lines": 900000}')
        before = open(path, "rb").read()
        audit.rejects_every_site(path, lambda: subprocess.CompletedProcess([], 0), limit=4)
        self.assertEqual(before, open(path, "rb").read())


if __name__ == "__main__":
    unittest.main()
