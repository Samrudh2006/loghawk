"""A killed audit must not be able to leave the repository altered.

check_checks_can_fail.py writes a wrong number into a tracked artefact on purpose
and restores it in a finally. A finally does not run when the process is killed, so
a kill can leave the wrong number in the tree, and the next commit carries it: that
happened tonight, with llms.txt stating a stale recall until a page guard caught it.
These tests hold the two halves of the repair - a marker that says an audit died
mid-mutation, and a restore that runs before any guard does.
"""
import importlib.util
import json
import os
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def audit_module():
    path = os.path.join(ROOT, "scripts", "check_checks_can_fail.py")
    spec = importlib.util.spec_from_file_location("check_checks_can_fail", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class KilledAuditTests(unittest.TestCase):
    def setUp(self):
        self.module = audit_module()
        self.tree = temp_dir("loghawk-tree-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tree, ignore_errors=True))
        self.backups = temp_dir("loghawk-backup-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.backups, ignore_errors=True))
        self.module.ROOT = self.tree
        self.module.BACKUP_DIR = self.backups
        self.module.MANIFEST = os.path.join(self.backups, "manifest.json")

        self.artefact = "llms.txt"
        # Bytes, because a backup is a copy of the file: a text backup loses CRLF on
        # Windows and the restore then writes line endings the commit never held.
        self.original = b"recall 0.9628\n"
        with open(os.path.join(self.tree, self.artefact), "wb") as handle:
            handle.write(self.original)

    def mutate(self):
        """What the audit does: back the original up, then write the wrong number."""
        self.module.backup(self.artefact, self.original)
        with open(os.path.join(self.tree, self.artefact), "w", encoding="utf-8") as handle:
            handle.write("recall 0.2804\n")

    def read(self):
        """The bytes, because the restore is asserted byte-for-byte."""
        with open(os.path.join(self.tree, self.artefact), "rb") as handle:
            return handle.read()

    def test_a_killed_audit_is_reported_and_undone(self):
        self.mutate()
        outcome = self.module.restore_before_anything()
        self.assertTrue(outcome["killed"], "the marker did not report a killed audit")
        self.assertEqual([self.artefact], outcome["restored"])
        self.assertEqual(self.original, self.read())

    def test_a_clean_run_leaves_nothing_to_restore(self):
        self.mutate()
        self.module.drop_backup(self.artefact)
        outcome = self.module.restore_before_anything()
        self.assertFalse(outcome["killed"])
        self.assertEqual([], outcome["restored"])

    def test_the_marker_goes_away_when_the_audit_finishes(self):
        self.mutate()
        self.assertTrue(os.path.exists(self.module.marker()))
        self.module.drop_backup(self.artefact)
        self.assertFalse(os.path.exists(self.module.marker()),
                         "the marker outlived a finished audit, so the next run would "
                         "report a kill that did not happen")

    def test_the_gate_undoes_a_leftover_before_any_guard_runs(self):
        # The real modules, the real backup directory, and a scratch artefact the
        # test owns: this exercises the call the gate makes, not a copy of it.
        path = os.path.join(ROOT, "scripts", "check_all.py")
        spec = importlib.util.spec_from_file_location("check_all_startup", path)
        check_all = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check_all)
        real = audit_module()
        artefact = os.path.join("tests", "fixtures", "audit-leftover.txt")
        target = os.path.join(ROOT, artefact)
        self.addCleanup(lambda: os.path.exists(target) and os.unlink(target))
        self.addCleanup(lambda: __import__("shutil").rmtree(real.BACKUP_DIR, ignore_errors=True))
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("original\n")
        real.backup(artefact, b"original\n")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("mutated\n")
        self.assertEqual(0, check_all.undo_a_killed_audit())
        self.assertEqual("original\n", open(target, encoding="utf-8").read(),
                         "the gate started with a tracked artefact still holding the "
                         "number a killed audit wrote")


if __name__ == "__main__":
    unittest.main()
