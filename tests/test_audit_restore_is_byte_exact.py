"""A restore that reproduces the text and not the bytes is not a restore.

The audit that breaks a published artefact and puts it back read the file in text mode
and wrote it back in text mode. On Windows a text read has already turned CRLF into LF and
a text write turns every LF into CRLF, so the file the audit restored is not the file the
commit holds - and the check that compared the two re-read both as text, so it agreed.
With `* -text` in .gitattributes the bytes are the bytes, so the restore is asserted on
bytes.
"""
import importlib.util
import os
import shutil
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def audit():
    path = os.path.join(ROOT, "scripts", "check_checks_can_fail.py")
    spec = importlib.util.spec_from_file_location("check_checks_can_fail_restore", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Restore(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.module = audit()
        self.module.ROOT = self.root
        self.module.BACKUP_DIR = os.path.join(self.root, ".audit-backup")
        self.module.MANIFEST = os.path.join(self.module.BACKUP_DIR, "manifest.json")
        os.makedirs(os.path.join(self.root, "docs"))

    def path(self, name="docs/page.md"):
        return os.path.join(self.root, name)

    def test_a_crlf_artefact_comes_back_byte_for_byte(self):
        original = b"line one\r\nline two\r\n72 rules\r\n"
        with open(self.path(), "wb") as handle:
            handle.write(original)
        self.module.backup("docs/page.md", original)
        with open(self.path(), "wb") as handle:
            handle.write(b"line one\r\nline two\r\n999999 rules\r\n")
        restored = self.module.restore_leftovers()
        self.assertEqual(["docs/page.md"], restored)
        with open(self.path(), "rb") as handle:
            self.assertEqual(original, handle.read(), "the restore changed the bytes")

    def test_a_file_that_already_matches_is_not_rewritten(self):
        original = b"a\r\nb\r\n"
        with open(self.path(), "wb") as handle:
            handle.write(original)
        self.module.backup("docs/page.md", original)
        self.assertEqual([], self.module.restore_leftovers())
        with open(self.path(), "rb") as handle:
            self.assertEqual(original, handle.read())


if __name__ == "__main__":
    unittest.main()
