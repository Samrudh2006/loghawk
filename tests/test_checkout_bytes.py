"""Byte-exact checkouts, and a guard that keeps the decision true.

`* -text` in .gitattributes is the whole fix for the worktree-vs-commit Windows shape: no
conversion means the checkout holds the commit's bytes on every platform, so no guard has
to normalise anything. A one-line decision in one file still needs something that fails
when it is edited, which is what these cases are for - fired both ways, plus the trap that
a copy of the repository without a .git must still examine files rather than report zero.
"""
import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_checkout_bytes.py")


class CheckoutBytes(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, relative, text, binary=False):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if binary else "w"
        with open(path, mode) as handle:
            handle.write(text)

    def run_guard(self):
        return subprocess.run([sys.executable, SCRIPT, "--root", self.root],
                              capture_output=True, text=True)

    def test_a_pinned_checkout_with_lf_files_passes(self):
        self.write(".gitattributes", "* -text\n")
        self.write("a.txt", "a\nb\n")
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("2 text file(s) examined", result.stdout)

    def test_a_conversion_policy_fails(self):
        self.write(".gitattributes", "* text\n")
        self.write("a.txt", "a\nb\n")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("* -text", result.stderr)

    def test_a_text_file_with_a_crlf_that_is_not_a_fixture_fails(self):
        self.write(".gitattributes", "* -text\n")
        self.write("a.txt", "a\r\nb\r\n")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("a.txt carries a CRLF", result.stderr)

    def test_a_recorded_fixture_may_carry_crlf(self):
        self.write(".gitattributes", "* -text\n")
        self.write("samples/log.txt", "x\r\ny\r\n")
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("1 CRLF fixture(s) recorded", result.stdout)

    def test_a_binary_is_not_a_text_file(self):
        self.write(".gitattributes", "* -text\n")
        self.write("a.png", b"\x89PNG\r\n\x1a\n\x00\r\n", binary=True)
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("1 text file(s) examined", result.stdout)

    def test_a_copy_without_a_repository_still_examines_files(self):
        """The mutation harness copies the repository without .git."""
        self.write(".gitattributes", "* -text\n")
        self.write("a.txt", "a\nb\n")
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("walking the tree", result.stdout)
        self.assertNotIn("examined no text file", result.stderr)


if __name__ == "__main__":
    unittest.main()
