"""A tracked file whose bytes differ from the index must fail the guard.

This is the check that catches a commit which silently omits an edit: git's
stat cache can decide a file is unchanged from size, mtime and ctime, and a
commit then carries the old bytes while the working tree looks right. The guard
compares content with the index blob, so it sees what git skipped.

The hazard itself cannot be forged in a test (ctime cannot be set), so this
proves the two things the guard is for: it passes on a checkout whose files
match the index, and it fails, naming the file, as soon as one does not.
"""
import os
import subprocess
import sys
import shutil
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_worktree_matches_index.py")


def run(root):
    return subprocess.run(
        [sys.executable, SCRIPT, "--root", root], capture_output=True, text=True
    )


class WorktreeGuardTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir)
        self.git("init", "-q")
        self.git("config", "user.email", "samrudhdwivedula12@gmail.com")
        self.git("config", "user.name", "Venkata Satya Samrudh Dwivedula")
        self.write("guard.py", "VALUE = 1\n")
        self.write("notes.md", "line\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "initial")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.dir] + list(args),
                              capture_output=True, text=True, check=False)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_a_clean_checkout_passes(self):
        result = run(self.dir)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("2 tracked file(s) match", result.stdout)

    def test_a_changed_file_fails_and_is_named(self):
        self.write("guard.py", "VALUE = 2\n")
        result = run(self.dir)
        self.assertEqual(1, result.returncode)
        self.assertIn("guard.py", result.stderr)
        self.assertIn("1 of 2 tracked file(s)", result.stderr)

    def test_a_deleted_tracked_file_fails(self):
        os.unlink(os.path.join(self.dir, "notes.md"))
        result = run(self.dir)
        self.assertEqual(1, result.returncode)
        self.assertIn("notes.md", result.stderr)

    def test_a_line_ending_difference_is_not_an_edit(self):
        # core.autocrlf=true rewrites LF to CRLF on checkout; two CSVs did that in
        # the repository this guard was copied from and turned both windows jobs
        # red. The normalisation is what stops that false alarm.
        self.write("notes.md", "line\r\n")
        result = run(self.dir)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_a_content_change_behind_a_line_ending_change_still_fails(self):
        # The normalisation must not become a no-op: same CRLF shape, different words.
        self.write("notes.md", "LINE\r\n")
        result = run(self.dir)
        self.assertEqual(1, result.returncode)
        self.assertIn("notes.md", result.stderr)

    def test_an_untracked_file_is_not_a_failure(self):
        self.write("scratch.tmp", "not tracked\n")
        result = run(self.dir)
        self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
