"""A new file is invisible to a comparison against HEAD, so the check must ask for it.

check_staged derived its work from a diff against HEAD and from the index. A file
that is in neither - a brand-new, unstaged file - is in no diff, so a commit that
claimed to carry everything could leave it behind while the check printed the
strongest sentence it has: "the tree matches HEAD, so there is nothing to check".
"""
import os
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_staged.py")


class Untracked(unittest.TestCase):
    def repo(self):
        directory = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, True))
        git = ["git", "-C", directory, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "init", "-q", "-b", "main", directory], check=True, capture_output=True)
        with open(os.path.join(directory, "tracked.txt"), "w", encoding="utf-8") as handle:
            handle.write("one\n")
        subprocess.run(git + ["add", "tracked.txt"], check=True, capture_output=True)
        subprocess.run(git + ["commit", "-qm", "first"], check=True, capture_output=True)
        return directory

    def check(self, directory):
        return subprocess.run([sys.executable, SCRIPT, "--root", directory, "--intends-all"],
                              capture_output=True, text=True)

    def test_an_untracked_file_is_named_and_fails(self):
        directory = self.repo()
        with open(os.path.join(directory, "new-module.py"), "w", encoding="utf-8") as handle:
            handle.write("x = 1\n")
        result = self.check(directory)
        self.assertNotEqual(0, result.returncode, "an untracked file passed")
        self.assertIn("new-module.py", result.stderr)
        self.assertIn("would not be in the commit", result.stderr)

    def test_a_new_directory_is_named_by_its_files_not_its_folder(self):
        """--porcelain collapses a new directory to "dir/", which hides the files."""
        directory = self.repo()
        os.makedirs(os.path.join(directory, "pkg"))
        with open(os.path.join(directory, "pkg", "mod.py"), "w", encoding="utf-8") as handle:
            handle.write("x = 1\n")
        result = self.check(directory)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("pkg/mod.py", result.stderr)

    def test_a_clean_tree_passes_and_says_why(self):
        """Nothing staged on a clean tree is a fact, not a fault.

        The refusal exists for the case it was written for: files are named and one is in
        the tree but not in HEAD. Failing a clean tree taught people to ignore this guard,
        which is the same failure as a minute of red after a push.
        """
        directory = self.repo()
        result = self.check(directory)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("nothing staged, nothing to check", result.stdout)
        self.assertNotIn("untracked", result.stderr)


if __name__ == "__main__":
    unittest.main()
