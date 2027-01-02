"""A tracked symlink is a path committed instead of content, and a broken one for a stranger."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_tracked_symlinks as guard
from temp_root import directory as temp_dir  # noqa: E402


class TrackedSymlinks(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)
        self.previous = guard.ROOT
        guard.ROOT = self.dir
        self.addCleanup(setattr, guard, "ROOT", self.previous)
        run = lambda *args: subprocess.run(["git", "-C", self.dir] + list(args), check=True,
                                           capture_output=True)
        subprocess.run(["git", "init", "-q", "-b", "main", self.dir], check=True,
                       capture_output=True)
        os.makedirs(os.path.join(self.dir, "datasets"))
        with open(os.path.join(self.dir, "datasets", "real.txt"), "w") as handle:
            handle.write("x")
        os.symlink("/tmp/nowhere", os.path.join(self.dir, "datasets", "linked.txt"))
        run("add", "datasets/real.txt")
        run("-c", "user.name=t", "-c", "user.email=t@e.invalid", "commit", "-qm", "first")

    def test_an_ordinary_file_is_not_a_symlink(self):
        self.assertEqual([], guard.tracked_symlinks())

    def test_a_tracked_symlink_under_datasets_is_found(self):
        subprocess.run(["git", "-C", self.dir, "add", "datasets/linked.txt"], check=True,
                       capture_output=True)
        links = guard.tracked_symlinks()
        self.assertEqual([("datasets/linked.txt", "/tmp/nowhere")], links)
        self.assertEqual(1, guard.main())
