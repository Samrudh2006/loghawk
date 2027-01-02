"""A writer lands its file whole, and the guard that enforces it can fail.

The failure this covers is not a wrong number: it is a right number in a file that
was truncated halfway through being written, which reads as a measurement until
someone diffs it. So the atomic write is tested from the outside - the target after
a clean close, the target after an exception, the target when nobody closed it -
and the guard is tested in both directions, because a scan that passes on a tree it
never looked at is the same shape as a --check that cannot fail.
"""
import os
import stat
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.atomic_io import open_atomic, write_bytes, write_text  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

GUARD = os.path.join(ROOT, "scripts", "check_atomic_writes.py")


class AtomicWrite(unittest.TestCase):
    def setUp(self):
        self.directory = temp_dir()
        self.path = os.path.join(self.directory, "artefact.json")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("original")

    def tearDown(self):
        for name in os.listdir(self.directory):
            os.unlink(os.path.join(self.directory, name))
        os.rmdir(self.directory)

    def read(self):
        with open(self.path, encoding="utf-8") as handle:
            return handle.read()

    def leftovers(self):
        return [name for name in os.listdir(self.directory) if name != "artefact.json"]

    def test_a_clean_write_replaces_the_file(self):
        with open_atomic(self.path, "w", encoding="utf-8") as handle:
            handle.write("replacement")
        self.assertEqual("replacement", self.read())
        self.assertEqual([], self.leftovers())

    def test_the_helpers_write_the_whole_file(self):
        write_text(self.path, "text helper")
        self.assertEqual("text helper", self.read())
        write_bytes(self.path, b"bytes helper")
        self.assertEqual(b"bytes helper", open(self.path, "rb").read())
        self.assertEqual([], self.leftovers())

    def test_an_exception_leaves_the_original_and_no_temporary(self):
        with self.assertRaises(RuntimeError):
            with open_atomic(self.path, "w", encoding="utf-8") as handle:
                handle.write("half a page")
                raise RuntimeError("the run died mid-write")
        self.assertEqual("original", self.read())
        self.assertEqual([], self.leftovers())

    def test_a_file_nobody_closed_is_discarded_rather_than_left_behind(self):
        handle = open_atomic(self.path, "w", encoding="utf-8")
        handle.write("forgotten")
        del handle
        self.assertEqual("original", self.read())
        self.assertEqual([], self.leftovers())

    def test_the_mode_of_the_file_it_replaces_is_kept(self):
        os.chmod(self.path, 0o644)
        with open_atomic(self.path, "w", encoding="utf-8") as handle:
            handle.write("same permissions")
        self.assertEqual(0o644, stat.S_IMODE(os.stat(self.path).st_mode))

    def test_a_new_file_is_readable_by_the_user_who_mounts_the_directory(self):
        """The container wrote run.json 0600 as uid 10001 and the CI runner could not read it.

        mkstemp is 0600 by design; an artefact in an output directory is meant to be read,
        so a new file must get what a plain open() would have given it under the umask.
        """
        fresh = os.path.join(self.directory, "run.json")
        previous = os.umask(0o022)
        try:
            with open_atomic(fresh, "w", encoding="utf-8") as handle:
                handle.write("{}")
        finally:
            os.umask(previous)
        self.assertEqual(0o644, stat.S_IMODE(os.stat(fresh).st_mode))

    def test_a_mode_it_cannot_honour_is_refused(self):
        for mode in ("a", "x", "r+"):
            with self.assertRaises(ValueError):
                open_atomic(self.path, mode)


class Guard(unittest.TestCase):
    def run_guard(self, root=None):
        command = [sys.executable, GUARD]
        if root:
            command += ["--root", root]
        return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)

    def test_the_repository_has_no_in_place_writer(self):
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_the_guard_rejects_a_tree_that_writes_in_place(self):
        root = temp_dir()
        try:
            os.makedirs(os.path.join(root, "scripts"))
            with open(os.path.join(root, "scripts", "writer.py"), "w", encoding="utf-8") as handle:
                handle.write('with open(path, "w", encoding="utf-8") as handle:\n    handle.write(x)\n')
            result = self.run_guard(root)
            self.assertNotEqual(0, result.returncode, "a tree that truncates in place passed")
            self.assertIn("writer.py", result.stdout)
        finally:
            for name in os.listdir(os.path.join(root, "scripts")):
                os.unlink(os.path.join(root, "scripts", name))
            os.rmdir(os.path.join(root, "scripts"))
            os.rmdir(root)


if __name__ == "__main__":
    unittest.main()
