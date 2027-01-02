"""Plant a lie in the build record and require the checker to reject it.

Two shapes of record describe what a reader is looking at: build.json says which
served files make up the page and how each one hashes, and the facts page cites the
commit its numbers came from. A checker that verifies only the combined digest
answers "did the page change" and leaves the per-file entries - the thing a reader
compares their own bytes against - unverified. A checker that compares the citation
to a recomputed one but never names what it found leaves a reader guessing.

Each test plants one lie in a copy of the tree, runs the real checker against that
copy, and requires a refusal that names the planted value.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Planted(unittest.TestCase):
    def setUp(self):
        self.tree = temp_dir()
        self.addCleanup(shutil.rmtree, self.tree, True)
        # Everything the two checkers read, and the git history one of them resolves.
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", ROOT, self.tree + "/tree"],
                       check=True, capture_output=True)
        self.repo = os.path.join(self.tree, "tree")
        # The clone carries the committed checkers; copy the ones under test over them, so
        # this tests the tree being changed rather than the last commit of it.
        for directory in ("scripts", "loghawk"):
            shutil.copytree(os.path.join(ROOT, directory), os.path.join(self.repo, directory),
                            dirs_exist_ok=True)

    def run_check(self, script, *args):
        return subprocess.run([sys.executable, os.path.join(self.repo, "scripts", script)] + list(args),
                              cwd=self.repo, capture_output=True, text=True)

    def test_the_committed_tree_passes(self):
        build = self.run_check("stamp_build.py", "--check")
        self.assertEqual(0, build.returncode, build.stdout + build.stderr)
        facts = self.run_check("stamp_facts.py", "--check")
        self.assertEqual(0, facts.returncode, facts.stdout + facts.stderr)

    def test_a_wrong_hash_for_one_served_file_is_refused_and_named(self):
        path = os.path.join(self.repo, "build.json")
        record = json.load(open(path, encoding="utf-8"))
        victim = sorted(record["files"])[0]
        record["files"][victim] = "0000000000000000"
        json.dump(record, open(path, "w", encoding="utf-8"), indent=2)
        result = self.run_check("stamp_build.py", "--check")
        self.assertNotEqual(0, result.returncode, "a planted per-file hash passed")
        self.assertIn(victim, result.stdout + result.stderr,
                      "the refusal does not name the file that was tampered with")

    def test_a_commit_that_is_not_in_the_repository_is_refused_and_named(self):
        path = os.path.join(self.repo, "facts.html")
        text = open(path, encoding="utf-8").read()
        planted = "0123456789abcdef0123456789abcdef01234567"
        replaced, count = __import__("re").subn(r"<code>[0-9a-f]{7,40}</code>",
                                                "<code>%s</code>" % planted[:12], text, count=1)
        self.assertEqual(1, count, "no commit citation to plant into")
        open(path, "w", encoding="utf-8").write(replaced)
        result = self.run_check("stamp_facts.py", "--check")
        self.assertNotEqual(0, result.returncode, "a citation of a commit that does not exist passed")
        self.assertIn(planted[:12], result.stdout + result.stderr,
                      "the refusal does not name the cited commit")


if __name__ == "__main__":
    unittest.main()
