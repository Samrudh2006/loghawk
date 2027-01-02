"""The commit path pins the identity and runs the checks itself.

The environment injects core.hooksPath=/dev/null through GIT_CONFIG_PARAMETERS, so
the pre-commit hook is dead unless the commit command re-enables it with a later -c
on the same command line. Measured here, not assumed: `git config --get
core.hooksPath` returns /dev/null, and a commit that passes
`-c core.hooksPath=.githooks` prints the hook's own lines. So the hook works when
named and silently does nothing when forgotten, which is why the commit path is a
script rather than a habit.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "commit.sh")


def read_script():
    with open(SCRIPT, encoding="utf-8") as handle:
        return handle.read()


class CommitScriptTests(unittest.TestCase):
    def test_the_script_pins_both_identities_in_the_environment(self):
        text = read_script()
        for name in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME",
                     "GIT_COMMITTER_EMAIL"):
            self.assertRegex(text, r"export [^\n]*%s=" % name,
                             "%s is not pinned, so it can still be typed wrong" % name)

    def test_the_script_names_the_hooks_path_itself(self):
        self.assertIn("-c core.hooksPath=.githooks", read_script(),
                      "the commit would run without the hook, silently")

    def test_the_script_runs_the_two_checks_before_committing(self):
        text = read_script()
        self.assertIn("check_commit_identity.py --staged-identity", text)
        self.assertIn("check_staged.py --intends", text)

    def test_the_script_reads_the_commit_back(self):
        self.assertIn("git log -1 --format", read_script(),
                      "a commit nobody reads back is a commit whose identity is assumed")

    def test_a_wrong_identity_is_refused_with_the_value_named(self):
        environment = dict(os.environ)
        environment.update({"GIT_AUTHOR_NAME": "Instinct Agent",
                            "GIT_AUTHOR_EMAIL": "agent@example.invalid"})
        result = subprocess.run([sys.executable,
                                 os.path.join(ROOT, "scripts", "check_commit_identity.py"),
                                 "--staged-identity"],
                                cwd=ROOT, capture_output=True, text=True, env=environment)
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("agent@example.invalid", result.stdout + result.stderr)
        self.assertIn("Instinct Agent", result.stdout + result.stderr)

    def test_the_script_proves_it_can_push_before_committing(self):
        """A commit that cannot be pushed exists only here, which is the one state not allowed."""
        text = read_script()
        self.assertIn("scripts/check_push_access.sh", text)
        self.assertIn("--no-push-check", text)
        # The check must run before the commit, not after it.
        self.assertLess(text.index("check_push_access.sh"), text.index("core.hooksPath=.githooks commit"),
                        "the push check runs after the commit it was meant to prevent")


class PushAccessTests(unittest.TestCase):
    """The preflight, measured against real remotes: one that accepts and one that cannot."""

    SCRIPT = os.path.join(ROOT, "scripts", "check_push_access.sh")

    def repo(self, remote=None):
        directory = temp_dir()
        self.addCleanup(shutil.rmtree, directory, True)
        git = ["git", "-C", directory, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(git + ["init", "-q", "-b", "main"], check=True, capture_output=True)
        with open(os.path.join(directory, "file.txt"), "w", encoding="utf-8") as handle:
            handle.write("x")
        subprocess.run(git + ["add", "file.txt"], check=True, capture_output=True)
        subprocess.run(git + ["commit", "-qm", "first"], check=True, capture_output=True)
        if remote:
            subprocess.run(git + ["remote", "add", "origin", remote], check=True, capture_output=True)
        return directory

    def check(self, directory):
        return subprocess.run(["sh", self.SCRIPT], cwd=directory, capture_output=True, text=True)

    def test_a_remote_that_accepts_the_push_passes(self):
        bare = temp_dir()
        self.addCleanup(shutil.rmtree, bare, True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", bare], check=True,
                       capture_output=True)
        result = self.check(self.repo(bare))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("would accept", result.stdout)

    def test_a_remote_that_refuses_the_push_is_a_refusal(self):
        result = self.check(self.repo(os.path.join(tempfile.gettempdir(), "no-such-remote.git")))
        self.assertEqual(3, result.returncode, result.stdout + result.stderr)
        self.assertIn("cannot prove write access", result.stderr)

    def test_a_remote_that_is_ahead_is_refused_before_the_commit(self):
        """A push rejected for being behind is the same corner as one that cannot authenticate."""
        bare = temp_dir()
        self.addCleanup(shutil.rmtree, bare, True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", bare], check=True,
                       capture_output=True)
        mine = self.repo(bare)
        other = temp_dir()
        self.addCleanup(shutil.rmtree, other, True)
        subprocess.run(["git", "clone", "-q", bare, other], check=True, capture_output=True)
        git = ["git", "-C", other, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        with open(os.path.join(other, "theirs.txt"), "w", encoding="utf-8") as handle:
            handle.write("another lane\n")
        subprocess.run(git + ["add", "theirs.txt"], check=True, capture_output=True)
        subprocess.run(git + ["commit", "-qm", "another lane"], check=True, capture_output=True)
        subprocess.run(git + ["push", "-q", "origin", "HEAD:refs/heads/main"], check=True,
                       capture_output=True)
        result = self.check(mine)
        self.assertEqual(4, result.returncode, result.stdout + result.stderr)
        self.assertIn("could not be pushed", result.stderr)

    def test_a_repository_with_no_remote_is_not_a_refusal(self):
        result = self.check(self.repo())
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("nowhere to push", result.stdout)


if __name__ == "__main__":
    unittest.main()
