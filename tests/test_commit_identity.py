"""A commit that is not his must fail the build, not a reviewer's eye.

Two commits on this repository were authored by a tool by accident, and both were
caught by reading the commit back afterwards. This does that reading on every run:
the last fifty commits, author and committer, name and email.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.check_commit_identity import (  # noqa: E402
    EMAIL,
    NAME,
    check_history,
    identity_problems,
    staged_identity,
)


def configured_identity() -> bool:
    """Whether this clone sets a git identity at all.

    On a machine that has one, the rule below is enforced. On a fresh clone that
    has never configured one there is nothing to enforce yet, and failing there is
    a false red for a reader who has not committed anything.
    """
    for key in ("user.name", "user.email"):
        result = subprocess.run(["git", "config", "--get", key], cwd=ROOT,
                                capture_output=True, text=True)
        if result.returncode != 0 or not result.stdout.strip():
            return False
    return True


class IdentityTests(unittest.TestCase):
    def test_the_commits_in_this_repository_are_his(self):
        problems = check_history(50)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_a_tool_name_is_caught(self):
        problems = identity_problems("Instinct Agent", "agent@instinct.com", "author", "abc1234")
        self.assertTrue(problems)
        self.assertIn("agent or a bot", " ".join(problems))

    def test_a_wrong_name_with_his_email_is_caught(self):
        problems = identity_problems("Sam Dwivedula", EMAIL, "committer")
        self.assertTrue(problems)

    def test_his_identity_passes(self):
        self.assertEqual(identity_problems(NAME, EMAIL, "author"), [])

    def test_the_identity_a_commit_would_use_now_is_his(self):
        """A clone with no identity configured is how the first one happened."""
        if not configured_identity():
            self.skipTest("this clone has no git identity configured, so there is no "
                          "identity for a commit to use yet: set git config user.name "
                          "and user.email, then this asserts the rule")
        problems = staged_identity()
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_hook_is_committed_and_executable(self):
        hook = os.path.join(ROOT, ".githooks", "pre-commit")
        self.assertTrue(os.path.exists(hook), "the pre-commit hook is missing")
        self.assertTrue(os.access(hook, os.X_OK), "the pre-commit hook is not executable")
        with open(hook, encoding="utf-8") as handle:
            self.assertIn("check_commit_identity.py", handle.read())


if __name__ == "__main__":
    unittest.main()
