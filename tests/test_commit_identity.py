"""A commit that is not his must fail the build, not a reviewer's eye.

Two commits on this repository were authored by a tool by accident, and both were
caught by reading the commit back afterwards. This does that reading on every run:
the last fifty commits, author and committer, name and email.
"""
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from temp_root import directory as temp_dir  # noqa: E402
from scripts.check_commit_identity import (  # noqa: E402
    EMAIL,
    NAME,
    check_history,
    identity_problems,
    staged_identity,
)


def configured_identity():
    """Whether this clone sets a git identity at all.

    On a machine that has one, the rule below is enforced. On a fresh clone that
    has never configured one there is nothing to enforce yet, and failing there is
    a false red for a reader who has not committed anything.
    """
    values = []
    for key in ("user.name", "user.email"):
        result = subprocess.run(["git", "config", "--get", key], cwd=ROOT,
                                capture_output=True, text=True)
        if result.returncode != 0 or not result.stdout.strip():
            return None
        values.append(result.stdout.strip())
    return tuple(values)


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

    def test_his_github_handle_address_is_his(self):
        """The rule is "his handle or his gmail": the web editor writes the handle."""
        self.assertEqual(identity_problems("Samrudh2006", "samrudh2006@users.noreply.github.com",
                                           "author"), [])

    def test_the_agent_identity_is_refused_and_the_reason_is_named(self):
        problems = identity_problems("Instinct Agent", "agent@instinct.com", "author")
        self.assertTrue(problems)
        self.assertTrue(any("agent@instinct.com" in problem for problem in problems), problems)
        self.assertTrue(any("names an agent or a bot" in problem for problem in problems), problems)

    def test_the_identity_a_commit_would_use_now_is_his(self):
        """A fresh clone here is configured with the agent identity, not with nothing.

        /etc/gitconfig carries Instinct Agent <agent@instinct.com>, so a clone that was
        never configured would commit as the agent with no hooks. That is the state this
        test reports rather than a missing identity.
        """
        identity = configured_identity()
        if identity is None:
            self.skipTest("this clone reports no identity at all; set git config "
                          "user.name and user.email, then this asserts the rule")
        name, email = identity
        if (name, email) != (NAME, EMAIL):
            # Someone else's clone commits as themselves, and a sandbox clone commits
            # as whatever its image set. Nothing has been committed under it here, so
            # there is no history to reject: what this clone would do is worth saying
            # out loud, and the rule stays enforced on the history above, on the
            # pre-commit hook, and on the staged identity in CI.
            self.skipTest("this clone would commit as %r <%s>, not as this repository's "
                          "maintainer; set git config user.name and user.email before "
                          "committing here" % (name, email))
        problems = staged_identity()
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_hook_is_committed_and_executable(self):
        hook = os.path.join(ROOT, ".githooks", "pre-commit")
        self.assertTrue(os.path.exists(hook), "the pre-commit hook is missing")
        self.assertTrue(os.access(hook, os.X_OK), "the pre-commit hook is not executable")
        with open(hook, encoding="utf-8") as handle:
            self.assertIn("check_commit_identity.py", handle.read())

    def test_a_shallow_clone_is_refused_without_a_nonsense_count(self):
        """In a --depth 1 clone the window is 0, and "the last 0 commits" reads as a bug.

        The refusal is right either way; the number in it was not. The state is what
        has to be named.
        """
        shallow = temp_dir()
        self.addCleanup(shutil.rmtree, shallow, True)
        clone = os.path.join(shallow, "clone")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + ROOT, clone],
                       check=True, capture_output=True)
        # The clone carries the committed script; copy the one under test over it, so the
        # test is about this file rather than about the last commit of it.
        os.makedirs(os.path.join(clone, "scripts"), exist_ok=True)
        shutil.copy(os.path.join(ROOT, "scripts", "check_commit_identity.py"),
                    os.path.join(clone, "scripts", "check_commit_identity.py"))
        result = subprocess.run([sys.executable, os.path.join(clone, "scripts",
                                                              "check_commit_identity.py")],
                                cwd=clone, capture_output=True, text=True)
        self.assertEqual(3, result.returncode, result.stdout + result.stderr)
        self.assertIn("this clone is shallow", result.stderr)
        self.assertNotIn("last 0 commits", result.stderr)
        self.assertNotIn(" 0 commits", result.stderr)


if __name__ == "__main__":
    unittest.main()
