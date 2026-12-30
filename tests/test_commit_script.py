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
import subprocess
import sys
import unittest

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


if __name__ == "__main__":
    unittest.main()
