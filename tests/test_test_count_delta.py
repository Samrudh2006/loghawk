"""The suite count is checked against the previous commit, not against a remembered number.

A count that only agrees with the tree it was generated from cannot notice tests that were
lost while the tree stayed self-consistent: the file that held them was overwritten, the
suite ran, the count was regenerated, and everything agreed. The comparison that notices is
the one against HEAD~1, because nobody has to remember it.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_test_count_delta.py")


class Delta(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "scripts"))
        os.makedirs(os.path.join(self.root, "results"))
        shutil.copyfile(SCRIPT, os.path.join(self.root, "scripts", "check_test_count_delta.py"))
        self.git = ["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@e.invalid"]
        subprocess.run(["git", "init", "-q", "-b", "main", self.root], check=True,
                       capture_output=True)

    def count(self, value):
        with open(os.path.join(self.root, "results", "test-count.json"), "w",
                  encoding="utf-8") as handle:
            json.dump({"collected": value}, handle)

    def commit(self, message):
        subprocess.run(self.git + ["add", "-A"], check=True, capture_output=True)
        subprocess.run(self.git + ["commit", "-qm", message, "--allow-empty"], check=True,
                       capture_output=True)

    def run_guard(self):
        return subprocess.run([sys.executable,
                               os.path.join(self.root, "scripts", "check_test_count_delta.py")],
                              capture_output=True, text=True)

    def test_an_unchanged_count_passes(self):
        self.count(719)
        self.commit("first")
        self.count(719)
        self.commit("no change")
        self.assertEqual(0, self.run_guard().returncode)

    def test_a_movement_the_commit_does_not_name_fails(self):
        self.count(730)
        self.commit("first")
        self.count(717)
        self.commit("a file was written over another")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("730 -> 717 (-13)", result.stderr)

    def test_a_movement_the_commit_names_passes(self):
        self.count(719)
        self.commit("first")
        self.count(723)
        self.commit("four more cases\n\ntests: 719 -> 723 (+4: the exit-code guard's cases)")
        self.assertEqual(0, self.run_guard().returncode)

    def test_a_named_movement_that_is_not_the_real_one_fails(self):
        self.count(719)
        self.commit("first")
        self.count(706)
        self.commit("thirteen lost\n\ntests: 719 -> 723 (+4: the wrong line)")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("the commit states tests: 719 -> 723", result.stderr)

    def test_a_reason_wrapped_across_two_lines_passes(self):
        # The commit that first met this guard wrote its explanation as "tests: 732 -> 738
        # (six cases ..." wrapped onto the next line, and the one-line pattern read that as
        # no explanation: a guard red on a movement the message accounted for.
        self.count(719)
        self.commit("first")
        self.count(723)
        self.commit("four more cases\n\ntests: 719 -> 723 (four cases on the exit-code\n"
                    "guard, each against a tree it builds)")
        self.assertEqual(0, self.run_guard().returncode)

    def test_the_because_form_passes(self):
        self.count(719)
        self.commit("first")
        self.count(723)
        self.commit("four more cases\n\ntests: 719 -> 723 because the exit-code guard "
                    "brought four cases")
        self.assertEqual(0, self.run_guard().returncode)

    def test_the_stated_delta_is_not_compared(self):
        # The delta in brackets is the author's arithmetic; the movement and the reason are
        # what the guard is about, and refusing a message over a wrong bracket refuses one
        # that says why.
        self.count(719)
        self.commit("first")
        self.count(723)
        self.commit("four more cases\n\ntests: 719 -> 723 (+9: the exit-code guard's cases)")
        self.assertEqual(0, self.run_guard().returncode)

    def test_numbers_with_no_reason_fail_in_one_line(self):
        self.count(719)
        self.commit("first")
        self.count(723)
        self.commit("four more cases\n\ntests: 719 -> 723")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, len(result.stderr.strip().splitlines()),
                         "a guard's failure has to survive a runner that prints its last line")
        self.assertIn("719 -> 723", result.stderr)
        self.assertIn("because", result.stderr)

    def test_the_failure_line_names_the_shape_and_the_delta(self):
        self.count(730)
        self.commit("first")
        self.count(717)
        self.commit("a file was written over another")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, len(result.stderr.strip().splitlines()))
        self.assertIn("-13", result.stderr)
        self.assertIn("tests: 730 -> 717 because", result.stderr)

    def test_no_previous_commit_is_cannot_decide(self):
        self.count(719)
        self.commit("first")
        result = self.run_guard()
        self.assertEqual(3, result.returncode)
        self.assertIn("skip", result.stdout)


if __name__ == "__main__":
    unittest.main()
