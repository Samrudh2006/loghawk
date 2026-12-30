"""The rule-count check can repair what it finds, with the same knowledge.

Adding a rule used to mean hand-editing fourteen README sentences, eight documents
and a header SVG, and then finding eleven more things that depended on the number.
The check already knew every stale count and by how much; these tests hold the
--write half that applies that knowledge, so the repair cannot use a different
rule than the check that would catch it next time.
"""
import importlib.util
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def checker():
    path = os.path.join(ROOT, "scripts", "check_rule_count.py")
    spec = importlib.util.spec_from_file_location("check_rule_count", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RewriteTests(unittest.TestCase):
    def setUp(self):
        self.module = checker()
        self.counts = {"total": 71, "windows": 35}

    def test_a_stale_total_is_corrected(self):
        fixed, changes = self.module.rewrite("The engine ships 70 rules in JSON.", self.counts, 67)
        self.assertEqual(1, changes)
        self.assertIn("71 rules in JSON", fixed)

    def test_a_correct_sentence_is_left_alone(self):
        text = "The engine ships 71 rules in JSON."
        fixed, changes = self.module.rewrite(text, self.counts, 67)
        self.assertEqual(0, changes)
        self.assertEqual(text, fixed)

    def test_the_pinned_sentence_is_corrected_with_the_total(self):
        fixed, changes = self.module.rewrite("**67 of 70** pinned", self.counts, 67)
        self.assertEqual(1, changes)
        self.assertIn("67 of 71", fixed)

    def test_a_subset_sentence_is_not_rewritten_to_the_total(self):
        # "11 of the 35 Windows rules" names the windows count, not the total, and
        # rewriting it to 71 would be the repair inventing a fault.
        text = "11 of the 35 Windows rules fired"
        fixed, changes = self.module.rewrite(text, self.counts, 67)
        self.assertEqual(0, changes)
        self.assertEqual(text, fixed)

    def test_running_it_twice_changes_nothing_the_second_time(self):
        once, _ = self.module.rewrite("70 rules in JSON and 70 detection rules", self.counts, 67)
        twice, changes = self.module.rewrite(once, self.counts, 67)
        self.assertEqual(0, changes)
        self.assertEqual(once, twice)


class WriteModeTests(unittest.TestCase):
    def test_write_mode_changes_no_byte_of_a_correct_surface(self):
        # Compared by content rather than by git status: a working tree that already
        # carries uncommitted work is the normal state of this repository, and a test
        # that reads git status cannot tell my edits from the check's.
        module = checker()
        files = [os.path.join(ROOT, name) for name in module.FILES]
        before = {path: open(path, "rb").read() for path in files if os.path.exists(path)}
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts",
                                                              "check_rule_count.py"), "--write"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("rewrote 0 file(s)", result.stdout)
        after = {path: open(path, "rb").read() for path in files if os.path.exists(path)}
        changed = [path for path in before if before[path] != after.get(path)]
        self.assertEqual([], changed, "the check rewrote a surface that was already correct")


if __name__ == "__main__":
    unittest.main()
