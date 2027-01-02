"""A row's figure must be compared with the file it names, and the case must be able to fail.

This guard had no test at all, so the proof that it could reject a stale row was a hand run.
Three things are asserted for every mutation, because "the guard said nothing" has three
causes and only all three assertions tell them apart: the value written is absent from the
source the guard reads, the source resolved rather than silently comparing nothing, and the
guard was green on the intact page first.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "shared", "check_readme_row_numbers.py")

PAGE_WITH_RULES = """# A page

| Run | Count | Read from |
| --- | --- | --- |
| Re-run, 72 rules (30 Dec 2026) | 11 | `data.json` |
"""

PAGE = """# A page

| Thing | Count | Read from |
| --- | --- | --- |
| Artefacts | 9 | `data.json` |
| Events | 1200 | `data.json` |
"""


def guard():
    spec = importlib.util.spec_from_file_location("check_readme_row_numbers", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Rows(unittest.TestCase):
    def setUp(self):
        self.repo = temp_dir()
        self.addCleanup(shutil.rmtree, self.repo, True)
        self.write("README.md", PAGE)
        self.write("data.json", json.dumps({"artefacts": 9, "events": 1200}) + "\n")

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def run_guard(self):
        return subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--ref", "WORKTREE"],
                              capture_output=True, text=True)

    def source_numbers(self):
        module = guard()
        return module.source_numbers(self.repo, "", "data.json", "", {}, "WORKTREE")

    def test_the_intact_page_passes(self):
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("2 number(s) checked", result.stdout)

    def test_a_single_digit_stale_row_is_rejected(self):
        numbers = self.source_numbers()
        self.assertIsNotNone(numbers, "the row's source did not resolve, so this case proves nothing")
        self.assertNotIn("7", numbers, "7 is in the source, so a mutation to it proves nothing")
        self.write("README.md", PAGE.replace("| Artefacts | 9 |", "| Artefacts | 7 |"))
        result = self.run_guard()
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("STALE", result.stdout)
        self.assertIn("Artefacts", result.stdout)
        self.assertNotIn("UNOWNED", result.stdout)

    def test_the_counter_example_value_is_absent_from_this_fixture_too(self):
        """8 proves nothing on the real page because its source carries 8; here it does not.

        The fixture states the absence out loud so the case cannot quietly become vacuous
        when the source grows, which is what happened to the real 9 -> 8 mutation.
        """
        numbers = self.source_numbers()
        self.assertNotIn("8", numbers)
        self.write("README.md", PAGE.replace("| Artefacts | 9 |", "| Artefacts | 8 |"))
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("STALE", result.stdout)

    def test_a_label_that_states_a_rule_count_is_compared_when_the_artefact_records_one(self):
        """A count the generator records is a claim; a count nothing records is not."""
        self.write("README.md", PAGE_WITH_RULES)
        self.write("data.json", json.dumps({"artefacts": 11, "loghawk_rules": 72}) + "\n")
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        unread = [line for line in result.stdout.splitlines() if "not compared, in row labels" in line]
        self.assertTrue(unread, result.stdout)
        self.assertNotIn("72", unread[0], "the recorded rule count should have been compared")

    def test_a_wrong_rule_count_in_a_label_is_rejected(self):
        self.write("README.md", PAGE_WITH_RULES.replace("72 rules", "70 rules"))
        self.write("data.json", json.dumps({"artefacts": 11, "loghawk_rules": 72}) + "\n")
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("the label states 70 rules", result.stdout)
        self.assertIn("records 72", result.stdout)

    def test_a_label_figure_the_artefact_does_not_record_is_reported_unread(self):
        self.write("README.md", PAGE_WITH_RULES.replace("72 rules", "72 things"))
        self.write("data.json", json.dumps({"artefacts": 11}) + "\n")
        result = self.run_guard()
        unread = [line for line in result.stdout.splitlines() if "not compared, in row labels" in line]
        self.assertTrue(unread, result.stdout)
        self.assertIn("72", unread[0], "a label figure nothing records must be named as unread")

    def test_the_label_figures_are_reported_as_unread(self):
        self.write("README.md", PAGE.replace("| Artefacts |", "| Artefacts 42 |"))
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("1 label figure(s) not compared", result.stdout)


if __name__ == "__main__":
    unittest.main()
