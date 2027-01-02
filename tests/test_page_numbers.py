import os
import subprocess
import sys
import tempfile
import unittest


class PageNumberTests(unittest.TestCase):
    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.page_path = os.path.join(self.root, "index.html")
        self.page = open(self.page_path, encoding="utf-8").read()

    def guard(self, page=None):
        cmd = [sys.executable, os.path.join(self.root, "scripts", "check_page.py")]
        if page:
            cmd += ["--page", page]
        return subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)

    def broken_page(self, broken):
        """Run the guard against a copy of the page, so a real page is never edited."""
        self.assertNotEqual(broken, self.page, "the break changed nothing: the check is untested")
        handle = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
        with handle:
            handle.write(broken)
        try:
            return self.guard(handle.name)
        finally:
            os.unlink(handle.name)

    def assert_fails(self, broken, expected):
        result = self.broken_page(broken)
        self.assertNotEqual(result.returncode, 0, "a broken page passed: " + expected)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_the_page_numbers_match_the_committed_run(self):
        result = self.guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_guard_fails_when_the_test_count_is_stale(self):
        """The page said 251 while the suite collected 256."""
        collected = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                                   cwd=self.root, capture_output=True, text=True)
        self.assertIn(str(self.count()), collected.stdout + collected.stderr)
        self.assert_fails(self.page.replace(f"<b>{self.count()}</b>", "<b>251</b>", 1), "tests")

    def count(self):
        import re
        out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                             cwd=self.root, capture_output=True, text=True)
        match = re.search(r"(\d+) tests? collected", out.stdout) or re.search(r"collected (\d+) items", out.stdout)
        return int(match.group(1))

    # The Wazuh row states a pair - rules exported of rules the engine carries - and two
    # different things can be true of it, so they are two tests with names that say which.
    #
    # This one is a TRIPWIRE, not a property: it asserts the pair the page states today, and it
    # is expected to be updated deliberately when the row's meaning changes (2026-12-30: 19 of
    # 34 became 34 of 35 when the row stopped counting rules and started counting rule groups;
    # 34 of 36 later the same day when LH-WIN-036 added the 36th Windows rule).
    # It exists so that a change to that row forces a person to look at it.
    def test_the_page_states_the_wazuh_pair_a_person_last_reviewed(self):
        self.assertIn("34 of 37", self.page,
                      "the Wazuh row changed; decide whether the new pair is right, then update "
                      "this constant - and leave the property test below alone")

    # This one is a PROPERTY and should never need touching: whatever pair the page states, the
    # guard must fail when that pair is wrong. It reads the pair from the page, so a deliberate
    # content change leaves it green and only a broken guard turns it red.
    def test_the_guard_fails_when_whatever_pair_the_page_states_moves(self):
        import re

        pair = re.search(r"Wazuh\s*(?:&middot;|·)\s*(\d+ of \d+)", self.page)
        self.assertIsNotNone(pair, "the Wazuh row no longer states a pair in the usual shape")
        stated = pair.group(1)
        first, rest = stated.split(" of ", 1)
        wrong = "%d of %s" % (int(first) + 1, rest)
        self.assert_fails(self.page.replace(stated, wrong, 1), "Wazuh")

    def test_the_guard_fails_on_a_number_no_committed_file_produces(self):
        # The probe used to be the literal 412, and the day the suite collected 412
        # tests the guard rightly accepted it and this test failed instead of the
        # code. The probe is now derived: a number the guard's own accounted set
        # does not contain.
        sys.path.insert(0, os.path.join(self.root, "scripts"))
        import check_page

        allowed = check_page.accounted_tokens(0, self.count())
        probe = 1000
        while str(probe) in allowed:
            probe += 1
        self.assertNotIn(str(probe), self.page)
        self.assert_fails(self.page.replace("Use now", "Use now %d" % probe, 1), str(probe))


    def test_the_guard_fails_when_the_alert_total_moves(self):
        self.assertIn("36 alerts in total", self.page)
        self.assert_fails(self.page.replace("36 alerts in total", "37 alerts in total", 1),
                          "alert total")

    def test_the_guard_fails_when_the_alert_rate_moves(self):
        self.assert_fails(self.page.replace("0.04 per 1,000", "0.05 per 1,000", 1), "alert rate")
    # --- the published files beside the page -----------------------------------------

    def broken_file(self, rel, old, new, expected):
        """Break one published file, run the guard, restore the file, assert it failed."""
        path = os.path.join(self.root, rel)
        original = open(path, encoding="utf-8").read()
        self.assertIn(old, original, "the break target is not in " + rel)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original.replace(old, new, 1))
            result = self.guard()
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
        self.assertNotEqual(result.returncode, 0, "a stale figure in %s passed" % rel)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_the_guard_fails_when_llms_txt_keeps_the_old_recall(self):
        """0.2804 was the recall before the request profile moved it to 0.9628."""
        self.broken_file("llms.txt", "recall 0.9628", "recall 0.2804", "no committed result produces")

    def test_the_guard_fails_when_the_console_keeps_the_old_recall(self):
        self.broken_file("console.html", '"value": "0.9628"', '"value": "0.2804"',
                         "no committed result produces")

    def test_the_guard_fails_when_a_published_file_keeps_the_old_payload_recall(self):
        # README prose is checked for percentages only, so the payload figure is
        # broken where it is quoted as a plain rate: llms.txt carries the same
        # number from the same results file.
        self.broken_file("llms.txt", "payload-bearing recall 0.9883",
                         "payload-bearing recall 0.6202", "no committed result produces")

    def test_the_guard_fails_when_a_decision_record_keeps_the_old_recall(self):
        self.broken_file("DECISIONS.md", "recall to 0.9628", "recall to 0.2804", "no committed result produces")

    def test_the_guard_fails_when_a_published_figure_is_dropped(self):
        self.broken_file("llms.txt", "F1 0.9810", "F1 0.981", "does not state 0.9810")


if __name__ == "__main__":
    unittest.main()
