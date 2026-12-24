"""The facts page has to agree with the results it cites.

check_rule_count.py guards the rule counts and check_results.py guards
eval/results.json itself; nothing compared the hand-written facts page against
that file, which is how BeaconHunter's page came to publish a false-positive
count its own results disagreed with. This does the same job here: read the
committed results, format the numbers the page claims, and fail when the page
says something else.
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def page_text() -> str:
    with open(os.path.join(ROOT, "facts.html"), encoding="utf-8") as fh:
        html = fh.read()
    text = re.sub(r"<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", text)


class FactsPageTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "eval", "results.json"), encoding="utf-8") as fh:
            self.results = json.load(fh)
        self.text = page_text()

    def test_every_suite_on_the_page_has_its_measured_numbers(self):
        missing = []
        for suite in self.results["suites"]:
            # Coverage suites carry no precision or F1; their counts are guarded
            # by scripts/check_rule_count.py and the ATT&CK matrix test.
            if suite.get("precision") is None or suite.get("f1") is None:
                continue
            claim = "precision %.4f, recall %.4f, F1 %.4f" % (
                suite["precision"], suite["recall"], suite["f1"])
            if claim not in self.text:
                missing.append("%s: %s" % (suite["name"], claim))
        self.assertEqual(missing, [], "facts page does not carry the measured numbers for: %s"
                         % "; ".join(missing))

    def test_the_rule_count_on_the_page_is_the_one_the_results_loaded(self):
        self.assertIn("%d rules" % self.results["rules_loaded"], self.text)

    def test_the_page_is_quotable(self):
        # stamp_facts refuses a page whose results say quotable false; this is the
        # same guard, so a test fails before a stamp ever could.
        self.assertTrue(self.results.get("quotable"), "eval/results.json is not quotable")


if __name__ == "__main__":
    unittest.main()
