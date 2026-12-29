"""The scoring page has to be the measurement, and the check has to be able to fail.

docs/SIGMA-SCORING.md is generated from results/sigma-scoring.json. A page that
drifts from its file is the same failure as a hand-typed number, so the check
compares the whole document, and this test proves the comparison notices a change
rather than passing on anything.
"""
import copy
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PATH = os.path.join(ROOT, "scripts", "render_sigma_scoring.py")
spec = importlib.util.spec_from_file_location("render_sigma_scoring", PATH)
render_sigma_scoring = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_sigma_scoring)

PAGE = os.path.join(ROOT, "docs", "SIGMA-SCORING.md")
SOURCE = os.path.join(ROOT, "results", "sigma-scoring.json")


PATH_SCORE = os.path.join(ROOT, "scripts", "score_sigma.py")
spec_score = importlib.util.spec_from_file_location("score_sigma_policy", PATH_SCORE)
score_sigma = importlib.util.module_from_spec(spec_score)
spec_score.loader.exec_module(score_sigma)


class SuppressionPolicyTests(unittest.TestCase):
    """The policy is chosen on one half and reported on the other, and that order matters."""

    def test_suppression_is_chosen_on_the_tuning_half_only(self):
        tune = {"win2022/a.evtx": {"events": 100, "alerts": ["R-1"] * 6 + ["R-2"]}}
        suppressed = score_sigma.suppression_list(tune, threshold=5)
        self.assertEqual(suppressed, ["R-1"])
        # R-2 is noisy on the reporting half in the real corpus, and it is not
        # suppressed, because the policy never looks at that half.
        self.assertNotIn("R-2", suppressed)

    def test_the_reporting_half_is_counted_without_the_suppressed_rules(self):
        report = {"Logs_Client/b.evtx": {"events": 100, "alerts": ["R-1"] * 6 + ["R-2"]}}
        summary = score_sigma.summarise(score_sigma.without(report, ["R-1"]))
        self.assertEqual(summary["alerts"], 1)
        self.assertEqual(summary["alerts_per_1000_events"], 10.0)
        self.assertEqual(score_sigma.summarise(report)["alerts"], 7)

    def test_a_rule_at_the_threshold_is_suppressed_and_one_below_is_not(self):
        tune = {"win2022/a.evtx": {"events": 10, "alerts": ["R-1"] * 5 + ["R-2"] * 4}}
        self.assertEqual(score_sigma.suppression_list(tune, threshold=5), ["R-1"])


class SigmaScoringPageTests(unittest.TestCase):
    def setUp(self):
        with open(SOURCE, encoding="utf-8") as handle:
            self.document = json.load(handle)
        with open(PAGE, encoding="utf-8") as handle:
            self.page = handle.read()

    def test_check_mode_accepts_the_committed_page(self):
        self.assertEqual(0, render_sigma_scoring.main(["--check"]))

    def test_the_page_is_what_the_scoring_renders(self):
        self.assertEqual(
            render_sigma_scoring.render(self.document, render_sigma_scoring.load_linux(),
                                        render_sigma_scoring.load_linux_attack()),
            self.page)

    def test_a_changed_alert_count_changes_the_page(self):
        # If this ever stops being true, the check above passes on anything.
        changed = copy.deepcopy(self.document)
        changed["benign"]["alerts"] = self.document["benign"]["alerts"] + 1
        self.assertNotEqual(
            render_sigma_scoring.render(changed, render_sigma_scoring.load_linux(),
                                        render_sigma_scoring.load_linux_attack()), self.page)

    def test_a_changed_linux_alert_count_changes_the_page(self):
        # The Linux section is rendered from its own result file; if this stops
        # being true the section is decoration and the page can lie about it.
        linux = render_sigma_scoring.load_linux()
        self.assertIsNotNone(linux, "results/linux-benign.json is missing")
        changed = copy.deepcopy(linux)
        changed["alerts"] = linux["alerts"] + 1
        self.assertNotEqual(
            render_sigma_scoring.render(self.document, changed,
                                        render_sigma_scoring.load_linux_attack()), self.page)

    def test_a_changed_attack_capture_count_changes_the_page(self):
        # The recall section is rendered from its own result file; a section that
        # does not move with its numbers is decoration.
        attack = render_sigma_scoring.load_linux_attack()
        self.assertIsNotNone(attack, "results/linux-attack.json is missing")
        changed = copy.deepcopy(attack)
        changed["captures_alerted"] = attack["captures_alerted"] + 1
        self.assertNotEqual(
            render_sigma_scoring.render(self.document, render_sigma_scoring.load_linux(),
                                        changed), self.page)

    def test_the_page_carries_the_numbers_the_figures_file_publishes(self):
        benign = self.document["benign"]
        self.assertIn("{:,.2f}".format(benign["alerts_per_1000_events"]), self.page)
        self.assertIn("%d of %d" % (self.document["attack"]["captures_with_an_alert"],
                                    self.document["attack"]["captures"]), self.page)

    def test_every_rule_that_fired_is_on_the_page(self):
        for row in self.document["benign"]["per_rule"]:
            if row["alerts"]:
                self.assertIn(row["rule"], self.page, row["rule"])


if __name__ == "__main__":
    unittest.main()
