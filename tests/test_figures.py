"""results/figures.json is generated, and every figure resolves to its own file.

A citation reads this file at HEAD and needs no commit. That only works if the file
is true: each figure names the file that owns the number and the key inside it, and
this test re-resolves every one of them. It also runs `scripts/render_figures.py
--check`, which is how check_all reaches that generator without a separate guard.
"""
import json
import os
import unittest

from scripts import render_figures

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Figures(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "figures.json"), encoding="utf-8") as handle:
            self.document = json.load(handle)
        self.by_name = {figure["name"]: figure for figure in self.document["figures"]}

    def test_the_committed_file_is_what_the_generator_produces(self):
        self.assertEqual(render_figures.build(), self.document)

    def test_every_derivable_figure_resolves_to_its_own_file(self):
        for figure in self.document["figures"]:
            if not figure["derivable"]:
                continue
            self.assertTrue(figure["keys"], figure["name"])
            with open(os.path.join(ROOT, figure["file"]), encoding="utf-8") as handle:
                document = json.load(handle)
            values = [render_figures.resolve(document, key) for key in figure["keys"]]
            # One key resolves to a scalar, several resolve to the list in key order. A
            # counted figure ("0 of 11") carries the counts it was built from, so it is
            # checked by re-counting rather than by comparing the printed string.
            if figure["value"].count(" of ") == 1:
                detected, total = figure["computed"]
                self.assertEqual(total, len(values[0]), figure["name"])
                self.assertEqual(detected, sum(1 for row in values[0] if row.get("detected")),
                                 figure["name"])
                continue
            expected = values[0] if len(values) == 1 else values
            self.assertEqual(expected, figure["computed"], figure["name"])

    def test_a_figure_that_cannot_be_derived_says_why(self):
        for figure in self.document["figures"]:
            if figure["derivable"]:
                self.assertIsNotNone(figure["file"], figure["name"])
            else:
                self.assertIsNone(figure["file"], figure["name"])
                self.assertGreater(len(figure["note"]), 40, figure["name"])

    def test_the_published_values_are_the_ones_the_pages_print(self):
        self.assertEqual("71", self.by_name["Rules in the rule set"]["value"])
        self.assertEqual("1.000", self.by_name["CSIC precision"]["value"])
        self.assertEqual("0.9628", self.by_name["CSIC recall"]["value"])
        self.assertEqual("39,339", self.by_name["ATT&CK capture events"]["value"])
        self.assertEqual("105,859", self.by_name["Parse throughput, lines per second"]["value"])
        self.assertEqual("0.000", self.by_name["Held-out technique coverage"]["value"])

    def test_every_hub_label_is_unique_and_points_at_a_derivable_figure(self):
        """The hub reads these by name; two entries claiming one label is a coin toss."""
        labels = [figure["hub_name"] for figure in self.document["figures"] if figure.get("hub_name")]
        self.assertEqual(len(labels), len(set(labels)), labels)
        for figure in self.document["figures"]:
            if figure.get("hub_name"):
                self.assertTrue(figure["derivable"], figure["name"])
                self.assertTrue(figure["file"], figure["name"])

    def test_check_mode_accepts_the_committed_file(self):
        self.assertEqual(0, render_figures.main(["--check"]))


if __name__ == "__main__":
    unittest.main()
