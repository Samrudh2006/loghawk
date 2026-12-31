"""results/figures.json is generated, and every figure resolves to its own file.

A citation reads this file at HEAD and needs no commit. That only works if the file
is true: each figure names the file that owns the number and the key inside it, and
this test re-resolves every one of them. It also runs `scripts/render_figures.py
--check`, which is how check_all reaches that generator without a separate guard.
"""
import json
import os
import re
import sys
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

    def test_the_published_values_are_the_ones_the_files_produce(self):
        """Derived, not remembered.

        These six were literals until a rule was added and "71" failed: the test
        restated a measurement, so it expired the moment the measurement moved. Every
        figure is now compared with the value render_figures resolves from the file
        that owns it.
        """
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import render_figures

        fresh = {figure["name"]: figure["value"] for figure in render_figures.build()["figures"]}
        for name, published in self.by_name.items():
            self.assertIn(name, fresh, "%s is published but no longer produced" % name)
            self.assertEqual(fresh[name], published["value"],
                             "%s: figures.json says %r, the file that owns it says %r"
                             % (name, published["value"], fresh[name]))

    def test_every_hub_label_is_unique_and_points_at_a_derivable_figure(self):
        """The hub reads these by name; two entries claiming one label is a coin toss."""
        labels = [figure["hub_name"] for figure in self.document["figures"] if figure.get("hub_name")]
        self.assertEqual(len(labels), len(set(labels)), labels)
        for figure in self.document["figures"]:
            if figure.get("hub_name"):
                self.assertTrue(figure["derivable"], figure["name"])
                self.assertTrue(figure["file"], figure["name"])

    def test_a_count_in_a_note_is_derived_from_the_run(self):
        """A note may not type a count the run already states.

        The ATT&CK rate's note read "68 alerts over 39,339 events" for a day after the run
        moved to 71: the sentence was a literal beside a number that was resolved, so the
        row had two writers and the hub copied the stale half verbatim. A note now fills
        its counts from the same block the value comes from, and this fails if one is
        typed back in.
        """
        for name, path, keys, note, _fmt, _hub in render_figures.FIGURES:
            with open(os.path.join(ROOT, path), encoding="utf-8") as handle:
                document = json.load(handle)
            parent = document
            for part in keys[0].split(".")[:-1]:
                parent = parent[int(part)] if isinstance(parent, list) else parent[part]
            block = parent.get("counts") if isinstance(parent, dict) and isinstance(parent.get("counts"), dict) else parent
            if not isinstance(block, dict):
                continue
            for field in ("alerts", "events", "events_parsed", "rules", "incidents"):
                if field not in block:
                    continue
                typed = re.search(r"\b\d[\d,]* " + field + r"\b", note)
                self.assertIsNone(typed, "%s: the note types %r; derive it from the run"
                                  % (name, typed.group(0) if typed else ""))

    def test_check_mode_accepts_the_committed_file(self):
        self.assertEqual(0, render_figures.main(["--check"]))


if __name__ == "__main__":
    unittest.main()
