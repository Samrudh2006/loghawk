"""The hero canvas is measured from what the page recorded, not from the canvas existing.

A canvas element on the page is not evidence that anything is drawn, and "it respects reduced
motion" is not evidence until the browser has been asked with the preference set. measure_hero.py
loads the page twice and reads data-webgl and data-webgl-frames; these hold the reader that turns a
dumped DOM into those two facts.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import measure_hero


class CanvasState(unittest.TestCase):
    def test_a_live_canvas_reports_its_context_and_frames(self):
        state = measure_hero.canvas_state(
            '<div><canvas id="heroField" class="hero-field" data-webgl="live" width="10" '
            'height="10" data-webgl-frames="12"></canvas></div>')
        self.assertEqual(state, {"present": True, "webgl": "live", "frames": 12})

    def test_a_canvas_that_never_started_reports_no_frames(self):
        state = measure_hero.canvas_state('<canvas id="heroField" data-webgl="unavailable"></canvas>')
        self.assertEqual(state["webgl"], "unavailable")
        self.assertIsNone(state["frames"])

    def test_no_canvas_at_all_is_not_a_pass(self):
        self.assertEqual(measure_hero.canvas_state("<main>nothing here</main>"),
                         {"present": False})

    def test_frames_are_read_as_a_number_and_not_as_a_string(self):
        state = measure_hero.canvas_state('<canvas id="heroField" data-webgl-frames="7">')
        self.assertEqual(state["frames"], 7)
        self.assertIsInstance(state["frames"], int)


class TheDesignGuardKeepsCannotDecide(unittest.TestCase):
    """A measuring instrument that is missing is 3, not a defect in the page."""

    def test_an_undecided_measurement_is_not_a_failure(self):
        import subprocess
        from unittest import mock
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import check_design_items
        codes = {"measure_design.py": 0, "measure_scroll.py": 0, "measure_hero.py": 3}
        with mock.patch.object(check_design_items, "run",
                               side_effect=lambda script: (codes[script], "")):
            self.assertEqual(check_design_items.main(), 3,
                             "no WebGL on this box is cannot-decide, not a broken page")

    def test_a_real_defect_is_still_a_failure(self):
        from unittest import mock
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import check_design_items
        codes = {"measure_design.py": 0, "measure_scroll.py": 1, "measure_hero.py": 3}
        with mock.patch.object(check_design_items, "run",
                               side_effect=lambda script: (codes[script], "")):
            self.assertEqual(check_design_items.main(), 1)
