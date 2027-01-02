"""A rate on the page has to carry the denominator that produced it, and the unit it counts.

96.259 per 1,000 was computed over 249,597 events while the record wrote lines: 250,000, which
gives 96.104. The rate was right, the record could not reproduce it, and the page printed a rate, a
count and a slice that were three different facts.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_rate_denominators as guard


class PageRates(unittest.TestCase):
    def test_a_rate_states_the_count_beside_it(self):
        found = guard.page_rates("Windows rules: 0.03 alerts per 1,000 events over 1,026,289 events.")
        self.assertEqual(found, [(0.03, "events", 1026289)])

    def test_a_rate_with_no_count_beside_it_has_no_denominator(self):
        found = guard.page_rates("That rate is 0.046 alerts per 1,000 events with no profile.")
        self.assertEqual(found, [(0.046, "events", None)])

    def test_the_rate_is_not_its_own_denominator(self):
        """The digits of the rate, and the 1,000 it is per, are not a count of anything."""
        found = guard.page_rates("A rate of 96.259 per 1,000 events.")
        self.assertEqual(found, [(96.259, "events", None)])

    def test_a_slice_of_lines_is_not_a_count_of_events(self):
        found = guard.page_rates("96.259 per 1,000 events over a 250,000-line slice.")
        self.assertEqual(found, [(96.259, "events", None)],
                         "a line count is not the denominator of a rate per 1,000 events")


class RecordRates(unittest.TestCase):
    def _walk(self, node):
        out = []
        guard._walk("f.json", node, "", out)
        return out

    def test_counts_nested_under_counts_are_read(self):
        found = self._walk({"alerts_per_1000_events": 1.8,
                            "counts": {"events": 39339, "alerts": 71}})
        self.assertEqual(found[0]["denominator"], ("events", 39339))
        self.assertEqual(found[0]["count"], ("alerts", 71))
        self.assertEqual(found[0]["unit"], "events")

    def test_a_floor_is_a_floor_and_not_a_measurement(self):
        found = self._walk({"alerts_per_1000_events_max": 2.0})
        self.assertTrue(found[0]["floor"])
        self.assertEqual(found[0]["unit"], "events")

    def test_a_unit_field_that_disagrees_with_the_key_is_caught(self):
        found = self._walk({"alerts_per_1000_lines": 96.259, "unit": "events",
                            "lines": 250000, "alerts": 24026})
        self.assertEqual(found[0]["unit"], "lines")
        self.assertEqual(found[0]["stated_unit"], "events")


class TheArithmetic(unittest.TestCase):
    def test_a_rate_is_its_own_counts(self):
        self.assertTrue(guard.same(96.259, 24026, 249597))
        self.assertFalse(guard.same(96.259, 24026, 250000),
                         "24,026 over 250,000 is 96.104, and that is the defect this found")

    def test_a_rate_over_no_denominator_is_never_same(self):
        self.assertFalse(guard.same(0.0, 0, 0))


class TheRealPage(unittest.TestCase):
    def test_every_rate_on_the_page_states_its_denominator(self):
        text = guard.visible_text(open(os.path.join(ROOT, "index.html"), encoding="utf-8").read())
        rates = guard.page_rates(text)
        self.assertGreaterEqual(len(rates), 4)
        missing = [rate for rate, _unit, denominator in rates if denominator is None]
        self.assertEqual(missing, [], "a rate with no denominator beside it is a red")
