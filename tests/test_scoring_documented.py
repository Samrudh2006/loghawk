"""The scoring formula in docs/ARCHITECTURE.md is the one the code computes.

The page printed the formula with the asset weight on the last term only, which a
reader implementing it would get wrong: a domain controller's alerts would outrank a
workstation's on one bonus instead of on the whole score. These cases are the
page's own examples, so the two cannot drift apart again.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk import scoring  # noqa: E402


class Documented(unittest.TestCase):
    def test_a_critical_detection_at_0_9_lands_at_81(self):
        self.assertEqual(81.0, scoring.score("critical", 0.9))
        self.assertEqual("P1", scoring.priority(scoring.score("critical", 0.9)))

    def test_the_asset_weight_multiplies_the_whole_sum(self):
        # 30 x 0.5 = 15, times 1.25 = 18.75, rounded to one decimal
        self.assertEqual(18.8, scoring.score("low", 0.5, asset_weight=1.25))
        # 30 x 1.0 + min(10, 2*log2(16)) = 38, times 1.25 = 47.5
        self.assertEqual(47.5, scoring.score("low", 1.0, count=16, asset_weight=1.25))

    def test_the_volume_bonus_caps_at_ten(self):
        self.assertEqual(30.0, scoring.score("low", 1.0, count=1))
        self.assertEqual(40.0, scoring.score("low", 1.0, count=1024))

    def test_the_distinct_entity_bonus_caps_at_eight(self):
        self.assertEqual(38.0, scoring.score("low", 1.0, distinct_entities=16))
        self.assertEqual(38.0, scoring.score("low", 1.0, distinct_entities=4096))

    def test_the_priority_bands_are_the_documented_floors(self):
        self.assertEqual("P1", scoring.priority(80))
        self.assertEqual("P2", scoring.priority(79.9))
        self.assertEqual("P2", scoring.priority(60))
        self.assertEqual("P3", scoring.priority(59.9))
        self.assertEqual("P3", scoring.priority(40))
        self.assertEqual("P4", scoring.priority(39.9))


if __name__ == "__main__":
    unittest.main()
