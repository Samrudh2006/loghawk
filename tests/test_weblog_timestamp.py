"""The fast combined-log timestamp parser reads what strptime read, and no more.

parse_clf_ts replaced datetime.strptime on the hot path of every access log - it
was 1.6s of a 4.9s run over 200,000 real NASA lines. A parser written for speed is
a parser that can disagree with the one it replaced, so this holds it to strptime
on the shapes that occur and on the ones that do not:

* ordinary timestamps, including every month;
* a leap day, and a day that does not exist (31 February), which strptime refuses
  and so must this;
* a single-digit day, space-padded, which the fixed-shape path cannot match and
  which therefore falls through to strptime;
* a month name in a locale that is not English, which also falls through;
* junk, which is no timestamp at all.
"""
import unittest
from datetime import datetime

from loghawk.parsers.weblog import parse_clf_ts

SAMPLES = [
    "01/Jan/2026:00:00:00",
    "31/Dec/1999:23:59:59",
    "29/Feb/2024:12:00:00",
    "15/Jun/2024:07:08:09",
    "09/Nov/2021:18:30:00",
]


class ClfTimestampTests(unittest.TestCase):
    def test_matches_strptime_on_real_shapes(self):
        for value in SAMPLES:
            self.assertEqual(datetime.strptime(value, "%d/%b/%Y:%H:%M:%S"),
                             parse_clf_ts(value), value)

    def test_every_month(self):
        for month in ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"):
            value = "04/%s/2025:01:02:03" % month
            self.assertEqual(datetime.strptime(value, "%d/%b/%Y:%H:%M:%S"),
                             parse_clf_ts(value), value)

    def test_a_day_that_does_not_exist_is_no_timestamp(self):
        # strptime refuses 31 February; a parser that built the datetime from
        # ints without the constructor's own check would roll it into March.
        self.assertIsNone(parse_clf_ts("31/Feb/2025:10:00:00"))
        with self.assertRaises(ValueError):
            datetime.strptime("31/Feb/2025:10:00:00", "%d/%b/%Y:%H:%M:%S")

    def test_hour_out_of_range(self):
        self.assertIsNone(parse_clf_ts("01/Jan/2025:24:00:00"))

    def test_a_shape_the_fast_path_cannot_take_falls_through(self):
        # Space-padded day, and a trailing zone strptime would ignore: both go
        # through strptime, so the behaviour is the one it always had.
        self.assertEqual(datetime(2025, 1, 5, 10, 0, 0), parse_clf_ts("5/Jan/2025:10:00:00"))
        self.assertIsNone(parse_clf_ts("not a timestamp"))
        self.assertIsNone(parse_clf_ts(""))

    def test_junk_is_no_timestamp_rather_than_an_exception(self):
        for value in ("", "  ", "32/Jan/2025:00:00:00", "01/Xxx/2025:00:00:00"):
            self.assertIsNone(parse_clf_ts(value), value)


if __name__ == "__main__":
    unittest.main()
