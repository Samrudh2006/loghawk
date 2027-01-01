"""Every number quoted from the unseen-corpus run must be one eval/unseen.json produces.

The unseen-corpus figures - alerts per 1,000 events on NASA's logs, with and
without the shipped CSIC profile, and the per-rule counts behind them - are what
says what a profile costs on another application. They are three decimals, so the
rate sweep in check_page.py (four decimals and percentages) does not see them,
and they were free to drift when the measurement was regenerated.

This checks the phrases those numbers live in, not every number on the page:

* ``<n.nnn> alerts per 1,000`` in a published file must be a rate the committed
  run produces.
* ``9,498 of the 9,536`` style counts must be counts the run produces.

    python3 scripts/check_unseen_numbers.py
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNSEEN = os.path.join(ROOT, "eval", "unseen.json")
RESULTS = os.path.join(ROOT, "eval", "results.json")
PUBLISHED = ["index.html", "facts.html", "console.html", "llms.txt", "README.md",
             "docs/UNSEEN.md"]

# The rate is written two ways on the pages: "0.046 alerts per 1,000" and "95.837 per
# 1,000". The second form was unguarded, and the facts page carried 95.573 in it for a
# day after the profile measurement moved to 95.837.
RATE = re.compile(r"(\d{1,4}\.\d{1,3})\s*(?:\*\*)?\s*(?:alerts\s+)?per\s+1,000")
COUNTS = re.compile(r"(\d{1,3}(?:,\d{3})+)\s+of\s+the\s+(\d{1,3}(?:,\d{3})+)")


def _rates(block: dict, rates: set) -> None:
    """Every alerts-per-1,000 figure a result block can produce, at three decimals."""
    for key, value in block.items():
        if isinstance(key, str) and key.endswith("_per_1000_events") and isinstance(value, (int, float)):
            rates.add("%.3f" % value)
            rates.add(str(value))
    alerts, events = block.get("alerts"), block.get("events")
    if isinstance(alerts, (int, float)) and isinstance(events, (int, float)) and events:
        rates.add("%.3f" % (1000.0 * alerts / events))


def main() -> int:
    with open(UNSEEN, encoding="utf-8") as handle:
        data = json.load(handle)
    with open(RESULTS, encoding="utf-8") as handle:
        results = json.load(handle)
    profile = data.get("with_csic_profile") or {}
    rates = set()
    _rates(data, rates)
    _rates(profile, rates)
    for suite in results.get("suites") or []:
        _rates(suite, rates)
    rates.discard("None")
    counts = set()
    for block in (data, profile):
        for row in block.get("per_rule") or []:
            counts.add("%d" % row["alerts"])
            counts.add("{:,}".format(row["alerts"]))
        for key in ("alerts", "incidents", "events", "lines"):
            value = block.get(key)
            if isinstance(value, int):
                counts.add("%d" % value)
                counts.add("{:,}".format(value))

    failures, checks = [], 0
    # A required number that is null is a defect even when every page still agrees with every other
    # page: slice_lines was written as None by a `get` with the wrong scope and the suite stayed
    # green around it. The rate is a quotient, so the quantity it was computed over must be a number.
    for name, block in (("eval/unseen.json", data), ("with_csic_profile", profile)):
        # The denominator, under the name the record already gives it. slice_lines was a second
        # name for the same quantity and was written as null; a rate without its denominator is not
        # checkable, so the denominator is what the guard requires.
        for key in ("lines", "alerts_per_1000_events"):
            # Absent is a failure too: the field was added to the writer and the committed record
            # did not have it, and `continue` on a missing key is how a guard reports green while
            # the thing it guards is not there.
            value = block.get(key)
            checks += 1
            number = isinstance(value, (int, float)) and not isinstance(value, bool)
            whole = key != "lines" or isinstance(value, int)
            if not number or not whole or value <= 0:
                failures.append("%s states %s as %r; a measured quantity has to be a positive number"
                                % (name, key, value))
    for rel in PUBLISHED:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            failures.append("%s is missing" % rel)
            continue
        body = open(path, encoding="utf-8").read()
        for match in RATE.finditer(body):
            checks += 1
            if match.group(1) not in rates:
                failures.append("%s states %s alerts per 1,000 and eval/unseen.json produces %s"
                                % (rel, match.group(1), " / ".join(sorted(rates))))
        for match in COUNTS.finditer(body):
            checks += 1
            for value in match.groups():
                if value not in counts:
                    failures.append("%s states the count %s and eval/unseen.json does not produce it"
                                    % (rel, value))
    for failure in failures:
        print("FAIL " + failure)
    if failures:
        print("%d of %d checks failed" % (len(failures), checks))
        return 1
    print("unseen-corpus numbers match the committed run (%d checks)" % checks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
