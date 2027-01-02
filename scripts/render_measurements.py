#!/usr/bin/env python3
"""Write MEASUREMENTS.md: every rate the committed run states, with its source.

The SOC-suite hub publishes two loghawk rates, web recall 0.2804 and payload-bearing
recall 0.6202, and neither is a measurement: 0.2804 and 0.6202 are the recall figures from
before the request profile was loaded, and they survive in this repository only as the
values a guard is required to reject (scripts/check_page.py's comment, and the substituted
strings in tests/test_page_numbers.py). The hub read those literals and published them as
results.

The fix is not to argue about it in a chat: it is to give a downstream page one file whose
only job is to state the rates, generated from eval/results.json, so a citation has a
source that is a measurement and not a test fixture.

    python3 scripts/render_measurements.py --write
    python3 scripts/render_measurements.py --check
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join("eval", "results.json")
PAGE = os.path.join("MEASUREMENTS.md")


def rate(value) -> str:
    return "%.4f" % value


def rows(data: dict) -> list:
    """One row per published figure, taken from the suites in the committed run."""
    out = []
    for suite in data.get("suites", []):
        name = suite.get("name", "")
        if name.startswith("CSIC"):
            out += [
                ("CSIC 2010 web requests", "recall, held-out half", rate(suite["recall"]),
                 "%d of %d held-out attack requests" % (suite["tp"], suite["tp"] + suite["fn"])),
                ("CSIC 2010 web requests", "precision, held-out half", rate(suite["precision"]),
                 "%d false positives" % suite["fp"]),
                ("CSIC 2010 web requests", "F1, held-out half", rate(suite["f1"]),
                 "from the recall and precision above"),
                ("CSIC 2010 web requests", "payload-bearing recall",
                 rate(suite["payload_bearing_recall"]),
                 "%d of %d attacks that carry a payload"
                 % (suite["payload_bearing_detected"], suite["payload_bearing_attacks"])),
                ("CSIC 2010 web requests", "normal-traffic false-positive rate",
                 rate(suite["normal_test_flag_rate"]),
                 "%d of %d normal test requests"
                 % (suite["normal_test_flagged"], suite["normal_test_requests"])),
            ]
        elif name.startswith("HDFS"):
            out += [
                ("LogHub HDFS baseline", "recall", rate(suite["recall"]),
                 "%d of %d anomalous test blocks" % (suite["tp"], suite["tp"] + suite["fn"])),
                ("LogHub HDFS baseline", "precision", rate(suite["precision"]),
                 "%d false positives on %d normal test blocks" % (suite["fp"], suite["tn"])),
                ("LogHub HDFS baseline", "F1", rate(suite["f1"]), "from the two above"),
            ]
        elif name.startswith("MITRE"):
            out += [
                ("MITRE ATT&CK captures", "technique coverage", rate(suite["coverage"]),
                 suite.get("detail", "")),
                ("MITRE ATT&CK captures", "alerts per 1,000 events",
                 "%.1f" % suite["alerts_per_1000_events"], suite.get("detail", "")),
            ]
        elif name.startswith("Held-out"):
            out += [
                ("Held-out ATT&CK techniques", "coverage", rate(suite["coverage"]),
                 "no rule was written for these; " + suite.get("detail", "")),
                ("Held-out ATT&CK techniques", "alerts per 1,000 events",
                 "%.1f" % suite["alerts_per_1000_events"], suite.get("detail", "")),
            ]
        elif name.startswith("Windows"):
            out += [
                ("Windows benign corpus", "alerts per 1,000 events",
                 "%.2f" % suite["alerts_per_1000_events"],
                 "%d alerts over %d events" % (suite["alerts"], suite["events"])),
                ("Windows benign corpus", "rules fired",
                 "%d of %d" % (suite["rules_fired"], suite["rules_in_family"]),
                 "every alert on this corpus is a false positive by construction"),
            ]
    return out


def build() -> str:
    with open(os.path.join(ROOT, RESULTS), encoding="utf-8") as handle:
        data = json.load(handle)
    lines = [
        "# Measurements",
        "",
        "Every rate this project states, with the file it comes from. Cite this file rather",
        "than a page: the pages are prose and change, this table is generated from the run.",
        "",
        "Source: `%s`, written by `python3 -m eval.run_eval` at %s, rules sha256 `%s`."
        % (RESULTS, data.get("generated_at", "an unrecorded time"),
           (data.get("rules_sha256") or "unrecorded")[:16]),
        "",
        "| suite | metric | value | what the value counts |",
        "| --- | --- | --- | --- |",
    ]
    for suite, metric, value, note in rows(data):
        lines.append("| %s | %s | %s | %s |" % (suite, metric, value, note.replace("|", "/")))
    lines += [
        "",
        "## Why the ATT&CK alert rate moved",
        "",
        "The rate fell from 1.8 to 1.3 alerts per 1,000 events between the 18-scenario run",
        "and the 20-scenario run of 2 Jan 2027, and that is the corpus's character changing",
        "rather than the tool getting quieter. The two captures added that day are 19,332",
        "events for 7 alerts (`T1048.003`, a DNS tunnel) and 10 events for 1 (`T1071.004`,",
        "the same technique with a label under the protocol limit). They add 19,342 events",
        "and 8 alerts to the denominator and the numerator at very different rates, so the",
        "ratio falls even though both captures are detected. Compare the two rates only",
        "with that in mind.",
        "",
        "## Numbers in this repository that are not measurements",
        "",
        "`tests/test_page_numbers.py` substitutes stale figures into published files and",
        "requires the guard to reject them, and `scripts/check_page.py` names two of those",
        "figures in a comment. They are the recall from before the CSIC request profile was",
        "loaded, kept as the negative case, and they are deliberately not measurements. Any",
        "figure in this repository that is not in the table above is one of those fixtures.",
        "",
        "Regenerate this file with `python3 scripts/render_measurements.py --write`.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    parser.add_argument("--out", default=None,
                        help="the page to compare against (default: the committed one)")
    args = parser.parse_args(argv)

    fresh = build()
    path = args.out or os.path.join(ROOT, PAGE)
    if args.write:
        with open_atomic(path, "w", encoding="utf-8") as handle:
            handle.write(fresh)
        print("wrote %s (%d lines)" % (PAGE, fresh.count("\n")))
        return 0
    if not os.path.exists(path):
        print("FAIL %s does not exist; run --write" % PAGE)
        return 1
    with open(path, encoding="utf-8") as handle:
        committed = handle.read()
    if committed == fresh:
        print("ok   %s matches %s" % (PAGE, RESULTS))
        return 0
    for number, (left, right) in enumerate(zip(committed.splitlines(), fresh.splitlines()), 1):
        if left != right:
            print("FAIL %s line %d does not match the run" % (PAGE, number))
            print("     committed: %s" % left[:160])
            print("     run:       %s" % right[:160])
            break
    else:
        print("FAIL %s has %d lines, the run writes %d"
              % (PAGE, len(committed.splitlines()), len(fresh.splitlines())))
    print("     run python3 scripts/render_measurements.py --write")
    return 1


if __name__ == "__main__":
    sys.exit(main())
