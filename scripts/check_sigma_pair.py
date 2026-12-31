#!/usr/bin/env python3
"""The Sigma pair is one fact stated in four shapes; stamp all four from the summary.

index.html says it as "Sigma &middot; N/N", as "prints N rules, N documents, N parsed,
N converted", as "check_sigma_interop.py &middot; N rules", and as
"<b>N/N</b><span>rules parse as Sigma and convert</span>". Four copies of one number
kept in step by hand: when the rule set grew to 72 the first three were corrected and
the fourth was found by CI, a commit later.

    python3 scripts/check_sigma_pair.py --write
    python3 scripts/check_sigma_pair.py --check
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUMMARY = os.path.join(ROOT, "interop", "sigma", "sigma-summary.json")
INDEX = os.path.join(ROOT, "index.html")

# Each shape, with the group that carries the pair. The pair is always
# "<converted>/<rules>" except in the "prints" sentence, which states each count.
SHAPES = [
    (re.compile(r"(Sigma &middot; )(\d+)/(\d+)"), "pair"),
    (re.compile(r"(prints )(\d+)( rules, )(\d+)( documents, )(\d+)( parsed, )(\d+)( converted)"),
     "sentence"),
    (re.compile(r"(check_sigma_interop\.py &middot; )(\d+)( rules)"), "count"),
    (re.compile(r"(<b>)(\d+)/(\d+)(</b><span>rules parse as Sigma and convert</span>)"), "pair"),
]


def measured() -> tuple[int, int]:
    with open(SUMMARY, encoding="utf-8") as handle:
        data = json.load(handle)
    rules = int(data["rules"])
    converted = int(data["converted"])
    if rules != converted:
        # The page states one pair in three of the four shapes, so a conversion that
        # does not keep up with the rule count has no honest way to be written there.
        print("note: %d rules and %d converted; the page states them as a pair" % (rules, converted),
              file=sys.stderr)
    return rules, converted


def stamp(page: str, rules: int, converted: int) -> str:
    for pattern, kind in SHAPES:
        if not pattern.search(page):
            raise SystemExit("index.html has no %r shape left to stamp; a guard that "
                             "silently checks nothing is worse than none" % pattern.pattern)
        if kind == "sentence":
            page = pattern.sub(lambda m: "%s%d%s%d%s%d%s%d%s" % (
                m.group(1), converted, m.group(3), converted, m.group(5), converted,
                m.group(7), converted, m.group(9)), page, count=1)
        elif kind == "count":
            page = pattern.sub(lambda m: "%s%d%s" % (m.group(1), rules, m.group(3)), page, count=1)
        else:
            page = pattern.sub(lambda m: "%s%d/%d" % (m.group(1), converted, rules)
                               if m.lastindex == 3 else
                               "%s%d/%d%s" % (m.group(1), converted, rules, m.group(4)),
                               page, count=1)
    return page


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    rules, converted = measured()
    page = open(INDEX, encoding="utf-8").read()
    wanted = stamp(page, rules, converted)
    if args.write:
        if wanted != page:
            with open_atomic(INDEX, "w", encoding="utf-8") as handle:
                handle.write(wanted)
            print("index.html sigma pair stamped: %d/%d in four shapes" % (converted, rules))
        else:
            print("index.html sigma pair already %d/%d in four shapes" % (converted, rules))
        return 0
    if wanted != page:
        print("FAIL index.html states the Sigma pair in a shape the summary does not produce; "
              "run scripts/check_sigma_pair.py --write", file=sys.stderr)
        return 1
    print("index.html states the Sigma pair in all four shapes: %d/%d" % (converted, rules))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
