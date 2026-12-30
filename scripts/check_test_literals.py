#!/usr/bin/env python3
"""A test must not assert a number that a committed measurement also publishes.

Seven times in one night a hand-typed copy of a measurement went stale: a pair in a
page, a rate in a doc, a total in a test. The test copies are the worst, because they
fail late - in CI, on a commit that has nothing to do with the number - and they read
as a broken guard rather than as a stale copy.

This is the sweep for that class in the test suite: a test that asserts a literal
which is also a published figure has to read the figure instead, or be listed here
with the reason it is genuinely a fixture and not a measurement.

    python3 scripts/check_test_literals.py [--write-nothing]
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "results", "figures.json")
TESTS = os.path.join(ROOT, "tests")

# A literal that is also a figure and is a fixture rather than a copy of it:
# (test file, literal, reason). Empty is the goal; an entry needs a reason that says
# why the number cannot move when the measurement moves.
ALLOWED = []

ASSERT = re.compile(r"assert(?:Equal|In|NotIn|True|False)\(\s*(\d[\d_]*(?:\.\d+)?)\s*[,)]")
NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")


def figure_numbers() -> dict:
    """Every number a published figure states, mapped to the figure's name."""
    with open(FIGURES, encoding="utf-8") as handle:
        data = json.load(handle)
    out = {}
    for figure in data.get("figures", []):
        value = str(figure.get("value", ""))
        for found in NUMBER.findall(value):
            plain = found.replace(",", "")
            if len(plain) >= 2:
                out.setdefault(plain, figure.get("name", ""))
    return out


def offenders() -> list:
    numbers = figure_numbers()
    allowed = {(path, literal) for path, literal, _ in ALLOWED}
    found = []
    for path in sorted(glob.glob(os.path.join(TESTS, "*.py"))):
        name = os.path.relpath(path, ROOT)
        text = open(path, encoding="utf-8").read()
        for match in ASSERT.finditer(text):
            literal = match.group(1).replace("_", "")
            if literal not in numbers:
                continue
            if (name, literal) in allowed:
                continue
            line = text[: match.start()].count("\n") + 1
            found.append((name, line, literal, numbers[literal]))
    return found


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] not in ([], []):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    problems = offenders()
    for name, line, literal, figure in problems:
        print("%s:%d asserts %s, which is the published figure %r: read the figure "
              "instead, or add it to ALLOWED with the reason it is a fixture"
              % (name, line, literal, figure), file=sys.stderr)
    if problems:
        print("\n%d test literal(s) restate a published figure" % len(problems), file=sys.stderr)
        return 1
    print("no test asserts a literal that a published figure also states")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
