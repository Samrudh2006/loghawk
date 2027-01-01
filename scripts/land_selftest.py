#!/usr/bin/env python3
"""Prove this lane's landing gate refuses, by planting the faults it exists to catch.

Adopted with the gate from soc-suite's docs/land-gate-handoff.md at 999514a. A gate nobody
has seen refuse is a gate nobody knows works, so each case here plants a fault, runs
scripts/land.py --dry-run through the real gate, and requires a refusal that names the
subject. Nothing is pushed: every run is --dry-run and every planted file is removed in a
finally.

    python3 scripts/land_selftest.py            # every case
    python3 scripts/land_selftest.py --case suite
    python3 scripts/land_selftest.py --case cannot-decide
    python3 scripts/land_selftest.py --case spelling

Exit 0 every case that ran was caught, 1 one was not, 3 the gate could not be run at all.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BREAK = os.path.join(ROOT, "tests", "test_land_selftest_break.py")
STUB = os.path.join(ROOT, "scripts", "check_quantity_phrases.py")
SKIP = os.path.join(ROOT, "scripts", "land_skip.json")


def run(*extra):
    done = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "land.py")]
                          + list(extra) + ["--dry-run", "selftest", "README.md"],
                          cwd=ROOT, capture_output=True, text=True)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def refusal(output: str) -> str:
    match = re.search(r"REFUSED: .*", output)
    return match.group(0) if match else ""


def suite_case() -> list:
    """A failing test must stop the landing, and be named as "the test suite"."""
    problems = []
    with open(BREAK, "w", encoding="utf-8") as handle:
        handle.write('"""Planted by scripts/land_selftest.py; removed in its finally."""\n\n\n'
                     'def test_the_landing_gate_refuses_a_red_suite():\n'
                     '    assert False, "planted by land_selftest"\n')
    try:
        code, output = run()
    finally:
        os.unlink(BREAK)
    if code != 1:
        problems.append("a failing suite did not stop the landing: land.py exited %d" % code)
    named = refusal(output)
    if "the test suite" not in named:
        problems.append("the refusal did not name the suite: %r" % named)
    if "gate run in" not in output:
        problems.append("the gate did not say which environment it ran in")
    if not problems:
        print("ok   a planted failing test stops the landing: %s" % named)
    return problems


def cannot_decide_case() -> list:
    """Exit 3 is cannot-decide: a refusal unless the lane declared the guard by name."""
    problems = []
    original = open(STUB, encoding="utf-8").read()
    stub = ('#!/usr/bin/env python3\n'
            '"""Planted by scripts/land_selftest.py: a guard that cannot decide."""\n'
            'import sys\n\n'
            'print("cannot decide - the instrument is missing, so nothing was measured")\n'
            'sys.exit(3)\n')
    try:
        with open(STUB, "w", encoding="utf-8") as handle:
            handle.write(stub)
        code, output = run()
    finally:
        with open(STUB, "w", encoding="utf-8") as handle:
            handle.write(original)
    if code != 1:
        problems.append("a guard that could not decide did not stop the landing: land.py exited %d"
                        % code)
    named = refusal(output)
    if "check_quantity_phrases" not in named:
        problems.append("the refusal did not name the guard that could not decide: %r" % named)
    if not problems:
        print("ok   a guard that could not decide stops the landing: %s" % named)
    return problems


def spelling_case() -> list:
    """A declaration written as `check_x.py` must defer `scripts/check_x.py`.

    Two spellings of one guard not comparing equal refuses a guard that is declared, which is
    how a lane switches a gate off.
    """
    problems = []
    original = open(SKIP, encoding="utf-8").read()
    data = json.loads(original)
    short = {(os.path.basename(name) if not name.startswith("_") else name): why
             for name, why in data.items()}
    try:
        with open(SKIP, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(short, indent=2) + "\n")
        code, output = run()
    finally:
        with open(SKIP, "w", encoding="utf-8") as handle:
            handle.write(original)
    if "not in this tree" in output:
        problems.append("a declaration written as a bare file name was read as a stale waiver")
    if code not in (0, 1):
        problems.append("land.py exited %d on a bare-name declaration" % code)
    if not problems:
        print("ok   a declaration spelled without its directory still defers its guard")
    return problems


CASES = {"suite": suite_case, "cannot-decide": cannot_decide_case, "spelling": spelling_case}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--case", choices=sorted(CASES), default="")
    args = parser.parse_args()
    problems = []
    for name, case in CASES.items():
        if args.case and name != args.case:
            continue
        problems.extend(case())
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
