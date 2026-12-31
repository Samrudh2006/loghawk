#!/usr/bin/env python3
"""A count that moves is explained against the previous commit, not against a memory.

ioctrace lost thirteen tests this afternoon: a new file was written with `cat >` to a path
that already held them, the suite ran, and every count guard agreed - because the tree was
self-consistent and results/test-count.json had been regenerated. The only thing that
noticed was a person, twenty minutes later, comparing a number against one they had worked
out in their head. A count that can only be compared to a remembered number is not a check.

This compares the committed count with the count at HEAD~1, which cannot be remembered
wrongly, and requires the commit message to name the movement in one line:

    tests: 719 -> 723 (+4: the exit-code guard's four cases)

Equal counts pass. A movement without that line fails and prints the delta, so the next
reader sees what changed rather than what someone expected.

    python3 scripts/check_test_count_delta.py
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COUNT_FILE = os.path.join("results", "test-count.json")
LINE = re.compile(r"^\s*tests:\s*(\d+)\s*->\s*(\d+)\s*(\(.*\))?\s*$", re.M)


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)


def count_at(rev: str):
    """The committed count at a revision, or None when the file or the revision is absent."""
    show = git("show", "%s:%s" % (rev, COUNT_FILE))
    if show.returncode != 0:
        return None
    try:
        return int(json.loads(show.stdout)["collected"])
    except (ValueError, KeyError, TypeError):
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rev", default="HEAD", help="the commit whose count is checked")
    args = parser.parse_args(argv)
    current = count_at(args.rev)
    if current is None:
        print("skip %s has no readable count at %s" % (COUNT_FILE, args.rev))
        return 3
    previous = count_at("%s^" % args.rev)
    if previous is None:
        print("skip there is no previous commit with a count (%s^ is absent or shallow), so "
              "the movement cannot be compared against anything but a memory" % args.rev)
        return 3
    if previous == current:
        print("test count: %d at %s and at %s^, unchanged" % (current, args.rev, args.rev))
        return 0
    message = git("log", "-1", "--format=%B", args.rev).stdout
    stated = [(int(a), int(b)) for a, b, _ in LINE.findall(message)]
    if (previous, current) in stated:
        print("test count: %d -> %d, and the commit names it" % (previous, current))
        return 0
    delta = current - previous
    print("FAIL the test count moved %d -> %d (%+d) between %s^ and %s and the commit does "
          "not say why" % (previous, current, delta, args.rev, args.rev), file=sys.stderr)
    for before, after in stated:
        print("     the commit states tests: %d -> %d" % (before, after), file=sys.stderr)
    print("     add a line to the commit message: tests: %d -> %d (%+d: what changed)"
          % (previous, current, delta), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
