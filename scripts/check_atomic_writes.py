#!/usr/bin/env python3
"""No writer may truncate a committed artefact in place.

Every page, result and ticket in this repository is written by a script. A plain
``open(path, "w")`` truncates the target first and then fills it, so a run that
dies between the two - a full disk, a killed process, a traceback halfway through
a page - leaves a short file where a complete one used to be. The page is served
from git, so the damage arrives as a commit whose number is wrong rather than as
a file that is obviously broken, and the next --check reports a disagreement
about a number instead of a truncated write.

``loghawk/atomic_io.open_atomic`` writes to a temporary file in the same directory
and renames it over the target on a clean close, so a reader sees the old file or
the new one and never a half of either. This walks every module that writes into
the repository and fails on a write-mode ``open``.

    python3 scripts/check_atomic_writes.py
"""
from __future__ import annotations

import argparse
import glob
import io
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Directories that write committed artefacts. tests/ is left out on purpose: a test
# writes to a temporary directory it owns and reads the file back in the same
# process, so there is no reader to protect and no artefact to truncate.
SCANNED = ["scripts", "eval", "loghawk", "docs/build_charts.py"]

# The module that implements the atomic write, and the one file that may name a
# write-mode open because it is the thing being wrapped.
EXEMPT = {"loghawk/atomic_io.py"}

WRITE_OPEN = re.compile(r'(?<![\w.])open\((?P<args>[^\n]*?),\s*"(?P<mode>wb?)"')


def files(root: str):
    for entry in SCANNED:
        path = os.path.join(root, entry)
        if os.path.isdir(path):
            for found in sorted(glob.glob(os.path.join(path, "*.py"))):
                yield found
        elif os.path.exists(path):
            yield path


def scan(root: str = ROOT):
    """Every in-place write-mode open() under the scanned paths, as (path, line, text)."""
    found = []
    for path in files(root):
        relative = os.path.relpath(path, root)
        if relative in EXEMPT:
            continue
        text = open(path, encoding="utf-8").read()
        # A docstring that quotes the pattern is documentation, not a writer.
        quoted = set()
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.STRING and token.end[0] > token.start[0]:
                    quoted.update(range(token.start[0], token.end[0] + 1))
        except (tokenize.TokenError, IndentationError):
            quoted = set()
        for number, line in enumerate(text.splitlines(), 1):
            if number in quoted:
                continue
            if WRITE_OPEN.search(line) and "open_atomic" not in line:
                found.append((relative, number, line.strip()))
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=ROOT, help="tree to scan (default: this repository)")
    args = parser.parse_args(argv)
    offenders = scan(args.root)
    if offenders:
        for path, number, line in offenders:
            print("FAIL %s:%d truncates in place: %s" % (path, number, line[:120]))
        print("%d write-mode open() call(s) left; use loghawk.atomic_io.open_atomic so a "
              "reader never sees a half-written file" % len(offenders))
        return 1
    print("ok   every writer under scripts/, eval/, loghawk/ lands its file whole "
          "(loghawk/atomic_io.open_atomic)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
