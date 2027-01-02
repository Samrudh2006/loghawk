#!/usr/bin/env python3
"""2 belongs to argparse. Every other exit-2 site is registered with its reason.

The fleet rule is 0 verified, 1 wrong and nameable, 2 usage error, 3 cannot decide. 2 is
the one that drifts, because a script that cannot read the file it compares against reaches
for the code it already uses for a bad command line, and a caller then cannot tell a
mistake in the invocation from a defect in the repository. Two generators here did exactly
that until they were found by hand.

A missing instrument is 3, not 2 and not 1: the invocation was correct and the environment
did not supply a token, a corpus or a rate limit. "The operator's configuration" reads like
a usage error and is not one - 1 accuses the code, and 2 tells every wrapper the invocation
was wrong, which sends a reader looking for a mistake that does not exist.

This reads the source, not the behaviour: a `return 2` or `sys.exit(2)` inside a function
that builds an argparse parser is a usage error by construction. Every other site must be
in EXCEPTIONS with the reason it is one anyway, and an entry naming a site that no longer
exists is a failure - both directions, or the register decays.

    python3 scripts/check_exit_codes.py
"""
from __future__ import annotations

import argparse
import ast
import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (path, function) -> why this is a usage error without an argparse parser in the function.
EXCEPTIONS = {
    ("loghawk/cli.py", "main"): "catches parsers.ParseError, parsers.UnknownInputs and KeyError "
                                "from a hand-written command line and reports them as usage",
    ("scripts/check_test_literals.py", "main"): "checks its own argv length before doing "
                                                "anything, which is a usage error",
    ("scripts/to_evtx_json.py", "main"): "checks its own argv length before doing anything, "
                                         "which is a usage error",
}

# What marks a return of 2 as argparse's own. A `parser.error(` call anywhere in the function used
# to count, which marked every return in that function argparse - including the hand-written ones
# the EXCEPTIONS register exists for. loghawk/cli.py's main() gained one parser.error call for a
# missing file and the register entry for it went stale without anything about it changing. So the
# whole-function hints are the ones that mean a parser is built here; `parser.error` counts only
# when it is at the site.
ARGPARSE_HINTS = ("argparse", "usage:")
NEAR_HINTS = ("parser.error", "argparse", "usage:")


def sources() -> list:
    found = []
    for pattern in ("scripts/*.py", "scripts/shared/*.py", "eval/*.py", "loghawk/*.py"):
        found += glob.glob(os.path.join(ROOT, pattern))
    return sorted(set(found))


def sites(path: str) -> list:
    """(line, function, near_text) for every exit-2 in the file."""
    with open(path, encoding="utf-8") as handle:
        src = handle.read()
    tree = ast.parse(src, filename=path)
    lines = src.splitlines()
    functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
    found = []
    for node in ast.walk(tree):
        value = None
        if isinstance(node, ast.Return):
            value = node.value
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            name = getattr(call.func, "attr", getattr(call.func, "id", ""))
            if name in ("exit", "_exit") and call.args:
                value = call.args[0]
        if not (isinstance(value, ast.Constant) and value.value == 2):
            continue
        owner = None
        for function in functions:
            if function.lineno <= node.lineno <= (function.end_lineno or function.lineno):
                if owner is None or function.lineno > owner.lineno:
                    owner = function
        body = ast.get_source_segment(src, owner) if owner is not None else src
        near = " ".join(line.strip() for line in lines[max(0, node.lineno - 4):node.lineno - 1])
        from_argparse = bool(body and any(hint in body for hint in ARGPARSE_HINTS)) or any(
            hint in near for hint in NEAR_HINTS)
        found.append((node.lineno, owner.name if owner else "<module>", from_argparse, near[:100]))
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args = parser.parse_args(argv)
    total = argparse_sites = registered = 0
    unaccounted, seen = [], set()
    for path in sources():
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        for line, function, from_argparse, near in sites(path):
            total += 1
            if from_argparse:
                argparse_sites += 1
                continue
            if (rel, function) in EXCEPTIONS:
                registered += 1
                seen.add((rel, function))
                continue
            unaccounted.append("%s:%d in %s() - %s" % (rel, line, function, near))
    print("exit codes: %d exit-2 site(s), %d from argparse, %d registered, %d unaccounted"
          % (total, argparse_sites, registered, len(unaccounted)))
    failures = 0
    if total == 0:
        print("FAIL examined no exit-2 site at all: zero is not a pass", file=sys.stderr)
        failures += 1
    for item in unaccounted:
        print("FAIL %s returns 2 without an argparse parser in its function and no register "
              "entry: 2 belongs to argparse; a cannot-decide is 3 and a defect is 1" % item,
              file=sys.stderr)
        failures += 1
    for entry in sorted(set(EXCEPTIONS) - seen):
        print("FAIL EXCEPTIONS names %s in %s(), which no longer returns 2: a permission for "
              "a site that does not exist" % (entry[1], entry[0]), file=sys.stderr)
        failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
