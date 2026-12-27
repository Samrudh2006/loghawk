#!/usr/bin/env python3
"""Both test runners must collect the same tests, and the count must be printed.

unittest and pytest do not collect the same set. pytest picks up module-level
``def test_*`` functions and test methods on any class; unittest only collects
methods on a ``unittest.TestCase`` subclass. This repository's suite ran under
``unittest`` in ``check_all`` while CI ran ``pytest``, and four tests in
tests/test_wazuh.py were module-level functions: 313 collected locally, 317 in
CI. A green local run said "313 tests" and looked like a pass.

So the count CI collects is the count stated here, and anything unittest cannot
see is a failure rather than a footnote.

    python3 scripts/check_test_runner_parity.py
"""

from __future__ import annotations

import ast
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLLECTED = re.compile(r"(\d+) tests? collected")


def pytest_count() -> int:
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = COLLECTED.search(run.stdout or "")
    if not match:
        sys.stderr.write((run.stdout or "")[-1500:] + (run.stderr or "")[-1500:])
        raise SystemExit("could not read a test count from pytest --collect-only")
    return int(match.group(1))


def unittest_visible() -> tuple:
    """Count what unittest would run, and name anything it would skip."""
    visible, invisible = 0, []
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", "**", "test_*.py"), recursive=True)):
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        relative = os.path.relpath(path, ROOT)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                invisible.append("%s:%s (module-level function)" % (relative, node.name))
            elif isinstance(node, ast.ClassDef):
                bases = {ast.unparse(base) for base in node.bases}
                is_case = any(base.split(".")[-1] == "TestCase" for base in bases)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                        if is_case:
                            visible += 1
                        else:
                            invisible.append("%s:%s.%s (class is not a TestCase)"
                                             % (relative, node.name, item.name))
    return visible, invisible


def main() -> int:
    collected = pytest_count()
    visible, invisible = unittest_visible()
    if invisible:
        print("FAIL %d test(s) pytest collects and unittest cannot see:" % len(invisible))
        for item in invisible[:20]:
            print("     " + item)
        return 1
    if visible != collected:
        print("FAIL unittest would collect %d tests, pytest collects %d" % (visible, collected))
        return 1
    print("ok   both runners collect the same tests: %d (unittest) = %d (pytest)"
          % (visible, collected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
