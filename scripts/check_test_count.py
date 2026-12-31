"""Keep the test count in the README true.

The README states how many tests this repository has, and the resume quotes the
total across the three repositories, so the number has to be something a reader
can confirm rather than take on trust. This collects the tests the same way CI
runs them and fails when the README and the suite disagree.

    python3 scripts/check_test_count.py           # check
    python3 scripts/check_test_count.py --write   # update the README line
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic, write_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
# The count also belongs in results/figures.json, and a figure has to be resolved
# from a file rather than typed. This guard already collects the suite, so it is the
# thing that keeps that file true.
COUNT_FILE = os.path.join(ROOT, "results", "test-count.json")
LINE = re.compile(r"\*\*(\d+) tests\*\*, CI green")
# The landing page prints the same number in its stats strip, and it is the copy
# most people see first. It went stale once, so it is checked here too.
INDEX = os.path.join(ROOT, "index.html")
INDEX_LINE = re.compile(r"<b>(\d+)</b><span>tests, count checked in CI</span>")
COLLECTED = re.compile(r"(\d+) tests? collected")
# The badge on the first line of the README states the same number twice: in its alt
# text and in the shields.io URL that draws it. Both were at 303 while the README text
# said 460 - the first thing a visitor reads, 162 tests out of date, and nothing read it.
BADGE_ALT = re.compile(r'alt="tests: (\d+)"')
BADGE_URL = re.compile(r"badge/tests-(\d+)%20checked%20in%20CI")


def collected() -> "int | None":
    """What the suite collects, or None when pytest is not installed here.

    A fresh clone with no pytest could not check the count at all while this raised:
    the surfaces went unchecked, which is worse than checking them against the
    committed file and saying the suite itself was not collected.
    """
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = COLLECTED.search(run.stdout)
    if not match:
        if "No module named pytest" in (run.stderr or "") or "No module named pytest" in (run.stdout or ""):
            return None
        sys.stderr.write(run.stdout[-2000:] + run.stderr[-2000:])
        raise SystemExit("could not read a test count from pytest --collect-only")
    return int(match.group(1))


def repair(text: str, index_html: str | None, count: int) -> tuple[str, str | None, list[str]]:
    """Rewrite every surface that states the test count, in one pass.

    Doing one surface per invocation left the caller with a red run after a
    --write that looked like it had worked: the badge branch returned before
    the README prose was touched, so 475 -> 479 needed two runs.
    """
    changes: list[str] = []
    new_index = index_html
    if index_html is not None:
        match = INDEX_LINE.search(index_html)
        if match and int(match.group(1)) != count:
            new_index = INDEX_LINE.sub(
                "<b>%d</b><span>tests, count checked in CI</span>" % count, index_html, count=1)
            changes.append("index.html: %s -> %d tests" % (match.group(1), count))
    for pattern, replacement, what in (
            (LINE, "**%d tests**, CI green" % count, "README prose"),
            (BADGE_ALT, 'alt="tests: %d"' % count, "README badge alt text"),
            (BADGE_URL, "badge/tests-%d%%20checked%%20in%%20CI" % count, "README badge URL")):
        match = pattern.search(text)
        if match and match.group(1) != str(count):
            text = pattern.sub(replacement, text, count=1)
            changes.append("%s: %s -> %d" % (what, match.group(1), count))
    return text, new_index, changes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    # Its default mode already compares; the flag exists so a gate can name what
    # it wants rather than depending on a default that could change.
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    live = collected()
    recorded = None
    if os.path.exists(COUNT_FILE):
        try:
            recorded = json.load(open(COUNT_FILE, encoding="utf-8")).get("collected")
        except (OSError, ValueError):
            recorded = None
    if live is None:
        # No pytest here: the committed file is what the surfaces are checked
        # against, and this says so rather than passing as if it had collected.
        if recorded is None:
            print("results/test-count.json is missing and pytest is not installed, so there "
                  "is no test count to check; run scripts/check_test_count.py --write where "
                  "pytest is available")
            return 1
        print("note pytest is not installed here, so the suite was not collected; the count "
              "on every surface is checked against results/test-count.json (%d tests)" % recorded)
        count = recorded
    else:
        count = live
    if live is not None and recorded != count:
        if args.write:
            os.makedirs(os.path.dirname(COUNT_FILE), exist_ok=True)
            with open_atomic(COUNT_FILE, "w", encoding="utf-8") as fh:
                json.dump({"collected": count,
                           "command": "python3 -m pytest --collect-only -q",
                           "note": "what the suite collects; results/figures.json reads this"},
                          fh, indent=2)
                fh.write("\n")
            print("results/test-count.json: %s -> %d tests" % (recorded, count))
        else:
            print("results/test-count.json says %s tests and the suite collects %d; "
                  "run scripts/check_test_count.py --write" % (recorded, count))
            return 1
    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    if not LINE.search(text):
        raise SystemExit("README has no '**N tests**, CI green' line to check")
    index_html = None
    if os.path.exists(INDEX):
        index_html = open(INDEX, encoding="utf-8").read()
    fixed, new_index, changes = repair(text, index_html, count)
    if not args.write:
        if changes:
            print("the test count is stale on %d surface(s) (%s); the suite collects %d. "
                  "run scripts/check_test_count.py --write"
                  % (len(changes), "; ".join(changes), count))
            return 1
        print("README, its badge, the index stats strip and the suite all say %d tests" % count)
        return 0
    if new_index is not None and new_index != index_html:
        write_text(INDEX, new_index)
    if fixed != text:
        write_text(README, fixed)
    for change in changes:
        print(change)
    print("the test count is %d on every surface" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
