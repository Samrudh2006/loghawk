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
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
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


def collected() -> int:
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = COLLECTED.search(run.stdout)
    if not match:
        sys.stderr.write(run.stdout[-2000:] + run.stderr[-2000:])
        raise SystemExit("could not read a test count from pytest --collect-only")
    return int(match.group(1))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    count = collected()
    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    match = LINE.search(text)
    if not match:
        raise SystemExit("README has no '**N tests**, CI green' line to check")
    stated = int(match.group(1))
    index_stated = None
    if os.path.exists(INDEX):
        index_match = INDEX_LINE.search(open(INDEX, encoding="utf-8").read())
        if index_match:
            index_stated = int(index_match.group(1))
    if index_stated is not None and index_stated != count and not args.write:
        print("index.html says %d tests, the suite collects %d; run scripts/check_test_count.py --write"
              % (index_stated, count))
        return 1
    if args.write and index_stated is not None and index_stated != count:
        html = open(INDEX, encoding="utf-8").read()
        open(INDEX, "w", encoding="utf-8").write(
            INDEX_LINE.sub("<b>%d</b><span>tests, count checked in CI</span>" % count, html, count=1))
        print("index.html updated: %d -> %d tests" % (index_stated, count))
    badge = BADGE_ALT.search(text)
    badge_url = BADGE_URL.search(text)
    if not badge or not badge_url:
        print("README has no tests badge whose alt text and URL both state a count")
        return 1
    badge_stated, badge_url_stated = int(badge.group(1)), int(badge_url.group(1))
    if args.write and (badge_stated != count or badge_url_stated != count):
        text = BADGE_ALT.sub('alt="tests: %d"' % count, text, count=1)
        text = BADGE_URL.sub("badge/tests-%d%%20checked%%20in%%20CI" % count, text, count=1)
        with open(README, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("README badge updated: %d -> %d tests" % (badge_stated, count))
        stated = int(LINE.search(text).group(1))
    if badge_stated != count or badge_url_stated != count:
        print("README badge says %d tests (url %d), the suite collects %d; "
              "run scripts/check_test_count.py --write"
              % (badge_stated, badge_url_stated, count))
        return 1
    if stated == count:
        print("README says %d tests, the suite collects %d (badge and alt text agree)"
              % (stated, count))
        return 0
    if args.write:
        with open(README, "w", encoding="utf-8") as fh:
            fh.write(LINE.sub("**%d tests**, CI green" % count, text, count=1))
        print("README updated: %d -> %d tests" % (stated, count))
        return 0
    print("README says %d tests, the suite collects %d; run scripts/check_test_count.py --write"
          % (stated, count))
    return 1


if __name__ == "__main__":
    sys.exit(main())
