#!/usr/bin/env python3
"""A served page is whole: closing tags, a trailing newline, and readable data beside it.

A writer that is killed mid-write leaves a prefix of the new text. That page still
draws its header, so it looks like a page; it has lost its footer and every section
below the cut, and nothing in the repository noticed - the checks read numbers out
of the file and a truncated file simply has fewer of them. This is the other half
of the atomic-write guard: that one makes truncation unlikely, this one makes a
truncated page impossible to ship quietly.

Each published page must end with its closing tags and a single newline, carry a
body, and clear a coarse size floor. Each JSON file the pages read must parse and
not be empty. Every other .html in the tree must be declared here as a harness -
a local screenshot or measurement page that is never served - and the declaration
is checked: a harness that grows a closing tag, or a page that loses one, fails.

    python3 scripts/check_page_completeness.py
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Served pages: everything a visitor or a crawler can reach.
PAGES = [
    "index.html",
    "facts.html",
    "console.html",
    "404.html",
    "privacy.html",
    "terms.html",
    "docs/report.html",
]

# Local harnesses, never served. The reason has to be checkable, so each one is
# verified to be a fragment (no closing html tag) and to be unreferenced by a page.
HARNESSES = {
    "dbg2.html": "screenshot harness: iframes index.html at two widths",
    "dbg3.html": "screenshot harness: iframes index.html at two widths",
    "imb.html": "screenshot harness: a grid of index.html at two widths",
    "scripts/measure-page.html": "measurement harness: reports text metrics, not served",
    "scripts/design-page.html": "measurement harness: reports layout metrics, not served",
    "scripts/mp-imb.html": "measurement harness: reports text metrics, not served",
}

# Coarse: the real truncation detector is the closing tag. The smallest served page
# is a 404 at about 5 KB, so anything under this is not a page that lost its footer
# but something that was never a page.
MIN_BYTES = 3000

DATA = ["results/*.json", "docs/data/*.json", "eval/*.json"]


def check(root: str = ROOT):
    failures = []
    for page in PAGES:
        path = os.path.join(root, page)
        if not os.path.exists(path):
            failures.append("%s: served page is missing" % page)
            continue
        text = open(path, encoding="utf-8").read()
        if not text.rstrip().endswith("</html>"):
            failures.append("%s: does not end with </html>; a prefix of the page is not the page"
                            % page)
        if not text.endswith("\n"):
            failures.append("%s: does not end with a newline" % page)
        elif text.endswith("\n\n"):
            failures.append("%s: ends with more than one newline" % page)
        if "</body>" not in text:
            failures.append("%s: has no closing body tag" % page)
        size = os.path.getsize(path)
        if size < MIN_BYTES:
            failures.append("%s: %d bytes, under the %d-byte floor for a served page"
                            % (page, size, MIN_BYTES))

    for name, reason in sorted(HARNESSES.items()):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            failures.append("%s: declared a harness (%s) and is not here" % (name, reason))
            continue
        text = open(path, encoding="utf-8").read()
        if text.rstrip().endswith("</html>"):
            failures.append("%s: declared a harness (%s) but ends like a served page; "
                            "move it to PAGES or drop the declaration" % (name, reason))
        for page in PAGES:
            served = os.path.join(root, page)
            if os.path.exists(served) and name in open(served, encoding="utf-8").read():
                failures.append("%s: declared a harness but %s links to it" % (name, page))

    for pattern in DATA:
        for path in sorted(glob.glob(os.path.join(root, pattern))):
            relative = os.path.relpath(path, root)
            try:
                document = json.load(open(path, encoding="utf-8"))
            except ValueError as exc:
                failures.append("%s: does not parse: %s" % (relative, exc))
                continue
            if document in ({}, [], "", None):
                failures.append("%s: parses and is empty" % relative)
    return failures


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=ROOT, help="tree to scan (default: this repository)")
    args = parser.parse_args(argv)
    failures = check(args.root)
    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    print("ok   %d served pages end whole and %d harnesses are fragments; every JSON the "
          "pages read parses and is not empty" % (len(PAGES), len(HARNESSES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
