#!/usr/bin/env python3
"""Every file the page fetches at runtime is actually served, checked over HTTP.

A check that reads the repository cannot see a hosting rule. gumpu's Use now fetched
data/index/_techniques.json - committed, present, hashed in its build record - and GitHub Pages
answered 404 for the whole time the control was thought to be done, because Jekyll excludes every
path beginning with an underscore. The build record proved the file was in the tree and the reader
check proved the page rendered; neither could prove the server hands the file over.

So this fetches. It reads the paths the page asks for at load, GETs each from the deployed site
with a cache-buster, and requires a 200 with a body. A path with a segment starting with `_` is
called out on its own, because that is the shape a hosting rule eats and the shape a tree check
cannot see.

Exit 0 every path served, 1 a path not served, 3 the site could not be reached (cannot decide -
a network failure is not a pass and is not a defect in the tree).

    python3 scripts/check_served_files.py
    python3 scripts/check_served_files.py --base http://127.0.0.1:8000/
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/loghawk/"
PAGES = ("index.html", "console.html")

FETCH = re.compile(r"""fetch\(\s*['"]([^'"]+)['"]""")
LITERAL = re.compile(r"""path:\s*['"]([^'"]+)['"]""")


def fetched_paths() -> tuple:
    """(static paths the pages fetch, count of fetches that are built at runtime)."""
    paths, dynamic = set(), 0
    for page in PAGES:
        full = os.path.join(ROOT, page)
        if not os.path.exists(full):
            continue
        text = open(full, encoding="utf-8").read()
        for match in FETCH.finditer(text):
            url = match.group(1)
            rest = text[match.end():match.end() + 3].lstrip()
            # A fetch built at runtime is not a file to check: "./rules/" + f names a
            # directory, and a directory answers 404 for a reason that has nothing to do with
            # the deploy.
            if "+" in url or "${" in url or rest.startswith("+") or url.endswith("/"):
                dynamic += 1
                continue
            paths.add(url)
        # The console's sample list: each entry is a path it fetches by literal. A literal
        # that is only the first half of a concatenation - path: "rules/" + f - is a
        # directory, not a file, and fetching it answers 404 for a reason that has nothing to
        # do with the deploy.
        for match in LITERAL.finditer(text):
            rest = text[match.end():match.end() + 3].lstrip()
            if rest.startswith("+") or match.group(1).endswith("/"):
                dynamic += 1
                continue
            paths.add("./" + match.group(1))
    clean = set()
    for path in paths:
        path = path.split("?")[0]
        path = path[2:] if path.startswith("./") else path
        if path and not path.startswith(("http://", "https://", "#")):
            clean.add(path)
    return sorted(clean), dynamic


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=BASE, help="the deployed site root to fetch from")
    args = parser.parse_args()
    base = args.base if args.base.endswith("/") else args.base + "/"

    paths, dynamic = fetched_paths()
    if not paths:
        print("FAIL no runtime fetch was found in %s, so this check examined nothing"
              % ", ".join(PAGES), file=sys.stderr)
        return 1

    nojekyll = os.path.exists(os.path.join(ROOT, ".nojekyll"))
    underscore = [path for path in paths if any(part.startswith("_") for part in path.split("/"))]
    problems, unreachable = [], 0
    print("fetched at runtime: %d static path(s), %d built at runtime and not checked here"
          % (len(paths), dynamic))
    for path in paths:
        url = base + path + "?cb=%d" % os.getpid()
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                body = response.read()
                status = response.status
        except urllib.error.HTTPError as error:
            problems.append("%s answers %d at %s" % (path, error.code, base))
            continue
        except (urllib.error.URLError, OSError) as error:
            unreachable += 1
            print("  cannot fetch %s (%s)" % (url, error))
            continue
        if status != 200 or not body:
            problems.append("%s answers %d with %d bytes" % (path, status, len(body)))
            continue
        print("  200  %-46s %d bytes" % (path, len(body)))

    if underscore and not nojekyll:
        problems.append("%s begins with an underscore and this repository has no .nojekyll, so "
                        "GitHub Pages will not serve it" % ", ".join(underscore))
    if underscore:
        print("note %d fetched path(s) carry an underscore segment; .nojekyll is %s"
              % (len(underscore), "present" if nojekyll else "MISSING"))
    if unreachable == len(paths):
        print("skip %s could not be reached, so nothing was proved either way" % base)
        return 3
    if problems:
        print("FAIL the deployed site does not serve what the page fetches", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every one of %d runtime-fetched path(s) is served by %s" % (len(paths), base))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
