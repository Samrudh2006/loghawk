#!/usr/bin/env python3
"""A selector that is a grid in one rule and a block in another, outside a media query.

The landing page shipped for a day with `.grid3,.grid2{display:block}` and
`.shead{display:block}` sitting outside any media query, while the same selectors
were given `display:grid` earlier in the sheet. The desktop page therefore had no
side-by-side columns at all: the section headers stacked their label over their
heading, and the interoperability cells and install cards stacked in one column.
Nothing caught it, because every check asked whether the page was readable and
none asked whether it was the layout that was designed.

A display reset inside a media query is the point of a media query - the phone
layout does exactly that - so those are allowed. Outside one, a selector with two
different display values is a later rule silently undoing an earlier one.

    python3 scripts/check_display_conflicts.py            # the working tree
    python3 scripts/check_display_conflicts.py --file X   # any page, for a control
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")

STYLE = re.compile(r"<style>(.*?)</style>", re.S)
RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
DISPLAY = re.compile(r"(?<![\w-])display\s*:\s*([a-z-]+)")
# What a selector is allowed to be: a layout display that a reset would undo.
LAYOUT = {"grid", "flex", "inline-grid", "inline-flex", "table", "inline-table"}


def outside_media(css: str) -> str:
    """The CSS with every @media block removed, so only global rules remain."""
    out, depth, i = [], 0, 0
    while i < len(css):
        if css.startswith("@media", i):
            start = css.find("{", i)
            if start == -1:
                break
            depth = 1
            j = start + 1
            while j < len(css) and depth:
                if css[j] == "{":
                    depth += 1
                elif css[j] == "}":
                    depth -= 1
                j += 1
            i = j
            continue
        out.append(css[i])
        i += 1
    return "".join(out)


def displays(css: str) -> dict:
    found: dict[str, list] = {}
    for selector, body in RULE.findall(outside_media(css)):
        selector = " ".join(selector.split())
        if selector.startswith("@"):
            continue
        for value in DISPLAY.findall(body):
            for part in selector.split(","):
                part = part.strip()
                if part:
                    found.setdefault(part, []).append(value)
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", default=PAGE, help="page to read instead of index.html")
    args = parser.parse_args(argv)
    html = open(args.file, encoding="utf-8").read()
    styles = STYLE.findall(html)
    if not styles:
        print("FAIL %s has no <style> block to check" % os.path.basename(args.file), file=sys.stderr)
        return 1
    problems = 0
    selectors = 0
    for css in styles:
        for selector, values in sorted(displays(css).items()):
            selectors += 1
            layout = [v for v in values if v in LAYOUT]
            resets = [v for v in values if v == "block"]
            if layout and resets:
                print("FAIL %s is %s in one rule and block in another, outside any media query"
                      % (selector, "/".join(sorted(set(layout)))), file=sys.stderr)
                problems += 1
    if problems:
        print("  fix: scope the resetting rule to the width it was drawn for", file=sys.stderr)
        return 1
    print("%d selector(s) outside a media query, none given a layout display and a block reset"
          % selectors)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
