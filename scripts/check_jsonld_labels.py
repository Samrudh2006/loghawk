#!/usr/bin/env python3
"""Every number a page publishes in its JSON-LD must be the number its file gives it.

The pages carry a block of schema.org PropertyValues so a crawler reads the same
figures a person does. Nothing compared the pairs: facts.html and console.html
published "Web requests evaluated: 61,065" while eval/results.json carries
61,065 as counts.labelled and 49,144 as counts.requests, and a value-to-file
check stayed green because 61,065 IS in the file - under the other name. A
second entry, "ATT&CK alerts per 1,000 events: 2.0", named a figure correctly
and carried a value no committed file produces.

So this compares the pair, not the value: the name selects the figure and the
value must be that figure's value. Display forms are listed in ALIASES, one line
of justification each. A name in neither results/figures.json nor ALIASES is a
failure rather than a skip - an unmatched name is exactly how a stale value sat
on a live page.

    python3 scripts/check_jsonld_labels.py
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "results", "figures.json")
PAGES = ["facts.html", "console.html"]
BLOCK = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.S)

# page name -> (figure name in results/figures.json, comparison)
# "number" compares as numbers so 1.000 and 1.0000 agree; "leading" compares the
# integer the page leads with ("17 of 17 evaluable" against 17); "text" requires
# the strings to be identical.
ALIASES = {
    # The pages say "Web ..." where the figures file names the corpus, CSIC 2010.
    "Web precision": ("CSIC precision", "number"),
    "Web recall": ("CSIC recall", "number"),
    "Web F1": ("CSIC F1", "number"),
    # Payload-bearing recall is measured on the attacks that carry a payload,
    # which is the figure of that name.
    "Web recall, payload-bearing attacks": ("CSIC payload-bearing recall", "number"),
    # The labelled corpus is the whole set; the evaluated set is its test split.
    "Web requests labelled": ("CSIC labelled requests", "number"),
    # The tuned set is the set that detects every evaluable scenario, so the
    # count the page leads with is the figure.
    "ATT&CK scenarios detected, tuned set": ("ATT&CK scenarios detected", "leading"),
    "ATT&CK scenarios detected": ("ATT&CK scenarios detected", "leading"),
    # "0 of 11" is the held-out count the figure publishes in the same words.
    "ATT&CK techniques detected, held out": ("Held-out techniques caught", "text"),
    # The page names the platform; the figure names the corpus it was measured on.
    "Windows benign alerts per 1,000 events": ("Benign Windows alerts per 1,000 events", "number"),
}


def _number(text):
    cleaned = text.replace(",", "").strip()
    try:
        return float(cleaned)
    except ValueError:
        return None


def _leading_int(text):
    match = re.match(r"\s*([0-9,]+)", text)
    return int(match.group(1).replace(",", "")) if match else None


def _agrees(page_value, figure_value, how):
    if how == "text":
        return page_value == figure_value
    if how == "leading":
        return _leading_int(page_value) is not None and _leading_int(page_value) == _leading_int(figure_value)
    left, right = _number(page_value), _number(figure_value)
    return left is not None and right is not None and abs(left - right) < 1e-9


def main() -> int:
    figures = {f["name"]: f["value"] for f in json.load(open(FIGURES, encoding="utf-8"))["figures"]}
    problems = []
    checked = 0
    for page in PAGES:
        path = os.path.join(ROOT, page)
        text = open(path, encoding="utf-8").read()
        match = BLOCK.search(text)
        if not match:
            problems.append("%s carries no JSON-LD block" % page)
            continue
        doc = json.loads(match.group(1))
        for entry in doc.get("additionalProperty", []):
            name, value = entry.get("name", ""), str(entry.get("value", ""))
            checked += 1
            if name in ALIASES:
                target, how = ALIASES[name]
            elif name in figures:
                target, how = name, ("text" if not _number(value) and not _number(figures[name]) else "number")
            else:
                problems.append("%s: %r matches no figure in %s and has no alias, so nothing can "
                                "say whether %r is current" % (page, name, "results/figures.json", value))
                continue
            if target not in figures:
                problems.append("%s: %r aliases to %r, which results/figures.json does not carry"
                                % (page, name, target))
                continue
            if not _agrees(value, figures[target], how):
                problems.append("%s: %r states %r but %r says %r"
                                % (page, name, value, target, figures[target]))
    if problems:
        print("FAIL the JSON-LD numbers are not the ones their files give")
        for line in problems:
            print("     " + line)
        return 1
    print("ok   %d JSON-LD number(s) across %d page(s) match the figure each name selects"
          % (checked, len(PAGES)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
