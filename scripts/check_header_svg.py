"""The header SVG draws three numbers; this holds them to the figures file.

The header is the first thing a reader sees and it is drawn by hand: it said
"64 RULES" when the rule set was 70, and "0 of 12 HELD-OUT TECHNIQUES" when the
held-out suite has 11 techniques and every other surface said 0 of 11. Neither was
a guard, so both survived a night of checks that compare numbers everywhere else.

The check reads the text nodes out of the SVG, matches each drawn value to the
label under it, and requires the figure that label names to print that value in
results/figures.json. It also requires the README's alt text to state the drawn
numbers, because the image is what most readers never see, and it fails on any
drawn number it does not know about - an unknown number in the header is a number
nobody is checking.

    python3 scripts/check_header_svg.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = os.path.join(ROOT, "docs", "img", "loghawk-header.svg")
FIGURES = os.path.join(ROOT, "results", "figures.json")
README = os.path.join(ROOT, "README.md")

# label drawn under the value -> the figure that owns it
LABELS = {
    "RULES": "Rules in the rule set",
    "BENIGN EVENTS MEASURED": "Benign Windows events scanned",
    "HELD-OUT TECHNIQUES": "Held-out techniques caught",
}
# A label that carries its own number in front of it: "0.03 ALERTS PER 1,000" is drawn
# inside the label node, so the value scan above never saw it and nothing compared it.
PREFIXED = {
    "ALERTS PER 1,000": "Benign Windows alerts per 1,000 events",
}


def text_nodes(path: str) -> list[tuple[float, float, str]]:
    tree = ET.parse(path)
    nodes = []
    for node in tree.iter():
        if node.tag.endswith("text") and (node.text or "").strip():
            nodes.append((float(node.get("x", 0)), float(node.get("y", 0)), node.text.strip()))
    return nodes


def main() -> int:
    figures = {entry["name"]: entry["value"]
               for entry in json.load(open(FIGURES, encoding="utf-8"))["figures"]}
    nodes = text_nodes(SVG)
    failures = []

    # A value is a node whose text is a number (or "N of M"); its label is the next
    # node down at the same x.
    drawn = {}
    for x, y, text in nodes:
        if not re.fullmatch(r"[\d,]+(?: of [\d,]+)?", text):
            continue
        below = sorted((ny, ntext) for nx, ny, ntext in nodes if nx == x and ny > y)
        label = below[0][1] if below else ""
        if label not in LABELS:
            failures.append("the header draws %r under the label %r, which no figure is "
                            "mapped to; add it to LABELS with the figure that owns it"
                            % (text, label))
            continue
        drawn[label] = text
        expected = figures.get(LABELS[label])
        if expected is None:
            failures.append("results/figures.json has no figure named %r" % LABELS[label])
        elif text != expected:
            failures.append("the header draws %r for %s; %r is %r"
                            % (text, label, LABELS[label], expected))

    for label in LABELS:
        if label not in drawn:
            failures.append("the header no longer draws a value for %s" % label)

    # Numbers that sit inside a label rather than above it.
    for _x, _y, text in nodes:
        match = re.match(r"([\d.,]+)\s+(.+)$", text)
        if not match or not re.fullmatch(r"[A-Z0-9 ,%]+", match.group(2)):
            continue
        tail = match.group(2).strip()
        owner = PREFIXED.get(tail)
        if owner is None:
            continue
        value = match.group(1)
        expected = figures.get(owner)
        if expected is None:
            failures.append("results/figures.json has no figure named %r" % owner)
        elif value != expected:
            failures.append("the header draws %r in %r; %r is %r"
                            % (value, text, owner, expected))
        else:
            drawn[tail] = value

    readme = open(README, encoding="utf-8").read()
    alt = re.search(r'<img src="[^"]*loghawk-header\.svg" alt="([^"]*)"', readme)
    if not alt:
        failures.append("README has no header img with alt text")
    else:
        for label, value in sorted(drawn.items()):
            if value not in alt.group(1):
                failures.append("the README alt text does not state %r (%s)"
                                % (value, label))

    if failures:
        print("FAIL the header SVG does not match the figures file")
        for line in failures:
            print("     " + line)
        return 1
    print("ok   the header SVG draws %s, each matching its figure and the README alt text"
          % ", ".join("%s %s" % (value, label) for label, value in sorted(drawn.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
