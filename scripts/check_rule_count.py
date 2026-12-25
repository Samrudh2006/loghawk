"""Every published rule count has to be the count in rules/.

The README said 48 rules while the repository held 52. Nothing checked, because
the number was written by hand in six places and four generated pages, and a
count that was true once is the easiest thing in a repository to stop being
true. This reads the rules the engine would load and compares it with every
place that states a count.

    python scripts/check_rule_count.py
"""
from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.rules import load_rules

# Every shape a count is published in. Each entry names the group that has to
# equal a count, and which count: "total" is every rule, "windows" is the
# LH-WIN family. A group that names a subset - "11 of the 31 rules" - is not a
# total and is left alone; the total beside it is what has to be right.
CHECKS = [
    (re.compile(r"\b(\d+) rules in JSON\b"), 1, "total"),
    (re.compile(r"\b(\d+) detection rules\b"), 1, "total"),
    (re.compile(r"\b(\d+) JSON detection rules\b"), 1, "total"),
    (re.compile(r"\b(\d+) JSON rules\b"), 1, "total"),
    (re.compile(r"\b(\d+) rules, each mapped\b"), 1, "total"),
    (re.compile(r"\b(\d+) hand-written rules\b"), 1, "total"),
    (re.compile(r"\| Rules loaded \| (\d+) \|"), 1, "total"),
    (re.compile(r"\b(\d+) Windows rules\b"), 1, "windows"),
    (re.compile(r"\b(\d+) of the (\d+) Windows rules\b"), 2, "windows"),
    (re.compile(r"\b(\d+) of the (\d+) rules\b"), 2, "total"),
]

FILES = ("README.md",
         "llms.txt",
         "facts.html",
         "index.html",
         "docs/DETECTIONS.md",
         "docs/SCALE.md",
         "docs/UNSEEN.md",
         "docs/STREAMING.md")


def main() -> int:
    rules = load_rules([os.path.join(ROOT, "rules")])
    counts = {"total": len(rules),
              "windows": sum(1 for rule in rules if rule.id.startswith("LH-WIN-"))}
    problems = []
    for name in FILES:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            problems.append(
                "%s is listed in FILES but the repository does not carry it; a page that was "
                "renamed or never written would otherwise shrink this check silently" % name)
            continue
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for pattern, group, which in CHECKS:
            for match in pattern.finditer(text):
                found = int(match.group(group))
                if found != counts[which]:
                    line = text[:match.start()].count("\n") + 1
                    problems.append("%s:%d says %d, the repository holds %d %s (%r)"
                                    % (name, line, found, counts[which], which, match.group(0).strip()))
    if problems:
        for problem in problems:
            sys.stderr.write(problem + "\n")
        sys.stderr.write("\nRegenerate the generated pages, or fix the hand-written sentence.\n")
        return 1
    print("every published rule count matches: %d rules, %d of them Windows"
          % (counts["total"], counts["windows"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
