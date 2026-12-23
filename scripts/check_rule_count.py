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

# Every shape a count is published in, in the files that publish one.
PATTERNS = [
    re.compile(r"\b(\d+) rules in JSON\b"),
    re.compile(r"\b(\d+) detection rules\b"),
    re.compile(r"\b(\d+) JSON detection rules\b"),
    re.compile(r"\b(\d+) JSON rules\b"),
    re.compile(r"\b(\d+) rules, each mapped\b"),
    re.compile(r"\b(\d+) hand-written rules\b"),
    re.compile(r"\| Rules loaded \| (\d+) \|"),
]

FILES = ["README.md", "llms.txt", "facts.html", "index.html", "docs/DETECTIONS.md",
         "docs/SCALE.md", "docs/UNSEEN.md", "docs/STREAMING.md"]


def main() -> int:
    rules = load_rules([os.path.join(ROOT, "rules")])
    expected = len(rules)
    problems = []
    for name in FILES:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for pattern in PATTERNS:
            for match in pattern.finditer(text):
                found = int(match.group(1))
                if found != expected:
                    line = text[:match.start()].count("\n") + 1
                    problems.append("%s:%d says %d, the repository holds %d (%r)"
                                    % (name, line, found, expected, match.group(0).strip()))
    if problems:
        for problem in problems:
            sys.stderr.write(problem + "\n")
        sys.stderr.write("\nRegenerate the generated pages, or fix the hand-written sentence.\n")
        return 1
    print("every published rule count matches the %d rules in rules/" % expected)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
