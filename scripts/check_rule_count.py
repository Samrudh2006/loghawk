"""Every published rule count has to be the count in rules/.

The README said 48 rules while the repository held 52. Nothing checked, because
the number was written by hand in six places and four generated pages, and a
count that was true once is the easiest thing in a repository to stop being
true. This reads the rules the engine would load and compares it with every
place that states a count.

    python scripts/check_rule_count.py
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.rules import load_rules

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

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
    # The landing page's stats strip states the count in its own shape. It said
    # 64 while the repository held 69, and nothing looked at it.
    (re.compile(r"<b>(\d+)</b><span>rules, \d+ of them Windows</span>"), 1, "total"),
    # Three more shapes the landing page uses for the same count; all three still
    # said 64 after the strip and the Sigma tile were corrected.
    (re.compile(r"Each of the (\d+) rules\b"), 1, "total"),
    (re.compile(r"coverage map, (\d+) rules across \d+ techniques"), 1, "total"),
    (re.compile(r"Python 3\.9\+ &middot; (\d+) rules"), 1, "total"),
    (re.compile(r"<b>\d+</b><span>rules, (\d+) of them Windows</span>"), 1, "windows"),
    (re.compile(r"\b(\d+) of the (\d+) Windows rules\b"), 2, "windows"),
    (re.compile(r"\b(\d+) of the (\d+) rules\b"), 2, "total"),
    # A comparison against another tool states our count in the same breath as
    # theirs, and a detection table says how many rules it covers.
    (re.compile(r"LogHawk's (\d+)"), 1, "total"),
    (re.compile(r"\b(\d+) rules across five log families\b"), 1, "total"),
    # Four shapes the README uses that nothing read, so it said 64 rules in five
    # places while rules/ held 70: the header image's alt text, the "ship in rules/"
    # line, the "working set" bullet and the directory listing.
    (re.compile(r"LogHawk: (\d+) rules each with a false-positive count"), 1, "total"),
    (re.compile(r"\b(\d+) rules ship in `rules/`"), 1, "total"),
    (re.compile(r"\b(\d+) rules is a working set"), 1, "total"),
    (re.compile(r"\b(\d+) rules as JSON, reviewed like code"), 1, "total"),
    # The animated header draws the count as a tspan. It said 71 while rules/ held 72
    # and no surface on this list covered the shape, so only the SVG claims guard
    # noticed - a check that names the number but not the file it is drawn in.
    (re.compile(r"<tspan>(\d+) rules</tspan>"), 1, "total"),
    # The README header image draws the count as a big numeral above the word RULES.
    # It said 71 for a day; the SVG claims guard reported it as advisory and nothing
    # rewrote it, which is how a served image keeps a stale number.
    (re.compile(r"(<text[^>]*>)(\d+)(</text>\s*<text[^>]*>RULES</text>)"), 2, "total"),
    # "11 of 36 rules fired" is a Windows count, not the total: the landing page said
    # 35 in two places after the Windows set reached 36, and nothing read that shape.
    (re.compile(r"\b(\d+) of (\d+) rules fired\b"), 2, "windows"),
    (re.compile(r"\b(\d+) of (\d+) rules &middot;"), 2, "windows"),
    # Two more shapes that named the total and were typed: the Sigma sentence on the
    # landing page and the comparison heading.
    (re.compile(r"All (\d+) rules export as Sigma"), 1, "total"),
    (re.compile(r"LogHawk \((\d+) rules\)"), 1, "total"),
]

FILES = ("README.md",
         "llms.txt",
         "facts.html",
         # console.html is served and carries the same tagline. It said 64 rules
         # while the repository held 70; it was not on this list, so nothing read it.
         "console.html",
         "index.html",
         "docs/DETECTIONS.md",
         "docs/SCALE.md",
         "docs/UNSEEN.md",
         "docs/STREAMING.md",
         "docs/charts/header-animated.svg",
         "docs/img/loghawk-header.svg")


def rewrite(text: str, counts: dict, pinned_total: int) -> tuple:
    """Every stale count in one file, corrected. Returns (text, how many changed).

    The check knows exactly which numbers are wrong and by how much, so the repair
    is the same knowledge applied rather than a second opinion: a rule addition
    used to mean hand-editing fourteen README sentences, eight documents and a
    header SVG, and the hand edit is where a stale count survives. This is the
    --write half of the same check, so a surface cannot be fixed by a different
    rule than the one that would catch it next time.
    """
    changed = 0

    def fix(match, group, which):
        nonlocal changed
        if int(match.group(group)) == counts[which]:
            return match.group(0)
        changed += 1
        whole = match.group(0)
        start, end = match.span(group)
        return whole[:start - match.start()] + str(counts[which]) + whole[end - match.start():]

    for pattern, group, which in CHECKS:
        text = pattern.sub(lambda m, g=group, w=which: fix(m, g, w), text)

    def pinned(match):
        nonlocal changed
        if (int(match.group(1)), int(match.group(2))) == (pinned_total, counts["total"]):
            return match.group(0)
        changed += 1
        return "%d of %d%s" % (pinned_total, counts["total"], match.group(3))

    # Two shapes: "67 of 70** pinned" and "68 of 71 rules are pinned". The check
    # demands the second, so the repair has to be able to write it.
    text = re.sub(r"(\d+) of (\d+)(\** pinned)", pinned, text)
    text = re.sub(r"(\d+) of (\d+)( rules are pinned)", pinned, text)
    return text, changed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true",
                        help="correct every stale count in the files this check reads")
    args = parser.parse_args(argv)
    rules = load_rules([os.path.join(ROOT, "rules")])
    counts = {"total": len(rules),
              "windows": sum(1 for rule in rules if rule.id.startswith("LH-WIN-"))}
    pinned_total = 0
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
    # Pinned rules: the fixtures and the exceptions are the record, so the
    # sentence that states how many are pinned is counted from them, not trusted.
    fixtures = os.path.join(ROOT, "tests", "fixtures")
    pinned = set()
    for name in ("rule_samples.json", "rule_sequences.json"):
        path = os.path.join(fixtures, name)
        if not os.path.exists(path):
            problems.append("tests/fixtures/%s is missing; the pinned count cannot be derived" % name)
            continue
        with open(path, "r", encoding="utf-8") as handle:
            pinned.update(json.load(handle).keys())
    pinned_total = sum(1 for rule in rules if rule.id in pinned)
    readme = os.path.join(ROOT, "README.md")
    if os.path.exists(readme):
        with open(readme, "r", encoding="utf-8") as handle:
            text = handle.read()
        want = "%d of %d rules are pinned" % (pinned_total, counts["total"])
        if want not in text:
            problems.append("README.md does not state %r (fixtures pin %d of %d rules)"
                            % (want, pinned_total, counts["total"]))
        stale = re.findall(r"(\d+) of (\d+)\** pinned", text)
        for a, b in stale:
            if (int(a), int(b)) != (pinned_total, counts["total"]):
                problems.append("README.md says %s of %s pinned, the fixtures pin %d of %d"
                                % (a, b, pinned_total, counts["total"]))

    if args.write:
        written = 0
        for name in FILES:
            path = os.path.join(ROOT, name)
            if not os.path.exists(path):
                continue
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
            fixed, changes = rewrite(text, counts, pinned_total)
            if changes:
                with open_atomic(path, "w", encoding="utf-8") as handle:
                    handle.write(fixed)
                written += 1
                print("fixed %d count(s) in %s" % (changes, name))
        print("rewrote %d file(s); re-running the check" % written)
        return main([])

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
