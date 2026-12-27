"""Every "<number> <thing>" on the landing page must match the thing's own artifact.

check_page.py accounts a number when any committed artifact contains the same
value. That is why "40 techniques have a rule" survived a passing check on a
matrix that says 42: 40 is a real number somewhere else in the results, so the
value was accounted for by coincidence. The page has now had three rounds of
stale counts (64 rules, 64/64 Sigma, 40 techniques) found by reading the deployed
page rather than by a guard, and each one was invisible for the same reason.

This closes that gap for the quantities that name exactly one thing the
repository owns. A phrase like "42 techniques" is matched to the artifact that
counts techniques, and a disagreement fails with both numbers. Free-standing
volumes - events, alerts, requests, blocks - are left to check_page, because
several different artifacts legitimately state those and matching them by noun
would be guessing.

    python3 scripts/check_quantity_phrases.py
    python3 scripts/check_quantity_phrases.py --page index.html --quiet
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.rules import load_rules  # noqa: E402


def visible_text(path: str) -> str:
    page = open(path, encoding="utf-8").read()
    page = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<style\b.*?</style>", " ", page, flags=re.S | re.I)
    text = html.unescape(re.sub(r"<[^>]+>", " ", page))
    return re.sub(r"\s+", " ", text)


def owners() -> dict:
    """Each quantity this repository can be asked about, and its true value."""
    rules = load_rules([os.path.join(ROOT, "rules")])
    values = {
        "rules": len(rules),
        "windows rules": sum(1 for rule in rules if rule.id.startswith("LH-WIN-")),
    }

    matrix = os.path.join(ROOT, "docs", "ATTACK-MATRIX.md")
    if os.path.exists(matrix):
        text = open(matrix, encoding="utf-8").read()
        covered = re.search(r"## Covered: (\d+) techniques across (\d+) rules", text)
        held = re.search(r"## Deliberately not covered: (\d+) techniques held out", text)
        if covered:
            values["techniques"] = int(covered.group(1))
        if held:
            values["techniques held out"] = int(held.group(1))

    results_path = os.path.join(ROOT, "eval", "results.json")
    if os.path.exists(results_path):
        results = json.load(open(results_path, encoding="utf-8"))
        for suite in results.get("suites", []):
            name = suite.get("name", "")
            counts = suite.get("counts") or {}
            if name.startswith("MITRE ATT&CK captures"):
                rows = suite.get("scenarios") or []
                values["captures"] = counts.get("scenarios") or len(rows)
                values["evaluable captures"] = counts.get("evaluable") or sum(
                    1 for row in rows if row.get("evaluable"))
            if isinstance(suite.get("files"), int):
                values["evtx files"] = suite["files"]
            if isinstance(suite.get("rules_fired"), int):
                values["rules fired"] = suite["rules_fired"]

    sigma = os.path.join(ROOT, "interop", "sigma", "sigma-summary.json")
    if os.path.exists(sigma):
        measured = json.load(open(sigma, encoding="utf-8"))
        values["sigma rules"] = measured.get("rules")
        values["sigma documents"] = measured.get("documents")

    fixtures = os.path.join(ROOT, "tests", "fixtures")
    pinned = set()
    for name in ("rule_samples.json", "rule_sequences.json"):
        path = os.path.join(fixtures, name)
        if os.path.exists(path):
            pinned.update(json.load(open(path, encoding="utf-8")).keys())
    values["rules pinned"] = sum(1 for rule in rules if rule.id in pinned)

    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = re.search(r"(\d+) tests? collected", collected.stdout)
    if match:
        values["tests"] = int(match.group(1))
    return {key: value for key, value in values.items() if isinstance(value, int)}


# Each phrase names the quantity it counts. Order matters: the longer, more
# specific phrase is matched before the bare noun it contains, so "35 of them
# Windows" is read as the Windows count rather than as a rule count.
PHRASES = (
    (re.compile(r"(?<![\d,])(\d[\d,]*) of them Windows"), "windows rules"),
    (re.compile(r"(\d[\d,]*) Windows rules"), "windows rules"),
    (re.compile(r"Each of the (\d[\d,]*) rules"), "rules"),
    (re.compile(r"(?<![\d,])of (\d[\d,]*) rules(?! are pinned)"), "windows rules"),
    (re.compile(r"(?<![\d,])(\d[\d,]*) of (\d[\d,]*) rules fired"),
     ((1, "rules fired"), (2, "windows rules"))),
    (re.compile(r"(\d[\d,]*) rules pinned"), "rules pinned"),
    (re.compile(r"(\d[\d,]*) of (\d[\d,]*) rules are pinned"), None),  # checked by check_rule_count
    (re.compile(r"(\d[\d,]*) rules parse as Sigma"), "sigma rules"),
    (re.compile(r"(\d[\d,]*) sigma documents"), "sigma documents"),
    (re.compile(r"(\d[\d,]*) documents"), "sigma documents"),
    (re.compile(r"(\d[\d,]*) techniques held out"), "techniques held out"),
    (re.compile(r"(\d[\d,]*) techniques have a rule"), "techniques"),
    (re.compile(r"(\d[\d,]*) techniques across"), "techniques"),
    (re.compile(r"(\d[\d,]*) evtx files"), "evtx files"),
    (re.compile(r"(\d[\d,]*) evaluable"), "evaluable captures"),
    (re.compile(r"(\d[\d,]*) scenarios"), "captures"),
    (re.compile(r"(\d[\d,]*) tests"), "tests"),
    # The bare rule count last, and never when it is part of a "N of the M rules"
    # or "N rules across" phrase another entry owns.
    (re.compile(r"(?<![\d,])(?<!of the )(?<!of )(\d[\d,]*) rules(?! (?:are pinned|across|fired|parse))"), "rules"),
)


def check(page_path: str) -> list:
    text = visible_text(page_path)
    truth = owners()
    problems = []
    checked = 0
    for pattern, key in PHRASES:
        if key is None:
            continue
        pairs = key if isinstance(key, tuple) else ((1, key),)
        for match in pattern.finditer(text):
            for group, name in pairs:
                stated = int(match.group(group).replace(",", ""))
                expected = truth.get(name)
                checked += 1
                if expected is None:
                    problems.append(
                        "%r states %d %s, and nothing in this repository counts %s"
                        % (match.group(0), stated, name, name))
                elif stated != expected:
                    problems.append(
                        "%r states %d for %s, and %s is %d"
                        % (match.group(0), stated, name, name, expected))
    return problems, checked


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--page", default=os.path.join(ROOT, "index.html"))
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    if not os.path.exists(args.page):
        print("%s is missing; nothing to check" % args.page, file=sys.stderr)
        return 1
    problems, checked = check(args.page)
    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        print("FAIL %d of %d quantity phrase(s) disagree with the artifact that owns them"
              % (len(problems), checked), file=sys.stderr)
        return 1
    if checked == 0:
        print("FAIL no quantity phrase was found on the page; the check would pass on nothing",
              file=sys.stderr)
        return 1
    if not args.quiet:
        print("ok   %d quantity phrase(s) on the page match the artifacts that own them" % checked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
