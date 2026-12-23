"""Fail when a measured suite drops below its published floor.

The gate covers CSIC, and the reproducible-results check covers drift between the
code and the committed file. Neither says "the ATT&CK coverage must not fall" or
"the Windows benign corpus must not get noisier", so a rule change could trade
either away quietly.

This reads ``eval/results.json`` and holds every suite to ``eval/floors.json``.
It runs on every push and again nightly, because the corpora are downloaded
fresh in CI: a corpus that changes upstream, or a rule that stops firing on it,
turns the build red without anyone having to notice.

    python -m eval.check_floors
    python -m eval.check_floors --results path/to/results.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "eval", "results.json")
FLOORS = os.path.join(ROOT, "eval", "floors.json")

# floor key -> (suite field, comparison)
CHECKS = {
    "precision_min": ("precision", "min"),
    "recall_min": ("recall", "min"),
    "f1_min": ("f1", "min"),
    "coverage_min": ("coverage", "min"),
    "alerts_max": ("alerts", "max"),
    "alerts_per_1000_events_max": ("alerts_per_1000_events", "max"),
    "rules_fired_max": ("rules_fired", "max"),
}


def check(results_path: str = RESULTS, floors_path: str = FLOORS) -> list[str]:
    with open(results_path, encoding="utf-8") as fh:
        results = json.load(fh)
    with open(floors_path, encoding="utf-8") as fh:
        floors = json.load(fh)["suites"]

    suites = {suite["name"]: suite for suite in results["suites"]}
    problems = []
    for name, limits in floors.items():
        suite = suites.get(name)
        if suite is None:
            problems.append("results have no suite named %r" % name)
            continue
        for key, limit in limits.items():
            field, direction = CHECKS[key]
            value = suite.get(field)
            if value is None:
                problems.append("%s: %s is missing from the results" % (name, field))
                continue
            if direction == "min" and value < limit:
                problems.append("%s: %s %.4f is below the floor %.4f" % (name, field, value, limit))
            if direction == "max" and value > limit:
                problems.append("%s: %s %.4f is above the ceiling %.4f" % (name, field, value, limit))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default=RESULTS)
    parser.add_argument("--floors", default=FLOORS)
    args = parser.parse_args()

    problems = check(args.results, args.floors)
    if problems:
        print("measured floors broken:")
        for problem in problems:
            print("  -", problem)
        return 1
    with open(args.results, encoding="utf-8") as fh:
        results = json.load(fh)
    print("%d suites inside their published floors (rules: %d)"
          % (len(results["suites"]), results.get("rules_loaded", 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
