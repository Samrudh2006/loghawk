#!/usr/bin/env python3
"""Regenerate everything derived from the rule tree, in the order that works.

Adding one rule once left eight artefacts stale, and the list was found from CI in
three rounds because it lived in someone's head. This is the list, as a command.

A rule change is not a page change: it moves the rule count, the ATT&CK coverage, the
class coverage, the navigator layer, the Sigma scoring, the unseen measurement, the
charts and the engine bundle, and every one of them is compared against the committed
copy by a test that will fail a commit later if it is skipped.

    python3 scripts/regen_after_rule_change.py --list   # what it runs, in order
    python3 scripts/regen_after_rule_change.py          # run it

The measurement steps (eval, sigma scoring, unseen) are the slow ones and are named
so a lane can run them alone when a command has a time limit:

    python3 scripts/regen_after_rule_change.py --only measurement
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from loghawk.atomic_io import open_atomic  # noqa: E402  (the step below writes its stdout
# to a file, and this script is the only place that does it; without the import the run died
# with a NameError after the sixth step and every artefact after it stayed stale)
PY = sys.executable

# (name, group, argv, stdout target relative to ROOT or None)
STEPS = [
    ("measurement", "measurement", [PY, "-m", "eval.run_eval", "--suite", "assemble"], None),
    ("sigma-scoring", "measurement", [PY, "scripts/render_sigma_scoring.py", "--write"], None),
    ("unseen", "measurement", [PY, "scripts/measure_unseen.py", "--write", "--write-profile"], None),
    ("unseen-page", "page", [PY, "scripts/build_unseen_page.py", "--write"], None),
    ("bench", "measurement", [PY, "scripts/bench_scale.py", "--write"], None),
    ("rule-samples", "page", [PY, "scripts/check_rule_samples.py", "--write"], None),
    ("comparison-coverage", "page", [PY, "scripts/compare_coverage.py", "--write"], None),
    ("report-page", "page", [PY, "scripts/render_report_page.py", "--write"], None),
    ("attack-matrix", "page", [PY, "scripts/build_attack_matrix.py", "--write"], None),
    ("class-coverage", "page", [PY, "scripts/build_class_coverage.py", "--write"], None),
    ("navigator", "page", [PY, "-m", "loghawk.cli", "export", "--rules", "rules",
                           "--format", "navigator"], "docs/attack-layer.json"),
    ("comparison", "page", [PY, "scripts/build_comparison_json.py", "--write"], None),
    ("charts", "page", [PY, "docs/build_charts.py"], None),
    ("phone-charts", "page", [PY, "docs/build_phone_charts.py"], None),
    ("bundle", "page", [PY, "scripts/bundle_engine.py"], None),
    ("test-count", "page", [PY, "scripts/check_test_count.py", "--write"], None),
    ("figures", "page", [PY, "scripts/render_figures.py", "--write"], None),
    ("measurements-page", "page", [PY, "scripts/render_measurements.py", "--write"], None),
    ("stamp", "page", [PY, "scripts/stamp_build.py", "--write"], None),
]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print the steps and exit")
    parser.add_argument("--only", choices=["measurement", "page"], default=None,
                        help="run one group; the page group assumes the measurement is current")
    args = parser.parse_args(argv)
    steps = [s for s in STEPS if args.only in (None, s[1])]
    if args.list:
        for name, group, argv_, target in steps:
            print("%-10s %-12s %s%s" % (group, name, " ".join(argv_[1:]),
                                        (" > " + target) if target else ""))
        return 0
    for name, group, argv_, target in steps:
        result = subprocess.run(argv_, cwd=ROOT, capture_output=True, text=True)
        if result.returncode != 0:
            print("FAIL %s: %s" % (name, (result.stderr or result.stdout).strip().splitlines()[-1:]),
                  file=sys.stderr)
            print("  stopped at %s; the steps after it have not run" % name, file=sys.stderr)
            return 1
        if target:
            with open_atomic(os.path.join(ROOT, target), "w", encoding="utf-8") as handle:
                handle.write(result.stdout)
        print("ok   %s" % name)
    print("\nevery artefact derived from the rule tree has been regenerated; "
          "run the unit suite before committing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
