#!/usr/bin/env python3
"""Regenerate everything a rule change touches, in one command.

A rule addition used to mean: run the evaluation, rewrite the rule counts by hand
across nine surfaces, re-render seven pages, rebuild the navigator layer, rebuild
the rule fixtures, then find out from the test suite which of those you missed. The
list below is that whole set, in the order the dependencies need, and it exists so
a rule addition is one command end to end rather than one command for the counts
and eight manual re-runs.

Every step writes; nothing here checks. The guards and the suite are what check, and
they run after this - a regen step that also asserted would be a second opinion
about the same numbers.

    python3 scripts/regen.py
    python3 scripts/regen.py --only fixtures    # one step, for a quick pass
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (name, argv, stdout target relative to ROOT or None)
STEPS = [
    # The evaluation first: every page below renders numbers out of eval/results.json.
    ("eval", [sys.executable, "-m", "eval.run_eval", "--data", "datasets", "--out", "eval"], None),
    ("fixtures", [sys.executable, "scripts/build_rule_fixtures.py", "--write"], None),
    ("navigator", [sys.executable, "-m", "loghawk.cli", "export", "--rules", "rules",
                   "--format", "navigator"], "docs/attack-layer.json"),
    ("attack-matrix", [sys.executable, "scripts/build_attack_matrix.py", "--write"], None),
    ("class-coverage", [sys.executable, "scripts/build_class_coverage.py", "--write"], None),
    ("rule-fps", [sys.executable, "scripts/build_rule_fps.py", "--write"], None),
    ("comparison", [sys.executable, "scripts/build_comparison_json.py", "--write"], None),
    ("comparison-coverage", [sys.executable, "scripts/compare_coverage.py", "--write"], None),
    ("unseen", [sys.executable, "scripts/build_unseen_page.py", "--write"], None),
    # build_streaming_page.py writes by default and checks with --check, unlike the
    # rest of the generators; the regen step calls it the way it actually works.
    ("streaming", [sys.executable, "scripts/build_streaming_page.py"], None),
    ("measurements", [sys.executable, "scripts/render_measurements.py", "--write"], None),
    ("report", [sys.executable, "scripts/render_report_page.py", "--write"], None),
    # The counts last of the pages: the renderers above print the number too.
    ("rule-counts", [sys.executable, "scripts/check_rule_count.py", "--write"], None),
    ("test-count", [sys.executable, "scripts/check_test_count.py", "--write"], None),
    ("figures", [sys.executable, "scripts/render_figures.py", "--write"], None),
    ("sigma-scoring", [sys.executable, "scripts/render_sigma_scoring.py", "--write"], None),
    ("hdfs-recall", [sys.executable, "scripts/render_hdfs_recall.py", "--write"], None),
    ("bundle", [sys.executable, "scripts/bundle_engine.py"], None),
    ("stamp", [sys.executable, "scripts/stamp_build.py", "--write"], None),
]


def run(name, argv, target) -> int:
    started = time.time()
    if target:
        path = os.path.join(ROOT, target)
        with open_atomic(path, "w", encoding="utf-8") as handle:
            result = subprocess.run(argv, cwd=ROOT, stdout=handle, stderr=subprocess.PIPE,
                                    text=True)
    else:
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    elapsed = time.time() - started
    if result.returncode != 0:
        print("FAIL %-20s %5.1fs %s" % (name, elapsed,
                                        (result.stderr or result.stdout).strip().splitlines()[-1][:160]))
        return result.returncode
    print("ok   %-20s %5.1fs" % (name, elapsed))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", default=None, help="run one step by name")
    args = parser.parse_args(argv)
    steps = [step for step in STEPS if args.only in (None, step[0])]
    if not steps:
        print("no step named %r; the steps are: %s"
              % (args.only, ", ".join(step[0] for step in STEPS)), file=sys.stderr)
        return 2
    failed = 0
    for name, command, target in steps:
        if run(name, command, target):
            failed += 1
    print("%d of %d step(s) succeeded" % (len(steps) - failed, len(steps)))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
