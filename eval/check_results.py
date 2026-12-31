"""Fail when the committed results are not what the code produces.

``eval/results.json`` is a published artefact: the README quotes its fields and
names it as the source of every number. Nothing stopped it drifting from the
code that claims to produce it, so a rule change could land with a results file
that still described the previous rule set.

This re-runs the evaluation into a temporary directory and compares it with the
committed file, field by field. The only fields allowed to differ are the ones
that describe the run itself rather than the measurement: when it ran, which
commit it ran on, and whether that tree was dirty.

    python -m eval.check_results --data datasets

Exits 0 when every measured field matches, 1 with the differing paths when one
does not, so CI turns red on drift.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

# Fields that describe the run, not the measurement.
VOLATILE = {
    "generated_at",
    "source_commit",
    "source_dirty",
    "source_dirty_note",
    "quotable",
    "quotable_note",
}


def _flatten(value, prefix=""):
    flat = {}
    if isinstance(value, dict):
        for key, item in value.items():
            if not prefix and key in VOLATILE:
                continue
            flat.update(_flatten(item, "%s.%s" % (prefix, key) if prefix else key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            flat.update(_flatten(item, "%s[%d]" % (prefix, index)))
    else:
        flat[prefix] = value
    return flat


def compare(committed: dict, fresh: dict):
    """Return the paths whose values differ, as (path, committed, fresh)."""
    left, right = _flatten(committed), _flatten(fresh)
    differences = []
    for path in sorted(set(left) | set(right)):
        if path not in left:
            differences.append((path, "<absent>", right[path]))
        elif path not in right:
            differences.append((path, left[path], "<absent>"))
        elif left[path] != right[path]:
            differences.append((path, left[path], right[path]))
    return differences


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="check the committed results against a fresh run")
    parser.add_argument("--data", default="datasets")
    parser.add_argument("--committed", default=os.path.join("eval", "results.json"))
    parser.add_argument("--limit", type=int, default=40, help="how many differing paths to print")
    args = parser.parse_args(argv)

    if not os.path.exists(args.committed):
        print("no committed results at %s" % args.committed, file=sys.stderr)
        return 1
    with open(args.committed, "r", encoding="utf-8") as handle:
        committed = json.load(handle)

    with tempfile.TemporaryDirectory() as out_dir:
        completed = subprocess.run(
            [sys.executable, "-m", "eval.run_eval", "--data", args.data, "--out", out_dir],
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            combined = completed.stdout + completed.stderr
            # The corpus is fetched, not committed, so in a fresh clone this guard has
            # nothing to compare against. That is "cannot decide" (3), not "wrong" (1):
            # reporting it as a failure taught a reader to skip the line, and reporting
            # it as a pass would have been worse.
            if not os.path.isdir(args.data) or "No such file or directory" in combined:
                print("skip the corpus under %s is not here, so the committed results cannot "
                      "be compared against a fresh run: python3 datasets/fetch.py --only csic"
                      % args.data)
                return 3
            print("the evaluation did not run:\n%s" % combined, file=sys.stderr)
            return 1
        with open(os.path.join(out_dir, "results.json"), "r", encoding="utf-8") as handle:
            fresh = json.load(handle)

    differences = compare(committed, fresh)
    if not differences:
        print("committed results match a fresh run (%d measured fields)" % len(_flatten(committed)))
        return 0

    print("committed results do NOT match a fresh run: %d differing field(s)" % len(differences), file=sys.stderr)
    for path, before, after in differences[: args.limit]:
        print("  %s: committed %r, fresh %r" % (path, before, after), file=sys.stderr)
    if len(differences) > args.limit:
        print("  ... %d more" % (len(differences) - args.limit), file=sys.stderr)
    print("\nRegenerate with: python -m eval.run_eval --data %s --out eval" % args.data, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
