#!/usr/bin/env python3
"""How many rules are pinned by a real capture, recorded so the README can be checked.

The README states "67 of 70 rules pinned by a real sample". Both numbers are
counts computed from three files - the rule set, the two fixture files, and the
exception list that carries a written reason per unpinned rule - and a count
computed at reading time cannot be checked by anything that reads a file. This
writes the counts down and fails when they move, so the sentence on the page is
checked against a number rather than against the arithmetic of whoever reads it.

    python3 scripts/check_rule_samples.py --write
    python3 scripts/check_rule_samples.py --check
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "rule-samples.json")
RULES = os.path.join(ROOT, "rules")
SAMPLES = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
SEQUENCES = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
EXCEPTIONS = os.path.join(ROOT, "tests", "fixtures", "coverage_exceptions.json")


def measure() -> dict:
    from loghawk.rules import load_rules

    rules = sorted(rule.id for rule in load_rules([RULES]))
    with open(SAMPLES, encoding="utf-8") as handle:
        samples = json.load(handle)
    with open(SEQUENCES, encoding="utf-8") as handle:
        sequences = json.load(handle)
    with open(EXCEPTIONS, encoding="utf-8") as handle:
        exceptions = json.load(handle)["rules"]
    # A rule exempted without a reason is an exemption nobody can check, so the
    # reason is part of what the exemption means rather than a comment beside it.
    unreasoned = sorted(rid for rid, why in exceptions.items() if not str(why).strip())
    if unreasoned:
        raise SystemExit("these rules are exempt from a sample with no reason written: %s"
                         % ", ".join(unreasoned))
    pinned = sorted(set(rules) & (set(samples) | set(sequences)))
    return {
        "rules": len(rules),
        "pinned": len(pinned),
        "unpinned": len(rules) - len(pinned),
        "exceptions": sorted(exceptions),
        "single_event_samples": len(samples),
        "sequence_samples": len(sequences),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--out", default=None,
                        help="the artefact to compare against (default: the committed one)")
    args = parser.parse_args(argv)
    # Bare, it checks: check_all runs every check_*.py with no arguments, and a guard
    # that refuses to run bare is a guard that never runs there.
    if not args.write:
        args.check = True
    measured = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/rule-samples.json is missing; run --write", file=sys.stderr)
            return 1
        with open(args.out or OUT, encoding="utf-8") as handle:
            recorded = json.load(handle)
        if recorded != measured:
            print("the rule sample counts changed", file=sys.stderr)
            for key in sorted(set(recorded) | set(measured)):
                if recorded.get(key) != measured.get(key):
                    print("  %s: recorded %r, measured %r"
                          % (key, recorded.get(key), measured.get(key)), file=sys.stderr)
            return 1
        print("%d of %d rules pinned by a real capture, %d with a written reason"
              % (measured["pinned"], measured["rules"], measured["unpinned"]))
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print("wrote %s: %d of %d rules pinned"
          % (os.path.relpath(OUT, ROOT), measured["pinned"], measured["rules"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
