#!/usr/bin/env python3
"""Pin the Sigma converter's decisions against a small, committed subset.

The importer is measured against a 3,163-rule SigmaHQ checkout, which CI does not
have and which changes upstream. That leaves its refusals unguarded: a converter
that silently started accepting registry rules, or dropped the |all refusal, would
only show up on a machine that had the checkout.

This runs the same converter over ten real Sigma rules committed under
tests/fixtures/sigma-subset, one for each kind of decision it makes - expressible,
another log source, an unparsed field, a modifier with no operator, a conjunction
of groups, a multi-clause condition, a negation-only condition, |all over several
values, an expansion past the cap, and a condition naming a selection that is not
there - and compares the counts with results/sigma-import-fixture.json.

    python3 scripts/verify_sigma_import.py --write
    python3 scripts/verify_sigma_import.py --check
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "sigma-subset")
OUT = os.path.join(ROOT, "results", "sigma-import-fixture.json")


def importer():
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def measure() -> dict:
    result = importer().scan(FIXTURE)
    return {
        "fixture": "tests/fixtures/sigma-subset/rules",
        "rules": result["sigma_rules"],
        "expressible": result["expressible"],
        "refused": result["refused"],
        "converted_that_load": result["converted_that_load"],
        "converted_that_do_not_load": result["converted_that_do_not_load"],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    measured = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/sigma-import-fixture.json is missing; run --write", file=sys.stderr)
            return 1
        with open(OUT, encoding="utf-8") as handle:
            recorded = json.load(handle)
        if recorded != measured:
            print("the converter's decisions on the fixture subset changed", file=sys.stderr)
            for key in sorted(set(recorded) | set(measured)):
                if recorded.get(key) != measured.get(key):
                    print("  %s: recorded %r, measured %r"
                          % (key, recorded.get(key), measured.get(key)), file=sys.stderr)
            return 1
        print("the converter's decisions match the fixture: %d rules, %d expressible, "
              "%d refusals across %d reasons"
              % (measured["rules"], measured["expressible"],
                 sum(measured["refused"].values()), len(measured["refused"])))
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print("wrote %s: %d rules, %d expressible" % (
        os.path.relpath(OUT, ROOT), measured["rules"], measured["expressible"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
