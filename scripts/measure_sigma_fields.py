#!/usr/bin/env python3
"""Record which field names this engine's parser actually emits.

The Sigma importer refuses a field the parser does not fill, because a rule
matching a field that is always empty can never fire. Extending the mapping to a
field the parser does emit is therefore a real gain - but only if the field is
really there. This parses the committed Windows captures (and the ATT&CK corpus
when it is present) and counts, per field name, how many events carry it. The
importer's same-name mappings are then backed by a measurement instead of an
assumption, and tests/test_import_sigma.py fails if a mapping has no events.

    python3 scripts/measure_sigma_fields.py --write
    python3 scripts/measure_sigma_fields.py --check
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "sigma-fields.json")
SAMPLES = os.path.join(ROOT, "samples", "evtx")
ATTACK = os.path.join(ROOT, "datasets", "attack")


def count(directory: str, pattern: str = "*") -> dict:
    from loghawk.parsers import parse_file

    present = collections.Counter()
    events = 0
    for path in sorted(glob.glob(os.path.join(directory, pattern))):
        try:
            for event in parse_file(path):
                events += 1
                for key in event.fields:
                    present[key] += 1
        except Exception:
            continue
    return {"events": events, "fields": dict(present.most_common())}


def measure() -> dict:
    samples = count(SAMPLES)
    attack = count(ATTACK, "T*") if os.path.isdir(ATTACK) else {"events": 0, "fields": {}}
    merged = collections.Counter(samples["fields"])
    merged.update(attack["fields"])
    return {
        "samples": {"path": "samples/evtx", "events": samples["events"]},
        "attack": {"path": "datasets/attack", "events": attack["events"]},
        "events": samples["events"] + attack["events"],
        "fields": dict(merged.most_common()),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    # The directories measure() actually reads. This used to test datasets/raw/evtx-baseline,
    # which measure() never opens: with that directory present and datasets/attack absent the
    # check ran, found none of the recorded fields, and reported "the parser no longer emits"
    # - a parser regression blamed for a corpus that was not there. A guard has to name the
    # input it reads, not the one beside it.
    for needed, path, fetch in (
            ("samples/evtx, the committed Windows samples", SAMPLES, ""),
            ("datasets/attack, the ATT&CK captures", ATTACK,
             " (python datasets/fetch.py writes attack/<technique>.log)")):
        if not os.path.isdir(path):
            # 3 is this repository's "cannot examine here" exit: without the captures the
            # field census is a subset, and a subset reads as "the parser stopped emitting
            # everything" rather than "nothing was read".
            print("skip needs %s%s" % (needed, fetch))
            return 3
    measured = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/sigma-fields.json is missing; run --write", file=sys.stderr)
            return 1
        with open(OUT, encoding="utf-8") as handle:
            recorded = json.load(handle)
        if recorded.get("samples") != measured["samples"]:
            print("the sample corpus field counts changed: recorded %r, measured %r"
                  % (recorded.get("samples"), measured["samples"]), file=sys.stderr)
            return 1
        lost = sorted(set(recorded.get("fields", {})) - set(measured["fields"]))
        if lost:
            print("fields the record has and the parser no longer emits: %s" % ", ".join(lost),
                  file=sys.stderr)
            return 1
        print("the parser still emits the recorded fields: %d names over %d events"
              % (len(recorded["fields"]), measured["events"]))
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print("wrote %s: %d field names over %d events"
          % (os.path.relpath(OUT, ROOT), len(measured["fields"]), measured["events"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
