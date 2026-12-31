#!/usr/bin/env python3
"""What the compiled rule matcher saves on the weblog path, measured both ways in
one process.

rules.matches used to evaluate the JSON spec on every call: split each key on
":", lowercase each expected string, and hand each pattern to re.search as a
string. It now compiles the spec once and runs the tree. The two paths are the
same function on the same rules over the same real capture, so the only thing
that differs between them is the work the matcher does.

Both sides run in one process, alternating, and the median of the pairs is what
is reported: a before/after taken minutes apart measures whatever changed in
between, and this file exists because that mistake was made once already here.

    python3 scripts/bench_matcher.py --write     # writes bench/matcher.json
    python3 scripts/bench_matcher.py --check
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SOURCE = os.path.join(ROOT, "datasets", "raw", "nasa", "NASA_access_log_Jul95.gz")
OUT = os.path.join(ROOT, "bench", "matcher.json")
LINES = 100_000
RUNS = 3


def corpus() -> list:
    lines = []
    with gzip.open(SOURCE, "rt", encoding="utf-8", errors="replace") as handle:
        for i, line in enumerate(handle):
            if i >= LINES:
                break
            lines.append(line)
    return lines


def measure(lines: list) -> dict:
    from loghawk import engine, rules as rules_mod

    rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
    if not rules:
        raise SystemExit("loaded no rules; the measurement would be of nothing")
    path = "/tmp/loghawk-matcher.log"
    with open_atomic(path, "w", encoding="utf-8") as handle:
        handle.writelines(lines)

    # The engine walks each rule's compiled tree. To measure the dict walk it
    # replaced, the same engine is pointed at a function that takes the tree back
    # to the spec it came from and runs the uncompiled matcher on that.
    compiled = engine.matches_compiled
    spec_of = {id(rule.compiled_match): rule.match for rule in rules}

    def reference(flat, node):
        return rules_mod.matches_reference(flat, spec_of[id(node)])

    slow, fast, answers = [], [], set()
    try:
        for _ in range(RUNS):
            # Each run starts with an empty pattern memo, the way a real triage
            # does. Without this the second and third pairs would be timed on a
            # memo the first pair filled and the number would flatter the code.
            rules_mod._REGEX_MEMO.clear()
            engine.matches_compiled = reference
            start = time.perf_counter()
            result = engine.triage_files([path], rules, fmt="weblog")
            slow.append(time.perf_counter() - start)
            answers.add((result.stats()["events"], len(result.alerts)))
            rules_mod._REGEX_MEMO.clear()
            engine.matches_compiled = compiled
            start = time.perf_counter()
            result = engine.triage_files([path], rules, fmt="weblog")
            fast.append(time.perf_counter() - start)
            answers.add((result.stats()["events"], len(result.alerts)))
    finally:
        engine.matches_compiled = compiled
        os.unlink(path)
    if len(answers) != 1:
        raise SystemExit("the two matchers did not agree on the run: %s" % sorted(answers))
    slow_s, fast_s = statistics.median(slow), statistics.median(fast)
    return {
        "lines": len(lines),
        "rules": len(rules),
        "events": sorted(answers)[0][0],
        "alerts": sorted(answers)[0][1],
        "reference_seconds": round(slow_s, 3),
        "compiled_seconds": round(fast_s, 3),
        "reference_lines_per_second": round(len(lines) / slow_s),
        "compiled_lines_per_second": round(len(lines) / fast_s),
        "faster_by_percent": round((slow_s - fast_s) / slow_s * 100, 1),
    }


def build() -> dict:
    if not os.path.exists(SOURCE):
        raise SystemExit("%s is missing; run python3 datasets/fetch.py" % SOURCE)
    return {
        "source": "datasets/raw/nasa/NASA_access_log_Jul95.gz, first %d lines" % LINES,
        "note": "compiled and uncompiled matcher, same rules, same file, both in one "
                "process alternating, median of %d pairs" % RUNS,
        "triage": measure(corpus()),
        "python": sys.version.split()[0],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    measured = build()
    if args.check:
        if not os.path.exists(OUT):
            print("bench/matcher.json is missing; run --write", file=sys.stderr)
            return 1
        recorded = json.load(open(OUT, encoding="utf-8"))
        if recorded.get("triage") != measured.get("triage"):
            print("bench/matcher.json does not match a fresh measurement", file=sys.stderr)
            print("  recorded: %s" % json.dumps(recorded.get("triage"), sort_keys=True), file=sys.stderr)
            print("  measured: %s" % json.dumps(measured.get("triage"), sort_keys=True), file=sys.stderr)
            return 1
        print("bench/matcher.json matches a fresh measurement")
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print(json.dumps(measured, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
