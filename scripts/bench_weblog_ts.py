#!/usr/bin/env python3
"""What the combined-log timestamp parser costs, measured both ways in one process.

datetime.strptime was the single most expensive call in the weblog path: 1.6s of a
4.9s profiled run over 200,000 real NASA access-log lines. parse_clf_ts replaces it
with slicing for the fixed shape and keeps strptime as the fallback for anything
else.

Two measurements, because a before/after taken minutes apart measures whatever
changed in between - machine load, or a probe that silently ran no rules at all,
which is what happened while this was written: the "12x faster" run had been handed
a bare string where a list of paths was expected and triaged with zero rules.

  1. the two parsers on the same 200,000 real timestamps, alternating, in one
     process;
  2. the whole triage of the same file twice - once with the shipped parser and
     once with the strptime path put back - alternating, in one process.

Both report the median of three pairs, so contention lands on both sides.

    python3 scripts/bench_weblog_ts.py --write     # writes bench/weblog-ts.json
    python3 scripts/bench_weblog_ts.py --check
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import statistics
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SOURCE = os.path.join(ROOT, "datasets", "raw", "nasa", "NASA_access_log_Jul95.gz")
OUT = os.path.join(ROOT, "bench", "weblog-ts.json")
LINES = 200_000
RUNS = 3
TS_RE = re.compile(r"\[([^\]]+)\]")


def corpus() -> tuple:
    """The real lines, and the timestamps out of them, read once."""
    lines, stamps = [], []
    with gzip.open(SOURCE, "rt", encoding="utf-8", errors="replace") as handle:
        for i, line in enumerate(handle):
            if i >= LINES:
                break
            lines.append(line)
            match = TS_RE.search(line)
            if match:
                stamps.append(match.group(1).split()[0])
    return lines, stamps


def time_parsers(stamps: list) -> dict:
    from loghawk.parsers.weblog import parse_clf_ts
    fast, slow = [], []
    for _ in range(RUNS):
        start = time.perf_counter()
        for value in stamps:
            datetime.strptime(value, "%d/%b/%Y:%H:%M:%S")
        slow.append(time.perf_counter() - start)
        start = time.perf_counter()
        for value in stamps:
            parse_clf_ts(value)
        fast.append(time.perf_counter() - start)
    return {
        "timestamps": len(stamps),
        "strptime_seconds": round(statistics.median(slow), 4),
        "parse_clf_ts_seconds": round(statistics.median(fast), 4),
        "strptime_per_second": round(len(stamps) / statistics.median(slow)),
        "parse_clf_ts_per_second": round(len(stamps) / statistics.median(fast)),
    }


def time_triage(lines: list) -> dict:
    from loghawk import engine, rules as rules_mod
    from loghawk.parsers import weblog

    rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])
    path = "/tmp/loghawk-weblog-ts.log"
    with open_atomic(path, "w", encoding="utf-8") as handle:
        handle.writelines(lines)

    fast_path = weblog.parse_clf_ts

    def strptime_path(value):
        try:
            return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None

    fast, slow, events = [], [], set()
    for _ in range(RUNS):
        weblog.parse_clf_ts = fast_path
        start = time.perf_counter()
        result = engine.triage_files([path], rules, fmt="weblog")
        fast.append(time.perf_counter() - start)
        events.add((result.stats()["events"], len(result.alerts)))
        weblog.parse_clf_ts = strptime_path
        start = time.perf_counter()
        result = engine.triage_files([path], rules, fmt="weblog")
        slow.append(time.perf_counter() - start)
        events.add((result.stats()["events"], len(result.alerts)))
    weblog.parse_clf_ts = fast_path
    os.unlink(path)
    if len(events) != 1:
        raise SystemExit("the two paths did not agree on the run: %s" % sorted(events))
    slow_s, fast_s = statistics.median(slow), statistics.median(fast)
    return {
        "lines": len(lines),
        "events": sorted(events)[0][0],
        "alerts": sorted(events)[0][1],
        "with_strptime_seconds": round(slow_s, 3),
        "with_parse_clf_ts_seconds": round(fast_s, 3),
        "with_strptime_lines_per_second": round(len(lines) / slow_s),
        "with_parse_clf_ts_lines_per_second": round(len(lines) / fast_s),
        "faster_by_percent": round((slow_s - fast_s) / slow_s * 100, 1),
    }


def build() -> dict:
    if not os.path.exists(SOURCE):
        raise SystemExit("%s is missing; run python3 datasets/fetch.py" % SOURCE)
    lines, stamps = corpus()
    return {
        "source": "datasets/raw/nasa/NASA_access_log_Jul95.gz, first %d lines" % LINES,
        "note": "both sides measured in one process, alternating, median of %d pairs: a "
                "before/after taken minutes apart measures whatever changed in between"
                % RUNS,
        "timestamps": time_parsers(stamps),
        "triage": time_triage(lines),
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
            print("bench/weblog-ts.json is missing; run --write", file=sys.stderr)
            return 1
        recorded = json.load(open(OUT, encoding="utf-8"))
        for key in ("timestamps", "triage"):
            if recorded.get(key) != measured.get(key):
                print("bench/weblog-ts.json %s does not match a fresh measurement" % key,
                      file=sys.stderr)
                print("  recorded: %s" % json.dumps(recorded.get(key), sort_keys=True),
                      file=sys.stderr)
                print("  measured: %s" % json.dumps(measured.get(key), sort_keys=True),
                      file=sys.stderr)
                return 1
        print("bench/weblog-ts.json matches a fresh measurement")
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print(json.dumps(measured, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
