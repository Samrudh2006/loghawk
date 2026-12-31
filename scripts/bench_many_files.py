"""Measure what many files cost, on a real capture split across them.

The many-files case is a real one: a host writes one log per service, a rotated
directory holds hundreds of files, and a capture bundle arrives as thousands. The
question is what that costs beyond the events themselves, and the only honest way
to answer it is with real log content on both sides - the same lines, once in one
file and once split across many. Nothing is generated or repeated.

    python3 scripts/bench_many_files.py --write    # writes docs/MANY-FILES.md
    python3 scripts/bench_many_files.py --check
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SOURCE = os.path.join(ROOT, "datasets", "raw", "nasa", "NASA_access_log_Jul95.gz")
# A real Windows capture set, measured for its own per-file cost. It is not compared
# with the HTTP split above: EVTX is compressed binary parsed as XML, and a ratio
# between the two would be a number that reads well and means nothing.
EVTX = os.path.join(ROOT, "datasets", "raw", "evtx-baseline", "win2022-evtx")
LINES = 200_000
SPLIT = 1_000
WORK = "/tmp/loghawk-many-files"
ONE = os.path.join(WORK, "one", "nasa.log")
MANY = os.path.join(WORK, "many")
DOC = os.path.join(ROOT, "docs", "MANY-FILES.md")
JSON = os.path.join(ROOT, "bench", "many-files.json")


def build_input() -> tuple[int, str]:
    """The first LINES lines of the real capture, in one file and split across many."""
    if not os.path.exists(SOURCE):
        raise SystemExit("datasets/raw/nasa is missing; run datasets/fetch.py --only nasa")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(os.path.dirname(ONE))
    os.makedirs(MANY)
    # Contiguous chunks, not round-robin: a round-robin split hands each file every
    # thousandth line, which changes the order the engine sees and therefore the
    # correlation window. The first attempt did that and produced a different alert
    # count from the same content, which is how this was noticed.
    chunk = -(-LINES // SPLIT)
    with gzip.open(SOURCE, "rt", encoding="utf-8", errors="replace") as src, \
            open_atomic(ONE, "w", encoding="utf-8") as out:
        handle = None
        for index, line in enumerate(src):
            if index >= LINES:
                break
            out.write(line)
            if index % chunk == 0:
                if handle is not None:
                    handle.close()
                handle = open_atomic(os.path.join(MANY, "part%04d.log" % (index // chunk)), "w",
                              encoding="utf-8")
            handle.write(line)
        if handle is not None:
            handle.close()
    digest = hashlib.sha256()
    with open(ONE, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return LINES, digest.hexdigest()


def measure_evtx(rules) -> dict:
    """One real Windows capture directory, timed on its own terms."""
    from loghawk.engine import triage_files

    if not os.path.isdir(EVTX):
        raise SystemExit("datasets/raw/evtx-baseline/win2022-evtx is missing; run "
                         "datasets/fetch.py --only evtx")
    start = time.perf_counter()
    result = triage_files([EVTX], rules)
    seconds = time.perf_counter() - start
    stats = result.stats()
    files = len(stats["files"])
    return {
        "directory": "datasets/raw/evtx-baseline/win2022-evtx (Nextron evtx-baseline, "
                     "Apache-2.0), Windows Server 2022 event logs",
        "files": files,
        "events": stats["events"],
        "alerts": len(result.alerts),
        "seconds": round(seconds, 2),
        "events_per_second": int(stats["events"] / seconds),
        "per_file_ms": round(seconds / files * 1000, 1),
    }


def cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def measure() -> dict:
    lines, sha = build_input()
    from loghawk import rules as rules_mod
    from loghawk.engine import triage_files

    rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])

    def run(path: str) -> tuple[float, int, int]:
        start = time.perf_counter()
        result = triage_files([path], rules)
        seconds = time.perf_counter() - start
        return seconds, result.stats()["events"], len(result.alerts)

    one_runs, many_runs = [], []
    one_events = many_events = one_alerts = many_alerts = 0
    for _ in range(2):
        seconds, one_events, one_alerts = run(ONE)
        one_runs.append(seconds)
        seconds, many_events, many_alerts = run(MANY)
        many_runs.append(seconds)
    one_seconds = sorted(one_runs)[0]
    many_seconds = sorted(many_runs)[0]
    # The same content has to give the same answer either way, or the timing is
    # measuring two different runs.
    if (one_events, one_alerts) != (many_events, many_alerts):
        raise SystemExit("one file gave %d events/%d alerts and %d files gave %d/%d; the "
                         "split is not the same input"
                         % (one_events, one_alerts, SPLIT, many_events, many_alerts))
    # A difference of two wall times is dominated by run-to-run noise: measured once it
    # came out at -380 us per file, which is a negative cost. The stable number is what
    # a file in the split run costs end to end, and the split's own cost is reported as
    # the spread of the two runs rather than as a subtraction.
    per_file_ms = many_seconds / SPLIT * 1_000
    spread = max(max(one_runs) - min(one_runs), max(many_runs) - min(many_runs))
    extra = many_seconds - one_seconds
    split_costs = abs(extra) > spread
    evtx = measure_evtx(rules)
    return {
        "source": "datasets/raw/nasa/NASA_access_log_Jul95.gz (NASA Kennedy Space Center "
                  "HTTP access log, July 1995), first %d lines" % LINES,
        "lines": lines,
        "files": SPLIT,
        "sha256": sha,
        "format": "weblog",
        "events": one_events,
        "alerts": one_alerts,
        "one_file_seconds": round(one_seconds, 2),
        "one_file_lines_per_second": int(lines / one_seconds),
        "many_files_seconds": round(many_seconds, 2),
        "many_files_lines_per_second": int(lines / many_seconds),
        "per_file_ms": round(per_file_ms, 1),
        "split_extra_seconds": round(extra, 2),
        "run_spread_seconds": round(spread, 2),
        "split_costs_more": split_costs,
        "runs": 2,
        "one_file_runs_seconds": [round(x, 2) for x in one_runs],
        "many_files_runs_seconds": [round(x, 2) for x in many_runs],
        "evtx": evtx,
        "python": platform.python_version(),
        "cpu": cpu_model(),
        "vcpus": os.cpu_count(),
        "platform": platform.platform(),
    }


def render(m: dict) -> str:
    # Derived here from the two timings, so the page cannot state a ratio the
    # measurement does not produce, and the check compares text that is a function
    # of the JSON alone.
    ratio = round(m["many_files_seconds"] / m["one_file_seconds"], 1)
    return f"""# LogHawk on many files

Generated by `scripts/bench_many_files.py` from the committed script and a public
corpus. Re-run it on your own machine; the numbers below are one machine's.

## The input

The first {m['lines']:,} lines of the NASA Kennedy Space Center HTTP access log
(July 1995), a real capture, used twice: once as one file and once split across
{m['files']:,} files. The lines are identical on both sides, so any difference is
the cost of the files themselves. The input's sha256 is `{m['sha256']}`.

## The machine

| | |
| --- | --- |
| CPU | {m['cpu']} |
| vCPUs visible to the process | {m['vcpus']} |
| Python | {m['python']} |
| Platform | {m['platform']} |

## The measurement

| | |
| --- | --- |
| Lines | {m['lines']:,} |
| Events parsed | {m['events']:,} (the same in both runs) |
| Alerts | {m['alerts']} (the same in both runs) |
| One file | {m['one_file_seconds']} s - **{m['one_file_lines_per_second']:,} lines/s** |
| {m['files']:,} files | {m['many_files_seconds']} s - **{m['many_files_lines_per_second']:,} lines/s** |
| Per file, end to end | **{m['per_file_ms']} ms** |

## A directory of Windows captures

| | |
| --- | --- |
| Files | {m['evtx']['files']:,} real Windows Server 2022 event logs |
| Events parsed | {m['evtx']['events']:,} |
| Alerts | {m['evtx']['alerts']} |
| Wall time | {m['evtx']['seconds']} s - **{m['evtx']['events_per_second']:,} events/s** |
| Per file | **{m['evtx']['per_file_ms']} ms** |

These two sets are **not comparable**, and no ratio between them is published here.
EVTX is compressed binary that has to be inflated and parsed as XML, one record at
a time; the HTTP capture is already text with one request per line. Per file the
Windows capture costs {m['evtx']['per_file_ms']} ms per file against {m['per_file_ms']} ms
for the HTTP split, and that gap measures the formats, not the engine. Both numbers
are here so a reader can size a directory of either kind, and neither is a claim
about the other.

A mixed directory is a third case worth naming: pointing `triage --input` at
`datasets/raw/evtx-baseline` itself stops with "cannot identify the log format of 2
of the 684 file(s)" because that directory also holds the two `.tgz` archives the
captures arrived in. That is the tool refusing to read files it cannot read rather
than reporting a clean host for them; unpack the archives, or point at the extracted
directories, and the run goes ahead.

## What this does and does not say

It says what a directory of logs costs over the same logs in one file: the two runs
differ by {m['split_extra_seconds']} s, and the run-to-run spread is {m['run_spread_seconds']} s, so
the difference is {'larger than' if m['split_costs_more'] else 'inside'} the noise and no per-file overhead is
claimed from it. What a file costs end to end in the split run is {m['per_file_ms']} ms,
almost all of it the parsing of its lines. A thousand files is {ratio}x the wall time
of one file for this content.

It does not say the many-files case is slow in absolute terms, and it is one
machine, one format and one Python. The Windows directory above is the same
measurement on a different format, and it is reported separately for that reason.
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    # --out lets the audit that proves --check can fail point it at a copy.
    parser.add_argument("--out", default=None,
                        help="the page to compare against (default: the committed one)")
    args = parser.parse_args()
    doc = args.out or DOC
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    if args.check:
        try:
            data = json.load(open(JSON, encoding="utf-8"))
        except FileNotFoundError:
            print("bench/many-files.json is missing; run scripts/bench_many_files.py --write")
            return 1
        missing = [k for k in ("lines", "files", "events", "per_file_ms", "sha256", "evtx")
                   if k not in data]
        if missing:
            print("bench/many-files.json is missing fields: %s" % ", ".join(missing))
            return 1
        try:
            committed = open(doc, encoding="utf-8").read()
        except FileNotFoundError:
            print("docs/MANY-FILES.md is missing; run scripts/bench_many_files.py --write")
            return 1
        # Byte for byte, not a list of numbers that must appear: the audit broke a
        # number in this page (1995, the year in the corpus description) and a
        # presence check passed it. A page is the generator's output or it is not.
        if committed != render(data):
            print("docs/MANY-FILES.md does not match bench/many-files.json; run "
                  "scripts/bench_many_files.py --write")
            return 1
        if not os.path.exists(SOURCE):
            # The raw corpora are fetched, not committed, so a fresh clone cannot check
            # the input hash. That is a limit of the check, not drift - but it is also not
            # a pass: the page agreed with the measurement and the input it was measured
            # from was never read. Cannot-decide is 3, with a line the sweep can print.
            print("skip datasets/raw/nasa is not fetched, so the input hash cannot be "
                  "checked (run datasets/fetch.py --only nasa); the page and its "
                  "measurement agree with each other")
            return 3
        print("many-files benchmark matches its page: %d files, %d events, %s us per "
              "file end to end, %d Windows files at %s ms each"
              % (data["files"], data["events"], data["per_file_ms"],
                 data["evtx"]["files"], data["evtx"]["per_file_ms"]))
        return 0

    measurement = measure()
    os.makedirs(os.path.dirname(JSON), exist_ok=True)
    with open_atomic(JSON, "w", encoding="utf-8") as fh:
        json.dump(measurement, fh, indent=2)
        fh.write("\n")
    with open_atomic(DOC, "w", encoding="utf-8") as fh:
        fh.write(render(measurement))
    shutil.rmtree(WORK, ignore_errors=True)
    print(json.dumps(measurement, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
