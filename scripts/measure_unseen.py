"""Measure LogHawk on a public log corpus it was never tuned on.

Every rule in this repository was written against CSIC, HDFS, splunk/attack_data
and the Nextron benign set. This runs the same rules, unchanged, over a corpus
none of them was written for: the NASA Kennedy Space Center HTTP logs from July
1995, 1,891,714 real requests from a public web server.

The question it answers is not "how many attacks did it find" - that corpus has
no ground truth - but "how much noise does an unseen real log produce", which is
the number an analyst actually feels on the first day.

    python datasets/fetch.py --data datasets --only nasa
    python scripts/measure_unseen.py --write
    python scripts/measure_unseen.py --check
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SOURCE = os.path.join(ROOT, "datasets", "raw", "nasa", "NASA_access_log_Jul95.gz")
SLICE = os.path.join("/tmp", "loghawk-unseen-nasa.log")
LINES = 1_000_000
OUT = os.path.join(ROOT, "eval", "unseen.json")
# Touching this file is what asks the CI job to re-measure: the record it writes is the only
# place the profile-loaded numbers may come from, and the job watches this path.


def prepare() -> tuple[int, int, str]:
    """Write a deterministic slice of the corpus and return its size and hash."""
    if not os.path.exists(SOURCE):
        raise SystemExit("datasets/raw/nasa is missing; run datasets/fetch.py --only nasa")
    written = 0
    digest = hashlib.sha256()
    with gzip.open(SOURCE, "rt", encoding="utf-8", errors="replace") as src, \
            open_atomic(SLICE, "w", encoding="utf-8") as out:
        for line in src:
            if written >= LINES:
                break
            out.write(line)
            written += 1
    with open(SLICE, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return written, os.path.getsize(SLICE), digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--write-profile",
        action="store_true",
        help="also measure the same corpus with the shipped CSIC profile loaded, and record it",
    )
    parser.add_argument(
        "--profile-lines",
        type=int,
        default=250000,
        help="how many requests of the slice the profile-loaded run reads (the run is slower)",
    )
    args = parser.parse_args()
    if not (args.write or args.check or args.write_profile):
        parser.error("pass --write, --write-profile or --check")

    if args.check:
        # This used to assert that the keys were present, which is a guard that cannot
        # fail: every number in the file could disagree with the corpus, the rules and
        # each other and it still passed. check_checks_can_fail.py found it by altering
        # eval/unseen.json and watching this exit 0. It now re-derives what it can.
        try:
            data = json.load(open(OUT, encoding="utf-8"))
        except FileNotFoundError:
            print("eval/unseen.json is missing; run scripts/measure_unseen.py --write")
            return 1
        problems = []
        for key in ("lines", "events", "alerts", "alerts_per_1000_events", "sha256",
                    "rules_loaded", "per_rule"):
            if key not in data:
                problems.append("eval/unseen.json is missing %r" % key)
        if not problems:
            events, alerts = data["events"], data["alerts"]
            if events and abs(data["alerts_per_1000_events"]
                              - round(1000.0 * alerts / events, 3)) > 1e-9:
                problems.append("alerts_per_1000_events is %s and %d alerts over %d events is %.3f"
                                % (data["alerts_per_1000_events"], alerts, events,
                                   round(1000.0 * alerts / events, 3)))
            drawn = sum(entry.get("alerts", 0) for entry in data["per_rule"])
            if drawn != alerts:
                problems.append("per_rule draws %d alert(s) and the total says %d"
                                % (drawn, alerts))
            from loghawk import rules as rules_now
            loaded = len(rules_now.load_rules([os.path.join(ROOT, "rules")]))
            if data["rules_loaded"] != loaded:
                problems.append("measured with %s rules, the tree loads %d"
                                % (data["rules_loaded"], loaded))
        if problems:
            for problem in problems:
                print("FAIL " + problem, file=sys.stderr)
            return 1
        if not os.path.exists(SOURCE):
            print("skip the NASA corpus is not here (datasets/raw/nasa); the recorded "
                  "line count and sha256 cannot be re-derived: python3 datasets/fetch.py "
                  "--only nasa")
            return 3
        lines, size, sha = prepare()
        if (lines, size, sha) != (data["lines"], data["bytes"], data["sha256"]):
            print("FAIL the slice re-derived from the corpus is %d lines, %d bytes, sha %s; "
                  "eval/unseen.json records %s lines, %s bytes, sha %s"
                  % (lines, size, sha[:12], data["lines"], data["bytes"], str(data["sha256"])[:12]),
                  file=sys.stderr)
            return 1
        print("unseen-corpus measurement re-derived: %d lines, sha %s, %.2f alerts per 1,000 "
              "events, %d rule(s)"
              % (data["lines"], str(data["sha256"])[:12], data["alerts_per_1000_events"], loaded))
        return 0

    from loghawk import rules as rules_mod
    from loghawk.engine import triage_files
    from loghawk.profile import PROFILE_NAME, RequestProfile

    lines, size, sha = prepare()
    rules = rules_mod.load_rules([os.path.join(ROOT, "rules")])

    if args.write_profile:
        # The default run loads no profile, so the rules that read one are off.
        # This second run loads the profile that ships beside the rules, which is
        # what an operator gets by passing --profile, and it is the number that
        # says what a profile learned from one application costs on another.
        with open(OUT, encoding="utf-8") as fh:
            measurement = json.load(fh)
        profile = RequestProfile.load(os.path.join(ROOT, "rules", PROFILE_NAME))
        # The profile-loaded run is slower, so it reads a prefix of the same
        # slice and records how much it read: the rate is per 1,000 events, and
        # the block carries its own line count rather than borrowing the other's.
        profile_slice = SLICE + ".profile"
        read = 0
        with open(SLICE, encoding="utf-8", errors="replace") as src, open_atomic(profile_slice, "w", encoding="utf-8") as out:
            for line in src:
                if read >= args.profile_lines:
                    break
                out.write(line)
                read += 1
        start = time.perf_counter()
        result = triage_files([profile_slice], rules, fmt="weblog", profile=profile)
        seconds = time.perf_counter() - start
        events = result.stats()["events"]
        per_rule = Counter(alert.rule_id for alert in result.alerts)
        # `events` is the denominator the rate is computed from and `lines` is not: a slice of
        # 250,000 lines parses to fewer events, so 24,026 alerts over the 250,000 the page printed
        # was 96.104 while the rate it printed was 96.259. The record has to carry the number its
        # own arithmetic used, and name its unit, or nobody can reproduce the rate from it.
        measurement["with_csic_profile"] = {
            "profile": PROFILE_NAME,
            "lines": read,
            "events": events,
            "unit": "events",
            "alerts": len(result.alerts),
            "incidents": len(result.incidents),
            "alerts_per_1000_events": round(1000.0 * len(result.alerts) / events, 3) if events else 0.0,
            "seconds": round(seconds, 1),
            "per_rule": [{"rule": rid, "alerts": n} for rid, n in per_rule.most_common()],
        }
        with open_atomic(OUT, "w", encoding="utf-8") as fh:
            json.dump(measurement, fh, indent=2)
            fh.write("\n")
        print(json.dumps(measurement["with_csic_profile"], indent=2))
        return 0

    start = time.perf_counter()
    result = triage_files([SLICE], rules, fmt="weblog")
    seconds = time.perf_counter() - start

    events = result.stats()["events"]
    per_rule = Counter(alert.rule_id for alert in result.alerts)
    measurement = {
        "corpus": "NASA Kennedy Space Center HTTP access logs, July 1995",
        "source_url": "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz",
        "ground_truth": "none - this corpus ships no labels, so it measures alert volume, not detection quality",
        "lines": lines,
        "bytes": size,
        "sha256": sha,
        "format": "weblog (common log format)",
        "events": events,
        "unit": "events",
        "alerts": len(result.alerts),
        "incidents": len(result.incidents),
        "alerts_per_1000_events": round(1000.0 * len(result.alerts) / events, 3) if events else 0.0,
        "seconds": round(seconds, 1),
        "rules_loaded": len(rules),
        "per_rule": [{"rule": rid, "alerts": n} for rid, n in per_rule.most_common()],
    }
    # A plain --write recomputes only the profile-less run. If the committed file also carries the
    # profile-loaded measurement, writing this would delete a number the pages quote - which is
    # exactly what happened once: the regeneration path called --write, the block vanished, and
    # index.html went on printing 4,762 alerts and 95.837 per 1,000 from a record that no longer
    # held them. Refuse, and say which flag recomputes it.
    if os.path.exists(OUT) and not args.write_profile:
        try:
            with open(OUT, encoding="utf-8") as fh:
                previous = json.load(fh)
        except (OSError, ValueError):
            previous = {}
        if previous.get("with_csic_profile") and "with_csic_profile" not in measurement:
            print("refusing to write %s: the committed file carries the profile-loaded measurement "
                  "(with_csic_profile) and this run would drop it. Pass --write-profile to "
                  "recompute both." % os.path.relpath(OUT, ROOT), file=sys.stderr)
            return 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open_atomic(OUT, "w", encoding="utf-8") as fh:
        json.dump(measurement, fh, indent=2)
        fh.write("\n")
    print(json.dumps({k: measurement[k] for k in ("lines", "events", "alerts", "alerts_per_1000_events", "seconds")}, indent=2))
    # The slice is a working copy of a corpus that lives in datasets/; leaving it in /tmp costs a
    # gigabyte per run and is the same class of leak as the test directories.
    for leftover in (SLICE, SLICE + ".profile"):
        try:
            os.remove(leftover)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
