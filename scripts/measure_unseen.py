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
        try:
            data = json.load(open(OUT, encoding="utf-8"))
        except FileNotFoundError:
            print("eval/unseen.json is missing; run scripts/measure_unseen.py --write")
            return 1
        for key in ("lines", "events", "alerts", "alerts_per_1000_events", "sha256"):
            if key not in data:
                print("eval/unseen.json is missing %r" % key)
                return 1
        print("unseen-corpus measurement present: %d lines, %.2f alerts per 1,000 events"
              % (data["lines"], data["alerts_per_1000_events"]))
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
        measurement["with_csic_profile"] = {
            "profile": PROFILE_NAME,
            "lines": read,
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
        "alerts": len(result.alerts),
        "incidents": len(result.incidents),
        "alerts_per_1000_events": round(1000.0 * len(result.alerts) / events, 3) if events else 0.0,
        "seconds": round(seconds, 1),
        "rules_loaded": len(rules),
        "per_rule": [{"rule": rid, "alerts": n} for rid, n in per_rule.most_common()],
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open_atomic(OUT, "w", encoding="utf-8") as fh:
        json.dump(measurement, fh, indent=2)
        fh.write("\n")
    print(json.dumps({k: measurement[k] for k in ("lines", "events", "alerts", "alerts_per_1000_events", "seconds")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
