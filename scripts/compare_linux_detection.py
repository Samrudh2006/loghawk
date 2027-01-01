#!/usr/bin/env python3
"""Two rule sets on the same Linux auditd captures: loghawk's own, and the imported Sigma set.

The published Linux number was the imported set's recall - 98 converted SigmaHQ
linux/process_creation rules, 0 of 4 public attack captures - and it was being read as
loghawk's. That is a comparison, not a measurement of this tool, and the two belong side by
side on the same files. This scores loghawk's own rules over the same captures and the same
benign corpus and prints both columns, with the imported set's numbers read from the files its
own generator writes (scripts/score_linux.py) rather than re-derived here.

    python3 scripts/compare_linux_detection.py --write
    python3 scripts/compare_linux_detection.py --check
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk import rules as rules_module  # noqa: E402
from loghawk.atomic_io import open_atomic  # noqa: E402
from loghawk.engine import Engine  # noqa: E402
from loghawk.parsers import parse_file  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "linux-comparison.json")
ATTACK = os.path.join(ROOT, "datasets", "raw", "linux-attack")
BENIGN = os.path.join(ROOT, "datasets", "raw", "linux-auditd-benign")


def score(rules, paths) -> list:
    rows = []
    for path in paths:
        engine = Engine(rules)
        events = list(parse_file(path))
        for event in events:
            engine.process(event)
        alerts = engine.run([]).alerts
        rows.append({"file": os.path.basename(path), "events": len(events),
                     "alerts": len(alerts),
                     "rules": sorted({alert.rule_id for alert in alerts})})
    return rows


def measure() -> dict:
    rules = rules_module.load_rules([os.path.join(ROOT, "rules")])
    attack_paths = sorted(glob.glob(os.path.join(ATTACK, "*.log")))
    benign_paths = sorted(glob.glob(os.path.join(BENIGN, "*.log")))
    attack = score(rules, attack_paths)
    benign = score(rules, benign_paths)
    events = sum(row["events"] for row in benign)
    alerts = sum(row["alerts"] for row in benign)
    imported_attack = json.load(open(os.path.join(ROOT, "results", "linux-attack.json"),
                                     encoding="utf-8"))
    imported_benign = json.load(open(os.path.join(ROOT, "results", "linux-benign.json"),
                                     encoding="utf-8"))
    return {
        "corpus": "datasets/raw/linux-attack and datasets/raw/linux-auditd-benign "
                  "(splunk/attack_data, visiutrgv/visi-detections, auditd)",
        "loghawk": {
            "rules": len(rules),
            "attack": attack,
            "captures": len(attack),
            "captures_alerted": sum(1 for row in attack if row["alerts"]),
            "attack_alerts": sum(row["alerts"] for row in attack),
            "benign_events": events,
            "benign_alerts": alerts,
            "benign_alerts_per_1000_events": round(1000.0 * alerts / events, 2) if events else None,
        },
        "imported_sigma": {
            "rules": imported_attack.get("rules"),
            "captures": imported_attack.get("capture_count"),
            "captures_alerted": imported_attack.get("captures_alerted"),
            "attack_alerts": imported_attack.get("alerts"),
            "benign_events": imported_benign.get("events"),
            "benign_alerts": imported_benign.get("alerts"),
            "benign_alerts_per_1000_events": imported_benign.get("alerts_per_1000_events"),
            "source": "results/linux-attack.json and results/linux-benign.json, written by "
                      "scripts/score_linux.py",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    if not os.path.isdir(ATTACK) or not os.path.isdir(BENIGN):
        print("skip needs datasets/raw/linux-attack and datasets/raw/linux-auditd-benign "
              "(python datasets/fetch.py)")
        return 3
    document = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/linux-comparison.json is missing; run --write", file=sys.stderr)
            return 1
        committed = json.load(open(OUT, encoding="utf-8"))
        if committed != document:
            for key in sorted(set(committed) | set(document)):
                if committed.get(key) != document.get(key):
                    print("FAIL %s: committed %r, measured %r"
                          % (key, committed.get(key), document.get(key)), file=sys.stderr)
                    return 1
        print("results/linux-comparison.json is what this script produces now")
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    own, imported = document["loghawk"], document["imported_sigma"]
    print("%-26s %10s %10s" % ("rule set", "captures", "alerts"))
    print("%-26s %10s %10s" % ("loghawk (%d rules)" % own["rules"],
                               "%d of %d" % (own["captures_alerted"], own["captures"]),
                               own["attack_alerts"]))
    print("%-26s %10s %10s" % ("imported Sigma (%s)" % imported["rules"],
                               "%s of %s" % (imported["captures_alerted"], imported["captures"]),
                               imported["attack_alerts"]))
    print("benign false positives: loghawk %d over %d events (%.2f per 1,000), imported %s over "
          "%s (%.2f per 1,000)"
          % (own["benign_alerts"], own["benign_events"], own["benign_alerts_per_1000_events"],
             imported["benign_alerts"], imported["benign_events"],
             imported["benign_alerts_per_1000_events"] or 0.0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
