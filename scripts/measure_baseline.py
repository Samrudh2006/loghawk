"""Measure the per-host baseline family before it is published.

The rules here are written in this script, not in rules/, so the family is
measured before it ships. Their parameters are fixed before anything is run and
are not tuned on the numbers that come out:

  * new_process   - a process name this host has not produced before, after 100
                    events of that host's history, suppressed for an hour.
  * rate_spike    - more than ten times the events this host's own rate expects
                    inside sixty seconds, after 200 events of history.

Two corpora, because a baseline family can fail in both directions. Benign
Windows activity says how noisy it is: every alert there is a false positive.
The labelled attack captures say whether it adds anything the match rules do not
already find.

    python scripts/measure_baseline.py --data datasets --out eval/baseline.json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk.engine import Engine
from loghawk.parsers import parse_file
from loghawk.rules import load_rule, load_rules

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

BASELINE_RULES = [
    {
        "id": "LH-BASE-001",
        "title": "A process this host has never run",
        "description": "The host produced a process name it has not produced before, "
                       "after enough history for that to mean something.",
        "kind": "baseline",
        "baseline": {"metric": "new_value", "field": "process_name", "min_history": 100},
        "source": ["windows"],
        "group_by": ["host", "process_name"],
        "mitre": [{"id": "T1204", "tactic": "Execution", "name": "User Execution"}],
        "severity": "low",
        "confidence": 0.4,
        "dedupe": 3600,
        "false_positives": ["a host that installs software, which is most hosts"],
    },
    {
        "id": "LH-BASE-002",
        "title": "A burst against this host's own rate",
        "description": "Events inside a minute exceeded ten times what the host's own "
                       "rate expects, after enough history to have a rate.",
        "kind": "baseline",
        "baseline": {"metric": "rate_spike", "multiplier": 10.0, "window": 60,
                     "min_history": 200},
        "source": ["windows"],
        "group_by": ["host"],
        "mitre": [{"id": "T1497", "tactic": "Defense Evasion", "name": "Virtualization/Sandbox Evasion"}],
        "severity": "low",
        "confidence": 0.4,
        "dedupe": 600,
        "false_positives": ["a logon storm at shift change"],
    },
]


def run(rules, paths, fmt="auto") -> Dict[str, object]:
    engine = Engine(rules)
    events = 0
    for path in paths:
        try:
            for event in parse_file(path, fmt=fmt):
                events += 1
                engine.process(event)
        except Exception as exc:          # a capture that will not parse is a fact, not a crash
            engine.result.files.append("%s (%s)" % (path, exc))
    return {
        "files": len(paths),
        "events": events,
        "alerts": len(engine.result.alerts),
        "by_rule": dict(sorted(engine.result.rule_hits.items())),
        "alerts_per_1000_events": round(1000.0 * len(engine.result.alerts) / events, 3) if events else None,
        "state_bytes": engine.state_bytes(),
        "bounds": engine.bounds(),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="datasets")
    ap.add_argument("--out", default="eval/baseline.json")
    ap.add_argument("--limit-files", type=int, default=150,
                    help="benign evtx files to read; the cap is recorded in the output")
    args = ap.parse_args()

    rules = load_rules([os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "rules")])
    baseline = [load_rule(payload) for payload in BASELINE_RULES]

    benign_files = sorted(glob.glob(os.path.join(args.data, "raw", "evtx-baseline", "**", "*.evtx"),
                                    recursive=True))[:args.limit_files]
    benign = run(baseline, benign_files, fmt="evtx") if benign_files else {
        "detail": "corpus not downloaded: run python datasets/fetch.py --only evtx-baseline",
        "events": 0, "alerts": None, "alerts_per_1000_events": None}

    captures = sorted(glob.glob(os.path.join(args.data, "attack", "*.log")))
    per_capture: List[Dict[str, object]] = []
    for path in captures:
        base = run(baseline, [path])
        match_only = run(rules, [path])
        per_capture.append({
            "capture": os.path.basename(path),
            "events": base["events"],
            "baseline_alerts": base["alerts"],
            "baseline_by_rule": base["by_rule"],
            "match_alerts": match_only["alerts"],
            "baseline_only": base["alerts"] > 0 and match_only["alerts"] == 0,
        })

    payload = {
        "generated": __import__("datetime").date.today().isoformat(),
        "note": "Baseline family measured before it ships. Parameters fixed in the script "
                "before the run, not tuned on it. Benign alerts are all false positives; "
                "an attack capture counts only as coverage, not as precision.",
        "rules": BASELINE_RULES,
        "benign": dict(benign, corpus="Nextron evtx-baseline", files_capped_at=args.limit_files),
        "attack": per_capture,
        "attack_captures": len(per_capture),
        "captures_with_baseline_alerts": sum(1 for c in per_capture if c["baseline_alerts"]),
        "captures_baseline_only": [c["capture"] for c in per_capture if c["baseline_only"]],
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open_atomic(args.out, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps({k: payload[k] for k in ("benign", "attack_captures",
                                              "captures_with_baseline_alerts",
                                              "captures_baseline_only")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
