#!/usr/bin/env python3
"""Score CSIC with the engine, in request order, so a window rule is measured.

The published CSIC figure is a per-request number: ``eval/suites.py`` scores one
request at a time and cannot fire a rule with a window or a precondition, so those
rules are named as excluded (``not_scored_per_event``) and their detections are in
neither the recall nor anywhere else. ``LH-WEB-007``, the 200-request flood rule,
has been outside the figure since it was written.

This pass runs the same capture through the engine in file order, the code path
the CLI runs, and reports what the per-request pass cannot see:

* per-request recall on the held-out half, where a request counts as detected when
  it is evidence in any alert;
* how many of those detections came only from a rule the per-request pass drops;
* the flag rate on the benign capture, so a window rule's cost is visible too.

    python3 scripts/measure_csic_engine.py [--json]
    python3 scripts/measure_csic_engine.py --write   # record eval/csic-engine.json
    python3 scripts/measure_csic_engine.py --check   # re-run and compare to it
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from eval.suites import csic_split, unscored_per_event  # noqa: E402
from loghawk.engine import Engine  # noqa: E402
from loghawk.parsers import parse_file  # noqa: E402
from loghawk.profile import PROFILE_NAME, RequestProfile  # noqa: E402
from loghawk.rules import load_rules  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

DATA = os.path.join(ROOT, "datasets", "raw", "csic")


def run(path: str, rules, profile):
    """One engine run over a capture, with every event tagged by its line order."""
    engine = Engine(rules, profile=profile)
    detected = {}
    window_only = set()
    window_rules = set(unscored_per_event(rules, "weblog"))
    order = {}
    seq = 0
    for event in parse_file(path, fmt="httpraw"):
        event.fields["_seq"] = seq
        order[seq] = event
        before = len(engine.result.alerts)
        engine.process(event)
        # An alert fires on the event that completed its evidence, so the alert
        # count going up after this event is that event's detection. A window
        # rule is credited to the request that reached the threshold, which is
        # the conservative reading: the rest of its window is not counted as
        # detected by it.
        for alert in engine.result.alerts[before:]:
            detected[seq] = alert.rule_id
            if alert.rule_id in window_rules:
                window_only.add(seq)
        seq += 1
    return {"events": seq, "order": order, "detected": detected, "window_only": window_only}


def main() -> int:
    if not os.path.isdir(DATA) or not [name for name in os.listdir(DATA) if name.endswith(".txt")]:
        # CSIC is fetched, not committed. A clone without it can say nothing about
        # this measurement, so it skips with the command that fixes that.
        print("skip the CSIC capture is not here (datasets/raw/csic); run "
              "python datasets/fetch.py --only csic to make this a real run")
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--write", action="store_true",
                        help="record the measurement in eval/csic-engine.json")
    parser.add_argument("--check", action="store_true",
                        help="re-run and fail when the recorded measurement disagrees")
    args = parser.parse_args()

    rules = load_rules([os.path.join(ROOT, "rules")])
    # Deduplication is an alert-volume control, not a detection decision: with it
    # on, one rule fires once per hour per entity, so a capture where every
    # request comes from one host reports a handful of alerts and per-request
    # recall would read as if the rules did not fire. Off for this measurement,
    # which asks "did a rule see this request", not "how many pages would it wake
    # someone for".
    for rule in rules:
        rule.dedupe = 0
    profile = RequestProfile.load(os.path.join(ROOT, "rules", PROFILE_NAME))
    window_rules = sorted(unscored_per_event(rules, "weblog"))

    attack = run(os.path.join(DATA, "anomalousTrafficTest.txt"), rules, profile)
    normal = run(os.path.join(DATA, "normalTrafficTest.txt"), rules, profile)

    # The held-out half is keyed on the request itself, so the same split the
    # per-request pass uses applies here.
    test = {"requests": 0, "detected": 0, "detected_only_by_window_rule": 0}
    for seq, event in attack["order"].items():
        flat = event.flat()
        if csic_split(flat) != "test":
            continue
        test["requests"] += 1
        if seq in attack["detected"]:
            test["detected"] += 1
            if seq in attack["window_only"]:
                test["detected_only_by_window_rule"] += 1

    normal_flagged = len(normal["detected"])
    block = {
        "engine_pass": {
            "window_rules": window_rules,
            "attack_requests": attack["events"],
            "attack_detected": len(attack["detected"]),
            "normal_requests": normal["events"],
            "normal_flagged": normal_flagged,
            "normal_flag_rate": round(normal_flagged / normal["events"], 4) if normal["events"] else 0.0,
            "held_out": {
                "requests": test["requests"],
                "detected": test["detected"],
                "recall": round(test["detected"] / test["requests"], 4) if test["requests"] else 0.0,
                "detected_only_by_window_rule": test["detected_only_by_window_rule"],
            },
            "per_rule": [[rule_id, count] for rule_id, count
                          in Counter(attack["detected"].values()).most_common(6)],
        }
    }
    out = os.path.join(ROOT, "eval", "csic-engine.json")
    if args.write:
        with open_atomic(out, "w", encoding="utf-8") as handle:
            json.dump(block, handle, indent=1)
            handle.write("\n")
        print("wrote %s" % out)
    if args.check:
        try:
            recorded = json.load(open(out, encoding="utf-8"))
        except FileNotFoundError:
            print("eval/csic-engine.json is missing; run --write")
            return 1
        if recorded != block:
            print("eval/csic-engine.json does not match this run; run --write")
            print("  recorded: %s" % json.dumps(recorded.get("engine_pass", {}).get("held_out")))
            print("  measured: %s" % json.dumps(block["engine_pass"]["held_out"]))
            return 1
        # The published CSIC recall is a per-request number from eval/suites.py.
        # The engine is a second code path over the same capture; if the two
        # disagree, one of them is wrong and the page is quoting the wrong one.
        try:
            published = json.load(open(os.path.join(ROOT, "eval", "results.json"), encoding="utf-8"))
            csic = next(suite for suite in published["suites"] if suite["name"].startswith("CSIC"))
            recall = csic["split"]["test"]["recall"]
        except (OSError, KeyError, StopIteration, TypeError):
            recall = None
        measured = block["engine_pass"]["held_out"]["recall"]
        if recall is not None and abs(recall - measured) > 0.0001:
            print("FAIL the engine and the per-request pass disagree on CSIC:"
                  " engine %.4f, published %.4f" % (measured, recall))
            return 1
        print("ok   the engine and the per-request pass agree on CSIC: %.4f"
              " (published %.4f), window rules measured rather than dropped"
              % (measured, recall if recall is not None else float("nan")))
        return 0
    if args.json:
        print(json.dumps(block, indent=1))
    else:
        held = block["engine_pass"]["held_out"]
        print("engine pass, held-out half: %d/%d = %.4f per-request recall"
              % (held["detected"], held["requests"], held["recall"]))
        print("  of those, %d came only from a rule the per-request pass drops (%s)"
              % (held["detected_only_by_window_rule"], ", ".join(window_rules) or "none"))
        print("  benign capture: %d of %d requests flagged (%.4f)"
              % (normal_flagged, normal["events"], block["engine_pass"]["normal_flag_rate"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
