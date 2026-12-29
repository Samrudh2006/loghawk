#!/usr/bin/env python3
"""Score the converted SigmaHQ rules on the same captures as the hand-written set.

scripts/import_sigma.py says which Sigma rules this model can express. This runs
those rules over the corpora the 70 hand-written rules are already measured on,
so the community set has a precision number beside it instead of a claim:

* the Nextron benign Windows corpus, where every alert is a false positive by
  construction - the same evtx files, the same events, per-rule counts;
* the ATT&CK captures in samples/evtx, where a rule firing is a detection on a
  real attack capture.

The scan over a million events is resumable: each file's result is cached under a
fingerprint of the rule set, so a run that is cut short picks up where it stopped.
A partial scan is never published as a number - the result carries how many files
were scanned out of how many, and --write refuses to write until it is complete.

    python3 scripts/score_sigma.py --sigma /path/to/SigmaHQ/sigma --write
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "sigma-scoring.json")


def converted_rules(directory: str):
    """The Sigma rules this model can express, as rules the engine can run."""
    from loghawk.rules import Rule

    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.scan(directory)
    rules = []
    for index, rule in enumerate(result["converted"]):
        sigma_id = rule.get("sigma_id") or "rule-%04d" % index
        rules.append(Rule(id="SIGMA-" + str(sigma_id)[:8], title=rule["title"],
                          match=rule["match"], sources=rule["source"],
                          severity=rule.get("severity", "medium")))
    return rules, result


def score_attack_captures(rules) -> dict:
    """Which ATT&CK captures a converted rule fires on."""
    from loghawk.engine import Engine
    from loghawk.parsers import parse_file

    paths = sorted(glob.glob(os.path.join(ROOT, "samples", "evtx", "*.xml")))
    fired = {}
    captures = 0
    events = 0
    for path in paths:
        captures += 1
        engine = Engine(rules)
        for event in parse_file(path):
            events += 1
            engine.process(event)
        for alert in engine.run([]).alerts:
            fired.setdefault(alert.rule_id, []).append(os.path.basename(path))
    return {
        "captures": captures,
        "events": events,
        "captures_with_an_alert": len({name for names in fired.values() for name in names}),
        "rules_that_fired": len(fired),
        "by_rule": {rule: sorted(set(names)) for rule, names in sorted(fired.items())},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", required=True, help="a SigmaHQ/sigma checkout")
    parser.add_argument("--data", default=os.path.join(ROOT, "datasets"))
    parser.add_argument("--skip", default="", help="skip corpus files whose path contains this")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)

    from eval import suites

    rules, import_result = converted_rules(args.sigma)
    if not rules:
        raise SystemExit("no converted rules to score")
    benign = suites.suite_windows_benign(
        args.data, rules, prefix="SIGMA-", skip=args.skip, with_scan_metadata=True,
        name="SigmaHQ rules on benign Windows activity")
    attack = score_attack_captures(rules)

    # The same measurement for the hand-written set, so the comparison is on the
    # same files and the same captures rather than across two different runs.
    from loghawk import rules as rules_module
    shipped = rules_module.load_rules([os.path.join(ROOT, "rules")])
    shipped_benign = suites.suite_windows_benign(
        args.data, shipped, skip=args.skip, with_scan_metadata=True,
        name="hand-written Windows rules on the same benign files")
    shipped_attack = score_attack_captures(shipped)
    document = {
        "sigma_rules": import_result["sigma_rules"],
        "expressible": import_result["expressible"],
        "scored_rules": len(rules),
        "benign": {
            "files_scanned": benign.get("files_scanned"),
            "files_total": benign.get("files_total"),
            "files_excluded": benign.get("files_excluded", []),
            "events": benign.get("events"),
            "alerts": benign.get("alerts"),
            "alerts_per_1000_events": benign.get("alerts_per_1000_events"),
            "rules_fired": benign.get("rules_fired"),
            "per_rule": [row for row in benign.get("per_rule", []) if row["alerts"]][:20],
        },
        "attack": attack,
        "hand_written": {
            "rules": shipped_benign.get("rules_in_family"),
            "events": shipped_benign.get("events"),
            "alerts": shipped_benign.get("alerts"),
            "alerts_per_1000_events": shipped_benign.get("alerts_per_1000_events"),
            "rules_fired": shipped_benign.get("rules_fired"),
            "captures_with_an_alert": shipped_attack["captures_with_an_alert"],
            "captures": shipped_attack["captures"],
        },
    }
    complete = bool(benign.get("files_total")) and (
        benign.get("files_scanned") == benign.get("files_total"))
    document["benign_complete"] = complete
    if not args.write:
        print(json.dumps(document, indent=2)[:3000])
        return 0
    if not complete:
        print("scan is not complete: %s of %s files; run again to resume"
              % (benign.get("files_scanned"), benign.get("files_total")), file=sys.stderr)
        return 3
    with open(OUT, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    print("wrote %s: %d rules scored, %s alerts over %s events on benign activity "
          "(%.2f per 1,000), %s rules fired, %d of %d ATT&CK captures alerted"
          % (os.path.relpath(OUT, ROOT), len(rules), benign.get("alerts"),
             benign.get("events"), benign.get("alerts_per_1000_events") or 0.0,
             benign.get("rules_fired") or 0, attack["captures_with_an_alert"],
             attack["captures"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
