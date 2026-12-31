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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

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
                          severity=rule.get("severity", "medium"),
                          mitre=rule.get("mitre", [])))
    return rules, result


TUNE_MARKER = "win2022"
REPORT_MARKER = "Logs_Client"
SUPPRESS_AT = 5


def summarise(files: dict) -> dict:
    """Events, alerts and the rules that fired, over a set of files."""
    import collections
    events = sum(row["events"] for row in files.values())
    alerts = sum(len(row["alerts"]) for row in files.values())
    per_rule = collections.Counter(rule for row in files.values() for rule in row["alerts"])
    return {
        "files": len(files),
        "events": events,
        "alerts": alerts,
        "alerts_per_1000_events": round(1000.0 * alerts / events, 2) if events else None,
        "rules_fired": len(per_rule),
        "per_rule": dict(per_rule.most_common()),
    }


def split_halves(per_file: dict):
    """The two VMs in the corpus, as a tuning half and a reporting half.

    Suppressing rules because they were noisy on the corpus they are then reported
    on would measure nothing: the rule was chosen for being quiet there. The
    corpus happens to hold two different machines, so the policy is chosen on one
    and reported on the other.
    """
    tune = {key: row for key, row in per_file.items() if TUNE_MARKER in key}
    report = {key: row for key, row in per_file.items() if REPORT_MARKER in key}
    return tune, report


def suppression_list(tune: dict, threshold: int = SUPPRESS_AT) -> list:
    """Rules to drop, chosen on the tuning half only."""
    counts = summarise(tune)["per_rule"]
    return sorted(rule for rule, count in counts.items() if count >= threshold)


def without(files: dict, suppressed) -> dict:
    """The same files with the suppressed rules' alerts removed."""
    drop = set(suppressed)
    return {key: {"events": row["events"],
                  "alerts": [rule for rule in row["alerts"] if rule not in drop]}
            for key, row in files.items()}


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
    parser.add_argument("--sigma", default="/tmp/sigma", help="a SigmaHQ/sigma checkout")
    parser.add_argument("--data", default=os.path.join(ROOT, "datasets"))
    # The committed measurement excludes the two Sysmon logs - 763 MB and 199 MB,
    # which do not finish inside a bounded command - so the default is the same
    # exclusion. A check run without it compares against a different measurement.
    parser.add_argument("--skip", default="Sysmon",
                        help="skip corpus files whose path contains this")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="recompute and compare with the committed results file")
    args = parser.parse_args(argv)

    from eval import suites

    if not os.path.isdir(args.sigma):
        # 3 is this repository's "cannot examine here" exit, so a gate counts it
        # apart from a stale file rather than reading it as a failure.
        print("skip needs a SigmaHQ checkout at %s (git clone --depth 1 "
              "https://github.com/SigmaHQ/sigma.git)" % args.sigma)
        return 3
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

    # The 18-scenario ATT&CK set is the corpus the hand-written rules are scored on
    # (17 of 17 techniques). Scoring the converted set on the same scenarios says what
    # the imported rules would cover if they were shipped, on the same terms.
    # Without the corpus there is nothing to score, and a traceback is not an answer:
    # say so in the document instead. CI has no datasets in this job, which is how the
    # missing guard here was found.
    attack_dir = os.path.join(args.data, "attack")
    if os.path.isdir(attack_dir) and os.listdir(attack_dir):
        attack_corpus = suites.suite_attack(args.data, rules)
        shipped_attack_corpus = suites.suite_attack(args.data, shipped)
    else:
        attack_corpus = shipped_attack_corpus = None
    tune, report = split_halves(benign.get("per_file", {}))
    suppressed = suppression_list(tune) if tune else []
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
        "suppression": {
            "tune_half": TUNE_MARKER,
            "report_half": REPORT_MARKER,
            "threshold_alerts": SUPPRESS_AT,
            "tuning": summarise(tune) if tune else None,
            "reporting": summarise(report) if report else None,
            "suppressed": suppressed,
            "suppressed_counts": {rule: summarise(tune)["per_rule"][rule]
                                  for rule in suppressed} if tune else {},
            "reporting_without_suppressed": summarise(without(report, suppressed))
                                            if report else None,
            # The policy's effect where it was chosen, so a reader can see that the
            # tuning half improves by construction and the reporting half is the test.
            "tuning_without_suppressed": summarise(without(tune, suppressed)) if tune else None,
            "hand_written_reporting": summarise(
                {key: row for key, row in shipped_benign.get("per_file", {}).items()
                 if REPORT_MARKER in key}) if shipped_benign.get("per_file") else None,
        },
        "attack": attack,
        "attack_scenarios": None if attack_corpus is None else {
            "converted": {
                "scenarios": attack_corpus["counts"]["scenarios"],
                "evaluable": attack_corpus["counts"]["evaluable"],
                "detected": attack_corpus["counts"]["detected"],
                "events": attack_corpus["counts"]["events"],
                "alerts": attack_corpus["counts"]["alerts"],
                "coverage": attack_corpus["coverage"],
                "missed": [row["technique"] for row in attack_corpus["scenarios"]
                           if row["evaluable"] and not row["detected"]],
            },
            "hand_written": {
                "scenarios": shipped_attack_corpus["counts"]["scenarios"],
                "evaluable": shipped_attack_corpus["counts"]["evaluable"],
                "detected": shipped_attack_corpus["counts"]["detected"],
                "events": shipped_attack_corpus["counts"]["events"],
                "alerts": shipped_attack_corpus["counts"]["alerts"],
                "coverage": shipped_attack_corpus["coverage"],
            },
        },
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
    if args.check:
        if not os.path.exists(OUT):
            print("skip no committed %s to compare against" % os.path.relpath(OUT, ROOT))
            return 3
        if not complete:
            print("skip the benign scan covered %s of %s files; run again to resume"
                  % (benign.get("files_scanned"), benign.get("files_total")))
            return 3
        committed = json.load(open(OUT, encoding="utf-8"))
        if committed != document:
            for key in sorted(set(committed) | set(document)):
                if committed.get(key) != document.get(key):
                    print("FAIL %s: %r is %r in the committed file and %r now"
                          % (os.path.relpath(OUT, ROOT), key, committed.get(key), document.get(key)))
                    return 1
        print("ok   %s is what this script produces now" % os.path.relpath(OUT, ROOT))
        return 0
    if not args.write:
        print(json.dumps(document, indent=2)[:3000])
        return 0
    if not complete:
        print("scan is not complete: %s of %s files; run again to resume"
              % (benign.get("files_scanned"), benign.get("files_total")), file=sys.stderr)
        return 3
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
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
