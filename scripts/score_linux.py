#!/usr/bin/env python3
"""Score the converted Linux rules on a public benign auditd capture.

The Sigma import gained Linux process creation from auditd, and a conversion is
not a measurement: a rule that never fires on ordinary activity is only useful
if something counted the ordinary activity it stayed quiet on. This runs the
converted ``linux/process_creation`` rules over a benign auditd capture and
reports what fired, so the Linux side has a false-positive number beside the
Windows one instead of an absence.

The corpus is visiutrgv/visi-detections (Apache-2.0), five benign auditd
captures recorded on Debian 13 while attack emulations were being recorded on
the same lab host. The attack cases in that lab use stand-ins - copies of
/bin/true given miner-style arguments and miner-style names - so the capture
holds the shapes that make a name-matching rule fire on harmless activity,
which is the case worth measuring rather than an easy one.

    python3 scripts/score_linux.py --sigma /path/to/SigmaHQ/sigma --write
"""
from __future__ import annotations

import argparse
import collections
import glob
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "linux-benign.json")
CORPUS = os.path.join(ROOT, "datasets", "raw", "linux-auditd-benign")


def converted_rules(directory: str):
    """The Sigma rules this model can express for Linux process creation."""
    from loghawk.rules import Rule

    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.scan(directory)
    rules = []
    for index, rule in enumerate(result["converted"]):
        if rule["source"] != ["auditd"]:
            continue
        sigma_id = rule.get("sigma_id") or "rule-%04d" % index
        rules.append(Rule(id="SIGMA-" + str(sigma_id)[:8], title=rule["title"],
                          match=rule["match"], sources=rule["source"],
                          severity=rule.get("severity", "medium"),
                          mitre=rule.get("mitre", [])))
    return rules


def score(rules, corpus: str) -> dict:
    """Every alert is a false positive by construction, and the count is per event."""
    from loghawk.engine import Engine
    from loghawk.parsers import parse_file

    paths = sorted(glob.glob(os.path.join(corpus, "*.log")))
    files = {}
    commands = collections.Counter()
    names = collections.Counter()
    # On an execve record the SYSCALL's exe is the image that made the call, and
    # for a process started by a forking parent that is the parent's binary while
    # the argv belongs to the program it started. Counting the events where the
    # two disagree keeps that limit a measured number instead of a caveat.
    differ = 0
    compared = 0
    mismatches = collections.Counter()
    for path in paths:
        engine = Engine(rules)
        events = 0
        for event in parse_file(path):
            events += 1
            command = event.fields.get("command_line") or ""
            if command:
                commands[command] += 1
            name = event.fields.get("process_name") or ""
            if name:
                names[name] += 1
            if name and command:
                compared += 1
                first = command.split(" ")[0].rsplit("/", 1)[-1]
                if first != name.rsplit("/", 1)[-1]:
                    differ += 1
                    mismatches[(name, command.split(" ")[0])] += 1
            engine.process(event)
        alerts = [alert.rule_id for alert in engine.run([]).alerts]
        files[os.path.basename(path)] = {"events": events, "alerts": alerts}

    events = sum(row["events"] for row in files.values())
    alerts = sum(len(row["alerts"]) for row in files.values())
    per_rule = collections.Counter(rule for row in files.values() for rule in row["alerts"])
    return {
        "corpus": "datasets/raw/linux-auditd-benign (visiutrgv/visi-detections, Apache-2.0)",
        "rules": len(rules),
        "files": len(files),
        "events": events,
        "alerts": alerts,
        "alerts_per_1000_events": round(1000.0 * alerts / events, 2) if events else None,
        "rules_fired": len(per_rule),
        "distinct_command_lines": len(commands),
        "distinct_process_names": len(names),
        "events_with_a_name_and_a_command": compared,
        "process_name_differs_from_argv0": differ,
        "top_name_mismatches": [[name, first, count]
                                for (name, first), count in mismatches.most_common(6)],
        "top_commands": [[command, count] for command, count in commands.most_common(5)],
        "by_rule": dict(per_rule.most_common()),
        "by_file": files,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", required=True, help="a SigmaHQ/sigma checkout")
    parser.add_argument("--corpus", default=CORPUS)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.corpus):
        print("no corpus at %s" % args.corpus, file=sys.stderr)
        return 2
    rules = converted_rules(args.sigma)
    if not rules:
        print("the import converted no Linux rules, so there is nothing to score", file=sys.stderr)
        return 2
    result = score(rules, args.corpus)
    print("%d rule(s) over %d file(s), %d events, %d alert(s), %s per 1,000 events, "
          "%d rule(s) firing, %d distinct command line(s)"
          % (result["rules"], result["files"], result["events"], result["alerts"],
             result["alerts_per_1000_events"], result["rules_fired"],
             result["distinct_command_lines"]))
    if args.write:
        with open(OUT, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("wrote %s" % os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
