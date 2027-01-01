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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "linux-benign.json")
ATTACK_OUT = os.path.join(ROOT, "results", "linux-attack.json")
CORPUS = os.path.join(ROOT, "datasets", "raw", "linux-auditd-benign")
ATTACK_CORPUS = os.path.join(ROOT, "datasets", "raw", "linux-attack")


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


def asked_fields(rules) -> dict:
    """How many clauses of the converted set ask for each field, by name."""
    counted = collections.Counter()

    def walk(spec):
        if not isinstance(spec, dict):
            return
        for key, value in spec.items():
            if key in ("any_of", "all_of", "none_of") and isinstance(value, list):
                for item in value:
                    walk(item)
            elif isinstance(value, dict):
                walk(value)
            else:
                counted[key.split(":")[0]] += 1

    for rule in rules:
        walk(rule.match)
    return counted


def census(rules, paths) -> list:
    """What the rules ask for against what the events actually carry.

    A field a rule asks for and no event carries is a rule that cannot fire, and
    that is worth a number rather than an assumption: it is how a set of rules
    that converted gets told apart from a set that can run.
    """
    filled = collections.Counter()
    events = 0
    for path in paths:
        for event in parse_file_cached(path):
            events += 1
            for name, value in event.fields.items():
                if value:
                    filled[name] += 1
    asked = asked_fields(rules)
    rows = []
    for name, clauses in asked.most_common():
        rows.append({"field": name, "clauses": clauses, "events_carrying_it": filled.get(name, 0)})
    return rows


# The commands a host-enumeration burst is made of. The rule this sizes keys on
# how many DISTINCT ones come from one parent, because raw volume does not
# separate attack from benign activity on these captures.
DISCOVERY_COMMANDS = (
    "uname", "hostname", "id", "whoami", "locale", "lsb_release", "lscpu", "lsmod",
    "lspci", "dmidecode", "df", "free", "ps", "uptime", "who", "w", "last", "netstat",
    "ss", "lsof", "ifconfig", "ip", "route", "arp", "env", "printenv", "getent", "find",
    "locate", "mount", "fdisk", "lsblk", "cat", "ls", "grep", "awk", "sed", "cut",
    "sort", "uniq", "head", "tail", "wc", "file", "stat", "readlink", "date", "crontab",
)


def burst_sizing(paths) -> dict:
    """How many distinct discovery commands one parent runs, per capture.

    This is the sizing the discovery-burst rule is held to: the rule is not built
    until the number it would have to beat is measured on both corpora.
    """
    rows = []
    for path in sorted(paths):
        per_parent = collections.defaultdict(set)
        for event in parse_file_cached(path):
            if event.event_type != "process_create":
                continue
            name = (event.fields.get("process_name") or "").rsplit("/", 1)[-1]
            if name not in DISCOVERY_COMMANDS:
                continue
            per_parent[event.fields.get("ppid") or "?"].add(name)
        largest = max((len(names) for names in per_parent.values()), default=0)
        rows.append({"file": os.path.basename(path), "parents": len(per_parent),
                     "largest_distinct_discovery_from_one_parent": largest})
    return {"discovery_commands": len(DISCOVERY_COMMANDS), "captures": rows,
            "largest_any": max((row["largest_distinct_discovery_from_one_parent"]
                                for row in rows), default=0)}


_PARSE_CACHE = {}


def parse_file_cached(path: str):
    if path not in _PARSE_CACHE:
        from loghawk.parsers import parse_file

        _PARSE_CACHE[path] = list(parse_file(path))
    return _PARSE_CACHE[path]


def score_attack(rules, directory: str) -> dict:
    """Every alert is a detection, and a capture with none is a miss."""
    from loghawk.engine import Engine

    paths = sorted(glob.glob(os.path.join(directory, "*.log")))
    captures = []
    for path in paths:
        engine = Engine(rules)
        events = 0
        created = 0
        for event in parse_file_cached(path):
            events += 1
            if event.event_type == "process_create":
                created += 1
            engine.process(event)
        alerts = engine.run([]).alerts
        captures.append({
            "file": os.path.basename(path),
            "events": events,
            "process_creation": created,
            "alerts": len(alerts),
            "rules_fired": sorted({alert.rule_id for alert in alerts}),
        })
    return {
        "corpus": "datasets/raw/linux-attack (splunk/attack_data, auditd)",
        # The scope belongs to the number. This file scores the Linux process_creation rules alone;
        # results/linux-comparison.json scores the full rule set on the same four captures and
        # alerts on two of them. Without this sentence a reader who opens the file reads
        # "0 of 4 alerted" as loghawk missing every capture, and has nothing in the file to say
        # otherwise - while two scripts cite it as evidence.
        "scope": "Linux process_creation rules only, built here from auditd fields; the full rule "
                 "set scored on these same captures is in results/linux-comparison.json",
        "rules": len(rules),
        "captures": captures,
        "capture_count": len(captures),
        "captures_alerted": sum(1 for row in captures if row["alerts"]),
        "alerts": sum(row["alerts"] for row in captures),
        "field_census": census(rules, paths + sorted(glob.glob(os.path.join(CORPUS, "*.log")))),
        "burst_sizing": {
            "attack": burst_sizing(paths),
            "benign": burst_sizing(sorted(glob.glob(os.path.join(CORPUS, "*.log")))),
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", default="/tmp/sigma", help="a SigmaHQ/sigma checkout")
    parser.add_argument("--corpus", default=CORPUS)
    parser.add_argument("--attack", default=ATTACK_CORPUS,
                        help="a directory of Linux attack captures to score for detection")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="recompute and compare with the committed results files")
    args = parser.parse_args(argv)

    if args.check:
        for needed, path in (("a SigmaHQ checkout", args.sigma),
                             ("datasets/raw/linux-auditd-benign, the benign Linux corpus", args.corpus),
                             ("datasets/raw/linux-attack, the attack captures", args.attack)):
            if not os.path.isdir(path):
                print("skip needs %s at %s" % (needed, path))
                return 3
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
    if args.check:
        committed = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else None
        if committed is None:
            print("skip no committed %s to compare against" % os.path.relpath(OUT, ROOT))
            return 3
        if committed != result:
            for key in sorted(set(committed) | set(result)):
                if committed.get(key) != result.get(key):
                    print("FAIL %s: %r is %r in the committed file and %r now"
                          % (os.path.relpath(OUT, ROOT), key, committed.get(key), result.get(key)))
                    return 1
    if args.write:
        with open_atomic(OUT, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("wrote %s" % os.path.relpath(OUT, ROOT))
    if args.attack:
        if not os.path.isdir(args.attack):
            print("no attack corpus at %s" % args.attack, file=sys.stderr)
            return 2
        detection = score_attack(rules, args.attack)
        print("%d capture(s), %d alerted, %d alert(s), %d rule(s) firing"
              % (detection["capture_count"], detection["captures_alerted"],
                 detection["alerts"], len({rule for row in detection["captures"]
                                           for rule in row["rules_fired"]})))
        for row in detection["field_census"]:
            print("  field %-22s asked by %3d clause(s), carried by %s event(s)"
                  % (row["field"], row["clauses"], "{:,}".format(row["events_carrying_it"])))
        if args.check:
            if not os.path.exists(ATTACK_OUT):
                print("skip no committed %s to compare against" % os.path.relpath(ATTACK_OUT, ROOT))
                return 3
            committed = json.load(open(ATTACK_OUT, encoding="utf-8"))
            if committed != detection:
                for key in sorted(set(committed) | set(detection)):
                    if committed.get(key) != detection.get(key):
                        print("FAIL %s: %r is %r in the committed file and %r now"
                              % (os.path.relpath(ATTACK_OUT, ROOT), key,
                                 committed.get(key), detection.get(key)))
                        return 1
        if args.write:
            with open_atomic(ATTACK_OUT, "w", encoding="utf-8") as handle:
                json.dump(detection, handle, indent=2, sort_keys=True)
                handle.write("\n")
            print("wrote %s" % os.path.relpath(ATTACK_OUT, ROOT))
    if args.check:
        print("ok   %s and %s are what this script produces now"
              % (os.path.relpath(OUT, ROOT), os.path.relpath(ATTACK_OUT, ROOT)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
