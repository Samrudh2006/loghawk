"""Build tests/fixtures/rule_samples.json from the downloaded public captures.

Every entry is a real log line the rule must fire on: the script scans the
captures in datasets/ (fetched by datasets/fetch.py) and records the first line
each single-event rule matches, with its provenance. Aggregated rules are covered
in tests/test_rule_samples.py with a small real sequence.

    python scripts/build_rule_fixtures.py
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import parse_file
from loghawk.rules import load_rules, matches

CORPORA = [
    ("sshd", "datasets/raw/openssh/OpenSSH_2k.log", "sshd"),
    ("weblog", "datasets/raw/csic/anomalousTrafficTest.txt", "httpraw"),
    ("auditd", "datasets/attack/T1003.008.log", "auditd"),
    ("windows", "datasets/attack/T1003.001-sysmon.log", "windows"),
] + [
    ("windows", "datasets/attack/%s.log" % t, "windows")
    for t in ("T1053.005", "T1070.001", "T1098", "T1136.001", "T1110.003",
              "T1078.002", "T1218.005", "T1059.001", "T1105", "T1558.003")
]


# Aggregated rules need a sequence. Each entry names real events to pull from a
# capture: the same line repeated, or distinct values where the rule counts
# distinct fields. Nothing here is written by hand.
SEQUENCES = [
    {"rule": "LH-AUTH-001", "source": "sshd", "format": "sshd", "repeat": True,
     "dataset": "datasets/raw/openssh/OpenSSH_2k.log",
     "picks": [{"event_type": "auth_failure"}] * 8},
    {"rule": "LH-AUTH-002", "source": "sshd", "format": "sshd", "same_field": "src_ip",
     "dataset": "datasets/raw/openssh/OpenSSH_2k.log",
     "picks": [{"event_type": "auth_failure", "distinct": "user"}] * 5},
    {"rule": "LH-WIN-001", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625}] * 10},
    {"rule": "LH-WIN-002", "source": "windows", "format": "windows", "same_field": "target_user",
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4625}] * 5 + [{"event_id": 4624}]},
    {"rule": "LH-WIN-013", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4740}] * 3},
    {"rule": "LH-WIN-017", "source": "windows", "format": "windows", "same_field": "src_ip",
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625, "distinct": "target_user"}] * 5},
]


def build_sequences(root: str):
    out = {}
    for spec in SEQUENCES:
        path = os.path.join(root, spec["dataset"])
        if not os.path.exists(path):
            continue
        events = list(parse_file(path, fmt=spec["format"]))
        chosen, used, seen_values, anchor = [], set(), set(), {}
        if spec.get("repeat"):
            first = None
            for event in events:
                flat = event.flat()
                if all(str(flat.get(k)) == str(v) for k, v in spec["picks"][0].items()):
                    first = event
                    break
            if first is not None:
                out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                     "dataset": spec["dataset"],
                                     "lines": [first.raw.strip()] * len(spec["picks"])}
                continue
        for pick in spec["picks"]:
            found = None
            for index, event in enumerate(events):
                if index in used:
                    continue
                flat = event.flat()
                ok = all(str(flat.get(k)) == str(v) for k, v in pick.items()
                         if k not in ("distinct", "same_user"))
                if not ok:
                    continue
                if pick.get("distinct") and str(flat.get(pick["distinct"])) in seen_values:
                    continue
                if spec.get("same_field") and anchor.get(spec["same_field"]) not in (None, str(flat.get(spec["same_field"]))):
                    continue
                found = (index, event)
                break
            if not found:
                break
            index, event = found
            used.add(index)
            chosen.append(event.raw.strip())
            if pick.get("distinct"):
                seen_values.add(str(event.flat().get(pick["distinct"])))
            if spec.get("same_field") and spec["same_field"] not in anchor:
                anchor[spec["same_field"]] = str(event.flat().get(spec["same_field"]))
        if len(chosen) == len(spec["picks"]):
            out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                 "dataset": spec["dataset"], "lines": chosen}
        else:
            print("could not build a full sequence for %s" % spec["rule"])
    return out


def main() -> int:
    rules = load_rules([os.path.join(ROOT, "rules")])
    fixtures = {}
    for source, path, fmt in CORPORA:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        pending = {
            r.id: r for r in rules
            if source in r.sources and not r.threshold and not r.follows and r.id not in fixtures
        }
        if not pending:
            continue
        for event in parse_file(full, fmt=fmt):
            if not pending:
                break
            flat = event.flat()
            for rule_id in list(pending):
                if matches(flat, pending[rule_id].match):
                    fixtures[rule_id] = {
                        "source": source,
                        "format": fmt,
                        "dataset": path,
                        "line": event.raw.strip(),
                    }
                    pending.pop(rule_id)
    sequences = build_sequences(ROOT)
    seq_out = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
    with open(seq_out, "w", encoding="utf-8") as handle:
        json.dump(sequences, handle, indent=2, sort_keys=True)
    print("wrote %d sequences to %s" % (len(sequences), seq_out))

    out = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=2, sort_keys=True)
    print("wrote %d fixtures to %s" % (len(fixtures), out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
