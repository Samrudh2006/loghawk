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
] + [
    ("windows", "datasets/attack/%s.log" % t, "windows")
    for t in ("T1053.005", "T1070.001", "T1098", "T1136.001", "T1110.003",
              "T1078.002", "T1218.005", "T1059.001", "T1105")
]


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
                        "line": event.raw.strip()[:1200],
                    }
                    pending.pop(rule_id)
    out = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=2, sort_keys=True)
    print("wrote %d fixtures to %s" % (len(fixtures), out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
