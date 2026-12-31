"""How often the SSH rules fire on an address that actually logs in.

The false-positive question for LH-AUTH-001/002/003 is not "how many alerts on a
capture" but "how many alerts came from an address that also authenticated
successfully". An internet-facing box is scanned constantly, so almost every alert
on a real auth.log is a true positive; the interesting ones are the few that land on
the account owner who mistyped a password, which is the failure the rules themselves
name.

Reads the committed capture at datasets/raw/elastic/auth.log through the syslog
parser, which is the path the three rules were widened to, and writes
eval/auth-syslog.json. The address set is the capture's own record: any address with
at least one successful authentication in the same file.

    python3 scripts/measure_auth_syslog.py --write
    python3 scripts/measure_auth_syslog.py --check
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.engine import Engine  # noqa: E402
from loghawk.parsers import parse_file  # noqa: E402
from loghawk.rules import load_rules  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

CAPTURE = os.path.join(ROOT, "datasets", "raw", "elastic", "auth.log")
OUT = os.path.join(ROOT, "eval", "auth-syslog.json")
WATCHED = ("LH-AUTH-001", "LH-AUTH-002", "LH-AUTH-003")


def measure() -> dict:
    if not os.path.exists(CAPTURE):
        raise SystemExit(
            "%s is missing; run python3 datasets/fetch.py --only elastic-auth" % CAPTURE)
    events = list(parse_file(CAPTURE, fmt="syslog"))
    lines = sum(1 for _ in open(CAPTURE, encoding="utf-8", errors="replace"))
    authenticated = {
        event.flat().get("src_ip")
        for event in events
        if event.flat().get("event_type") == "auth_success"
    }
    failures = sum(1 for event in events if event.flat().get("event_type") == "auth_failure")
    engine = Engine(load_rules([os.path.join(ROOT, "rules")]))
    for event in events:
        engine.process(event)
    alerts = engine.result.alerts
    per_rule = collections.Counter(alert.rule_id for alert in alerts)
    # How many distinct things the alerts actually are. A rule that fires once per
    # event on a host being scanned reports the same finding many times; a rule whose
    # alerts are one per source is reporting distinct sources. This is the difference
    # between alert volume and findings, measured rather than assumed.
    collapse = {}
    for rule_id in sorted(per_rule):
        rows = [alert for alert in alerts if alert.rule_id == rule_id]
        collapse[rule_id] = {
            "alerts": len(rows),
            "distinct_sources": len({alert.entities.get("src_ip") for alert in rows}),
            "distinct_source_user": len({(alert.entities.get("src_ip"),
                                          alert.entities.get("user")) for alert in rows}),
            "distinct_source_hour": len({(alert.entities.get("src_ip"),
                                          alert.ts.strftime("%Y-%m-%dT%H")) for alert in rows}),
        }
    on_authenticated = [
        alert for alert in alerts
        if alert.rule_id in WATCHED and alert.entities.get("src_ip") in authenticated
    ]
    digest = hashlib.sha256(open(CAPTURE, "rb").read()).hexdigest()
    return {
        "capture": os.path.relpath(CAPTURE, ROOT),
        "capture_sha256": digest,
        "source": "github.com/elastic/examples, Machine Learning / suspicious_login_activity",
        "licence": "Apache-2.0",
        "label": "mixed: one internet-facing host, scanning plus the accounts that work",
        "lines": lines,
        "events": len(events),
        "dropped_lines": lines - len(events),
        "auth_failures": failures,
        "auth_successes": sum(1 for event in events
                              if event.flat().get("event_type") == "auth_success"),
        "addresses_that_authenticated": len(authenticated),
        "alerts_total": len(alerts),
        "alerts_per_rule": dict(sorted(per_rule.items())),
        "alerts_collapse": collapse,
        "watched_rules": list(WATCHED),
        "alerts_on_authenticated_addresses": len(on_authenticated),
        "alerts_on_authenticated_detail": [
            {"rule": alert.rule_id, "src_ip": alert.entities.get("src_ip"),
             "user": alert.entities.get("user")}
            for alert in on_authenticated
        ],
        "note": ("An alert from an address that never authenticated is scanning against an "
                 "exposed host, not a false positive. The count that matters is the last one: "
                 "alerts from an address that also logged in successfully."),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        args.check = True
    result = measure()
    if args.write:
        with open_atomic(OUT, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("wrote %s: %d alerts, %d on an address that authenticated"
              % (os.path.relpath(OUT, ROOT), result["alerts_total"],
                 result["alerts_on_authenticated_addresses"]))
        return 0
    if not os.path.exists(OUT):
        print("FAIL %s is missing; run with --write" % os.path.relpath(OUT, ROOT))
        return 1
    committed = json.load(open(OUT, encoding="utf-8"))
    if committed != result:
        for key in sorted(set(committed) | set(result)):
            if committed.get(key) != result.get(key):
                print("FAIL %s: %r is committed, the capture now gives %r"
                      % (os.path.relpath(OUT, ROOT), committed.get(key), result.get(key)))
        return 1
    print("ok   the auth-log measurement matches the capture: %d alerts, %d on an address "
          "that authenticated" % (result["alerts_total"],
                                  result["alerts_on_authenticated_addresses"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
