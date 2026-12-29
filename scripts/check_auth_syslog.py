"""The auth.log measurement on the page must be the one the capture produces.

scripts/measure_auth_syslog.py writes eval/auth-syslog.json, and
docs/RULE-FALSE-POSITIVES.md quotes it. Two ways that can go wrong: the capture
changes under the committed number, or the page keeps a number the run no longer
produces. This checks both - the artifact against a fresh measurement, and the
page against the artifact - so the figure on the page is never older than the
capture it came from.

    python3 scripts/check_auth_syslog.py
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

ARTIFACT = os.path.join(ROOT, "eval", "auth-syslog.json")
PAGE = os.path.join(ROOT, "docs", "RULE-FALSE-POSITIVES.md")


def main() -> int:
    if not os.path.exists(ARTIFACT):
        print("FAIL eval/auth-syslog.json is missing; run scripts/measure_auth_syslog.py --write")
        return 1
    import measure_auth_syslog

    try:
        fresh = measure_auth_syslog.measure()
    except SystemExit as missing:
        # measure() refuses with SystemExit when the fetched capture is absent: a
        # clone that has not run datasets/fetch.py has nothing to examine here.
        print("skip %s" % (str(missing) or "the auth capture is not here"))
        return 3
    except (FileNotFoundError, OSError) as missing:
        # The capture is fetched, not committed: a clone that has not run
        # datasets/fetch.py has nothing to examine here. Say so rather than fail.
        print("skip the auth capture is not here (%s); run python datasets/fetch.py "
              "--only auth-syslog to make this a real run" % missing)
        return 3
    with open(ARTIFACT, encoding="utf-8") as handle:
        committed = json.load(handle)
    problems = []
    for key in sorted(set(fresh) | set(committed)):
        if fresh.get(key) != committed.get(key):
            problems.append("eval/auth-syslog.json: %r is committed, the capture now gives %r"
                            % (committed.get(key), fresh.get(key)))
    if not os.path.exists(PAGE):
        problems.append("docs/RULE-FALSE-POSITIVES.md is missing")
    else:
        with open(PAGE, encoding="utf-8") as handle:
            text = handle.read()
        total = fresh["alerts_total"]
        on_authenticated = fresh["alerts_on_authenticated_addresses"]
        heading = ("%d alerts, %d from an address that also authenticated"
                   % (total, on_authenticated))
        if heading not in text:
            problems.append("the page does not state %r; run scripts/build_rule_fps.py --write"
                            % heading)
        for row in fresh["alerts_on_authenticated_detail"]:
            if row["src_ip"] not in text:
                problems.append("the page does not name %s, which the capture says raised an "
                                "alert on an authenticated address" % row["src_ip"])
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("ok   the auth-log measurement matches the capture and the page quotes it: "
          "%d alerts, %d on an address that authenticated"
          % (fresh["alerts_total"], fresh["alerts_on_authenticated_addresses"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
