"""Counts for the composite action, read from the run the CLI wrote.

The action posts a summary and can fail a job on priority. Both need numbers, and
both must come from the same run.json the tickets came from - a summary that
disagreed with the ticket would be worse than no summary. This lives in a script
rather than a heredoc inside action.yml because a heredoc nested in a YAML block
scalar is one indentation change away from silently reading the wrong thing.

    python scripts/action_counts.py run.json            # events alerts incidents
    python scripts/action_counts.py run.json --fail-on P2
"""
from __future__ import annotations

import json
import sys

ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


def main(argv: list) -> int:
    if len(argv) < 2:
        print("usage: action_counts.py RUN_JSON [--fail-on P1|P2|P3|P4]", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        run = json.load(handle)
    events = run.get("stats", {}).get("events", 0)
    alerts = len(run.get("alerts") or [])
    incidents = run.get("incidents") or []

    if "--fail-on" in argv:
        ceiling = argv[argv.index("--fail-on") + 1].strip().upper()
        if ceiling not in ORDER:
            print("::error::fail-on-priority must be one of P1, P2, P3, P4", file=sys.stderr)
            return 2
        hits = [i for i in incidents if ORDER.get(i.get("priority"), 9) <= ORDER[ceiling]]
        if hits:
            print("::error::%d incident(s) at %s or above" % (len(hits), ceiling))
            return 1
        return 0

    print("%d %d %d" % (events, alerts, len(incidents)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
