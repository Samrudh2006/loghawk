"""Convert a Windows capture (XML or Splunk text) to the JSON shape Chainsaw reads.

Chainsaw hunts EVTX natively and JSON through the same parser, so a capture has
to be rendered as one JSON document per event with the Event.System and
Event.EventData structure evtx_dump produces.

    python scripts/to_evtx_json.py <input.log> <output.json>
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import parse_file

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402


def document(event) -> dict:
    """Render one event in the evtx_dump JSON shape Chainsaw reads."""
    fields = event.fields
    system = {
        "Provider": {"#attributes": {"Name": fields.get("provider") or "Microsoft-Windows-Security-Auditing"}},
        "EventID": {"#text": fields.get("event_id")},
        "TimeCreated": {"#attributes": {"SystemTime": event.ts.isoformat() + "Z" if event.ts else ""}},
        "Channel": fields.get("channel") or "Security",
        "Computer": event.host or "",
        "EventRecordID": {"#text": event.seq},
    }
    data = {}
    for key, value in fields.items():
        if key in ("event_id", "channel", "provider", "logon_type_name"):
            continue
        if value in (None, ""):
            continue
        data[str(key)] = value
    if event.user and "TargetUserName" not in data:
        data["TargetUserName"] = event.user
    if event.src_ip and "IpAddress" not in data:
        data["IpAddress"] = event.src_ip
    return {
        "Event": {
            "#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
            "System": system,
            "EventData": {"Data": [{"#attributes": {"Name": k}, "#text": v} for k, v in data.items()]},
        }
    }


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    if len(argv) != 2:
        print(__doc__)
        return 2
    source, target = argv
    count = 0
    with open_atomic(target, "w", encoding="utf-8") as out:
        for event in parse_file(source, fmt="windows"):
            out.write(json.dumps(document(event)) + "\n")
            count += 1
    print("%s -> %s (%d events)" % (source, target, count))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
