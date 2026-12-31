"""Measure the bounded engine at volume, and record what it held.

Two million events across fifty thousand hosts is the run the page quotes: more
hosts than any laptop sees and far more events than a capture holds, with the
engine's caps on. The point is not throughput alone - it is that the state stays
inside the bound while the traffic keeps coming.

    python scripts/bench_stream.py                 # 2M events, 50k hosts
    python scripts/bench_stream.py --events 10000000 --hosts 200000
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import sys
import time
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk.engine import ALERT_BYTES, GROUP_ENTRY_BYTES, WINDOW_RECORD_BYTES, Engine
from loghawk.model import Event
from loghawk.rules import load_rule

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

BURST = {
    "id": "LH-BENCH-001",
    "title": "Failed logon burst from one host",
    "source": ["sshd"],
    "match": {"event_type": "auth_failure"},
    "group_by": ["host"],
    "window": 300,
    "threshold": 8,
    "mitre": [{"id": "T1110.001", "tactic": "Credential Access", "name": "Brute Force"}],
    "severity": "low",
    "confidence": 0.5,
}


def bound_bytes(max_groups: int, max_alerts: int) -> int:
    """The stated bound: every window full, every group live, the ring full."""
    return (max_groups * GROUP_ENTRY_BYTES * 2
            + max_groups * 8 * WINDOW_RECORD_BYTES
            + max_alerts * ALERT_BYTES)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=2_000_000)
    ap.add_argument("--hosts", type=int, default=50_000)
    ap.add_argument("--max-groups", type=int, default=4096)
    ap.add_argument("--max-alerts", type=int, default=2000)
    ap.add_argument("--out", default="eval/stream.json")
    args = ap.parse_args()

    engine = Engine([load_rule(BURST)], max_groups=args.max_groups,
                    max_alerts=args.max_alerts, alert_sink=lambda alert: None)
    start = datetime(2024, 3, 1)
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    started = time.time()
    for i in range(args.events):
        engine.process(Event(
            ts=start + timedelta(seconds=i // args.hosts),
            source="sshd", host="h%d" % (i % args.hosts), event_type="auth_failure",
            user="u%d" % (i % 17), src_ip="10.0.%d.%d" % ((i // 256) % 256, i % 256),
            message="Failed password for root", raw="Jan  1 host sshd[1]: Failed password",
        ))
    seconds = time.time() - started
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    bounds = engine.bounds()
    payload = {
        "generated": datetime.now().date().isoformat(),
        "machine": {
            "cpu": platform.processor() or platform.machine(),
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "input": {
            "events": args.events,
            "hosts": args.hosts,
            "synthetic": True,
            "note": "Events are generated in the benchmark loop, not read from a file, so "
                    "this measures the engine's state and speed at volume and says nothing "
                    "about detection quality.",
        },
        "config": {"max_groups": args.max_groups, "max_alerts": args.max_alerts,
                   "window_records_per_group": 8},
        "result": {
            "seconds": round(seconds, 2),
            "events_per_second": int(args.events / seconds) if seconds else None,
            "peak_rss_mb": round((rss_after - rss_before) / 1024.0, 1),
            "state_bytes": engine.state_bytes(),
            "bound_bytes": bound_bytes(args.max_groups, args.max_alerts),
            "groups_live": bounds["groups_live"],
            "groups_evicted": bounds["groups_evicted"],
            "groups_swept": bounds["groups_swept"],
            "alerts_retained": bounds["alerts_retained"],
            "alerts_not_retained": bounds["alerts_not_retained"],
        },
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open_atomic(args.out, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps(payload["result"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
