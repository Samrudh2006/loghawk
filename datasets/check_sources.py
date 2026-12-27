#!/usr/bin/env python3
"""Ask every dataset URL whether it is still there.

Two hosts took main red on 2026-12-27: the CSIC mirror for a few minutes, and
ita.ee.lbl.gov for good - it resolves and accepts no connection on 80 or 443, so
the pinned NASA capture now comes from an archived copy. A dataset that quietly
disappears is a measurement that cannot be reproduced, so this asks each URL
directly and says which ones are gone.

    python datasets/check_sources.py            # table, exit 1 if a source is gone
    python datasets/check_sources.py --json     # machine-readable

A source with a recorded mirror in datasets/fetch.py MIRRORS is reported as
mirrored, not dead: the fallback is why the build still reproduces. This is a
network check, so it belongs on a schedule and not in the push gate - a host
having a bad minute must not be able to fail a pull request.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "datasets"))

from fetch import MIRRORS, load_manifest  # noqa: E402


def probe(url: str, timeout: int) -> tuple[int, str]:
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "loghawk-dataset-check"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, ""
    except urllib.error.HTTPError as exc:
        return exc.code, str(exc)
    except Exception as exc:  # noqa: BLE001 - any transport fault means unreachable
        return 0, str(exc)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    manifest = load_manifest(args.data)
    rows, dead = [], []
    for entry in manifest.get("files", []):
        url = entry["url"]
        status, detail = probe(url, args.timeout)
        mirrored = url in MIRRORS
        state = "ok" if status == 200 else ("mirrored" if mirrored else "gone")
        rows.append({"name": entry["name"], "url": url, "status": status,
                     "state": state, "mirror": MIRRORS.get(url), "detail": detail[:200]})
        if state == "gone":
            dead.append(rows[-1])

    if args.json:
        json.dump(rows, sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        for row in rows:
            mark = {"ok": "  ", "mirrored": "->", "gone": "!!"}[row["state"]]
            print(f"{mark} {row['name']:24s} {row['status']:>4} {row['url'][:78]}")
        counted = {s: sum(1 for r in rows if r["state"] == s) for s in ("ok", "mirrored", "gone")}
        print(f"\n{counted['ok']} reachable, {counted['mirrored']} reachable only through a recorded mirror, "
              f"{counted['gone']} gone")

    if dead:
        sys.stderr.write("\nsources gone with no fallback:\n")
        for row in dead:
            sys.stderr.write(f"  {row['name']}: {row['url']} ({row['detail'] or 'no response'})\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
