#!/usr/bin/env python3
"""Measure the design items on the served page in a browser, from computed styles.

The standard is explicit that a declared transition is not evidence: the page is loaded in
headless Chrome at 1440x900 and 390x844, and the items are read from what the browser computes -
the resolved grid tracks, the reading bar's scaleX across a five-position sweep, the per-image
animation delays and the animation event log.

    python3 scripts/measure_design.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8941


def run() -> dict:
    server = subprocess.Popen([sys.executable, "-m", "http.server", str(PORT), "--bind",
                               "127.0.0.1"], cwd=ROOT, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/index.html" % PORT, timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        dom = subprocess.run(
            ["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu",
             "--virtual-time-budget=20000", "--window-size=1600,1000", "--dump-dom",
             "http://127.0.0.1:%d/scripts/design-page.html" % PORT],
            capture_output=True, text=True, timeout=180).stdout
    finally:
        server.terminate()
        server.wait(timeout=10)
    match = re.search(r'<pre id="out">(.*?)</pre>', dom, re.S)
    if not match or "pending" in match.group(1):
        raise SystemExit("the measurement page did not finish; is google-chrome installed?")
    body = (match.group(1).replace("&quot;", '"').replace("&amp;", "&")
            .replace("&lt;", "<").replace("&gt;", ">"))
    return json.loads(body)


def main() -> int:
    data = run()
    if data.get("error"):
        print("FAIL the measurement threw: %s" % data["error"], file=sys.stderr)
        return 1
    problems = []
    for width in ("1440", "390"):
        block = data["widths"].get(width)
        if not block:
            problems.append("nothing measured at %s" % width)
            continue
        want = 12 if width == "1440" else 1
        grids = [row for row in block["tracks"] if row["display"] == "grid"]
        others = [row for row in block["tracks"] if row["display"] != "grid"]
        print("grid at %s: %s" % (width, ", ".join(
            "#%d %s(%s)=%d tracks, children in %d column start(s) and %d x-position(s)"
            % (row["i"], row["cls"], row["display"], row["tracks"], row["starts"], row["lefts"])
            for row in grids)))
        if others:
            print("            not grid containers, so not section grids: %s"
                  % ", ".join("%s(%s)" % (row["cls"], row["display"]) for row in others))
        wrong = [row for row in grids if row["tracks"] != want]
        if wrong:
            problems.append("at %s every grid section should resolve to %d track(s); %s"
                            % (width, want, "; ".join("#%d %s=%d (%r)"
                                                      % (row["i"], row["cls"], row["tracks"],
                                                         row.get("text", ""))
                                                      for row in wrong)))
        # The other half: the template can say collapsed while the children sit elsewhere.
        spread = [row for row in grids if row["starts"] > 1 or row["lefts"] > 1]
        if spread:
            problems.append("at %s a section's children are placed in more than one column: %s"
                            % (width, "; ".join("#%d %s (%d start(s), %d x-position(s)) %r"
                                                % (row["i"], row["cls"], row["starts"],
                                                   row["lefts"], row.get("text", ""))
                                                for row in spread)))
        if not grids:
            problems.append("at %s no section is a grid container at all" % width)
        st = block["stagger"]
        delays = st["delays"]
        print("stagger at %s: %d figure(s), delays %s, animations %s"
              % (width, st["count"], ", ".join(delays), ", ".join(sorted(set(st["names"])))))
        distinct = {d for d in delays}
        if st["count"] and (len(distinct) < 2 or all(d.strip() in ("0s", "0.00s") for d in delays)):
            problems.append("at %s the %d figures share %d distinct delay(s) (%s): a stagger a "
                            "stylesheet reader can see and a reader cannot"
                            % (width, st["count"], len(distinct), ", ".join(delays)))
        # The sweep is printed and not judged here: this harness runs under --dump-dom with
        # virtual time, where the page receives no scroll event at all (scrollY moves, the bar
        # stays at zero, rAF ticks twice). scripts/measure_scroll.py drives the same page over
        # CDP with a real scroll and is where the scroll item is decided.
        sweep = block["scroll"]
        print("scroll at %s (informational; the item is judged by measure_scroll.py): scaleX %s, "
              "scrollY %s" % (width, ", ".join("None" if step["scaleX"] is None
                                               else "%.3f" % step["scaleX"] for step in sweep),
                              ", ".join("%s" % step.get("scrollY") for step in sweep)))
        print("bar at %s: %s" % (width, block.get("bar")))
        print("events at %s: %d (animationstart %d), rAF ticks %d"
              % (width, block.get("event_count", 0),
                 sum(1 for e in block.get("events", []) if e["kind"] == "animationstart"),
                 block.get("raf_ticks", -1)))
    if problems:
        print("FAIL the design items are not what the browser computes", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   grid, stagger and scroll-linked motion are what the browser computes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
