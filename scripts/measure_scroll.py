#!/usr/bin/env python3
"""Measure the scroll-linked motion in a real browser session, not under --dump-dom.

The iframe harness cannot see this: under `--dump-dom` with virtual time the page receives no
scroll event at all (scrollY moves, the bar's scaleX stays 0, and rAF ticks twice), which is the
instrument failing rather than the page passing. This drives Chrome over CDP - a real navigation,
a real scroll, a real frame - and reads what the page computes.

Two halves of the item, both from soc-suite's spec at e94967e:

  * the bar carries the reading position: scaleX at 0.2, 0.4, 0.6, 0.8 and 1.0 of the sweep;
  * a scroll-triggered reveal: an element whose computed opacity or transform changes between
    two scroll positions and stays changed.

    python3 scripts/measure_scroll.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import cdp  # noqa: E402

PORT = 8943


def serve() -> subprocess.Popen:
    server = subprocess.Popen([sys.executable, "-m", "http.server", str(PORT), "--bind",
                               "127.0.0.1"], cwd=ROOT, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    for _ in range(40):
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/index.html" % PORT, timeout=1)
            return server
        except Exception:
            time.sleep(0.1)
    return server


SWEEP = """
(function () {
  var doc = document.documentElement;
  var span = doc.scrollHeight - window.innerHeight;
  // instant: the page sets scroll-behavior: smooth, so a plain scrollTo animates and an
  // instrument that reads one frame later measures its own haste rather than the page.
  doc.style.scrollBehavior = 'auto';
  window.scrollTo({ top: Math.round(span * %f), behavior: 'instant' });
  return new Promise(function (resolve) {
    setTimeout(function () {
      var bar = document.getElementById('reading-progress');
      var m = /matrix\\(([-0-9.]+)/.exec(bar ? getComputedStyle(bar).transform : '');
      resolve({ at: %f, scaleX: m ? parseFloat(m[1]) : null, scrollY: window.scrollY,
                span: span, innerHeight: window.innerHeight });
    }, 120);
  });
})()
"""

REVEAL = """
(function () {
  var shot = document.querySelector('.shot.reveal') || document.querySelector('.shot');
  if (!shot) return { missing: true };
  var style = getComputedStyle(shot);
  return { cls: shot.className, opacity: parseFloat(style.opacity), transform: style.transform,
           seen: shot.classList.contains('seen') };
})()
"""


def main() -> int:
    server = serve()
    browser = None
    try:
        browser = cdp.Browser.launch()
        page = browser.new_page()
        page.navigate("http://127.0.0.1:%d/index.html" % PORT)
        page.call("Runtime.enable")
        page.evaluate("document.documentElement.style.scrollBehavior='auto';window.scrollTo(0, 0)")
        time.sleep(0.8)
        before = page.evaluate(REVEAL)
        sweep = [page.evaluate(SWEEP % (fraction, fraction))
                 for fraction in (0.2, 0.4, 0.6, 0.8, 1.0)]
        page.evaluate("document.documentElement.style.scrollBehavior='auto';window.scrollTo(0, 0)")
        time.sleep(0.6)
        after_back = page.evaluate(REVEAL)
    finally:
        if browser is not None:
            browser.close()
        server.terminate()
        server.wait(timeout=10)

    problems = []
    print("viewport: %dpx tall, page %dpx, sweep over %dpx"
          % (sweep[0]["innerHeight"], sweep[0]["span"] + sweep[0]["innerHeight"], sweep[0]["span"]))
    print("scaleX across the sweep: %s"
          % ", ".join("%.3f at %.1f (scrollY %d)" % (step["scaleX"] or -1, step["at"],
                                                     step["scrollY"]) for step in sweep))
    wanted = [0.2, 0.4, 0.6, 0.8, 1.0]
    for step, want in zip(sweep, wanted):
        if step["scaleX"] is None:
            problems.append("no bar, or no transform on it")
            break
        if abs(step["scaleX"] - want) > 0.02:
            problems.append("the bar reads %.3f where the reading position is %.1f"
                            % (step["scaleX"], want))
    print("reveal before scrolling: opacity %.3f, transform %s"
          % (before.get("opacity", -1), before.get("transform")))
    print("reveal after the sweep and back to the top: opacity %.3f, transform %s, seen %s"
          % (after_back.get("opacity", -1), after_back.get("transform"), after_back.get("seen")))
    moved = (before.get("opacity") != after_back.get("opacity")
             or before.get("transform") != after_back.get("transform"))
    if not moved:
        problems.append("no element changed a computed opacity or transform across the sweep")
    if problems:
        print("FAIL the scroll-linked motion is not what the browser computes", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   the bar carries the reading position and a reveal changed and stayed changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
