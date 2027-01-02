#!/usr/bin/env python3
"""The design items, measured in a browser: grid tracks, stagger delays, scroll motion.

"A transition is declared" is not evidence, so these are read from what the browser computes:
twelve resolved tracks at 1440 collapsing to one at 390, seven distinct reveal delays with
animation events behind them, and a reading bar whose scaleX is the reading position plus a
reveal whose computed opacity and transform change on scroll and stay changed.

Two instruments, because they need different things: the grid and stagger half runs under
--dump-dom, and the scroll half needs a real session over CDP - under virtual time the page
receives no scroll event at all, which is the instrument failing rather than the page passing.

Exit 0 both measured and correct, 1 a defect, 3 no browser here to measure with.

    python3 scripts/check_design_items.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(script: str) -> tuple:
    done = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script)], cwd=ROOT,
                          capture_output=True, text=True)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def main() -> int:
    if not any(os.path.exists("/usr/bin/" + name) or os.path.exists("/usr/local/bin/" + name)
               for name in ("google-chrome", "google-chrome-stable", "chromium",
                            "chromium-browser")):
        print("skip no chrome here, so the design items cannot be measured")
        return 3
    problems = []
    undecided = []
    # The WebGL hero is the eighth item on the standard, and a canvas on the page is not evidence
    # that anything is drawn: measure_hero.py loads the page twice, once with reduced motion
    # forced, and reads what the page recorded about its own context and frames.
    for script in ("measure_design.py", "measure_scroll.py", "measure_hero.py"):
        code, output = run(script)
        for line in output.strip().splitlines():
            if line.startswith(("grid at", "stagger at", "events at", "scaleX across",
                                "reveal before", "reveal after", "canvas present",
                                "motion allowed", "reduced motion", "ok ", "FAIL", "     ")):
                print("  " + line)
        if code == 3:
            # A measuring instrument that is missing is cannot-decide, not a defect: the hero
            # guard returns 3 on a box whose Chrome has no WebGL, and the page falling back is
            # not the page failing. Turning that into a 1 would say the design items are wrong
            # when they were not measured - and the nightly job, which runs every guard with
            # --require-no-skips, would read it as a red rather than as a skip with a reason.
            undecided.append(script)
        elif code != 0:
            problems.append("%s exited %d" % (script, code))
    if problems:
        print("FAIL the design items are not what the browser computes: %s"
              % ", ".join(problems), file=sys.stderr)
        return 1
    if undecided:
        print("skip %s could not be measured here, so the design items are not decided either "
              "way" % ", ".join(undecided))
        return 3
    print("ok   grid, stagger, scroll-linked motion and the WebGL hero measured in a browser")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
