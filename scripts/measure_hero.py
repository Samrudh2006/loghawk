#!/usr/bin/env python3
"""The hero field, measured in a browser: a live context, frames, and a still frame under reduced motion.

"A canvas is on the page" is not evidence that anything is drawn, and "it respects reduced motion" is
not evidence until the browser has been asked with the preference set. So this loads the real page in
headless Chrome twice - once as a visitor sees it, once with `prefers-reduced-motion: reduce` forced -
and reads what the page recorded about its own canvas: `data-webgl` for whether a context was
created, and `data-webgl-frames` for how many frames were drawn.

The page hides the canvas and says `unavailable` when there is no WebGL context, which is the right
behaviour and the wrong thing to pass on: a headless box without a GL implementation has not measured
the animation, it has measured its own lack of one. That is a 3, with the reason named.

    0  a live context drew more than one frame, and one frame under reduced motion
    1  a defect: no context on a box that has one, a single frame when motion is allowed, or motion
       under reduced motion
    3  this box has no WebGL, so the animation was not measured

    python3 scripts/measure_hero.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8943
PAGE = "index.html"


def served() -> "tuple":
    """(url, server). The server stays up for both loads: it was stopped before the first one,
    which made every load fail and the canvas look absent."""
    server = subprocess.Popen([sys.executable, "-m", "http.server", str(PORT), "--bind",
                               "127.0.0.1"], cwd=ROOT, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    for _ in range(40):
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/%s" % (PORT, PAGE), timeout=1)
            return "http://127.0.0.1:%d/%s" % (PORT, PAGE), server
        except Exception:
            time.sleep(0.1)
    server.terminate()
    raise SystemExit("the page did not serve on 127.0.0.1:%d" % PORT)


def dom(url: str, reduced: bool) -> str:
    command = ["google-chrome", "--headless=new", "--no-sandbox",
               # Software GL, so a box without a GPU can still answer the question instead of
               # failing it. The page's own fallback is measured separately, by not passing this.
               "--enable-unsafe-swiftshader", "--virtual-time-budget=6000",
               "--window-size=1440,900", "--dump-dom"]
    if reduced:
        command.append("--force-prefers-reduced-motion")
    command.append(url)
    return subprocess.run(command, capture_output=True, text=True, timeout=180).stdout


def canvas_state(markup: str) -> dict:
    """What the page recorded about its own canvas: the context it got and the frames it drew."""
    match = re.search(r'<canvas[^>]*id="heroField"[^>]*>', markup)
    if not match:
        return {"present": False}
    tag = match.group(0)
    state = {"present": True, "webgl": None, "frames": None}
    found = re.search(r'data-webgl="([^"]*)"', tag)
    if found:
        state["webgl"] = found.group(1)
    found = re.search(r'data-webgl-frames="([^"]*)"', tag)
    if found:
        try:
            state["frames"] = int(found.group(1))
        except ValueError:
            state["frames"] = None
    return state


def main() -> int:
    if not any(os.path.exists("/usr/bin/" + name) or os.path.exists("/usr/local/bin/" + name)
               for name in ("google-chrome", "google-chrome-stable", "chromium",
                            "chromium-browser")):
        print("skip no chrome here, so the hero field cannot be measured")
        return 3
    url, server = served()
    try:
        moving = canvas_state(dom(url, reduced=False))
        still = canvas_state(dom(url, reduced=True))
    finally:
        server.terminate()
        server.wait(timeout=10)
    print("canvas present: %s" % moving["present"])
    print("motion allowed: webgl=%s frames=%s" % (moving["webgl"], moving["frames"]))
    print("reduced motion: webgl=%s frames=%s" % (still["webgl"], still["frames"]))
    if not moving["present"]:
        print("FAIL index.html has no #heroField canvas, so the hero item is not on the page",
              file=sys.stderr)
        return 1
    if moving["webgl"] == "unavailable":
        print("cannot decide this box's Chrome created no WebGL context, so the animation was not "
              "measured; the page fell back as it should, and that is not the same as drawing",
              file=sys.stderr)
        return 3
    problems = []
    if moving["webgl"] != "live":
        problems.append("the page recorded data-webgl=%r with a context available"
                        % moving["webgl"])
    if (moving["frames"] or 0) < 2:
        problems.append("one frame drawn with motion allowed (%s), so nothing is animating"
                        % moving["frames"])
    if still["webgl"] != "live":
        problems.append("the reduced-motion load recorded data-webgl=%r" % still["webgl"])
    if (still["frames"] or 0) != 1:
        problems.append("reduced motion drew %s frames; it must draw exactly one still frame"
                        % still["frames"])
    if problems:
        print("FAIL the hero field is not what the browser drew", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   a live WebGL context drew %d frames, and exactly one under reduced motion"
          % moving["frames"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
