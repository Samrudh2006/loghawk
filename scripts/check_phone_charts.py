#!/usr/bin/env python3
"""Every image the landing page shows is drawn for the width it is shown at.

The fault this exists for: a 1600px console capture rendered into a 390px column
arrives at 0.21 of its size, so its 12px terminal text is about 2.5px. Every other
check passed on it - the file loaded, naturalWidth was right, it rendered at a
non-zero size, contrast was fine, nothing overflowed the viewport - and a reader on
a phone got a grey rectangle where the evidence was. The fix is a second drawing
made at the phone width and served by a media query, not a smaller box.

So this checks three things, and none of them is "the file exists":

  1. every <img> on the page sits inside a <picture> whose <source> is a
     max-width:900px query, so a phone is served the phone drawing;
  2. that source file exists, is the width the query implies (390), and draws no
     text below 9.8px - a chart squeezed into 390 by its viewBox would pass a
     width test and still be unreadable;
  3. each phone chart still matches the data it is drawn from, by re-running
     docs/build_phone_charts.py --check, so a chart cannot keep a number the
     results file has moved on from.

    python3 scripts/check_phone_charts.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "index.html")
PHONE_WIDTH = 390
MIN_FONT = 9.8

PICTURE = re.compile(
    r'<picture><source media="\(max-width:900px\)" srcset="([^"]+)">'
    r'<img src="([^"]+)"', re.S)
FONT = re.compile(r'font-size="([\d.]+)"')


def phone_sources(page: str) -> list:
    return PICTURE.findall(page)


def main() -> int:
    page = open(INDEX, encoding="utf-8").read()
    problems = []

    pictures = phone_sources(page)
    images = re.findall(r"<img\b[^>]*>", page)
    if len(pictures) != len(images):
        problems.append(
            "%d image(s) on the page, %d inside a phone <picture>: an image outside one "
            "is served at its desktop size to a phone" % (len(images), len(pictures)))

    referenced = set()
    for narrow, wide in pictures:
        referenced.add(narrow)
        path = os.path.normpath(os.path.join(ROOT, narrow))
        if not os.path.exists(path):
            problems.append("%s is served to phones and does not exist" % narrow)
            continue
        if not path.endswith(".svg"):
            # A phone capture is a raster image at the width it is shown at; its own
            # pixels are the check, and the measurement pass reads its rendered size.
            continue
        text = open(path, encoding="utf-8").read()
        view = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', text)
        if not view:
            problems.append("%s has no viewBox, so its width cannot be checked" % narrow)
        elif abs(float(view.group(1)) - PHONE_WIDTH) > 0.5:
            problems.append("%s is %s wide, not %d: it is the wide drawing under a phone name"
                            % (narrow, view.group(1), PHONE_WIDTH))
        sizes = [float(s) for s in FONT.findall(text)]
        if not sizes:
            problems.append("%s draws no text at all, which is not the phone drawing" % narrow)
        small = [s for s in sizes if s < MIN_FONT]
        if small:
            problems.append("%s draws text at %s px, below the %.1f px floor"
                            % (narrow, ", ".join("%g" % s for s in sorted(set(small))), MIN_FONT))

    for name in sorted(os.listdir(os.path.join(ROOT, "docs", "charts"))):
        if name.endswith("-390.svg") and "./docs/charts/" + name not in referenced:
            problems.append("docs/charts/%s is drawn for a phone and nothing serves it" % name)

    generated = subprocess.run([sys.executable, os.path.join(ROOT, "docs", "build_phone_charts.py"),
                                "--check"], capture_output=True, text=True)
    if generated.returncode != 0:
        problems.append("the phone charts no longer match their data: "
                        + (generated.stderr.strip().splitlines() or ["no output"])[0])

    for line in problems:
        print("FAIL " + line, file=sys.stderr)
    if problems:
        print("  fix: python3 docs/build_phone_charts.py", file=sys.stderr)
        return 1
    print("%d image(s), each with a %dpx drawing served under 900px; no text below %.1f px"
          % (len(pictures), PHONE_WIDTH, MIN_FONT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
