#!/usr/bin/env python3
"""Capture the ticket page at the two widths the site serves it at.

The page shows a screenshot of a real ticket, and a screenshot taken at 1440px
and then squeezed into a 390px column arrives at 0.23 of its size: the alert
table's 9pt text lands at about 2px, which is a grey rectangle where the
evidence was. Every check passed on that - the file loaded, it rendered at a
non-zero size, contrast was fine - and a phone reader still could not read it.

So the ticket is captured twice, from the same generated page, at the width it
will be displayed at:

    python3 scripts/capture_screens.py

Writes docs/screen-ticket.png (1440) and docs/screen-ticket-390.png (390), from
loghawk-demo/tickets/INC-0001.html, which this script regenerates with
`python3 -m loghawk.cli demo` first so the picture cannot be older than the code
that drew it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TICKET = os.path.join(ROOT, "loghawk-demo", "tickets", "INC-0001.html")
DOCS = os.path.join(ROOT, "docs")
WIDTHS = ((1440, "screen-ticket.png"), (390, "screen-ticket-390.png"))


def chrome() -> str:
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("no chrome binary on PATH; install one or capture by hand")


def regenerate_demo() -> None:
    subprocess.run([sys.executable, "-m", "loghawk.cli", "demo", "--out", "loghawk-demo"],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def capture(width: int, out: str, tall: int = 6000) -> tuple[int, int]:
    """Render the ticket in an iframe of the real width and crop to its content."""
    frame = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False)
    frame.write(
        '<!doctype html><meta charset="utf-8"><body style="margin:0;background:#fff">'
        '<iframe src="file://%s" style="width:%dpx;height:%dpx;border:0;display:block"></iframe>'
        % (TICKET, width, tall))
    frame.close()
    shot = tempfile.NamedTemporaryFile(suffix=".png", delete=False).name
    subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--window-size=%d,%d" % (width + 40, tall), "--virtual-time-budget=6000",
                    "--screenshot=" + shot, "file://" + frame.name],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from PIL import Image
    image = Image.open(shot).convert("RGB").crop((0, 0, width, tall))
    ink = [y for y in range(tall)
           if any(sum(px) < 720 for px in image.crop((0, y, width, y + 1)).getdata())]
    end = (max(ink) + 30) if ink else tall
    image.crop((0, 0, width, min(end, tall))).save(os.path.join(DOCS, out))
    os.unlink(frame.name)
    os.unlink(shot)
    size = Image.open(os.path.join(DOCS, out)).size
    print("wrote docs/%s at %dx%d (content ended at %d)" % (out, size[0], size[1], end))
    return size


def main() -> int:
    regenerate_demo()
    if not os.path.exists(TICKET):
        raise SystemExit("the demo wrote no ticket at %s" % TICKET)
    for width, out in WIDTHS:
        capture(width, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
