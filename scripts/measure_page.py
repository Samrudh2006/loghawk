"""Measure the served page: contrast, blank bands, image rendering, at two widths.

Every fault found on this page today was found by measuring it rather than reading it,
and the two traps that produced false results were both measurement bugs: a headless
window is not a phone (Chrome clamps its own window near 485px), and a band detector
that counts only text and <img> reports a chart drawn in HTML as empty space.

So this loads index.html into iframes at a real 1440 and a real 390 layout viewport,
and inside each one measures:
  - every text node's colour against the background actually painted behind it, as a
    WCAG ratio (4.5:1, or 3:1 for large text);
  - the largest vertical band inside each section with nothing painted in it, where
    painted means a background, a border, a text node, or an img/svg/canvas/hr/input/
    button/i/table element - so a chart built from spans is not mistaken for a gap;
  - every image's rendered width and height, which catches a drawing that loads with a
    healthy naturalWidth and still renders 0x0 or wider than the viewport;
  - the page's scrollWidth against its clientWidth, so a wide table that widens the
    page is told apart from one that scrolls inside its own card.

    python3 scripts/measure_page.py                 # prints JSON
    python3 scripts/measure_page.py --max-band 120  # fails on a band over the limit

Requires google-chrome on PATH and Python 3 for a one-file static server.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "scripts", "measure-page.html")
PORT = 8937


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
             "--virtual-time-budget=9000", "--window-size=1500,1000", "--dump-dom",
             "http://127.0.0.1:%d/scripts/measure-page.html" % PORT],
            capture_output=True, text=True, timeout=120).stdout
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
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-band", type=int, default=120)
    parser.add_argument("--max-column-gap", type=int, default=120,
                        help="largest allowed column imbalance or painted trailing emptiness")
    parser.add_argument("--min-scale", type=float, default=0.6,
                        help="smallest allowed rendered/natural width for any image")
    args = parser.parse_args()
    data = run()
    failures = []
    for width in ("w1440dark", "w390dark", "w1440light", "w390light"):
        v = data.get(width)
        if not v:
            continue
        label = {"w1440dark": "1440 dark", "w390dark": "390 dark",
                 "w1440light": "1440 light", "w390light": "390 light"}[width]
        print("%s: build %s | page %d tall | scrollWidth %d at clientWidth %d"
              % (label, v["build"], v["docHeight"], v["pageScrollWidth"], v["viewportWidth"]))
        print("   contrast failures: %d (worst ratio %.2f on %r)"
              % (len(v["contrast"]), v.get("minRatio", 0), v.get("minRatioText", "")))
        if v["contrast"]:
            failures.append("%s: %d text node(s) under the contrast floor" % (label, len(v["contrast"])))
        over = [b for b in v["bands"] if b["band"] > args.max_band]
        worst = max([b["band"] for b in v["bands"]] or [0])
        print("   largest empty band in a section: %dpx (limit %d)" % (worst, args.max_band))
        if over:
            failures.append("%s: %d band(s) over %dpx" % (label, len(over), args.max_band))
        broken = [i for i in v["images"] if i["rw"] == 0 or i["rh"] == 0]
        overflow = [i for i in v["images"] if i["rw"] > v["viewportWidth"]]
        print("   images: %d, rendered %d-%d px wide, %d at 0x0, %d wider than the viewport, "
              "%d without alt text"
              % (len(v["images"]), min([i["rw"] for i in v["images"]] or [0]),
                 max([i["rw"] for i in v["images"]] or [0]), len(broken), len(overflow),
                 len([i for i in v["images"] if not i["alt"]])))
        if broken:
            failures.append("%s: %d image(s) render 0x0" % (label, len(broken)))
        if overflow:
            failures.append("%s: %d image(s) wider than the viewport" % (label, len(overflow)))
        scaled = [(i["src"].split("/")[-1], i["rw"] / i["nat"], i.get("cur", ""))
                  for i in v["images"] if i.get("nat")]
        small = [s for s in scaled if s[1] < args.min_scale]
        served = [s for s in v["images"] if s.get("cur") and s["cur"] != s["src"].split("/")[-1]]
        print("   image scale: smallest %.2f (floor %.2f), %d of %d images served a "
              "different file than src"
              % (min([s[1] for s in scaled] or [1.0]), args.min_scale, len(served),
                 len(v["images"])))
        if small:
            for name, scale, cur in small:
                print("      %s at %.2f scale, served %s" % (name, scale, cur or name))
            failures.append("%s: %d image(s) render below %.2f of their natural width"
                            % (label, len(small), args.min_scale))
        cols = v.get("columns") or {}
        worst_imb = (cols.get("imbalance") or [{}])[0].get("px", 0)
        worst_trail = (cols.get("trailing") or [{}])[0].get("px", 0)
        print("   columns: %d grid(s), %d column(s); worst imbalance %dpx, worst painted "
              "trailing emptiness %dpx (limit %d)"
              % (cols.get("grids", 0), cols.get("columns", 0), worst_imb, worst_trail,
                 args.max_column_gap))
        for kind in ("imbalance", "trailing"):
            over = [i for i in (cols.get(kind) or []) if i["px"] > args.max_column_gap]
            for item in over:
                print("      %s %dpx at y%d in %s" % (kind, item["px"], item["y"], item["tag"]))
            if over:
                failures.append("%s: %d column(s) with %s over %dpx"
                                % (label, len(over), kind, args.max_column_gap))
        if not cols.get("grids"):
            # A measure that sees no grids is not a clean page, it is a broken
            # measure: this page has eight, and a zero here would be quoted.
            failures.append("%s: the column measure found no grid at all" % label)
        if v["pageScrollWidth"] > v["viewportWidth"]:
            failures.append("%s: the page scrolls sideways (%d > %d)"
                            % (label, v["pageScrollWidth"], v["viewportWidth"]))
    if failures:
        print("FAIL")
        for line in failures:
            print("     " + line)
        return 1
    print("ok   the page passes at both widths; build " + data["w1440"]["build"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
