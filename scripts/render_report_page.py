#!/usr/bin/env python3
"""Write docs/report.html from a real run, and check the committed one against it.

The page was hand-written once and then left: it advertised 46 rules and a run dated
22 Dec while the repository carried 70, and nothing read it, so nothing could notice.
It is the same shape as the duplicate palette blocks - a published thing nobody
regenerates - so it is generated now, from a capture that ships in the repository, and
`--check` rebuilds it in memory and refuses a committed page that has drifted.

    python3 scripts/render_report_page.py --write
    python3 scripts/render_report_page.py --check

The run is the bundled demo capture, so the page is reproducible from a fresh clone with
no download: `loghawk triage --input loghawk/demo/openssh-sample.txt`, then the
dashboard renderer over that run directory.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join("loghawk", "demo", "openssh-sample.txt")
PAGE = os.path.join("docs", "report.html")

# The renderer stamps the wall clock into the page, which is the one part of it that
# cannot be reproduced. It is replaced with a fixed marker on both sides before the
# comparison, so the check tests the numbers and not the minute.
CLOCK = re.compile(r"generated \d{2} \w{3} \d{4} \d{2}:\d{2}")
# Triage time is a wall-clock measurement of the machine that ran it, so it is a fact
# about the host, not about the engine: 0.01s here and 0.03s on the next run of the same
# input. Compared as a marker rather than a number, and the page labels it as this
# machine's time so a reader does not take it for a benchmark.
ELAPSED = re.compile(r"\d+\.\d+s</b> triage time")


def build() -> str:
    """Run the engine over the bundled capture and return the dashboard HTML."""
    work = tempfile.mkdtemp(prefix="loghawk-report-")
    try:
        run_dir = os.path.join(work, "run")
        for argv in (["triage", "--input", SAMPLE, "--out", run_dir],
                     ["report", "--run", run_dir, "--out", os.path.join(work, "report.html")]):
            result = subprocess.run([sys.executable, "-m", "loghawk.cli"] + argv,
                                    cwd=ROOT, capture_output=True, text=True)
            if result.returncode != 0:
                raise SystemExit("render_report_page: %s failed\n%s"
                                 % (" ".join(argv), (result.stdout + result.stderr).strip()))
        with open(os.path.join(work, "report.html"), encoding="utf-8") as handle:
            return handle.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def normalise(html: str) -> str:
    return ELAPSED.sub("<elapsed>s</b> triage time", CLOCK.sub("generated <when>", html))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="write docs/report.html")
    group.add_argument("--check", action="store_true", help="fail if the committed page drifted")
    parser.add_argument("--out", default=None,
                        help="the page to compare against (default: the committed one)")
    args = parser.parse_args(argv)

    fresh = build()
    path = args.out or os.path.join(ROOT, PAGE)
    if args.write:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open_atomic(path, "w", encoding="utf-8") as handle:
            handle.write(fresh)
        print("wrote %s (%d bytes) from %s" % (PAGE, len(fresh), SAMPLE))
        return 0

    if not os.path.exists(path):
        print("FAIL %s does not exist; run --write" % PAGE)
        return 1
    with open(path, encoding="utf-8") as handle:
        committed = handle.read()
    if normalise(committed) == normalise(fresh):
        print("ok   %s matches a run over %s" % (PAGE, SAMPLE))
        return 0
    committed_lines = normalise(committed).splitlines()
    fresh_lines = normalise(fresh).splitlines()
    for number, (left, right) in enumerate(zip(committed_lines, fresh_lines), 1):
        if left != right:
            print("FAIL %s line %d does not match the run" % (PAGE, number))
            print("     committed: %s" % left.strip()[:160])
            print("     run:       %s" % right.strip()[:160])
            break
    else:
        print("FAIL %s has %d lines, a run over %s writes %d"
              % (PAGE, len(committed_lines), SAMPLE, len(fresh_lines)))
    print("     run python3 scripts/render_report_page.py --write")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
