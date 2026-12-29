"""Run the guards soc-suite shares with its lanes, in the mode each one needs.

Three guards arrived from soc-suite as files, and each needs a different moment:

  shared/check_staged.py         before a commit, with --intends or --intends-all.
                                 It compares git hash-object against HEAD's blob per
                                 file, so a same-size edit cannot slip past a stat
                                 cache that thinks the file is unchanged. It is not
                                 run here: there is nothing to check until a commit is
                                 being made, and a run with no arguments examines
                                 nothing and would pass as if it had.
  shared/check_svg_claims.py     against origin/main, because it reads the SVGs and
                                 results/figures.json at that ref on purpose: a stale
                                 checkout must not answer for the pushed tree. Run
                                 after pushing, which is when this file runs.
  shared/check_readme_row_numbers.py a report, not a guard: its own docstring says so. It
                                 reads README rows against the file each row names, and
                                 on this repository it reports STALE verdicts for
                                 numbers that are demonstrably in the file - see
                                 docs/readme-check-findings.md. It runs here for its
                                 counts and does not fail the build until that is
                                 fixed; a guard that reports noise is one people
                                 switch off.

    python3 scripts/check_shared_guards.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHARED = os.path.join(ROOT, "scripts", "shared")


def run(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, os.path.join(SHARED, script)] + list(args),
                          cwd=ROOT, capture_output=True, text=True)


def main() -> int:
    failures = []

    svg = run("check_svg_claims.py", "--repo", ".")
    tail = svg.stdout.strip().splitlines()[-1] if svg.stdout.strip() else ""
    print("svg claims: " + tail)
    if svg.returncode != 0:
        failures.append("the SVG claims guard failed against origin/main")
        for line in svg.stdout.strip().splitlines()[:-1]:
            print("     " + line)
    elif "0 number(s) checked" in tail:
        failures.append("the SVG claims guard examined nothing against origin/main "
                        "(docs/svg-claims.json is not in the pushed tree yet)")

    readme = run("check_readme_row_numbers.py", "--repo", ".")
    summary = [line for line in readme.stdout.splitlines() if line.startswith("loghawk")]
    print("readme numbers: " + (summary[0] if summary else "no summary line"))
    if not summary:
        failures.append("the README numbers report printed no summary")

    if failures:
        print("FAIL the shared guards did not run as they should")
        for line in failures:
            print("     " + line)
        return 1
    print("ok   the shared guards ran: svg claims against origin/main, README numbers as a "
          "report")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
