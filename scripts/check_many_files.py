"""The many-files benchmark on the page must be the one the tree produces.

scripts/bench_many_files.py measures a real capture in one file and split across
1,000 files, and writes docs/MANY-FILES.md. Its --check asserts the page states the
measurement, the artefacts exist, and the input the hash was taken from is still
there - a benchmark that cannot be re-derived is a number with no source.

    python3 scripts/check_many_files.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "bench_many_files.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True)
    if result.returncode == 0:
        print("ok   " + result.stdout.strip())
        return 0
    if result.returncode == 3:
        # The measurement cannot be checked without the corpus it was taken from. That is
        # cannot-decide, and this wrapper has to carry it rather than turn it into a red:
        # the sweep counts 3 as a skip and prints the reason, which is the honest outcome.
        print("skip " + result.stdout.strip().splitlines()[-1].replace("skip ", "", 1))
        return 3
    print("FAIL the many-files benchmark does not match its page")
    for line in (result.stdout + result.stderr).strip().splitlines():
        print("     " + line)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
