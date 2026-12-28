"""The scale benchmark on the page must be the benchmark the tree produces.

scripts/bench_scale.py measures one million real log lines and writes
bench/scale.json and docs/SCALE.md. It has its own --check, and nothing ran it:
the page said 70 rules while the measurement said 69, and the drift was found by
hand. A benchmark is a measurement of one machine at one moment, so the check does
not re-run it - it asserts the three things that drift without one: the artefacts
exist and parse, the page says what the measurement says, and the rule count in the
measurement is what the tree loads now.

    python3 scripts/check_scale.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "bench_scale.py"),
                             "--check"], cwd=ROOT, capture_output=True, text=True)
    if result.returncode == 0:
        print("ok   " + result.stdout.strip())
        return 0
    print("FAIL the scale benchmark does not match the tree or its own page")
    for line in (result.stdout + result.stderr).strip().splitlines():
        print("     " + line)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
