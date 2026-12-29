"""The served page must name its build, and build.json must be the current one.

    python3 scripts/check_build_stamp.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "stamp_build.py"),
                             "--check"], cwd=ROOT, capture_output=True, text=True)
    if result.returncode == 0:
        print("ok   " + result.stdout.strip())
        return 0
    print("FAIL the page's build stamp is not the page")
    for line in (result.stdout + result.stderr).strip().splitlines():
        print("     " + line)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
