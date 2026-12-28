"""Every generated artefact whose check nothing ran.

bench_scale.py had a --check, correct and unreachable, because it is not named
check_*.py and check_all enumerates guards by that glob. The published scale number
was measured at 69 rules while the page said 70, and nobody found out.

These are the other generators in the same position, run from one place:

* ``stamp_facts.py --check`` - the facts page cites the commit its numbers came from.
  The citation was one amend out of date: the page named a commit that exists only in
  this clone's object store, not on the remote, so a reader following it found nothing.
* ``build_request_profile.py --check`` - the shipped request profile must be a fresh
  train of the benign CSIC capture. It could not even start without PYTHONPATH set,
  which is why its check had never run.

    python3 scripts/check_generated_artifacts.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHECKS = [
    ("scripts/stamp_facts.py", "--check",
     "the facts page cites the commit its numbers came from"),
    ("scripts/build_request_profile.py", "--check",
     "the shipped request profile is a fresh train of the benign capture"),
]


def main() -> int:
    problems = []
    for script, flag, what in CHECKS:
        result = subprocess.run([sys.executable, os.path.join(ROOT, script), flag],
                                cwd=ROOT, capture_output=True, text=True)
        if result.returncode != 0:
            problems.append("%s %s: %s\n%s" % (script, flag, what,
                                               (result.stdout + result.stderr).strip()))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("ok   every generated artefact in this list matches its generator: %s"
          % "; ".join(what for _script, _flag, what in CHECKS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
