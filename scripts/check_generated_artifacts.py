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

# (script, flag, what it proves, a file it needs before it can prove it). A check whose
# corpus is absent is skipped and says so: the captures are fetched separately, so a
# fresh clone has no CSIC capture, and a guard that fails there would be red for a
# reason that has nothing to do with the tree.
CHECKS = [
    ("scripts/stamp_facts.py", "--check",
     "the facts page cites the commit its numbers came from", "history"),
    ("scripts/build_request_profile.py", "--check",
     "the shipped request profile is a fresh train of the benign capture",
     "datasets/raw/csic/normalTrafficTraining.txt"),
]


def _skip_reason(needs: str, shallow: bool, script: str) -> str:
    if needs == "history" and shallow:
        return ("%s (this is a shallow clone; the citation needs history, which "
                "CI checks out with fetch-depth: 0)" % script)
    if needs and needs != "history" and not os.path.exists(os.path.join(ROOT, needs)):
        return "%s (%s is not present; run datasets/fetch.py to claim it)" % (script, needs)
    return ""


def main() -> int:
    problems = []
    ran, skipped = [], []
    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip() == "true"

    # Each invocation is written out rather than driven from CHECKS: a check that only
    # exists as a tuple in a table is invisible to a scan that reads lines, which is why
    # scripts/check_ci_parity.py reported stamp_facts as unproven. CHECKS still says what
    # each one proves and what it needs.
    what = "the facts page cites the commit its numbers came from"
    reason = _skip_reason("history", shallow, "scripts/stamp_facts.py")
    if reason:
        skipped.append(reason)
    else:
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts/stamp_facts.py"), "--check"],
                                cwd=ROOT, capture_output=True, text=True)
        ran.append(what)
        if result.returncode != 0:
            problems.append("scripts/stamp_facts.py --check: %s\n%s"
                            % (what, (result.stdout + result.stderr).strip()))

    what = "the shipped request profile is a fresh train of the benign capture"
    reason = _skip_reason("datasets/raw/csic/normalTrafficTraining.txt", shallow,
                          "scripts/build_request_profile.py")
    if reason:
        skipped.append(reason)
    else:
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts/build_request_profile.py"), "--check"],
                                cwd=ROOT, capture_output=True, text=True)
        ran.append(what)
        if result.returncode != 0:
            problems.append("scripts/build_request_profile.py --check: %s\n%s"
                            % (what, (result.stdout + result.stderr).strip()))
    for item in skipped:
        print("note: skipped " + item)
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    if not ran:
        # Not one artefact could be checked, so this is cannot-decide: a 0 would report an
        # unclaimed drift as a claimed one.
        print("cannot decide: no artefact in this list could be checked here; the drift it "
              "covers is unclaimed in this checkout", file=sys.stderr)
        return 3
    print("ok   every generated artefact in this list matches its generator: %s"
          % "; ".join(ran))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
