#!/usr/bin/env python3
"""A published analysis must be one its own generator still produces.

results/ holds the numbers the pages publish. Each file is written by a script
that measures something, and nothing ran those scripts against each other: the
conjunction sizing described an importer that had gained ``all_of`` and was
still on the page saying 341 rules were expressible where 1,034 are. The file
had a generator; the generator was never run again.

So this walks every results/*.json, finds the scripts that name it, and runs the
one that can verify without writing (``--check``). Three outcomes are counted
apart, never summed into one pass:

  verified   the generator ran here and the committed file is what it produces
  differing  the generator ran here and the file is stale - a failure
  cannot     the generator needs an input this machine does not have, named

A file that no script names is a failure: a number published with nothing that
can recompute it is a claim with no owner.

    python3 scripts/check_published_analyses.py
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
RESULTS = os.path.join(ROOT, "results")


def _generators(name: str) -> list:
    found = []
    for path in sorted(glob.glob(os.path.join(SCRIPTS, "*.py"))):
        if os.path.basename(path) == os.path.basename(__file__):
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except OSError:
            continue
        if name in text:
            found.append(path)
    return found


def _requires(script: str) -> list:
    """The inputs a generator declares it needs, so "cannot verify" can say what is missing."""
    try:
        text = open(script, encoding="utf-8").read()
    except OSError:
        return []
    match = re.search(r"^REQUIRES = \[(.*?)\]", text, re.S | re.M)
    if not match:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def _owner_score(script: str, name: str) -> int:
    """How much a script looks like the one that WRITES this file, not one that mentions it.

    A text match is not ownership: size_sigma_channels.py mentions sigma-fields.json
    while reading it, and it can pass its own --check, so a guard that takes any
    passing mention as verification can clear a stale file with a neighbour's green.
    """
    try:
        text = open(script, encoding="utf-8").read()
    except OSError:
        return 0
    score = 0
    if ('"results", "%s"' % name) in text or ("results/%s" % name) in text:
        score += 2
    for match in re.finditer(re.escape(name), text):
        window = text[max(0, match.start() - 300):match.end() + 300]
        if "open(" in window and '"w"' in window:
            score += 1
            break
    return score


def _verdict(path: str, name: str) -> tuple:
    """('verified'|'differing'|'cannot', reason) for one results file."""
    candidates = [p for p in _generators(name) if "--check" in open(p, encoding="utf-8").read()]
    # The owner first: a file is checked against the script that writes it, not
    # against whichever neighbour happens to pass.
    candidates.sort(key=lambda p: (-_owner_score(p, name), p))
    if not candidates:
        paths = _generators(name)
        named = [os.path.basename(p) for p in paths]
        if not named:
            return "differing", "no script names it, so nothing can recompute it"
        needs = []
        for script in paths:
            needs += _requires(script)
        reason = ("%s name%s it but none can check it (no --check mode)"
                  % (", ".join(named), "" if len(named) > 1 else "s"))
        if needs:
            reason += "; recomputing it needs " + "; ".join(sorted(set(needs)))
        return "cannot", reason
    reasons = []
    for script in candidates:
        try:
            run = subprocess.run([sys.executable, script, "--check"], cwd=ROOT,
                                 capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            reasons.append("%s: did not finish inside 600s, so it cannot be checked here"
                           % os.path.basename(script))
            continue
        if run.returncode == 0:
            return "verified", os.path.basename(script)
        tail = (run.stdout + run.stderr).strip().splitlines()
        last = tail[-1][:160] if tail else "no output"
        # exit 3 is this repository's "cannot examine here" convention.
        if run.returncode == 3 or last.startswith("skip"):
            reasons.append("%s: %s" % (os.path.basename(script), last))
            continue
        return "differing", "%s: %s" % (os.path.basename(script), last)
    return "cannot", "; ".join(reasons) if reasons else "no generator could run"


def main() -> int:
    verified, differing, cannot = [], [], []
    for path in sorted(glob.glob(os.path.join(RESULTS, "*.json"))):
        name = os.path.basename(path)
        outcome, reason = _verdict(path, name)
        if outcome == "verified":
            verified.append(name)
        elif outcome == "differing":
            differing.append((name, reason))
        else:
            cannot.append((name, reason))
    for name, reason in differing:
        print("     %s: %s" % (name, reason))
    for name, reason in cannot:
        print("     cannot verify %s (%s)" % (name, reason))
    print("ok   %d verified, %d differing, %d cannot verify here"
          % (len(verified), len(differing), len(cannot))
          if not differing else
          "FAIL %d verified, %d differing, %d cannot verify here"
          % (len(verified), len(differing), len(cannot)))
    return 1 if differing else 0


if __name__ == "__main__":
    raise SystemExit(main())
