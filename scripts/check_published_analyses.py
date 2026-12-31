#!/usr/bin/env python3
"""Every published analysis is checked by the script that writes it, and nothing else.

results/ holds the numbers the pages publish. Two things went wrong with them and
both were the same mistake in different clothes: the conjunction sizing and the
|all weakening sizing described an importer that had moved on, and nothing ran
their generators again.

The first version of this guard asked any script whose text named a file whether
its --check passed. That is not ownership: size_sigma_channels.py reads
sigma-fields.json, mentions it, and can pass its own check, so a stale file could
be cleared by a neighbour's green. Ranking candidates by how much they looked
like the writer helped and was still inference. So ownership is declared, and the
declaration is the code itself: a generator states where it writes,

    OUT = os.path.join(ROOT, "results", "figures.json")

and this reads that statement out of the scripts. A file is verified by the
script that declares it, or it is not verified at all.

Three outcomes are counted apart and never summed into one pass:

  verified   the declared owner ran here and the committed file is what it writes
  differing  the owner ran here and the file is stale - a failure
  cannot     the owner cannot run here (no --check mode, or a missing input it names)

Two completeness checks make the map impossible to rot in either direction: every
file under results/ must be declared by exactly one script, and every declared
output must exist. A new results file with no generator fails; a generator that
stops writing a file fails; two scripts claiming one file fail.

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

# A generator declares its output by joining ROOT, "results" and a file name.
DECLARED = re.compile(r'^\s*([A-Z][A-Z0-9_]*)\s*=\s*os\.path\.join\(\s*ROOT\s*,\s*"results"\s*,\s*"([^"]+)"\s*\)', re.M)


def _declarations() -> dict:
    """results file name -> the scripts that declare they write it."""
    declared = {}
    for path in sorted(glob.glob(os.path.join(SCRIPTS, "*.py"))):
        if os.path.basename(path) == os.path.basename(__file__):
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except OSError:
            continue
        for match in DECLARED.finditer(text):
            variable, name = match.group(1), match.group(2)
            # Declaring the path is not writing it: a renderer reads the same
            # results file through a constant of its own. The owner is the script
            # that opens its declared path for writing - through open(), or through
            # the atomic writer every writer here uses now. Only matching open() made
            # every results file report "no script declares writing it" the moment
            # the writers were converted.
            name_in_code = re.escape(variable)
            writes = (r'open\(\s*%s\s*,\s*"w"' % name_in_code,
                      r'open_atomic\(\s*%s\s*,\s*"w"' % name_in_code,
                      r'write_text\(\s*%s\s*,' % name_in_code,
                      r'write_bytes\(\s*%s\s*,' % name_in_code)
            if not any(re.search(pattern, text) for pattern in writes):
                continue
            declared.setdefault(name, []).append(path)
    return declared


def _verdict(owner: str, name: str) -> tuple:
    """('verified'|'differing'|'cannot', reason) for one results file and its owner."""
    text = open(owner, encoding="utf-8").read()
    base = os.path.basename(owner)
    if "--check" not in text:
        return "cannot", "%s writes it but has no --check mode" % base
    try:
        run = subprocess.run([sys.executable, owner, "--check"], cwd=ROOT,
                             capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return "cannot", "%s did not finish inside 600s" % base
    if run.returncode == 0:
        return "verified", base
    lines = (run.stdout + run.stderr).strip().splitlines()
    last = lines[-1][:160] if lines else "no output"
    if run.returncode == 3 or last.startswith("skip"):
        return "cannot", "%s: %s" % (base, last)
    return "differing", "%s: %s" % (base, last)


def main() -> int:
    declared = _declarations()
    files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(RESULTS, "*.json")))
    problems = []

    for name in files:
        owners = declared.get(name, [])
        if not owners:
            problems.append("%s is published with no script that declares writing it" % name)
        elif len(owners) > 1:
            problems.append("%s is declared by %d scripts: %s"
                            % (name, len(owners), ", ".join(os.path.basename(o) for o in owners)))
    for name, owners in sorted(declared.items()):
        if not os.path.exists(os.path.join(RESULTS, name)):
            problems.append("%s declares it writes %s, which does not exist"
                            % (", ".join(os.path.basename(o) for o in owners), name))

    verified, differing, cannot = [], [], []
    for name in files:
        owners = declared.get(name, [])
        if len(owners) != 1:
            continue
        outcome, reason = _verdict(owners[0], name)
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
    for line in problems:
        print("     " + line)
    failed = bool(problems) or bool(differing)
    if failed:
        print("FAIL %d verified, %d differing, %d cannot verify here"
              % (len(verified), len(differing), len(cannot)))
        return 1
    if cannot:
        # Nothing failed, but some published artefacts could not be examined here: that is
        # "cannot decide" (3), not "verified" (0). Exiting 0 printed "ok ... 5 cannot verify
        # here", which is a pass over five artefacts nobody read. The line starts with
        # "skip " so the sweep can print what is missing instead of "no reason given".
        print("skip %d verified, 0 differing, %d cannot verify here: %s"
              % (len(verified), len(cannot),
                 "; ".join("%s (%s)" % (name, reason) for name, reason in cannot[:3])))
        return 3
    print("ok   %d verified, 0 differing, 0 cannot verify here" % len(verified))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
