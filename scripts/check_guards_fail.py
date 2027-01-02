#!/usr/bin/env python3
"""Prove the guards can fail: plant one fault per guard, require it to refuse.

A guard that cannot fail is a script that prints OK. check_checks_can_fail.py proves the
generators' --check reject a broken artefact; this proves the check_*.py guards themselves
refuse a tree that disagrees with its record. It is the same shape as the other
repositories' fault harness: one case per guard, the fault planted in a scratch copy of
the tree, a non-zero exit required, and a crash rejected - a guard that dies on the fault
has not shown it rejects one.

    python3 scripts/check_guards_fail.py
    python3 scripts/check_guards_fail.py --list
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from loghawk.atomic_io import write_text  # noqa: E402  - the tree's writers go through it

PY = sys.executable


class MutationNotFound(Exception):
    pass


def replace_once(old: str, new: str):
    def mutate(text: str):
        if old not in text:
            raise MutationNotFound(old[:60])
        return text.replace(old, new, 1), "%s -> %s" % (old[:40], new[:40])
    return mutate


def new_file(text: str):
    """A fault that is a file that was not there: a test only pytest can collect."""
    return ("def test_planted_pytest_only():\n    assert True\n",
            "a module-level test function unittest cannot see")


new_file.creates = True


def append_text(extra: str):
    def mutate(text: str):
        return text + extra, "appended %r" % extra[:40]
    return mutate


CASES = [
    ("check_display_conflicts: a selector that is grid in one rule and block in another",
     "index.html",
     replace_once(".stats{display:grid;", ".stats{display:grid}.stats{display:block;"),
     [PY, "scripts/check_display_conflicts.py"]),
    ("check_theme_tokens: a dark-theme token missing",
     "index.html",
     replace_once("--bg:#0c1412;", ""),
     [PY, "scripts/check_theme_tokens.py"]),
    ("check_header_svg: a drawn number the figure does not state",
     "docs/img/loghawk-header.svg",
     replace_once(">73</text>", ">74</text>"),
     [PY, "scripts/check_header_svg.py"]),
    ("check_jsonld_labels: a JSON-LD number the figure does not state",
     "facts.html",
     replace_once('"value": "61,065"', '"value": "61,066"'),
     [PY, "scripts/check_jsonld_labels.py"]),
    ("check_facts_attack_row: an ATT&CK row number the result file does not carry",
     "facts.html",
     replace_once("18 scenarios, 17 evaluable", "19 scenarios, 17 evaluable"),
     [PY, "scripts/check_facts_attack_row.py"]),
    ("check_rule_samples: a rule-sample count the tree does not produce",
     "results/rule-samples.json",
     replace_once('"pinned": 70', '"pinned": 71'),
     [PY, "scripts/check_rule_samples.py"]),
    ("check_scale: a number in the scale page its record does not carry",
     "docs/SCALE.md",
     replace_once("| Lines | 1,000,000 |", "| Lines | 1,000,001 |"),
     [PY, "scripts/check_scale.py"]),
    ("check_ci_parity: a workflow running a check the local runner never runs",
     ".github/workflows/ci.yml",
     append_text("\n      - name: planted\n        run: python3 scripts/check_planted_missing.py\n"),
     [PY, "scripts/check_ci_parity.py"]),
    ("check_shared_guards: an svg number no claim accounts for",
     "docs/img/loghawk-header.svg",
     replace_once(">73</text>", ">999</text>"),
     [PY, "scripts/check_shared_guards.py"]),
    ("check_generated_artifacts: a facts page citing a commit that is not the result's",
     "facts.html",
     replace_once("committed at <code>e3604d6</code>", "committed at <code>0000000</code>"),
     [PY, "scripts/check_generated_artifacts.py"]),
    # A test pytest collects and unittest cannot see: a module-level test function is
    # invisible to unittest discover, which is the divergence this guard exists for.
    ("check_test_runner_parity: a test pytest collects and unittest cannot see",
     "tests/test_planted_parity.py",
     new_file,
     [PY, "scripts/check_test_runner_parity.py"]),
]

DECLARED = {
    "check_auth_syslog": "needs the fetched elastic auth capture (datasets/raw/elastic/auth.log); "
                         "exits 3 here and says so",
    "check_csic_engine": "needs the fetched CSIC capture (datasets/raw/csic); exits 3 here",
    "check_many_files": "needs the fetched NASA capture (datasets/raw/nasa); exits 3 here",
    "check_parser_patterns": "needs a fetched capture; with none present it says the strip rule "
                             "is unclaimed and exits 0",
    "check_readme_render": "answers live links over the network",
    "check_phone_charts": "reads the phone drawings and runs docs/build_phone_charts.py --check; "
                          "its fault is a regenerated chart, which needs the chart data",
}


def _run(guard_cmd: list, cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(guard_cmd, cwd=cwd, capture_output=True, text=True, timeout=300)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        for label, rel, _m, cmd in CASES:
            print("%-70s %-30s %s" % (label[:70], rel, " ".join(cmd[1:])))
        return 0

    scratch = tempfile.mkdtemp(prefix="guards-fail-")
    checked, failures, undecided = 0, [], []
    try:
        tree = os.path.join(scratch, "repo")
        # .git comes too: check_generated_artifacts runs stamp_facts.py --check, which reads the
        # commit that last touched the result files.
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for label, rel, mutate, cmd in CASES:
            path = os.path.join(tree, rel)
            if not os.path.exists(path) and not getattr(mutate, "creates", False):
                undecided.append("%s: %s is not in the tree" % (label, rel))
                print("skip %s  (%s is not here)" % (label, rel))
                continue
            if not os.path.exists(path):
                # a fault that is a NEW file (a test only pytest collects)
                original = None
            else:
                with open(path, encoding="utf-8") as fh:
                    original = fh.read()
            try:
                broken, note = mutate(original or "")
            except MutationNotFound as exc:
                failures.append("%s: could not find what to break (%s)" % (label, exc))
                print("FAIL %s  could not find what to break (%s)" % (label, exc), file=sys.stderr)
                continue
            write_text(path, broken)
            try:
                result = _run(cmd, tree)
            finally:
                if original is None:
                    os.unlink(path)
                else:
                    write_text(path, original)
            out = (result.stdout or "") + (result.stderr or "")
            if "Traceback (most recent call last)" in out:
                failures.append("%s: the guard crashed instead of refusing (%s)" % (label, note))
                print("FAIL %s  crashed instead of refusing (%s)" % (label, note), file=sys.stderr)
                continue
            if result.returncode == 0:
                failures.append("%s: the guard passed on a planted fault (%s)" % (label, note))
                print("FAIL %s  PASSED on a planted fault (%s)" % (label, note), file=sys.stderr)
                continue
            if result.returncode == 3:
                undecided.append("%s: exited 3 on a planted fault (%s)" % (label, note))
                print("CANNOT DECIDE %s  exited 3 (%s)" % (label, note), file=sys.stderr)
                continue
            checked += 1
            print("ok   %s  (%s)" % (label, note))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    if failures:
        print("\n%d guard(s) did not refuse a planted fault" % len(failures), file=sys.stderr)
        return 1
    if undecided:
        print("\n%d case(s) could not decide - not a pass" % len(undecided), file=sys.stderr)
        return 3
    print("every guard refused its planted fault: %d of %d case(s), %d guard(s) declared with a "
          "reason" % (checked, len(CASES), len(DECLARED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
