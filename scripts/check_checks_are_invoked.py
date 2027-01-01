"""Every script that defines a --check must be reached by something that runs it.

A --check nothing invokes is documentation. bench_scale.py had one for months: it
compared the page with the measurement and the measurement with the rule count, it was
correct, and check_all never ran it because check_all enumerates guards by the
scripts/check_*.py glob and bench_scale is not named that way. The scale number was
measured at 69 rules while the page said 70.

This walks scripts/*.py for the ones that define a --check, and requires each to be
named, with --check, by a file that check_all does reach: another scripts/check_*.py,
the test suite, or check_all itself. A generator whose check is deliberately not run
here is listed in WAIVERS with the reason and the guard that covers it instead, so
leaving one out is a decision written down rather than an omission.

    python3 scripts/check_checks_are_invoked.py
"""
from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# script -> why its --check is not run by check_all, and what covers that drift.
WAIVERS = {
    "scripts/index_repair.py":
        "scripts/commit.sh runs it, by path, between staging and check_staged, so this scan "
        "cannot see the invocation: the repair has to happen before a commit, not inside the "
        "guard sweep, because the sweep runs on a clean tree where there is nothing to repair. "
        "Its --check mode is the same comparison and is run by hand when the index is in doubt",
    "scripts/measure_unseen.py":
        "its --check re-runs an 85-second measurement; check_unseen_numbers.py reads "
        "the committed run and the pages that quote it instead",
    "scripts/check_all.py":
        "it is the runner, not a guard",
    "scripts/score_linux.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/linux-benign.json and results/linux-attack.json; the invocation is a "
        "subprocess by path, so this scan cannot see it",
    "scripts/import_sigma.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/sigma-import.json, by path rather than by name",
    "scripts/check_test_count.py":
        "it is itself a check_*.py, so check_all reaches it directly",
    "scripts/size_sigma_channels.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/sigma-channels.json, by path rather than by name",
    "scripts/measure_sigma_fields.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/sigma-fields.json, by path rather than by name",
    "scripts/verify_sigma_import.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/sigma-import-fixture.json, by path rather than by name",
    "scripts/analyse_hdfs_recall.py":
        "check_published_analyses.py runs its --check as the declared writer of "
        "results/hdfs-recall.json, by path rather than by name",
    "scripts/bench_weblog_ts.py":
        "its --check re-measures wall time, which cannot pass on a loaded box - the "
        "same run took 1.3s and then 17s twenty minutes later while this was written; "
        "render_figures.py --check holds the published numbers to this file instead",
    "scripts/bench_matcher.py":
        "a benchmark, not a guard: --check re-measures wall time, which moves with the "
        "machine's load; render_figures.py --check holds the published pair to "
        "bench/matcher.json, and tests/test_rule_matcher_compiled.py holds the compiled "
        "matcher to the uncompiled one on every event of every sample corpus",
    "scripts/bench_many_files.py":
        "a benchmark, not a guard: --check re-runs a two-minute measurement whose "
        "numbers move with the machine's load; docs/CHECKS.md records when it was "
        "last measured and that it needs an idle box",
}

DEFINES_CHECK = re.compile(r'add_argument\(\s*"--check"')
USES_CHECK = re.compile(r"([\w./-]+\.py)\b[^\n]*--check|--check[^\n]*?\b([\w./-]+\.py)\b")


def scripts_with_check():
    found = []
    for path in sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py"))):
        with open(path, encoding="utf-8") as handle:
            if DEFINES_CHECK.search(handle.read()):
                found.append(os.path.relpath(path, ROOT))
    return found


def reachable_files():
    """Files check_all can reach: every guard it globs, the tests, and itself."""
    files = sorted(glob.glob(os.path.join(ROOT, "scripts", "check_*.py")))
    files += sorted(glob.glob(os.path.join(ROOT, "tests", "*.py")))
    files += [os.path.join(ROOT, "scripts", "check_all.py")]
    return files


def main() -> int:
    reachable = reachable_files()
    texts = {}
    for path in reachable:
        with open(path, encoding="utf-8") as handle:
            texts[os.path.relpath(path, ROOT)] = handle.read()

    problems = []
    invoked = {}
    for script in scripts_with_check():
        base = os.path.basename(script)
        stem = base[:-3]
        if base.startswith("check_"):
            # A guard is run by check_all directly, with no arguments; it does not need
            # to be invoked by anything else.
            invoked[script] = ["check_all (guard glob)"]
            continue
        callers = []
        for name, text in texts.items():
            if name == script:
                continue
            # Either the caller names the script on a command line that carries --check
            # (a runner like check_checks_can_fail builds the argv in a list, so the flag
            # can be on another line), or it imports the module and calls its check.
            named = re.search(re.escape(base) + r"\b", text)
            imported = re.search(r"^\s*(?:from\s+" + re.escape(stem) + r"\b|import\s+"
                                 + re.escape(stem) + r"\b)", text, re.M)
            if named and "--check" in text:
                callers.append(name)
            elif imported:
                callers.append(name + " (imports it)")
        if callers:
            invoked[script] = callers
            continue
        if script in WAIVERS:
            continue
        problems.append("%s defines --check and nothing that check_all reaches runs it"
                        % script)
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        print("\nEither wire it into a scripts/check_*.py, or add it to WAIVERS in this "
              "file with the reason and what covers the drift instead.")
        return 1
    waived = sorted(set(WAIVERS) & set(scripts_with_check()))
    print("ok   every script with a --check is run by something check_all reaches: %d run, "
          "%d waived (%s)" % (len(invoked), len(waived),
                              ", ".join(os.path.basename(w) for w in waived) or "none"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
