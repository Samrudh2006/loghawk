#!/usr/bin/env python3
"""Run the guards no workflow names, and require a workflow to exist that runs them all.

ci.yml names its guards one at a time, and 31 of the 39 were not on that list. The
first run of this script found four defects that had been green in CI for days -
a landing page stating 35 Windows rules after the set reached 36, a JSON-LD value
one digit behind its figure, two phone charts drawn from an older comparison, and a
guard of my own that reported every results file as unowned after the writers were
converted to atomic writes. A workflow that runs a third of the gate is a workflow
whose green means less than it looks.

This computes the set from the workflows themselves rather than from a list, so a
new guard is run without anyone remembering to add it. A guard that exits 3 has
said its input is missing and is counted as a skip; anything else non-zero is a
failure. ``--require-no-skips`` turns a skip into a failure, which is the nightly
route: it fetches what the guards need first, so nothing may be skipped there.

    python scripts/check_unnamed_guards.py
    python scripts/check_unnamed_guards.py --require-no-skips
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
NAMED = re.compile(r"scripts/([A-Za-z0-9_]+\.py)")

# A guard that needs a mode gets it; running it bare is a usage error, not a verdict.
MODES = {"check_sigma_pair.py": ["--check"]}

# Guards that assert the tree is committed, not that its content is right. They belong
# to a landing, where the tree is staged, and running them here would fail every time
# this runs before a commit - a red that means nothing is how a gate stops being read.
# Guards that need a browser. They are content checks that happen to drive Chrome, so
# the push route does not run them: a push route that depends on a browser fails on a
# runner image change nobody made. The scheduled job installs nothing extra - the
# image ships Chrome - but it prints the version and the debugging port it bound, so a
# future failure names the cause instead of looking like a missing binary.
BROWSER = {
    "check_cta_states.py": "drives the page through Chrome's debugging port",
    "check_theme_tokens.py": "drives the page through Chrome's debugging port",
}

EXCLUDED = {
    # check_all is the gate runner and its glob includes this script: running it from
    # here runs every guard again, and the inner run of this script truncates the report
    # the outer one is writing. That is why the CI artifact held only the last ten rows.
    "check_all.py": "the gate runner; running it here would run this script again",
    "check_staged.py": "asserts the working tree matches the index: a landing check",
    "check_worktree_matches_index.py": "the same check from the other side",
}


def named_in_workflows(workflows: str = WORKFLOWS) -> set:
    named = set()
    for path in glob.glob(os.path.join(workflows, "*.yml")):
        named.update(NAMED.findall(open(path, encoding="utf-8").read()))
    return named


def guards() -> list:
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "scripts", "check_*.py"))
                  if os.path.basename(p) != os.path.basename(__file__))


def scheduled_full_gate(workflows: str = WORKFLOWS) -> str | None:
    """The workflow that runs this script with --require-no-skips on a schedule."""
    for path in sorted(glob.glob(os.path.join(workflows, "*.yml"))):
        text = open(path, encoding="utf-8").read()
        if "schedule:" in text and "check_unnamed_guards.py" in text and "--require-no-skips" in text:
            return os.path.basename(path)
    return None


REPORT = os.path.join(ROOT, "unnamed-guards-report.md")


def _report(line: str) -> None:
    """Append one row to the report file, as the run goes.

    The step summary is written at the end, so a crash leaves nothing - which is exactly
    what happened when the reporter formatted an exit code with %d and died. This file is
    appended per guard and uploaded as an artifact, so it survives the run that produced
    it and needs no token to read.
    """
    with open(REPORT, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--require-no-skips", action="store_true",
                        help="a guard whose input is missing fails instead of skipping")
    parser.add_argument("--only", default=None,
                        help="comma-separated guard names, for running one shard locally")
    parser.add_argument("--timeout", type=int, default=90,
                        help="seconds one guard may take before it is a failure (default 300)")
    args = parser.parse_args(argv)

    named = named_in_workflows()
    # The exclusions have to apply to the run, not only to the count: check_all is in the
    # tree, its glob includes this script, and running it here ran every guard again
    # while the inner run of this script truncated the report the outer one was writing.
    unnamed = [guard for guard in guards() if guard not in named and guard not in EXCLUDED]
    deferred = [] if args.require_no_skips else [g for g in unnamed if g in BROWSER]
    if deferred:
        unnamed = [guard for guard in unnamed if guard not in BROWSER]
    if args.only:
        wanted = [name.strip() for name in args.only.split(",") if name.strip()]
        unnamed = [guard for guard in unnamed if guard.removesuffix(".py") in wanted]
    passed, skipped, failed = [], [], []
    if os.path.exists(REPORT):
        os.unlink(REPORT)
    _report("| guard | outcome | first line |")
    _report("| --- | --- | --- |")
    for guard in unnamed:
        try:
            result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", guard)]
                                    + MODES.get(guard, []),
                                    cwd=ROOT, capture_output=True, text=True,
                                    timeout=args.timeout)
        except subprocess.TimeoutExpired:
            failed.append((guard, "timeout", "took longer than %ds" % args.timeout))
            _report("| %s | TIMEOUT | longer than %ds |" % (guard, args.timeout))
            continue
        tail = (result.stdout.strip().splitlines() or [""])[-1]
        # One line per guard as it finishes, so a run that dies part way still shows how
        # far it got in the log, not only in the file the artifact carries.
        print("ran %-40s exit %-3s %s" % (guard, result.returncode, tail[:80]), flush=True)
        if result.returncode == 0:
            passed.append(guard)
            _report("| %s | passed | |" % guard)
        elif result.returncode == 3:
            skipped.append((guard, tail))
            _report("| %s | skipped | %s |" % (guard, tail.replace("|", "/")[:120]))
        else:
            failed.append((guard, result.returncode, tail))
            _report("| %s | FAILED (%s) | %s |"
                    % (guard, result.returncode, tail.replace("|", "/")[:200]))

    all_guards = guards()
    unnamed_total = [guard for guard in all_guards if guard not in named and guard not in EXCLUDED]
    print("%d guard(s) in the tree, %d named in a workflow, %d not named; ran %d of them: "
          "%d passed, %d skipped, %d failed"
          % (len(all_guards), len(all_guards) - len(unnamed_total), len(unnamed_total),
             len(passed) + len(skipped) + len(failed), len(passed), len(skipped), len(failed)))
    for guard, reason in sorted(EXCLUDED.items()):
        print("  land  %s: %s" % (guard, reason))
    for guard in deferred:
        print("  later %s: %s; the scheduled job runs it" % (guard, BROWSER[guard]))
    for guard, tail in skipped:
        print("  skip  %s: %s" % (guard, tail[:120]))
    for guard, code, tail in failed:
        print("  FAIL  %s (exit %s): %s" % (guard, code, tail[:200]), file=sys.stderr)
        # A workflow annotation, because the job log needs a token with actions:read and
        # this does not: the run page and the check-run annotations API both show it, so
        # a red here names the guard that failed instead of only naming this step.
        print("::error file=scripts/%s::exit %s: %s" % (guard, code, tail.replace("\n", " ")[:200]))

    route = scheduled_full_gate()
    if route is None:
        print("FAIL no scheduled workflow runs this script with --require-no-skips, so a guard "
              "that needs a dataset is never run by anything", file=sys.stderr)
    problems = len(failed) + (0 if route else 1)
    for guard, tail in skipped:
        print("::warning file=scripts/%s::skipped: %s" % (guard, tail.replace("\n", " ")[:160]))
    if args.require_no_skips and skipped:
        print("FAIL %d guard(s) skipped in a run that fetched what they need: %s"
              % (len(skipped), ", ".join(g for g, _ in skipped)), file=sys.stderr)
        problems += len(skipped)
    if problems:
        return 1
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n### guards no workflow names\n\n")
            handle.write("| guard | outcome | first line |\n| --- | --- | --- |\n")
            for guard in passed:
                handle.write("| %s | passed | |\n" % guard)
            for guard, tail in skipped:
                handle.write("| %s | skipped | %s |\n" % (guard, tail.replace("|", "/")[:120]))
            for guard, code, tail in failed:
                handle.write("| %s | FAILED (%s) | %s |\n" % (guard, code, tail.replace("|", "/")[:120]))
            for guard in deferred:
                handle.write("| %s | nightly | %s |\n" % (guard, BROWSER[guard]))
    print("ok   every guard a workflow does not name passed here (%d), %d skipped for a "
          "missing dataset, and %s runs the full gate nightly" % (len(passed), len(skipped), route))
    return 0


if __name__ == "__main__":
    sys.exit(main())
