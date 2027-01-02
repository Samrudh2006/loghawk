#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True)


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


# A guard that takes a mode instead of running bare needs it here. check_sigma_pair
# exits 2 - a usage error - when invoked with neither --write nor --check, and the
# gate counted that as a failure of the guard rather than of its invocation.
NEEDS_MODE = {"check_sigma_pair.py": ["--check"]}


def _config() -> dict:
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def exclusions() -> dict:
    """Guards this gate does not run, each with its reason and where it does run.

    Kept as an inline `continue` this is invisible: nothing compared the directory to
    the run, so a guard could sit in neither list and still look like coverage because
    the file existed. _audit_register() checks the register in both directions.
    """
    found = _config().get("exclusions") or {}
    return {k: v for k, v in found.items() if isinstance(v, dict)}


def guards() -> list:
    """Every check script, plus every renderer that can verify without writing."""
    skip = exclusions()
    found = []
    for path in _python_files("check_*.py"):
        if os.path.relpath(path, ROOT) in skip:
            continue
        found.append((path, NEEDS_MODE.get(os.path.basename(path), [])))
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if os.path.relpath(path, ROOT) in skip:
                continue
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    # A generator that carries a --check but is named neither check_*, render_* nor build_* was
    # invisible to this gate: bundle_engine.py --check ran in CI and in nobody's local gate, so a
    # stale engine bundle was green locally, red in CI, and a pin elsewhere named a commit whose
    # own tree disagreed with the file it mounts. Enumerated by capability, not by name.
    known = {path for path, _ in found}
    for path in _python_files("*.py"):
        if path in known or os.path.relpath(path, ROOT) in skip:
            continue
        if _supports(path, "--check"):
            found.append((path, ["--check"]))
    return found


def _audit_register() -> int:
    """Check the register in the directions that can actually go wrong.

    Within GUARD_DIRS nothing can be in neither list: guards() enumerates the directory,
    so a check script is run the moment it exists and only an entry in `exclusions` can
    take it out. A loop for "in neither" there would be dead code, and a check that can
    never fire is a comment. What can go wrong, and is checked here:

    - a guard file outside GUARD_DIRS and not in the register: enumerated by nothing, so
      run by nothing, and the file exists so it reads as coverage. This is the real
      version of the hole, and it found five such files the first time it ran.
    - an exclusion naming a file that no longer exists, or that no longer supports
      --check: a permission with nothing behind it.
    - an exclusion with no reason or no place it runs: a deletion wearing a comment
      rather than a decision.
    """
    skip = exclusions()
    # Register keys are paths relative to the repository root, because that is what a
    # reader recognises: "scripts/shared/check_svg_claims.py", not a bare filename that
    # could be any of three files.
    def rel(path):
        return os.path.relpath(path, ROOT)

    ran = {rel(p) for p, _ in guards()}
    inside = set()
    for pattern in ("check_*.py", "render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if pattern != "check_*.py" and not _supports(path, "--check"):
                continue
            inside.add(rel(path))
    outside = {rel(p) for p in _guards_outside_guard_dirs()}
    on_disk = inside | outside
    failures = 0
    for name in sorted(outside - set(skip)):
        print("FAIL %s is a guard outside %s and in no register: this gate enumerates only "
              "those directories, so nothing runs it and it looks like coverage because the "
              "file exists. Add it to the run, or to exclusions in scripts/check_all.json "
              "with a reason and where it runs"
              % (name, " and ".join(GUARD_DIRS) + "/"), file=sys.stderr)
        failures += 1
    for name in sorted(set(skip) - on_disk):
        print("FAIL exclusions names %s, which is not a guard on disk: a permission for a file "
              "that no longer exists" % name, file=sys.stderr)
        failures += 1
    for name, entry in sorted(skip.items()):
        for field in ("reason", "runs_at"):
            if not str(entry.get(field, "")).strip():
                print("FAIL exclusion %s has no %s: an exclusion without a reason is a deletion "
                      "wearing a comment" % (name, field), file=sys.stderr)
                failures += 1
    # A guard that is not Python at all. tools/*.js runs only because a workflow step names it, so
    # the register's claim stops at the language boundary: the file is in no enumeration, and if the
    # step is dropped nothing notices. Each one has to be named by a step in a workflow.
    steps = ""
    workflows = os.path.join(ROOT, ".github", "workflows")
    if os.path.isdir(workflows):
        for name in sorted(os.listdir(workflows)):
            if name.endswith((".yml", ".yaml")):
                try:
                    with open(os.path.join(workflows, name), encoding="utf-8", errors="replace") as fh:
                        steps += fh.read()
                except OSError:
                    continue
    js_guards = sorted(glob.glob(os.path.join(ROOT, "tools", "*.js")))
    for path in js_guards:
        base = os.path.basename(path)
        if base not in steps:
            print("FAIL tools/%s is a guard written in JavaScript and no workflow step names it: "
                  "this register enumerates Python in %s, so nothing runs it and nothing notices "
                  "when the step that did is removed. Add a step that runs it, or exclude it in "
                  "scripts/check_all.json with the step that runs it" % (base, " and ".join(GUARD_DIRS) + "/"),
                  file=sys.stderr)
            failures += 1
    print("guard register: %d run, %d excluded with a reason (%d of them outside the "
          "enumerated directories), %d on disk, %d JavaScript in tools/ named by a step"
          % (len(ran), len(skip), len(set(skip) & outside), len(on_disk),
             len(js_guards) - sum(1 for path in js_guards if os.path.basename(path) not in steps)))
    if not ran or not on_disk:
        print("FAIL the register examined nothing: zero guards is not a pass", file=sys.stderr)
        failures += 1
    return failures


SKIP_DIRS = {".git", "datasets", "node_modules", "__pycache__", ".pytest_cache", "build", "dist"}


def _guards_outside_guard_dirs() -> list:
    """check_*/render_*/build_* scripts that the gate's enumeration cannot see."""
    inside = {os.path.abspath(p) for p in _python_files("*")}
    found = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if not name.endswith(".py"):
                continue
            if not (name.startswith("check_") or name.startswith("render_")
                    or name.startswith("build_")):
                continue
            path = os.path.abspath(os.path.join(base, name))
            if path in inside:
                continue
            if name.startswith("build_") or name.startswith("render_"):
                if not _supports(path, "--check"):
                    continue
            found.append(path)
    return sorted(found)


# A guard that cannot examine anything on this machine - a fetched corpus is not
# here, a validation library is not installed - exits with this code and prints
# "skip <what is missing and how to get it>". It is not a pass: the number the
# sweep prints is the number of guards that actually examined the repository.
SKIP_CODE = 3


def _skip_reason(result) -> "str | None":
    """What a guard said it could not examine, or None if it did not skip."""
    if result.returncode != SKIP_CODE:
        return None
    for line in (result.stdout or "").strip().splitlines():
        if line.startswith("skip "):
            return line[len("skip "):].strip()
    return "no reason given, which is a guard failing quietly"


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


def _guard_floor() -> int:
    """How many guards this repository is expected to have.

    Enumerating guards by glob stops one being dropped from a list; the floor stops
    one being dropped from the repository. The test suite is not a guard and is not
    counted here: setting the floor by counting "ok" lines once set it one too high,
    which is the mistake the floor exists to catch.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("min_guards", 1))
    except (OSError, ValueError):
        return 1


def _run_floor() -> int:
    """How many guards must run even on a machine with no fetched corpora.

    The floor above counts the guards this repository has. This one counts the
    guards that need nothing but the tree and the standard library, so a machine
    that is missing three corpora and a validation library still runs 40 of them,
    and a machine that quietly lost a working guard cannot hide behind a skip.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("min_run", 1))
    except (OSError, ValueError):
        return 1


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


def _heal_killed_audit() -> None:
    """Put back any artefact a killed audit left holding the number it broke.

    The audit restores what it alters in a finally, which a SIGKILL skips. Healing
    here, before any guard reads an artefact, keeps the run measuring the repository
    instead of the corpse of the last run.
    """
    path = os.path.join(ROOT, "scripts", "check_checks_can_fail.py")
    spec = importlib.util.spec_from_file_location("check_checks_can_fail", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for artefact in module.restore_leftovers():
        print("note restored %s, left altered by a killed audit" % artefact)


def run_all(verbose: bool = True, start=None, end=None, failed_file: str = "",
            undecided_file: str = "") -> int:
    # The names, not the prose. A landing gate that reads a guard's name out of a sentence
    # will one day take a word from the middle of it: on 2027-01-01 a gate took "the test
    # suite" for "the" and deferred a red suite. These lists are written for that gate.
    failed_names, undecided_names = [], []

    def write_names():
        for path, names in ((failed_file, failed_names), (undecided_file, undecided_names)):
            if not path:
                continue
            # Atomic: a landing gate reading this file while it is being written would
            # otherwise see half a name, and a half name excuses nothing and blocks
            # everything.
            with open_atomic(path, "w", encoding="utf-8") as handle:
                for name in names:
                    handle.write(name + "\n")

    failures = 0
    passed = 0
    skipped = 0
    # Guard failures counted on their own: the test suite below increments
    # `failures` too, and folding it in made the printed examined count one too
    # high whenever the suite was red.
    guard_failures = 0
    _heal_killed_audit()
    before = _tree_state()
    enumerated = guards()
    register_failures = _audit_register()
    failures += register_failures
    partial = start is not None or end is not None
    selected = enumerated[start:end] if partial else enumerated
    for path, extra in selected:
        result = _run(path, *extra)
        name = os.path.relpath(path, ROOT)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            undecided_names.append(name)
            continue
        reason = _skip_reason(result)
        if reason is not None:
            skipped += 1
            undecided_names.append(name)
            print("skip %s  %s" % (name, reason))
            continue
        if result.returncode != 0:
            failures += 1
            guard_failures += 1
            failed_names.append(name)
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        else:
            passed += 1
            if verbose:
                tail = (result.stdout or result.stderr).strip().splitlines()
                print("ok   %s%s" % (name, ("  " + tail[-1]) if tail else ""))
    # pytest, because that is what CI runs. unittest collects a different set: it
    # cannot see module-level test functions, and this suite once ran 313 here
    # while CI ran 317. The count and the runner are printed on every run, pass or
    # fail, so a smaller suite can never read as a pass.
    if partial:
        print("partial run: guards %s..%s of %d. The floor and the test suite are not "
              "checked on a slice; run without --from/--to for the gate."
              % (start or 0, end if end is not None else len(enumerated), len(enumerated)))
        write_names()
        return 1 if (guard_failures or register_failures) else 0
    tests = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"],
                           cwd=ROOT, capture_output=True, text=True)
    summary = (tests.stdout or "").strip().splitlines()[-1] if (tests.stdout or "").strip() else ""
    counts = {}
    for name in ("passed", "failed", "error", "errors", "skipped", "xfailed", "xpassed"):
        found = re.search(r"(\d+) %s\b" % name, summary)
        if found:
            counts[name] = int(found.group(1))
    total = sum(counts.values())
    if "No module named pytest" in (tests.stderr or "") or tests.returncode == 4:
        failures += 1
        failed_names.append("the test suite")
        print("FAIL the test suite  pytest is not installed, and pytest is what CI runs,"
              " so the suite cannot be counted here", file=sys.stderr)
    elif tests.returncode == 5 or "no tests ran" in summary:
        failures += 1
        failed_names.append("the test suite")
        print("FAIL the test suite  0 tests (pytest)", file=sys.stderr)
    elif tests.returncode != 0:
        failures += 1
        failed_names.append("the test suite")
        print("FAIL the test suite  %d tests (pytest), %d failed"
              % (total, counts.get("failed", 0)), file=sys.stderr)
        for line in (tests.stdout or "").strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    else:
        print("ok   the test suite  %d tests (pytest)" % total)
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    floor = _guard_floor()
    run_floor = _run_floor()
    # The count printed is the count that ran, and the floor is kept equal to it:
    # a floor below the count is a licence to delete the most inconvenient guard.
    # Skips are counted beside it rather than folded in, because a skipped guard
    # examined nothing and saying "43 of 43" over three skips is how a gate stops
    # being reproducible on a machine that is not this one.
    examined = passed + guard_failures
    # The floor counts guard FILES, run or excluded: an excluded guard is still a guard this
    # repository has, and the register check above is what proves the exclusion is honest.
    # Counting only the run would let a guard be moved into the register to dodge the floor.
    excluded = len(exclusions())
    total_guards = len(enumerated) + excluded
    print("guards: %d of %d ran and passed, %d skipped, %d excluded by register, "
          "%d guard file(s) in total, floor %d"
          % (passed, examined, skipped, excluded, total_guards, floor))
    if floor < total_guards:
        print("FAIL the floor is %d and %d guard files exist: raise min_guards in "
              "scripts/check_all.json so a deleted guard cannot pass as a smaller suite"
              % (floor, total_guards), file=sys.stderr)
        failures += 1
    if passed + skipped + excluded < floor:
        failures += 1
        print("FAIL only %d guard(s) accounted for, the floor is %d: a guard was removed "
              "rather than fixed" % (passed + skipped, floor), file=sys.stderr)
    if passed < run_floor:
        failures += 1
        print("FAIL only %d guard(s) ran and passed, %d must run even here: %d skipped. "
              "A skip is for a corpus or a library this machine does not have, not for a "
              "guard that stopped working" % (passed, run_floor, skipped), file=sys.stderr)
    if failures:
        write_names()
        print("\n%d guard(s) failed" % failures, file=sys.stderr)
        return 1
    write_names()
    print("\nall guards pass")
    return 0


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _break(page: str, figure: str) -> str:
    """Append a digit to the first place that figure is written in the markup."""
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        caught = 0
        for figure in figures:
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            with open_atomic(broken_path, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            rejected = any(_run(p, "--page", broken_path).returncode != 0 for p in page_guards)
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            if rejected:
                caught += 1
        floor = _floor()
        print("%s %d of %d broken numbers rejected by a page guard (floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            with open_atomic(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        with open_atomic(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            with open_atomic(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            with open_atomic(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def undo_a_killed_audit() -> int:
    """Before any guard runs: put back anything a killed audit left mutated.

    The audit in check_checks_can_fail.py writes a wrong number into a tracked
    artefact on purpose and restores it in a finally. A kill can outrun the finally,
    and then the repository carries the wrong number - once tonight a published rate
    sat at a stale 0.2804 in llms.txt until a page guard caught it. This runs first
    so the leftover is reported and undone before anything measures the tree.
    """
    path = os.path.join(ROOT, "scripts", "check_checks_can_fail.py")
    if not os.path.exists(path):
        return 0
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_checks_can_fail", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    outcome = module.restore_before_anything()
    if outcome["killed"]:
        print("note a previous audit was killed mid-mutation; restored %s"
              % (", ".join(outcome["restored"]) or "nothing"))
    elif outcome["restored"]:
        print("note restored %s left altered by an audit"
              % ", ".join(outcome["restored"]))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--failed-file", default="",
                        help="write the names of the guards that failed here, one per line, for "
                             "the landing gate: a gate that parses a sentence for a name will one "
                             "day take the wrong word")
    parser.add_argument("--undecided-file", default="",
                        help="write the names of the guards that could not decide here")
    parser.add_argument("--from", dest="start", type=int, default=None,
                        help="first guard index to run (0-based), for a slice that fits in one call")
    parser.add_argument("--to", dest="end", type=int, default=None,
                        help="one past the last guard index to run")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    undo_a_killed_audit()
    return run_all(verbose=not args.quiet, start=args.start, end=args.end,
                   failed_file=args.failed_file, undecided_file=args.undecided_file)


if __name__ == "__main__":
    sys.exit(main())
