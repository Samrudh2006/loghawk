#!/usr/bin/env python3
"""Every script that writes a committed artefact offers a --check, and the gate reaches it.

The fleet's rule, from soc-suite's landing handoff: a generated file committed stale is the
fault that keeps landing, and the checkable form of the rule is that each generator can be
asked to prove its artefact is what it would write. dangle's version counted a `--write`
string, and a string in a docstring is not a generator - the census reported the matcher's
eyesight rather than the repository's contents. So this reads the code instead:

* a write is a call that opens a path for writing - open(..., "w"), open_atomic(..., "w"),
  write_text, write_bytes, shutil.copyfile/copy/copytree, os.replace - found in the AST, not
  in the prose;
* it counts as a committed artefact when the path is a literal under this repository or a
  module-level constant built from ROOT. A path in /tmp, a tempfile, or a directory that is
  fetched rather than committed is a scratch write and is counted apart;
* a committed writer needs a --check, and the gate has to reach it: a check_*.py guard is
  enumerated by scripts/check_all.py, and a generator that declares OUT = os.path.join(ROOT,
  "results", ...) is audited by check_published_analyses.py and check_checks_can_fail.py;
* anything else is exempted by name in scripts/write_has_check.json with the reason and the
  route that does run it, and an exemption naming a script that is not in the tree fails, so
  the file cannot outlive what it excuses.

Both counts are printed: writers that write a committed artefact, and writers that write only
scratch. A census that prints one number for both is a census that hides the smaller one.

    python3 scripts/check_write_has_check.py
"""
from __future__ import annotations

import ast
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXEMPTIONS = os.path.join(ROOT, "scripts", "write_has_check.json")
FOLDERS = ("scripts", "eval", "docs", "bench")
SCRATCH = ("/tmp", "tempfile", "mkdtemp", "datasets/", "samples/")

# The qualified name decides: "replace" on a string is str.replace, which writes nothing, and
# a census that counted it reported docs/build_charts.py as writing ">", "<" and "&". A write
# is a call into one of these, on a path.
WRITERS = {
    "open": "mode",
    "io.open": "mode",
    "open_atomic": "mode",
    "atomic_io.open_atomic": "mode",
    "write_text": None,
    "write_bytes": None,
    "atomic_io.write_text": None,
    "atomic_io.write_bytes": None,
    "os.replace": None,
    "os.rename": None,
    "shutil.copyfile": None,
    "shutil.copy": None,
    "shutil.copytree": None,
}


def _qualname(node) -> str:
    """The dotted name of a call: os.replace, shutil.copyfile, open_atomic."""
    if isinstance(node, ast.Call):
        return _qualname(node.func)
    if isinstance(node, ast.Attribute):
        head = _qualname(node.value)
        return (head + "." if head else "") + node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _name(node) -> str:
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def module_paths(tree) -> dict:
    """Module-level name -> the literal parts it is built from, for ROOT-joined constants."""
    found = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        parts = []
        call = node.value
        if isinstance(call, ast.Call) and _name(call) == "join":
            for argument in call.args:
                text = _literal(argument)
                if text is not None:
                    parts.append(text)
                elif _name(argument) == "ROOT" or isinstance(argument, ast.Name):
                    continue
                else:
                    parts = []
                    break
        if parts:
            found[target.id] = parts
    return found


def writes(path: str) -> list:
    """(lineno, target, committed) for every write call in one script."""
    try:
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError):
        return []
    constants = module_paths(tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        kind = _qualname(node)
        if kind not in WRITERS:
            # A bare open_atomic imported from loghawk.atomic_io arrives as a Name, and a
            # method call on a handle arrives as something like "handle.write", which writes
            # to a handle rather than to a path and is not this census's subject.
            continue
        mode_key = WRITERS[kind]
        if mode_key:
            mode = None
            if len(node.args) > 1:
                mode = _literal(node.args[1])
            for keyword in node.keywords:
                if keyword.arg == mode_key:
                    mode = _literal(keyword.value)
            if mode is None or ("w" not in mode and "a" not in mode):
                continue
        target = node.args[0] if node.args else None
        literal = _literal(target)
        if literal is not None:
            committed = not literal.startswith("/") and not any(
                part in literal for part in SCRATCH)
            found.append((node.lineno, literal, committed))
            continue
        if isinstance(target, ast.Name) and target.id in constants:
            parts = constants[target.id]
            committed = not any(part in SCRATCH for part in parts)
            found.append((node.lineno, os.path.join(*parts), committed))
            continue
        if isinstance(target, ast.Name) and target.id.upper() == target.id:
            # An OUT-style constant built elsewhere: check_checks_can_fail reads these.
            found.append((node.lineno, target.id, True))
    return found


def has_check(tree) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _name(node) == "add_argument":
            for argument in node.args:
                if _literal(argument) == "--check":
                    return True
    return False


def declares_out(tree) -> bool:
    """True when the script declares an OUT built from ROOT, which the audits read.

    check_checks_can_fail derives its list from exactly this declaration, so a script with an
    OUT and a --check is audited without being named anywhere - the route the fleet's handoff
    asks for. Any ROOT-joined constant counts, not only results/: the first version of this
    looked for "results" and reported forty generators as unreached.
    """
    return bool(module_paths(tree))


RUNNERS = ("scripts/check_checks_can_fail.py", "scripts/check_generated_artifacts.py",
           "scripts/check_phone_charts.py")


def named_in_runner(relative: str, cache: dict) -> str:
    """The runner that names this script, when it has no OUT of its own.

    Some generators are proven by a guard that invokes them with --check rather than by the
    derived audit - check_generated_artifacts names stamp_facts.py, check_phone_charts runs
    build_phone_charts.py. The name is read out of the runner's code, not its prose, and the
    route is printed so a reader can see which file is claiming the coverage.
    """
    for runner in RUNNERS:
        if runner not in cache:
            path = os.path.join(ROOT, runner)
            cache[runner] = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if relative in cache[runner]:
            return runner
    return ""


def census() -> tuple:
    exemptions = {}
    if os.path.exists(EXEMPTIONS):
        with open(EXEMPTIONS, encoding="utf-8") as handle:
            exemptions = {k: v for k, v in json.load(handle).items() if not k.startswith("_")}
    committed, scratch, unaccounted, exempted = [], [], [], []
    runner_cache = {}
    for folder in FOLDERS:
        for path in sorted(glob.glob(os.path.join(ROOT, folder, "*.py"))):
            relative = os.path.relpath(path, ROOT).replace(os.sep, "/")
            found = writes(path)
            if not found:
                continue
            tree = ast.parse(open(path, encoding="utf-8").read())
            targets = [target for _line, target, is_committed in found if is_committed]
            if not targets:
                scratch.append((relative, len(found)))
                continue
            check = has_check(tree)
            guard = os.path.basename(path).startswith("check_")
            route = ""
            if guard:
                route = "enumerated by check_all"
            elif check and declares_out(tree):
                route = "OUT declared, audited by check_checks_can_fail"
            elif check:
                route = named_in_runner(relative, runner_cache)
            reached = bool(route)
            committed.append((relative, len(targets), check, reached, route))
            if reached:
                continue
            if relative in exemptions:
                exempted.append((relative, exemptions[relative]))
            else:
                unaccounted.append(relative)
    stale = [name for name in exemptions if not os.path.exists(os.path.join(ROOT, name))]
    return committed, scratch, exempted, unaccounted, stale


def main() -> int:
    committed, scratch, exempted, unaccounted, stale = census()
    if not committed and not scratch:
        print("FAIL the census examined nothing: no script in this tree writes a file, which "
              "cannot be true and is not a pass", file=sys.stderr)
        return 1
    print("committed-artefact writers: %d, of which %d are reached by the gate"
          % (len(committed), sum(1 for row in committed if row[3])))
    for relative, count, check, reached, route in committed:
        if not reached:
            print("  UNACCOUNTED %-38s %d write(s), --check %s"
                  % (relative, count, "yes" if check else "no"))
    print("scratch-only writers: %d (not required to offer a --check): %s"
          % (len(scratch), ", ".join(name for name, _count in scratch)))
    for relative, reason in exempted:
        print("  exempted %-40s %s" % (relative, reason))
    problems = []
    for relative in unaccounted:
        problems.append("%s writes a committed artefact and offers no --check the gate reaches; "
                        "add one, or exempt it in scripts/write_has_check.json with the reason "
                        "and the route that does run it" % relative)
    for name in stale:
        problems.append("scripts/write_has_check.json exempts %s, which is not in the tree: a "
                        "waiver that outlives its script hides whatever replaced it" % name)
    if problems:
        print("FAIL the write/check census does not add up", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every script that writes a committed artefact is reached by the gate or "
          "exempted by name: %d reached, %d exempted, %d scratch-only"
          % (sum(1 for row in committed if row[3]), len(exempted), len(scratch)))
    for relative, count, check, reached, route in committed:
        if reached:
            print("  %-42s %d write(s), --check %s, %s" % (relative, count,
                                                            "yes" if check else "no", route))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
