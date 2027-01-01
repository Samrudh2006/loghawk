#!/usr/bin/env python3
"""The landing gate, in shards, each keyed to the tree it ran against.

A gate nobody can finish in one command is a gate people run halfway: this repository's whole
sweep takes about two minutes, and a single command here is capped at two. So the sweep is cut
into shards, each shard records that it ran against a particular tree, and the gate reads those
records instead of trusting a clock or a count.

Three properties, each of them the fleet's rather than invented here:

* a shard record is keyed to tree_key() - HEAD plus the whole working-tree state, untracked
  files included. A record from another tree is not reused, so a planted fault invalidates the
  records rather than slipping through on an earlier run's green;
* a shard that has not run for this tree is undecided, and undecided at a landing gate is a
  refusal. There is no path here where an absent shard reads as a pass;
* the gate prints what it covered and what it did not: "this gate covers the suite and 8 of the
  65 guards here". A number that says what it did not check is the only kind worth printing.

    python3 scripts/land_gate.py --failed-file F --undecided-file U    # every shard
    python3 scripts/land_gate.py --front --failed-file F --undecided-file U
    python3 scripts/land_gate.py --shard guards-1                      # one shard, for a shard
                                                                       # that needs its own command

Exit 0 when every shard ran for this tree and nothing failed, 1 when a guard failed or a shard
is missing for this tree, 3 when the gate itself cannot decide.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from loghawk.atomic_io import open_atomic  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402

RECORDS = os.path.join(tempfile.gettempdir(), "loghawk-land-shards")

# The guards the fast front gate runs. They are the cheap ones that name a subject a landing
# gets wrong most often - the sweep's own register, the counts, the staging state, and the
# quantity phrases on the page. The front gate is what a selftest can plant a fault in and
# prove a refusal against in one command; the full sweep is what CI runs.
FRONT_GUARDS = (
    "scripts/check_staged.py",
    "scripts/check_quantity_phrases.py",
    "scripts/check_test_count.py",
    "scripts/check_test_count_delta.py",
    "scripts/check_rule_count.py",
    "scripts/check_header_svg.py",
    "scripts/check_chart_coverage.py",
    "scripts/check_write_has_check.py",
)


def tree_key() -> str:
    """HEAD plus every byte of working-tree state, untracked files included.

    The untracked half is the point: a planted fault is usually a new file or an edit, and a
    record that keyed on HEAD alone would let a shard from before the plant be reused.
    """
    head = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True,
                          text=True, env=quiet_git.env()).stdout.strip()
    status = subprocess.run(["git", "-C", ROOT, "status", "--porcelain=v1", "--untracked-files=all"],
                            capture_output=True, text=True, env=quiet_git.env()).stdout
    digest = hashlib.sha256()
    digest.update(head.encode())
    digest.update(status.encode())
    for line in sorted(status.splitlines()):
        path = line[3:].strip()
        full = os.path.join(ROOT, path)
        if os.path.isfile(full):
            with open(full, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 16), b""):
                    digest.update(chunk)
    return digest.hexdigest()[:16]


def guard_count() -> int:
    import check_all  # noqa: E402  (scripts/ is on the path through ROOT)
    return len(check_all.guards())


def shard_plan(front: bool) -> list:
    """(name, command) for every shard this gate will run.

    The full plan is the sweep in halves plus the suite, so no single shard is the two-minute
    command. The front plan is the suite and the named guards, which is what a selftest can
    plant a fault in and finish.
    """
    if front:
        return [("front-guards", [sys.executable, "-m", "pytest", "tests", "-q", "-x",
                                  "-p", "no:cacheprovider"])] + [
            ("front-" + os.path.basename(guard)[:-3], [sys.executable, guard])
            for guard in FRONT_GUARDS if os.path.exists(os.path.join(ROOT, guard))]
    import check_all  # noqa: E402
    total = len(check_all.guards())
    half = total // 2
    return [
        ("guards-0", [sys.executable, "scripts/check_all.py", "--from", "0", "--to", str(half),
                      "--quiet", "--failed-file", "{failed}", "--undecided-file",
                      "{undecided}"]),
        ("guards-1", [sys.executable, "scripts/check_all.py", "--from", str(half), "--to",
                      str(total), "--quiet", "--failed-file", "{failed}", "--undecided-file",
                      "{undecided}"]),
        ("suite", [sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"]),
    ]


def record_path(key: str, shard: str) -> str:
    return os.path.join(RECORDS, key, shard + ".json")


def recorded(key: str, shard: str):
    path = record_path(key, shard)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return None
    return record if record.get("tree_key") == key else None


SUITE = "the test suite"


def run_shard(name: str, command: list) -> dict:
    """Run one shard and come back with the guards it named, not the shard's own name.

    A refusal has to name what a reader can act on: "front-guards" is a shard of this gate,
    and "the test suite" is the subject. The sweep writes its own names, so a check_all shard
    passes the two files through; a guard shard is the guard; the suite is the suite.
    """
    placeholders = any("{failed}" in part for part in command)
    if placeholders:
        failed_file = tempfile.mktemp(prefix="shard-failed-")
        undecided_file = tempfile.mktemp(prefix="shard-undecided-")
        command = [part.replace("{failed}", failed_file).replace("{undecided}", undecided_file)
                   for part in command]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                          env=quiet_git.env())
    if placeholders:
        def read(path):
            if not os.path.exists(path):
                return []
            with open(path, encoding="utf-8") as handle:
                return [line.strip() for line in handle if line.strip()]
        failed, undecided = read(failed_file), read(undecided_file)
        for path in (failed_file, undecided_file):
            if os.path.exists(path):
                os.unlink(path)
    else:
        # The subject, not the shard: the suite is "the test suite", and a guard shard is the
        # guard it runs. A refusal naming "front-guards" tells a reader nothing they can act on.
        is_suite = "pytest" in command
        subject = SUITE if is_suite else os.path.relpath(command[-1], ROOT)
        if done.returncode == 3:
            failed, undecided = [], [subject]
        elif done.returncode != 0:
            failed, undecided = [subject], []
        else:
            failed, undecided = [], []
    return {"shard": name, "code": done.returncode, "failed": failed, "undecided": undecided,
            "output": (done.stdout or "") + (done.stderr or ""), "at": time.time()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--failed-file", default="")
    parser.add_argument("--undecided-file", default="")
    parser.add_argument("--front", action="store_true",
                        help="the fast gate: the suite and the named front guards, which is what "
                             "a selftest can prove a refusal against in one command")
    parser.add_argument("--shard", default="", help="run one shard and record it")
    args = parser.parse_args(argv)

    key = tree_key()
    plan = shard_plan(args.front)
    names = [name for name, _command in plan]
    if args.shard and args.shard not in names:
        print("REFUSED: %r is not a shard of this gate (%s)" % (args.shard, ", ".join(names)),
              file=sys.stderr)
        return 3
    if args.front:
        print("this gate covers the suite (stopping at the first failure) and %d of the %d "
              "guards in this tree: %s; the full sweep runs the rest"
              % (len(FRONT_GUARDS), guard_count(), ", ".join(os.path.basename(g)[:-3]
                                                             for g in FRONT_GUARDS)))
    else:
        print("this gate covers the suite and all %d guards in this tree, in %d shards keyed to "
              "%s" % (guard_count(), len(names), key))

    targets = [(name, command) for name, command in plan if not args.shard or name == args.shard]

    failed, undecided, ran, reused = [], [], [], []
    for name, command in targets:
        previous = recorded(key, name)
        if previous is not None:
            reused.append(name)
            result = previous
        else:
            result = run_shard(name, command)
            ran.append(name)
            os.makedirs(os.path.dirname(record_path(key, name)), exist_ok=True)
            path = record_path(key, name)
            # Atomic, and through the same writer the rest of the tree uses: a landing gate
            # reading a half-written record would read a shard as not having run, which is a
            # refusal for a reason that has nothing to do with the tree.
            with open_atomic(path, "w", encoding="utf-8") as handle:
                json.dump({"tree_key": key, "shard": name, "code": result["code"],
                           "failed": result.get("failed", []),
                           "undecided": result.get("undecided", []), "at": result["at"]},
                          handle)
        failed.extend(result.get("failed", []))
        undecided.extend(result.get("undecided", []))

    missing = [name for name in names if recorded(key, name) is None]
    if args.failed_file:
        with open_atomic(args.failed_file, "w", encoding="utf-8") as handle:
            for name in failed:
                handle.write(name + "\n")
    if args.undecided_file:
        with open_atomic(args.undecided_file, "w", encoding="utf-8") as handle:
            for name in undecided + missing:
                handle.write(name + "\n")

    print("shards run now: %s; reused for this tree: %s; not run for this tree: %s"
          % (", ".join(ran) or "none", ", ".join(reused) or "none", ", ".join(missing) or "none"))

    if missing:
        print("REFUSED: %d shard(s) have not run against this tree: %s. A shard that is absent is "
              "undecided, and undecided at a landing gate is a refusal." % (len(missing),
                                                                            ", ".join(missing)),
              file=sys.stderr)
        return 1
    if failed:
        print("REFUSED: %d guard(s) failed: %s"
              % (len(set(failed)), ", ".join(sorted(set(failed)))), file=sys.stderr)
        return 1
    if undecided:
        print("REFUSED: %d guard(s) could not decide: %s"
              % (len(set(undecided)), ", ".join(sorted(set(undecided)))), file=sys.stderr)
        return 1
    print("ok   every shard ran against %s and nothing failed" % key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
