#!/usr/bin/env python3
"""The checkout is byte-exact, and nothing quietly made it otherwise.

A comparison between the working tree and a commit is a content comparison only while git
does not convert line endings. With a conversion in force, a Windows checkout holds CRLF
where the commit holds LF and every byte comparison in the repository blames a correct file
for its checkout's line endings - green on Linux, red on Windows, which is the leg nobody
runs locally.

The decision is one line in .gitattributes, `* -text`, and this guard is what keeps it
true: it fails when that line is gone or changed, and when a tracked text file carries a
CRLF that is not a recorded fixture. Both directions, because either alone decays.

    python3 scripts/check_checkout_bytes.py
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTRIBUTES = ".gitattributes"
REQUIRED = "* -text"
PROBE = 8192

# Text files that carry CRLF on purpose: sample logs whose bytes are the thing under test.
FIXTURES = {
    "samples/": "the sample corpus is data: these logs carry the CRLF their sources carried",
    "loghawk/demo/": "the bundled demo log is the same data the samples hold",
}


def tracked_files(root: str) -> "tuple":
    """(paths, how they were found). Git when it can answer, the tree when there is no repo.

    A guard that only asks git examines nothing when it is run on a copy of the repository
    without a .git - which is exactly what a mutation harness does - and "examined nothing"
    must not read as a pass.
    """
    result = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True)
    if result.returncode == 0 and result.stdout.strip():
        return [line for line in result.stdout.splitlines() if line.strip()], "git ls-files"
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", ".pytest_cache",
                                                 "datasets", "node_modules", "build", "dist"}]
        for name in files:
            found.append(os.path.relpath(os.path.join(base, name), root))
    return sorted(found), "walking the tree"


def is_text(raw: bytes) -> bool:
    if b"\0" in raw[:PROBE]:
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=ROOT)
    args = parser.parse_args(argv)
    root = os.path.abspath(args.root)
    failures = []

    attributes = os.path.join(root, ATTRIBUTES)
    if not os.path.exists(attributes):
        failures.append("%s is missing: nothing pins the bytes, so a checkout may convert "
                        "line endings and every byte comparison in this repository becomes "
                        "a comparison against the checkout" % ATTRIBUTES)
    else:
        with open(attributes, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if line.strip()]
        if REQUIRED not in lines:
            failures.append("%s does not carry `%s`: with a conversion in force a Windows "
                            "checkout holds CRLF where the commit holds LF, and "
                            "check_build_stamp, check_worktree_matches_index and "
                            "check_shared_guards would compare the wrong bytes"
                            % (ATTRIBUTES, REQUIRED))

    paths, how = tracked_files(root)
    examined, fixtures = 0, []
    for rel in paths:
        path = os.path.join(root, rel)
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError:
            continue
        if not is_text(raw):
            continue
        examined += 1
        if b"\r\n" not in raw:
            continue
        allowed = [prefix for prefix in FIXTURES if rel.startswith(prefix)]
        if allowed:
            fixtures.append(rel)
            continue
        failures.append("%s carries a CRLF and is not a recorded fixture: with `%s` in "
                        "place it was committed that way, and every byte comparison here "
                        "will see it as a difference from itself" % (rel, REQUIRED))

    print("checkout bytes: %s, %d text file(s) examined, %d CRLF fixture(s) recorded"
          % (how, examined, len(fixtures)))
    if examined == 0:
        print("FAIL examined no text file at all: zero is not a pass", file=sys.stderr)
        return 1
    for failure in failures:
        print("FAIL " + failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
