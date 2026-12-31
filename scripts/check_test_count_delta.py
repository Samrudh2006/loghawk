#!/usr/bin/env python3
"""A count that moves is explained against the previous commit, not against a memory.

ioctrace lost thirteen tests this afternoon: a new file was written with `cat >` to a path
that already held them, the suite ran, and every count guard agreed - because the tree was
self-consistent and results/test-count.json had been regenerated. The only thing that
noticed was a person, twenty minutes later, comparing a number against one they had worked
out in their head. A count that can only be compared to a remembered number is not a check.

This compares the committed count with the count at HEAD~1, which cannot be remembered
wrongly, and requires the commit message to say why the count moved. The contract is that a
reason exists and names the right numbers, not that it is punctuated a particular way:

    tests: 719 -> 723 because the exit-code guard brought four cases
    tests: 719 -> 723 (+4: the exit-code guard's four cases)

The reason may run onto the following indented lines, and the delta in brackets is not
compared - it is the author's arithmetic, and refusing a message over it is refusing a
message that says why. A statement whose numbers are not the real movement does not count as
a reason, and a statement with no words after the numbers does not either.

Equal counts pass. A movement with no reason fails, and its failure line carries the
numbers, the shapes accepted and the delta, because a guard's reason has to survive whatever
prints it.

This guard is copied into other repositories. A copy states in its own header which contract
it implements, and this one is the reference: `tests: A -> B because <reason>`, delta
ignored. A copy that demands a different shape is a guard that fails the message the next
person wrote correctly, which is how a red arrives with no fault behind it.

    python3 scripts/check_test_count_delta.py
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COUNT_FILE = os.path.join("results", "test-count.json")
STATEMENT = re.compile(r"^[ \t]*tests:[ \t]*(\d+)[ \t]*->[ \t]*(\d+)\b(.*)$")
WORD = re.compile(r"[A-Za-z]{3,}")


def statements(message: str) -> list[tuple[int, int, str]]:
    """Every (before, after, reason) a commit message states, continuation lines included.

    A reason wrapped onto the next indented line is still a reason: the first commit to use
    this guard wrote its explanation across two lines and the one-line pattern read it as no
    explanation at all, so the guard was red on a movement the message accounted for.
    """
    lines = message.splitlines()
    found = []
    for position, line in enumerate(lines):
        match = STATEMENT.match(line)
        if not match:
            continue
        reason = [match.group(3)]
        for following in lines[position + 1:]:
            unbalanced = reason and "".join(reason).count("(") > "".join(reason).count(")")
            indented = following[:1] in (" ", "\t")
            if not following.strip() or not (indented or unbalanced):
                break
            reason.append(following)
        found.append((int(match.group(1)), int(match.group(2)), " ".join(reason).strip()))
    return found


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)


def count_at(rev: str):
    """The committed count at a revision, or None when the file or the revision is absent."""
    show = git("show", "%s:%s" % (rev, COUNT_FILE))
    if show.returncode != 0:
        return None
    try:
        return int(json.loads(show.stdout)["collected"])
    except (ValueError, KeyError, TypeError):
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rev", default="HEAD", help="the commit whose count is checked")
    args = parser.parse_args(argv)
    current = count_at(args.rev)
    if current is None:
        print("skip %s has no readable count at %s" % (COUNT_FILE, args.rev))
        return 3
    previous = count_at("%s^" % args.rev)
    if previous is None:
        print("skip there is no previous commit with a count (%s^ is absent or shallow), so "
              "the movement cannot be compared against anything but a memory" % args.rev)
        return 3
    if previous == current:
        print("test count: %d at %s and at %s^, unchanged" % (current, args.rev, args.rev))
        return 0
    message = git("log", "-1", "--format=%B", args.rev).stdout
    stated = statements(message)
    explained = [reason for before, after, reason in stated
                 if (before, after) == (previous, current) and WORD.search(reason)]
    if explained:
        print("test count: %d -> %d, and the commit says why: %s"
              % (previous, current, " ".join(explained[0].split())))
        return 0
    delta = current - previous
    # One line, because the runner prints the last line of a guard's output and a reason on
    # the second line reaches the reader as an empty one.
    shape = "tests: %d -> %d because <what changed>" % (previous, current)
    note = ""
    if stated:
        note = "; the commit states %s" % ", ".join(
            "tests: %d -> %d" % (before, after) for before, after, _ in stated)
    print("FAIL the test count moved %d -> %d (%+d) between %s^ and %s and the commit gives no "
          "reason for it%s - add one line, %s (or tests: %d -> %d (%+d: <what changed>))"
          % (previous, current, delta, args.rev, args.rev, note, shape,
             previous, current, delta), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
