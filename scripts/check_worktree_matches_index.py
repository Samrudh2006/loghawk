"""Every tracked file's bytes must match the blob git holds for it.

A commit can silently omit an edit. ``git add`` trusts its stat cache: if a
file's size, mtime and ctime are what the index already recorded, git does not
re-read it, so a change made inside that same second is never staged and the
commit that claims it does not contain it. It was seen on a guard script whose
edit was invisible to ``git add -A``; the commit message said the guard floor
moved and the pushed commit did not carry the change. The working tree looked
right, which is the one place the omission cannot be seen.

This hashes every tracked file and compares it with the blob in the index. A
file git calls clean whose content differs is a FAIL, and so is a tracked file
that is missing from the worktree.

    python3 scripts/check_worktree_matches_index.py
    python3 scripts/check_worktree_matches_index.py --quiet
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)


def tracked_entries():
    out = git("ls-files", "-s", "-z")
    if out.returncode != 0:
        raise SystemExit("git ls-files failed: %s" % (out.stderr.strip() or "no reason given"))
    for record in out.stdout.split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        mode, blob, _stage = meta.split()
        yield mode, blob, path


def worktree_hash(path: str):
    """Blob hash of the file on disk, or None when it cannot be read."""
    out = subprocess.run(["git", "-C", ROOT, "hash-object", "--", path],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return out.stdout.strip()


def main(argv=None) -> int:
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="only print failures")
    parser.add_argument("--root", default=ROOT, help="checkout to check (default: this repository)")
    args = parser.parse_args(argv)
    ROOT = os.path.abspath(args.root)
    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        raise SystemExit("not a git checkout; nothing to compare")

    checked = 0
    failures = []
    for mode, blob, path in tracked_entries():
        if mode == "160000":  # submodule: its content is another repository
            continue
        checked += 1
        actual = worktree_hash(path)
        if actual is None:
            failures.append("%s: tracked, and unreadable or missing from the worktree" % path)
        elif actual != blob:
            failures.append(
                "%s: the worktree content is %s and the index holds %s, so a commit would "
                "carry the old bytes" % (path, actual[:12], blob[:12])
            )

    if failures:
        for line in failures[:40]:
            print("FAIL %s" % line, file=sys.stderr)
        if len(failures) > 40:
            print("FAIL ... and %d more" % (len(failures) - 40), file=sys.stderr)
        print("FAIL %d of %d tracked file(s) do not match the index; re-add them with "
              "`git add --renormalize` or `git update-index --really-refresh`, then commit"
              % (len(failures), checked), file=sys.stderr)
        return 1

    if not args.quiet:
        print("ok   %d tracked file(s) match the blob the index holds" % checked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
