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

Line endings are normalised before the comparison, because a checkout can
rewrite them: with ``core.autocrlf=true`` - the default on Windows - two CSVs
that hold LF in the repository arrive as CRLF on disk, and a byte comparison
calls them edits that git is right to call clean. That broke both windows-latest
jobs of the repository this guard was copied from while every Linux job stayed
green. The cost, stated rather than hidden: a change that only rewrites line
endings is not caught by this guard; a change to content is. The raw bytes are
compared first, so the normalisation only ever rescues a line-ending difference
and never masks a content change.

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


def hash_bytes(data: bytes):
    """Blob hash git would give this content, without touching the worktree."""
    out = subprocess.run(["git", "-C", ROOT, "hash-object", "--stdin"],
                         input=data, capture_output=True)
    if out.returncode != 0:
        return None
    return out.stdout.decode().strip()


def blob_content(sha: str):
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", sha], capture_output=True)
    return out.stdout if out.returncode == 0 else None


def normalised_hash(path: str, sha: str):
    """Hash of the file with CRLF rewritten to LF, and of the blob the same way."""
    try:
        with open(os.path.join(ROOT, path), "rb") as handle:
            worktree = handle.read()
    except OSError:
        return None, None
    stored = blob_content(sha)
    if stored is None:
        return None, None
    return (hash_bytes(worktree.replace(b"\r\n", b"\n")),
            hash_bytes(stored.replace(b"\r\n", b"\n")))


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
            # A line-ending difference is not an edit; see the docstring for what
            # this deliberately does not catch.
            on_disk, in_index = normalised_hash(path, blob)
            if on_disk is not None and on_disk == in_index:
                continue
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
