#!/usr/bin/env python3
"""No symlink to a local file is tracked, least of all under datasets/.

A symlink is committed as a path, not as content, so a link into this machine's corpus directory
is a broken path for every stranger who clones the repository - and it is invisible in the working
tree, where it resolves. `git add -A` staged two of them here (`datasets/attack`,
`datasets/holdout`) and the commit refused only because `git hash-object` failed on the link. That
is luck, not a rule, and the next person will not get the hash failure.

    python3 scripts/check_tracked_symlinks.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORBIDDEN = ("datasets/",)


def tracked_symlinks() -> list:
    """(path, target) for every symlink in the index, read from the mode git records."""
    done = subprocess.run(["git", "-C", ROOT, "ls-files", "-s"], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit("cannot read the index: %s" % (done.stderr or "").strip()[:200])
    found = []
    for line in done.stdout.splitlines():
        # <mode> <object> <stage>\t<path>
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) >= 2 and parts[0] == "120000":
            target = ""
            full = os.path.join(ROOT, path)
            try:
                target = os.readlink(full)
            except OSError:
                target = "(not readable in this checkout)"
            found.append((path, target))
    return found


def main() -> int:
    links = tracked_symlinks()
    print("tracked symlinks: %d" % len(links))
    for path, target in links:
        print("  %-42s -> %s" % (path, target))
    bad = [path for path, _target in links if path.startswith(FORBIDDEN)]
    if bad:
        print("FAIL %d symlink(s) under %s are tracked: a link is committed as a path, so it is a "
              "broken path for every stranger who clones this repository. Remove it from the index "
              "(git rm --cached) and add it to .git/info/exclude"
              % (len(bad), ", ".join(FORBIDDEN)), file=sys.stderr)
        for path in bad:
            print("     " + path, file=sys.stderr)
        return 1
    print("ok   no symlink under %s is tracked" % ", ".join(FORBIDDEN))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
