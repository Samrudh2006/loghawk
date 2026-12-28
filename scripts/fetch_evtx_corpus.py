#!/usr/bin/env python3
"""Fetch the six EVTX-ATTACK-SAMPLES captures the Chainsaw comparison needs.

The comparison in docs/COMPARISON.md runs Chainsaw and LogHawk over six Windows
captures. Chainsaw reads `.evtx` and nothing else, so the comparison cannot be
re-run from this repository alone: `samples/evtx/` carries the same six captures
converted to XML for LogHawk's reader, not the binaries.

The binaries are not committed here. They come from
https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES, which is released under the
GNU General Public License v3.0 (LICENSE.GPL in that repository). Redistributing
them inside this repository would put GPL-3.0 content into a tree that is not
GPL-3.0, so this script fetches them at a pinned commit into a gitignored
directory instead, and checks every file against the MD5 it had at that commit.
A file that does not match is deleted and the script exits non-zero: a corpus
that silently changed underneath a published number is worse than no corpus.

    python scripts/fetch_evtx_corpus.py                 # into datasets/raw/evtx-attack-samples/
    python scripts/fetch_evtx_corpus.py --dest /tmp/evtx --keep-clone

The licence of what this fetches:

    EVTX-ATTACK-SAMPLES - Copyright (C) Samir Bousseaden and contributors.
    Licensed under the GNU General Public License, version 3. See
    https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/LICENSE.GPL
    The captures are fetched, not redistributed by this project, and this
    script neither relicenses them nor grants any right to them.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys

UPSTREAM = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git"
LICENCE = "GPL-3.0"

# The commit samples/evtx/ was verified against on 2026-12-29: every capture
# parsed from these binaries gave the same alert counts as the committed XML.
PINNED_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"

DEFAULT_DEST = os.path.join("datasets", "raw", "evtx-attack-samples")

# name -> (path inside the upstream repository, md5, size in bytes)
CAPTURES = {
    "4794_DSRM_password_change_t1098.evtx": (
        "Credential Access/4794_DSRM_password_change_t1098.evtx",
        "79662986ae3842d2159dd33882065fb9", 69632),
    "CA_DCSync_4662.evtx": (
        "Credential Access/CA_DCSync_4662.evtx",
        "becffbf52ebce7b4532557a95f343b00", 69632),
    "CA_hashdump_4663_4656_lsass_access.evtx": (
        "Credential Access/CA_hashdump_4663_4656_lsass_access.evtx",
        "f7c6ca9355c92c87eb0377de38882e82", 69632),
    "kerberos_pwd_spray_4771.evtx": (
        "Credential Access/kerberos_pwd_spray_4771.evtx",
        "82d715de876f66f9cec81aac124d83e2", 69632),
    "rundll32_cmd_schtask.evtx": (
        "AutomatedTestingTools/Malware/rundll32_cmd_schtask.evtx",
        "46642abfda17eda9a0dc8f8f51678b59", 69632),
    "sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx": (
        "Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx",
        "8b86373364e09b77b69ab1e4de05f359", 69632),
}


class CorpusMismatch(Exception):
    """A fetched capture is not the file this comparison was measured on."""


def md5_of(path: str) -> str:
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_file(path: str, name: str) -> None:
    """Check one capture against its pinned MD5 and size; raise if it differs."""
    expected_md5, expected_size = CAPTURES[name][1], CAPTURES[name][2]
    size = os.path.getsize(path)
    if size != expected_size:
        raise CorpusMismatch("%s is %d bytes, the pinned copy is %d"
                             % (name, size, expected_size))
    actual = md5_of(path)
    if actual != expected_md5:
        raise CorpusMismatch("%s has MD5 %s, the pinned copy has %s"
                             % (name, actual, expected_md5))


def verify_dir(dest: str) -> list:
    """Every capture present and matching. Returns the problems, deletes nothing."""
    problems = []
    for name in sorted(CAPTURES):
        path = os.path.join(dest, name)
        if not os.path.exists(path):
            problems.append("%s is missing" % name)
            continue
        try:
            verify_file(path, name)
        except CorpusMismatch as exc:
            problems.append(str(exc))
    return problems


def _run(command, cwd=None) -> None:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("loghawk: %s failed: %s"
                         % (" ".join(command), (result.stderr or result.stdout).strip()[:400]))


def fetch(dest: str, keep_clone: bool = False) -> list:
    """Fetch the pinned commit and put the six captures in `dest`."""
    dest = os.path.abspath(dest)
    clone = os.path.join(dest, ".upstream")
    os.makedirs(dest, exist_ok=True)
    if os.path.isdir(clone):
        shutil.rmtree(clone)
    os.makedirs(clone)
    print("fetching %s at %s (%s)" % (UPSTREAM, PINNED_COMMIT[:12], LICENCE))
    _run(["git", "init", "-q"], cwd=clone)
    _run(["git", "remote", "add", "origin", UPSTREAM], cwd=clone)
    _run(["git", "fetch", "-q", "--depth", "1", "origin", PINNED_COMMIT], cwd=clone)
    _run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=clone)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=clone,
                          capture_output=True, text=True).stdout.strip()
    if head != PINNED_COMMIT:
        raise SystemExit("loghawk: the clone is at %s, the pinned commit is %s"
                         % (head, PINNED_COMMIT))

    problems = []
    for name in sorted(CAPTURES):
        source = os.path.join(clone, CAPTURES[name][0])
        target = os.path.join(dest, name)
        if not os.path.exists(source):
            problems.append("%s is not in the upstream tree at %s" % (name, CAPTURES[name][0]))
            continue
        shutil.copyfile(source, target)
        try:
            verify_file(target, name)
        except CorpusMismatch as exc:
            os.remove(target)
            problems.append(str(exc))
    if not keep_clone:
        shutil.rmtree(clone, ignore_errors=True)
    if problems:
        raise CorpusMismatch("; ".join(problems))
    print("wrote %d captures to %s" % (len(CAPTURES), dest))
    print("licence: %s - see https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/LICENSE.GPL"
          % LICENCE)
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--dest", default=DEFAULT_DEST,
                        help="where the captures go (default: %s)" % DEFAULT_DEST)
    parser.add_argument("--keep-clone", action="store_true",
                        help="leave the upstream clone in <dest>/.upstream")
    parser.add_argument("--check", action="store_true",
                        help="verify what is already in --dest and fetch nothing")
    args = parser.parse_args(argv)
    if args.check:
        problems = verify_dir(args.dest)
        for problem in problems:
            print("loghawk: %s" % problem, file=sys.stderr)
        if problems:
            return 2
        print("%d captures match the pinned hashes in %s (%s)"
              % (len(CAPTURES), args.dest, LICENCE))
        return 0
    try:
        fetch(args.dest, keep_clone=args.keep_clone)
    except CorpusMismatch as exc:
        print("loghawk: %s" % exc, file=sys.stderr)
        print("loghawk: refusing to use a corpus that does not match the pinned commit",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
