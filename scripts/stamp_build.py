"""Stamp the page with a digest of its own bytes, so a served page names its build.

The whole argument about a stale deploy comes from not being able to say which build
a page is. GitHub Pages here serves from the branch with max-age=600 and no deploy
step to write a commit into the HTML, so the page cannot carry its own SHA at build
time. It can carry a digest of the files that make it up: this writes build.json from
index.html and the figures it draws, the page reads it on load and sets
data-build on the document, and any measurement records what it measured.

    python3 scripts/stamp_build.py --write    # after changing index.html or a figure
    python3 scripts/stamp_build.py --check    # fails when build.json is stale
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402
from loghawk.atomic_io import open_atomic  # noqa: E402
from loghawk.content import content_digest  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = "index.html"
OUT = os.path.join(ROOT, "build.json")
ASSET = re.compile(r'(?:src|href|srcset)="([^"]+)"')


def assets(page: str) -> list:
    """Every local file the page loads, including the phone variants in a srcset.

    A <picture> source is fetched by a phone and by nothing else, so a digest
    built from src and href alone named a build that a phone was not reading.
    """
    text = open(os.path.join(ROOT, page), encoding="utf-8").read()
    found = []
    for value in ASSET.findall(text):
        for part in value.split(","):
            url = part.strip().split(" ")[0]
            if url.startswith("./docs/"):
                found.append(url)
    return sorted(set(found))


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True,
                          env=quiet_git.env())


def blob_digest(commit: str, path: str):
    """The content digest of one path as the named commit holds it, or None when it has none."""
    if not commit:
        return None
    done = git("show", "%s:%s" % (commit, path))
    if done.returncode != 0:
        return None
    return content_digest(done.stdout).hexdigest()[:16]


def head_commit_that_carries(parts: dict) -> str:
    """HEAD, but only when HEAD's blobs are the bytes this record hashes.

    A stamp that runs before the commit carrying the change names one commit while hashing
    another's bytes, and every other comparison still passes - ioctrace's live page rendered a
    commit it was not, for exactly that reason. So the record names HEAD only when every file
    it hashes is HEAD's blob; otherwise it names no commit and says so in its own text, and the
    next stamp (run after the change is committed) fills it in. The record is not one of the
    files it hashes: a record cannot hash itself.
    """
    done = git("rev-parse", "HEAD")
    if done.returncode != 0:
        return ""
    head = done.stdout.decode().strip()
    for path, hashed in parts.items():
        if blob_digest(head, path) != hashed:
            return ""
    return head


def digest() -> dict:
    files = [PAGE] + assets(PAGE)
    parts = {}
    total = hashlib.sha256()
    for rel in files:
        raw = open(os.path.join(ROOT, rel), "rb").read()
        # Content, not bytes: a Windows checkout holds CRLF where this commit holds LF, and
        # a digest over raw bytes then blames a correct page for its checkout's line endings.
        # See loghawk/content.py - text is normalised, a binary is hashed as it is.
        hashed = content_digest(raw)
        parts[rel] = hashed.hexdigest()[:16]
        total.update(rel.encode() + b"\0" + hashed.digest())
    commit = head_commit_that_carries(parts)
    # generated is when the record was written, in UTC, and it is not part of what the
    # record asserts: --check compares the digest, the commit and the per-file hashes, and a
    # timestamp that changed on every run would make every check red.
    generated = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"digest": total.hexdigest()[:16], "commit": commit, "generated": generated,
            "files": parts,
            "note": "sha256 over the content of index.html and the docs/ assets it "
                    "references, in name order, with CRLF normalised for text and binaries "
                    "hashed raw; the page reads this file and renders its build line. commit "
                    "is HEAD when this record was written, and the publish job re-stamps so "
                    "the served record names the commit whose tree it serves"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    # --out lets the audit that proves --check can fail point it at a copy.
    parser.add_argument("--allow-no-commit", action="store_true",
                        help="write a record even when no commit holds its files (the field is then empty)")
    parser.add_argument("--out", default=None,
                        help="the stamp to compare against (default: the committed one)")
    args = parser.parse_args()
    target = args.out or OUT
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    current = digest()
    if args.write:
        # A record whose commit is empty cannot be checked against anything, and the suite found
        # one written from a dirty tree: the field was there, its value was ''. Refuse, and name the
        # reason, because the next stamp after the change is committed fills it in properly.
        if args.allow_no_commit and not re.fullmatch(r"[0-9a-f]{40}", current.get("commit") or ""):
            # The escape hatch has to leave a mark, or the next reader cannot tell a real stamp from
            # one written anyway: an empty string reads as "a commit that happens to be blank".
            current["commit"] = None
            current["stamped"] = False
            current["note"] += ("; written with --allow-no-commit, so it names no commit and is not "
                                "a stamp of any tree")
        if not re.fullmatch(r"[0-9a-f]{40}", current.get("commit") or "") and not args.allow_no_commit:
            print("refusing to write %s: the tree has changes this record would hash but no commit "
                  "holds yet, so its commit field would be empty. Commit first and stamp again, or "
                  "pass --allow-no-commit if you deliberately want a record that names no commit."
                  % os.path.relpath(target, ROOT), file=sys.stderr)
            return 3
        with open_atomic(target, "w", encoding="utf-8") as fh:
            json.dump(current, fh, indent=2)
            fh.write("\n")
        print("build.json: digest %s over %d file(s)" % (current["digest"], len(current["files"])))
        return 0

    if not os.path.exists(target):
        print("build.json is missing; run scripts/stamp_build.py --write")
        return 1
    stored = json.load(open(target, encoding="utf-8"))
    stored_files = stored.get("files") or {}
    # The per-file entries are checked whether or not the digest moved. A planted hash
    # for one served file used to pass here whenever the digest was intact, because the
    # comparison lived inside the digest-mismatch branch: the digest answers "did the
    # page change", and the entries are what a reader compares their own bytes against.
    missing = sorted(set(current["files"]) - set(stored_files))
    extra = sorted(set(stored_files) - set(current["files"]))
    drifted = sorted(f for f in current["files"]
                     if f in stored_files and stored_files[f] != current["files"][f])
    # The label has to be true. Every digest the record carries is compared with the blob at
    # the commit the record names, because a comparison with the working tree alone passes on a
    # record that names a commit whose bytes are different - which is the fault this exists for.
    named = stored.get("commit") or ""
    mislabelled = []
    if named:
        for path, hashed in sorted(stored_files.items()):
            at_commit = blob_digest(named, path)
            if at_commit is None:
                mislabelled.append("%s: the record names commit %s, which does not carry it"
                                   % (path, named[:7]))
            elif at_commit != hashed:
                mislabelled.append("%s: the record hashes %s and commit %s holds %s"
                                   % (path, hashed, named[:7], at_commit))
    if missing or extra or drifted or mislabelled or stored.get("digest") != current["digest"]:
        print("build.json does not describe this page: the page digest is %s and build.json "
              "says %s" % (current["digest"], stored.get("digest")))
        for name in drifted:
            print("  FAIL %s: build.json says %s, the file hashes to %s"
                  % (name, stored_files[name], current["files"][name]))
        for name in missing:
            print("  FAIL %s: the page uses it and build.json does not list it" % name)
        for name in extra:
            print("  FAIL %s: build.json lists it and the page does not use it" % name)
        for line in mislabelled:
            print("  FAIL the record's label is not true: %s" % line)
        return 1
    if not named:
        print("note the record names no commit, so its hashes were compared with the working "
              "tree only; run this again after the change is committed and it will name one")
    print("build.json names this page: digest %s over %d file(s)"
          % (current["digest"], len(current["files"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
