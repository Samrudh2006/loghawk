"""Keep the facts page's provenance line honest.

The page states which commit its numbers came from, and that line used to be
typed by hand. It drifted: the page cited a commit several pushes old while the
numbers on it were current, so a reader who checks the citation finds the page
wrong even when every figure is right.

The line is derived from git now - the newest commit that touched the result
files this page quotes - so it cannot go stale, and ``--check`` fails in CI
when it does.

    python3 scripts/stamp_facts.py --write
    python3 scripts/stamp_facts.py --check
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "facts.html")
RESULTS = ["eval/results.json"]

SENTENCE = re.compile(
    r"(?:Facts last checked [^.<]*against commit <code>[0-9a-f]+</code>"
    r"|Numbers come from the result files committed at <code>[0-9a-f]+</code> on \d{4}-\d{2}-\d{2}"
    r")\.", re.S)


def assert_quotable() -> None:
    """Refuse to stamp a page whose numbers the harness marked unquotable.

    eval/results.json records whether it was measured from a clean tree. A run
    with uncommitted rules writes ``quotable: false`` and a note saying not to
    publish the figures. Stamping the page anyway is how an unquotable number
    ends up on a page with a commit citation beside it, so this stops first.
    """
    import json

    path = os.path.join(ROOT, RESULTS[0])
    if not os.path.exists(path):
        raise SystemExit("%s is missing; nothing to stamp" % RESULTS[0])
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("quotable") is False:
        raise SystemExit(
            "%s says quotable: false (%s). Re-run the evaluation from a clean tree "
            "before stamping the page." % (RESULTS[0], data.get("quotable_note") or data.get("source_dirty_note") or "no note"))


def results_commit() -> tuple[str, str]:
    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    if shallow == "true":
        raise SystemExit("this clone has no history; the check needs a full checkout "
                         "(actions/checkout with fetch-depth: 0)")
    out = subprocess.run(
        ["git", "-C", ROOT, "log", "-1", "--format=%h %ad", "--date=short", "--", *RESULTS],
        capture_output=True, text=True, check=True).stdout.split()
    if len(out) != 2:
        raise SystemExit("cannot resolve the commit that last touched %s" % ", ".join(RESULTS))
    return out[0], out[1]


def stamp(text: str, sha: str, day: str) -> str:
    replacement = ("Numbers come from the result files committed at <code>%s</code> on %s." % (sha, day))
    new, count = SENTENCE.subn(replacement, text)
    if count != 1:
        raise SystemExit("expected exactly one provenance sentence in the page, found %d" % count)
    return new


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    assert_quotable()
    sha, day = results_commit()
    with open(PAGE, encoding="utf-8") as fh:
        text = fh.read()
    expected = stamp(text, sha, day)
    if args.write:
        if expected != text:
            with open_atomic(PAGE, "w", encoding="utf-8") as fh:
                fh.write(expected)
        print("facts page stamped from results at %s (%s)" % (sha, day))
        return 0
    if expected != text:
        cited = SENTENCE.search(text)
        print("facts page cites a stale commit: the page says %s and the result files were "
              "last committed at %s (%s); run scripts/stamp_facts.py --write"
              % (cited.group(0) if cited else "no commit at all", sha, day))
        return 1
    print("facts page cites the commit its numbers came from (%s)" % sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
