"""The date on a measurement, taken from what the measurement read.

A result file used to be stamped with the clock: `datetime.now()`. That makes the
stamp a fact about when the command ran, not about what it measured, so re-running
a measurement that read the same inputs produces a different file, and a re-render
of a page that quotes it carries a date that disagrees with the numbers beside it.

The date comes from the inputs, in this order:

1. The commit time of the newest input - ``git log -1 --format=%ct`` over each
   input path. Stable in every clone of the same commit, still derived, and it is
   when the inputs came into being. This is first because it is the only source
   that is both true and identical everywhere.
2. ``SOURCE_DATE_EPOCH`` when the inputs have no git history at all, which is how a
   reproducible build pins a date for generated inputs. A malformed value is not
   ignored: it is printed and carried into the stamp, because a build that
   silently falls back to the clock is the fault this module exists to remove.
   It is second rather than first because this sandbox exports
   ``SOURCE_DATE_EPOCH=1641013200``, which is 2022-01-01 05:00 UTC: putting it
   first would stamp December 2026 measurements as 2022, which is the same false
   date that pinned mtimes produce, by a different route.
3. Only when neither exists, the newest modification time. That is the last resort
   and not the same fact: this sandbox pins checkout mtimes at 2022-01-01, and a
   fresh clone re-stamps every file with the checkout time.

The stamp names which of the three it used, because a bare timestamp does not tell
a reader whether it is a measurement time, a commit time or a checkout artefact.
"""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone

DEFAULT_FORMAT = "%Y-%m-%d %H:%M UTC"

COMMIT = "newest input commit"
MODIFIED = "input modification time"


def _paths(paths):
    for path in paths:
        if os.path.isdir(path):
            yield path
        elif os.path.isfile(path):
            yield path


def _commit_time(path: str, cwd: str | None):
    result = subprocess.run(["git", "log", "-1", "--format=%ct", "--", path],
                            cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return int(value) if value.isdigit() else None


def _first_commit_time(cwd: str | None):
    """When this repository began, which is the floor for a build epoch."""
    result = subprocess.run(["git", "log", "--reverse", "--format=%ct", "--max-parents=0"],
                            cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        return None
    values = [line for line in result.stdout.split() if line.isdigit()]
    return int(min(values)) if values else None


def _modified_time(path: str):
    newest = None
    if os.path.isdir(path):
        for root, _directories, names in os.walk(path):
            for name in names:
                try:
                    stamp = os.path.getmtime(os.path.join(root, name))
                except OSError:
                    continue
                newest = stamp if newest is None else max(newest, stamp)
        return newest
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def measurement_stamp(paths, fmt: str = DEFAULT_FORMAT, environ=None,
                      cwd: str | None = None) -> str:
    """The date of the inputs `paths`, and which derivation produced it."""
    environ = os.environ if environ is None else environ
    present = [path for path in _paths(paths) if os.path.exists(path)]

    commits = [(time, path) for path, time in
               ((path, _commit_time(path, cwd)) for path in present) if time is not None]
    if commits:
        newest = max(commits)[0]
        return "%s (%s)" % (datetime.fromtimestamp(newest, timezone.utc).strftime(fmt), COMMIT)

    raw = environ.get("SOURCE_DATE_EPOCH")
    if raw is not None:
        try:
            epoch = int(raw)
        except (TypeError, ValueError):
            print("stamp: SOURCE_DATE_EPOCH=%r is not a whole number of seconds; "
                  "carrying it into the stamp rather than falling back to the clock" % (raw,),
                  file=sys.stderr)
            return "SOURCE_DATE_EPOCH=%s (malformed)" % (raw,)
        first = _first_commit_time(cwd)
        if first is not None and epoch < first:
            print("stamp: SOURCE_DATE_EPOCH=%s is %s, before this repository's first commit "
                  "on %s; that is an environment leak rather than a build epoch, so it is "
                  "refused and the stamp falls through to the inputs"
                  % (raw, datetime.fromtimestamp(epoch, timezone.utc).strftime(fmt),
                     datetime.fromtimestamp(first, timezone.utc).strftime(fmt)),
                  file=sys.stderr)
        else:
            return "%s (SOURCE_DATE_EPOCH)" % datetime.fromtimestamp(epoch, timezone.utc).strftime(fmt)

    modified = [(time, path) for path, time in
                ((path, _modified_time(path)) for path in present) if time is not None]
    if modified:
        newest = max(modified)[0]
        return "%s (%s)" % (datetime.fromtimestamp(newest, timezone.utc).strftime(fmt), MODIFIED)

    print("stamp: none of %s exists or is versioned, so there is no input to date this "
          "measurement from" % (", ".join(paths),), file=sys.stderr)
    return "unrecorded (no input file to date)"
