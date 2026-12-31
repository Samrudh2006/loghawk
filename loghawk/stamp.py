"""The date on a measurement, taken from what the measurement read.

A result file used to be stamped with the clock: `datetime.now()`. That makes the
stamp a fact about when the command ran, not about what it measured, so re-running
a measurement that read the same inputs produces a different file, and a re-render
of a page that quotes it carries a date that disagrees with the numbers beside it.
The stamp also cannot be reproduced: two builds of the same tree at different times
disagree, which is the opposite of what a measurement record is for.

The stamp here is the newest modification among the inputs the measurement
describes, so it moves when the data moves and not otherwise. SOURCE_DATE_EPOCH is
honoured when it is set, which is how a reproducible build pins a date. A malformed
SOURCE_DATE_EPOCH is not ignored: the value is printed and carried into the stamp,
because a build that silently falls back to the clock is exactly the fault this
module exists to remove.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

DEFAULT_FORMAT = "%Y-%m-%d %H:%M UTC"


def _files(paths):
    for path in paths:
        if os.path.isdir(path):
            for root, _directories, names in os.walk(path):
                for name in names:
                    yield os.path.join(root, name)
        elif os.path.isfile(path):
            yield path


def measurement_stamp(paths, fmt: str = DEFAULT_FORMAT, environ=None) -> str:
    """The newest modification among `paths`, or SOURCE_DATE_EPOCH when that is set."""
    environ = os.environ if environ is None else environ
    raw = environ.get("SOURCE_DATE_EPOCH")
    if raw is not None:
        try:
            epoch = int(raw)
        except (TypeError, ValueError):
            print("stamp: SOURCE_DATE_EPOCH=%r is not a whole number of seconds; "
                  "carrying it into the stamp rather than falling back to the clock" % (raw,),
                  file=sys.stderr)
            return "SOURCE_DATE_EPOCH=%s (malformed)" % (raw,)
        return datetime.fromtimestamp(epoch, timezone.utc).strftime(fmt)

    newest = None
    for path in _files(paths):
        try:
            modified = os.path.getmtime(path)
        except OSError:
            continue
        newest = modified if newest is None else max(newest, modified)
    if newest is None:
        print("stamp: none of %s exists, so there is no input to date this measurement from"
              % (", ".join(paths),), file=sys.stderr)
        return "unrecorded (no input file to date)"
    return datetime.fromtimestamp(newest, timezone.utc).strftime(fmt)
