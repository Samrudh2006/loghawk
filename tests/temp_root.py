"""One temp root per run, one numbered directory per case.

The suite called ``tempfile.mkdtemp()`` in sixty-one places. Each call made its own directory under
/tmp and nothing removed it, so one full run left sixty-one directories behind and a night of runs
filled the disk - a leak that never shows up as a failing test, only as a machine that stops having
room. The fleet sweep found the same shape in every repository of this family.

This hands out a numbered directory under a single root created once per run and removed at exit, and
it keeps the caller's prefix so a case is still identifiable in a listing:

    from temp_root import directory as temp_dir
    self.dir = temp_dir("fetch-test-")

A case that wants its directory gone before the run ends can still remove it; the root's removal at
exit ignores what is already gone.
"""
from __future__ import annotations

import atexit
import itertools
import os
import shutil
import tempfile

_ROOT = None
_counter = itertools.count(1)


def root() -> str:
    """The run's temp root, created on first use and removed when the process exits."""
    global _ROOT
    if _ROOT is None:
        _ROOT = tempfile.mkdtemp(prefix="loghawk-tests-")
        atexit.register(shutil.rmtree, _ROOT, True)
    return _ROOT


def directory(prefix: str = "") -> str:
    """A fresh numbered directory under the run's root, named with the caller's prefix."""
    name = "%03d-%s" % (next(_counter), (prefix or "case").strip("-") or "case")
    path = os.path.join(root(), name)
    os.makedirs(path, exist_ok=True)
    return path


def reset() -> None:
    """Forget the root and the counter. For a test of this module itself."""
    global _ROOT
    if _ROOT is not None:
        shutil.rmtree(_ROOT, ignore_errors=True)
    _ROOT = None
    globals()["_counter"] = itertools.count(1)
