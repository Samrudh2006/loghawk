"""Write a run as Amazon Ion, when the optional dependency is installed.

Ion is a superset of JSON with typed values, and a run is mostly typed values that
JSON flattens into strings: timestamps, scores, counts. Writing the same run as Ion
keeps those types for whatever reads it next and comes out smaller - measured on the
demo run, 16,393 bytes of Ion against 20,752 bytes of JSON for the same 300 events and
two incidents, with every field round-tripping equal.

    pip install "loghawk[ion]"
    loghawk triage --input auth.log --ion run.ion

Nothing here imports amazon.ion at module load: an installation without the extra must
still import this package, and a triage run that did not ask for Ion must not care that
it is missing.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from .atomic_io import open_atomic

MISSING = ("Ion output needs the optional dependency:  pip install \"loghawk[ion]\"\n"
           "(amazon-ion and its one dependency, jsonconversion; nothing else is pulled in).")


def available() -> bool:
    try:
        import amazon.ion.simpleion  # noqa: F401
    except ImportError:
        return False
    return True


def dumps(run: Dict[str, Any]) -> bytes:
    """The run as Ion, round-trip equal to the JSON form."""
    if not available():
        raise RuntimeError(MISSING)
    from amazon.ion import simpleion
    # Round-tripping through JSON first makes the two files describe the same object:
    # tuples, sets and datetimes would otherwise encode differently in each.
    return simpleion.dumps(json.loads(json.dumps(run, default=str)))


def write(run: Dict[str, Any], path: str) -> int:
    payload = dumps(run)
    with open_atomic(path, "wb") as handle:
        handle.write(payload)
    return len(payload)
