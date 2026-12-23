"""Per-host baselining: judge a host against its own history.

A corpus-wide line says what is unusual across everything the tool has seen. A
host's own line says what is unusual for that host, which is the only thing an
analyst can act on: a print server that never opens a new process is a finding
when it does, and a build machine that starts a hundred processes an hour is not.

Two metrics, both bounded:

``new_value``
    A value of one field - a process name, an account, a destination port - that
    this host has not produced before, once the host has enough history for that
    to mean something.

``rate_spike``
    A burst: the events in the last ``window`` seconds, per second, against the
    host's own long-run rate, by a multiplier.

State per host is a counter, two floats and a small bounded set per field, so the
whole thing is inside the engine's stated bound. Nothing here is tuned on a
corpus: the parameters live in the rule JSON where they can be read and diffed.
"""
from __future__ import annotations

import collections
from typing import Dict, Optional

# Values remembered per field per host. A host that has produced more distinct
# process names than this is not a host where "new process" is a useful signal,
# and the oldest values fall out rather than growing without end.
MAX_VALUES_PER_FIELD = 256
# How fast the long-run rate follows the traffic, per event. It has to be slow:
# the baseline a burst is measured against must not be moved by that burst. At
# 0.002 a host needs about five hundred events to absorb a new normal, so a
# twenty-event burst barely touches the line it is being compared with.
RATE_ALPHA = 0.002
METRICS = ("new_value", "rate_spike")


class HostProfile:
    """What one host has looked like so far, in bounded state."""

    __slots__ = ("events", "rate", "last_ts", "values", "_max_values")

    def __init__(self, max_values: int = MAX_VALUES_PER_FIELD) -> None:
        self.events = 0
        self.rate = 0.0
        self.last_ts: Optional[float] = None
        self.values: Dict[str, "collections.OrderedDict[str, int]"] = {}
        self._max_values = max_values

    def seen(self, field: str, value: str) -> bool:
        """Has this host produced this value before? Does not record it."""
        bucket = self.values.get(field)
        return bool(bucket) and value in bucket

    def record(self, field: str, value: str) -> None:
        bucket = self.values.get(field)
        if bucket is None:
            bucket = collections.OrderedDict()
            self.values[field] = bucket
        bucket[value] = 1
        bucket.move_to_end(value)
        while len(bucket) > self._max_values:
            bucket.popitem(last=False)

    def observe_rate(self, ts: float) -> None:
        """Update the long-run rate with the gap since the previous event."""
        if self.last_ts is not None and ts > self.last_ts:
            instant = 1.0 / (ts - self.last_ts)
            self.rate = instant if self.rate == 0.0 else (
                self.rate * (1.0 - RATE_ALPHA) + instant * RATE_ALPHA)
        self.last_ts = ts
        self.events += 1

    def bytes_held(self) -> int:
        return PROFILE_BYTES + sum(len(bucket) * VALUE_BYTES for bucket in self.values.values())


PROFILE_BYTES = 240      # a profile: counters, two floats and the dict overhead
VALUE_BYTES = 90         # one remembered value: the string plus its dict slot


def describe(spec: Dict[str, object]) -> str:
    """A rule's baseline spec as the sentence a ticket prints."""
    metric = str(spec.get("metric", ""))
    if metric == "new_value":
        return "a %s this host has not produced before, after %s events of history" % (
            spec.get("field", "value"), spec.get("min_history", 1))
    if metric == "rate_spike":
        return "more than %sx this host's own rate over %s seconds" % (
            spec.get("multiplier", 3), spec.get("window", 60))
    return metric
