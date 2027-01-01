"""What came closest to firing, for a capture where nothing did.

A run with no alerts answers one question - did anything match a rule at this capture's volume and
time span - and the console used to answer a different one: "that is the expected result for clean
traffic". A stranger who pasted nine failed logins over eight minutes was told their traffic was
clean, when LH-AUTH-001 wanted eight inside 300 seconds and no window held more than six. The engine
was right in all three of its runs; the sentence was the defect.

So a silent run reports the nearest threshold rule: the group that came closest, how many matching
events it collected inside the rule's own window, and what the rule needs. Nothing here changes what
fires; it only says how close the capture came.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

from .model import Event
from .rules import matches


def _matches(rule, event: Event, flat: Dict[str, Any]) -> bool:
    if not rule.applies_to(event.source):
        return False
    return matches(flat, rule.match)


def _epoch(ts: Any) -> Optional[float]:
    """Seconds since the epoch for a datetime, a number or a string, or None."""
    if ts is None:
        return None
    if hasattr(ts, "timestamp"):
        try:
            return float(ts.timestamp())
        except (OverflowError, OSError, ValueError):
            return None
    try:
        return float(ts)
    except (TypeError, ValueError):
        return None


def _group(rule, flat: Dict[str, Any]) -> str:
    if not rule.group_by:
        return ""
    return "|".join(str(flat.get(name) or "") for name in rule.group_by)


def _best_window(times: Sequence[float], window: int) -> int:
    """The most events any window of `window` seconds holds, for one group's timestamps."""
    best, start = 0, 0
    for end, ts in enumerate(times):
        while ts - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _best_distinct(items, window: int) -> int:
    """The most distinct values any window of `window` seconds holds."""
    best, start = 0, 0
    for end in range(len(items)):
        while items[end][0] - items[start][0] > window:
            start += 1
        best = max(best, len({value for _, value in items[start:end + 1]}))
    return best


def _best_prefix(items) -> int:
    """The largest number of prior matching events seen before a single later one."""
    return max(0, len(items) - 1)


def near_misses(events: Iterable[Event], rules: Sequence[Any], fired: Sequence[str] = (),
                limit: int = 3) -> List[Dict[str, Any]]:
    """The threshold rules this capture came closest to firing, nearest first.

    A rule that did fire is not a near miss, whatever a naive count says: the engine applies
    distinct-value counting and de-duplication that this cannot reproduce, and reporting a rule as
    "close" when it fired would be a second wrong sentence in place of the first. `fired` carries the
    rule ids the run actually produced.
    """
    events = list(events)
    fired = set(fired)
    found: List[Dict[str, Any]] = []
    for rule in rules:
        if getattr(rule, "kind", "") == "baseline" or rule.threshold is None:
            continue
        if rule.id in fired:
            continue
        groups: Dict[str, List[float]] = {}
        seen = 0
        for event in events:
            flat = event.flat()
            if not _matches(rule, event, flat):
                continue
            seen += 1
            ts = _epoch(event.ts)
            if ts is None:
                # An event with no usable time cannot be placed in a window. It still counts as a
                # match, which is why `matched` above is counted separately from the window.
                continue
            groups.setdefault(_group(rule, flat), []).append((ts, str(flat.get(rule.distinct_field) or "")
                                                              if rule.distinct_field else ""))
        if not groups:
            continue
        best_group, best = "", 0
        for group, items in groups.items():
            items.sort()
            times = [ts for ts, _ in items]
            count = _best_window(times, int(rule.window))
            if rule.distinct_field:
                count = _best_distinct(items, int(rule.window))
            if count > best:
                best_group, best = group, count
        follows = bool(getattr(rule, "follows", None))
        if follows:
            # A follows rule reads a sequence: how many prior matching events stood before the one
            # that would complete it. It has no window, so reporting a window count for it would
            # describe a mechanism the rule does not implement.
            best = 0
            for group, items in groups.items():
                count = _best_prefix(items)
                if count > best:
                    best_group, best = group, count
        found.append({
            "follows": follows,
            "rule": rule.id,
            "title": rule.title,
            "matched": seen,
            "closest": best,
            "threshold": rule.threshold,
            "window": None if follows else rule.window,
            "group_by": list(rule.group_by or []),
            "group": best_group,
            "gap": rule.threshold - best,
        })
    found.sort(key=lambda row: (row["gap"], -row["closest"]))
    return found[:limit]
