"""Detection rule model and matcher.

Rules are plain JSON so a rule can be reviewed, diffed and tested without any
extra dependency. A rule is a base condition plus an optional window, threshold
and "follows" precondition:

.. code-block:: json

    {
      "id": "LH-AUTH-001",
      "title": "SSH password guessing from one source",
      "source": ["sshd"],
      "match": {"event_type": "auth_failure", "service": "ssh"},
      "group_by": ["src_ip"],
      "window": 300,
      "threshold": 8,
      "mitre": [{"id": "T1110.001", "tactic": "Credential Access",
                 "name": "Brute Force: Password Guessing"}],
      "severity": "high",
      "confidence": 0.8,
      "entity": "src_ip"
    }

Match keys support a small operator suffix set: ``field:regex``,
``field:contains``, ``field:startswith``, ``field:endswith``, ``field:gte``,
``field:lte``, ``field:ne`` and ``field:in``. ``any_of`` and ``none_of`` take a
list of sub-conditions.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

# The marker a request profile file carries, so loading a rule directory can
# tell the two apart instead of reading a profile as a malformed rule.
PROFILE_KIND = "request-profile"

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


@dataclass
class Rule:
    id: str
    title: str
    description: str = ""
    sources: List[str] = field(default_factory=list)
    match: Dict[str, Any] = field(default_factory=dict)
    group_by: List[str] = field(default_factory=list)
    window: int = 900
    threshold: Optional[int] = None
    distinct_field: Optional[str] = None
    follows: Optional[Dict[str, Any]] = None
    mitre: List[Dict[str, str]] = field(default_factory=list)
    severity: str = "medium"
    confidence: float = 0.5
    entity: Optional[str] = None
    false_positives: List[str] = field(default_factory=list)
    response: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    dedupe: int = 3600
    enabled: bool = True
    path: str = ""
    # "match" rules read one event (or a window of them) against a condition.
    # "baseline" rules compare an event with what its host has done before; the
    # parameters are in ``baseline`` so they are reviewable in the same file.
    kind: str = "match"
    baseline: Dict[str, Any] = field(default_factory=dict)

    @property
    def data_source(self) -> str:
        return self.sources[0] if self.sources else "any"

    def applies_to(self, source: str) -> bool:
        return not self.sources or source in self.sources or "any" in self.sources


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _compare(field_value: Any, op: str, expected: Any) -> bool:
    if field_value is None:
        return False
    if op == "eq":
        if isinstance(expected, (list, tuple)):
            return field_value in expected
        return str(field_value).lower() == str(expected).lower() if isinstance(expected, str) else field_value == expected
    if op == "ne":
        return str(field_value).lower() != str(expected).lower()
    if op == "regex":
        return re.search(str(expected), str(field_value), re.IGNORECASE) is not None
    if op == "contains":
        return str(expected).lower() in str(field_value).lower()
    if op == "startswith":
        return str(field_value).lower().startswith(str(expected).lower())
    if op == "endswith":
        return str(field_value).lower().endswith(str(expected).lower())
    if op == "in":
        return str(field_value).lower() in [str(item).lower() for item in _as_list(expected)]
    if op in ("gte", "lte"):
        try:
            left, right = float(field_value), float(expected)
        except (TypeError, ValueError):
            return False
        return left >= right if op == "gte" else left <= right
    return False


def matches(flat: Dict[str, Any], spec: Dict[str, Any]) -> bool:
    """Evaluate one condition spec against a flattened event."""
    for key, expected in spec.items():
        if key == "any_of":
            if not any(matches(flat, sub) for sub in expected):
                return False
            continue
        if key == "none_of":
            if any(matches(flat, sub) for sub in expected):
                return False
            continue
        op = "eq"
        name = key
        if ":" in key:
            name, _, op = key.rpartition(":")
            if op not in ("eq", "ne", "regex", "contains", "startswith", "endswith", "in", "gte", "lte"):
                name, op = key, "eq"
        if not _compare(flat.get(name), op, expected):
            return False
    return True


def load_rule(payload: Dict[str, Any], path: str = "") -> Rule:
    severity = str(payload.get("severity", "medium")).lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError("rule %s has invalid severity %r" % (payload.get("id"), severity))
    if "id" not in payload or "title" not in payload:
        raise ValueError("rule in %s is missing id or title" % path)
    # A threshold of zero would fire on every event and bury the queue, and a
    # negative window would expire an alert before its first event arrives. Both
    # are silent floods rather than loud failures, so they are refused here.
    threshold = payload.get("threshold")
    if threshold is not None:
        if int(threshold) < 1:
            raise ValueError("rule %s has threshold %r; it must be at least 1"
                             % (payload["id"], threshold))
        threshold = int(threshold)
    window = int(payload.get("window", 900))
    if window < 0:
        raise ValueError("rule %s has a negative window %r" % (payload["id"], window))
    kind = str(payload.get("kind", "match"))
    if kind not in ("match", "baseline"):
        raise ValueError("rule %s has kind %r; it must be match or baseline"
                         % (payload["id"], kind))
    baseline = payload.get("baseline", {}) or {}
    if kind == "baseline":
        from .baseline import METRICS
        metric = str(baseline.get("metric", ""))
        if metric not in METRICS:
            raise ValueError("rule %s is a baseline rule with metric %r; it must be one of %s"
                             % (payload["id"], metric, ", ".join(METRICS)))
        if metric == "new_value" and not baseline.get("field"):
            raise ValueError("rule %s watches new_value and names no field" % payload["id"])
        if metric == "rate_spike":
            if float(baseline.get("multiplier", 0) or 0) <= 1.0:
                raise ValueError("rule %s needs a multiplier above 1 to call a burst a burst"
                                 % payload["id"])
            if int(baseline.get("window", 0) or 0) < 1:
                raise ValueError("rule %s needs a window in seconds" % payload["id"])
        if int(baseline.get("min_history", 0) or 0) < 1:
            raise ValueError("rule %s needs min_history: a host with no history has no line"
                             % payload["id"])
    confidence = float(payload.get("confidence", 0.5))
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("rule %s has confidence %r outside 0-1" % (payload["id"], confidence))
    return Rule(
        id=payload["id"],
        title=payload["title"],
        description=payload.get("description", ""),
        sources=_as_list(payload.get("source", [])),
        match=payload.get("match", {}),
        group_by=_as_list(payload.get("group_by", [])),
        window=window,
        threshold=threshold,
        distinct_field=payload.get("distinct_field"),
        follows=payload.get("follows"),
        mitre=payload.get("mitre", []),
        severity=severity,
        confidence=confidence,
        entity=payload.get("entity"),
        false_positives=_as_list(payload.get("false_positives", [])),
        response=_as_list(payload.get("response", [])),
        tags=_as_list(payload.get("tags", [])),
        dedupe=int(payload.get("dedupe", 3600)),
        enabled=bool(payload.get("enabled", True)),
        path=path,
        kind=kind,
        baseline=baseline,
    )


def load_rules(paths: Iterable[str]) -> List[Rule]:
    """Load rules from a directory of JSON files or individual JSON files.

    A bare string is one path, not a sequence of characters. It used to be iterated
    as characters, so ``load_rules("rules")`` matched no directory and no ".json"
    and returned an empty list in silence - a caller that had passed the right
    directory got a rule set of zero and a triage that was twelve times faster than
    the real thing, with no error to say so.
    """
    if isinstance(paths, (str, bytes, os.PathLike)):
        paths = [paths]
    files: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.endswith(".json"):
                    files.append(os.path.join(path, name))
        elif path.endswith(".json"):
            files.append(path)
    rules: List[Rule] = []
    seen = set()
    for path in files:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict) and payload.get("kind") == PROFILE_KIND:
            # A request profile lives beside the rules that read it. It is data
            # for the engine, not a rule, and it says so in its own file, so a
            # rule directory can hold both without a naming convention.
            continue
        entries = payload if isinstance(payload, list) else [payload]
        for entry in entries:
            rule = load_rule(entry, path)
            if rule.id in seen:
                raise ValueError("duplicate rule id %s" % rule.id)
            seen.add(rule.id)
            rules.append(rule)
    return [rule for rule in rules if rule.enabled]
