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
list of sub-conditions; ``all_of`` takes a list of sub-conditions that must every
one of them hold, which is how a rule says "A and B" when A and B are each a set
of alternatives.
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
    # The compiled form of ``match`` and of ``follows.match``, built once here so
    # the engine never pays for a lookup per event. A rule built by hand in a test
    # gets it too, which is the point: there is no way to hold a Rule whose
    # conditions are still JSON.
    compiled_match: tuple = field(default=(), repr=False, compare=False)
    compiled_follows: Optional[tuple] = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.compiled_match = compile_spec(self.match or {})
        follows = self.follows.get("match") if isinstance(self.follows, dict) else None
        self.compiled_follows = compile_spec(follows) if follows else None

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


# --- the matcher, compiled once per spec --------------------------------
#
# A spec is a dict read straight out of JSON, so evaluating it the obvious way
# pays per event for work that never changes: every key is split on ":" to find
# its operator, every expected string is lowercased, and every pattern is handed
# to re.search as a string, which resolves it through the module cache again on
# every call. On the weblog path that came to 7.8 million regex searches and
# 13.8 million comparisons for 200,000 events, and the matcher was 84% of the
# whole triage.
#
# So a spec is compiled once into a tree of tuples and the tree is what runs:
# field names resolved, operators turned into small integers, expected strings
# lowercased once, patterns compiled once, and conditions ordered cheapest first
# so a cheap mismatch keeps the expensive ones from running. The order cannot
# change an answer: every condition in a spec has to hold, none of them has a
# side effect, and the result is only ever a bool.

_EQ_STR = 0     # expected lowercased; the field is compared as str(value).lower()
_EQ_EXACT = 1   # expected is not a string: plain equality
_EQ_LIST = 2    # expected was a list or tuple: membership, as before
_NE = 3
_REGEX = 4
_CONTAINS = 5
_STARTSWITH = 6
_ENDSWITH = 7
_IN = 8
_GTE = 9
_LTE = 10
_NEVER = 11     # a comparison whose bound is not a number: it can never hold
_ALL = 12       # several comparisons on one field, every one of which must hold

_OPERATORS = ("eq", "ne", "regex", "contains", "startswith", "endswith", "in",
              "gte", "lte")

# How expensive a condition is to evaluate, cheapest first. A regex that fails
# still scans the field; a lowercased string compare usually stops at the first
# differing byte.
_COST = {
    _EQ_EXACT: 0, _EQ_STR: 0, _NEVER: 0, _EQ_LIST: 1, _IN: 1, _GTE: 2, _LTE: 2,
    _STARTSWITH: 3, _ENDSWITH: 3, _CONTAINS: 4, _REGEX: 5, _NE: 6,
    # An _all runs its inner comparisons in order, so it costs at least as much as
    # the most expensive one it holds. Last, so a cheap mismatch elsewhere wins.
    _ALL: 7,
}


def _compile_scalar(op_name: str, expected: Any) -> tuple:
    """(operator constant, prepared bound) for one comparison."""
    if op_name == "eq":
        if isinstance(expected, (list, tuple)):
            return (_EQ_LIST, tuple(expected))
        if isinstance(expected, str):
            return (_EQ_STR, expected.lower())
        return (_EQ_EXACT, expected)
    if op_name == "regex":
        return (_REGEX, re.compile(str(expected), re.IGNORECASE))
    if op_name == "ne":
        return (_NE, str(expected).lower())
    if op_name == "contains":
        return (_CONTAINS, str(expected).lower())
    if op_name == "startswith":
        return (_STARTSWITH, str(expected).lower())
    if op_name == "endswith":
        return (_ENDSWITH, str(expected).lower())
    if op_name == "in":
        return (_IN, frozenset(str(item).lower() for item in _as_list(expected)))
    try:
        bound = float(expected)
    except (TypeError, ValueError):
        # float() on the bound fails for every event, so the condition can never
        # hold; decide that once here instead of once per event.
        return (_NEVER, None)
    return (_GTE if op_name == "gte" else _LTE, bound)


def _compile_condition(key: str, expected: Any) -> tuple:
    op_name = "eq"
    name = key
    if ":" in key:
        name, _, op_name = key.rpartition(":")
        if op_name.endswith("_all") and op_name[:-4] in _OPERATORS:
            values = _as_list(expected)
            if not values:
                # "every one of nothing" would match every event, the opposite of
                # what a rule that says this meant. It never holds.
                return (name, _NEVER, None)
            return (name, _ALL, tuple(_compile_scalar(op_name[:-4], value) for value in values))
        if op_name not in _OPERATORS:
            name, op_name = key, "eq"
    if op_name == "eq":
        if isinstance(expected, (list, tuple)):
            return (name, _EQ_LIST, tuple(expected))
        if isinstance(expected, str):
            return (name, _EQ_STR, expected.lower())
        return (name, _EQ_EXACT, expected)
    if op_name == "regex":
        return (name, _REGEX, re.compile(str(expected), re.IGNORECASE))
    if op_name == "ne":
        return (name, _NE, str(expected).lower())
    if op_name == "contains":
        return (name, _CONTAINS, str(expected).lower())
    if op_name == "startswith":
        return (name, _STARTSWITH, str(expected).lower())
    if op_name == "endswith":
        return (name, _ENDSWITH, str(expected).lower())
    if op_name == "in":
        return (name, _IN, frozenset(str(item).lower() for item in _as_list(expected)))
    try:
        bound = float(expected)
    except (TypeError, ValueError):
        # float() on the bound fails for every event, so the condition can never
        # hold; decide that once here instead of once per event.
        return (name, _NEVER, None)
    return (name, _GTE if op_name == "gte" else _LTE, bound)


def compile_spec(spec: Dict[str, Any]) -> tuple:
    """Turn a JSON condition spec into the tree the matcher runs."""
    conditions: List[tuple] = []
    branches: List[tuple] = []
    excluded: List[tuple] = []
    groups: List[tuple] = []
    for key, expected in spec.items():
        if key == "any_of":
            branches = [compile_spec(sub) for sub in expected]
        elif key == "none_of":
            excluded = [compile_spec(sub) for sub in expected]
        elif key == "all_of":
            # Every group has to hold. A Sigma rule's "selection1 and selection2"
            # is this shape, and so is "all of selection_*" when each selection is
            # itself a list of alternatives.
            groups = [compile_spec(sub) for sub in expected]
        else:
            conditions.append(_compile_condition(key, expected))
    # The sort is stable, so two equally cheap conditions keep the order the rule
    # file wrote them in, which is what a reader expects when they diff a rule.
    conditions.sort(key=lambda condition: _COST[condition[1]])
    return (tuple(conditions), tuple(branches), tuple(excluded), tuple(groups))


# A pattern's verdict on a field value, remembered. Log traffic repeats itself: on
# the 100,000-line access-log corpus the weblog rules run 777,192 pattern searches
# over 33,433 distinct (pattern, value) pairs, so 96% of the searches ask a
# question that has already been answered. The key is the pattern's own source
# string, never the id of the compiled object, because an id can be reused by a
# different pattern after the rule that held it is collected.
_REGEX_MEMO: Dict[tuple, bool] = {}
_REGEX_MEMO_CAP = 200_000


def _regex_hit(pattern, value) -> bool:
    if type(value) is not str:
        # A field can be a list or a number; only strings are worth remembering.
        return pattern.search(str(value)) is not None
    key = (pattern.pattern, value)
    hit = _REGEX_MEMO.get(key)
    if hit is None:
        hit = pattern.search(value) is not None
        if len(_REGEX_MEMO) >= _REGEX_MEMO_CAP:
            _REGEX_MEMO.clear()
        _REGEX_MEMO[key] = hit
    return hit


def _holds(value: Any, op: int, prepared: Any) -> bool:
    """One compiled comparison against one field value."""
    if op == _EQ_STR:
        if str(value).lower() != prepared:
            return False
    elif op == _NEVER:
        return False
    elif op == _REGEX:
        if not _regex_hit(prepared, value):
            return False
    elif op == _EQ_EXACT:
        if value != prepared:
            return False
    elif op == _EQ_LIST:
        if value not in prepared:
            return False
    elif op == _IN:
        if str(value).lower() not in prepared:
            return False
    elif op == _CONTAINS:
        if prepared not in str(value).lower():
            return False
    elif op == _STARTSWITH:
        if not str(value).lower().startswith(prepared):
            return False
    elif op == _ENDSWITH:
        if not str(value).lower().endswith(prepared):
            return False
    elif op == _NE:
        if str(value).lower() == prepared:
            return False
    else:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return False
        if (number < prepared) if op == _GTE else (number > prepared):
            return False
    return True


def _match_node(flat: Dict[str, Any], node: tuple) -> bool:
    conditions, branches, excluded, groups = node
    for name, op, prepared in conditions:
        value = flat.get(name)
        if value is None:
            return False
        if op == _ALL:
            for inner_op, inner_prepared in prepared:
                if not _holds(value, inner_op, inner_prepared):
                    return False
            continue
        if not _holds(value, op, prepared):
            return False
    if branches:
        for branch in branches:
            if _match_node(flat, branch):
                break
        else:
            return False
    for branch in excluded:
        if _match_node(flat, branch):
            return False
    for group in groups:
        if not _match_node(flat, group):
            return False
    return True


# Compiled specs, keyed by the identity of the dict they came from. The dict is
# held here beside its id, so the id cannot be reused by another object while the
# entry lives; the cap stops a caller that builds a fresh spec per event from
# growing the cache without bound.
_COMPILED: Dict[int, tuple] = {}
_COMPILED_CAP = 1024


def _compiled(spec: Dict[str, Any]) -> tuple:
    entry = _COMPILED.get(id(spec))
    if entry is not None and entry[0] is spec:
        return entry[1]
    node = compile_spec(spec)
    if len(_COMPILED) >= _COMPILED_CAP:
        _COMPILED.clear()
    _COMPILED[id(spec)] = (spec, node)
    return node


def matches(flat: Dict[str, Any], spec: Dict[str, Any]) -> bool:
    """Evaluate one condition spec against a flattened event."""
    return _match_node(flat, _compiled(spec))


def matches_compiled(flat: Dict[str, Any], node: tuple) -> bool:
    """Evaluate a node from :func:`compile_spec` - the path the engine takes."""
    return _match_node(flat, node)


def matches_reference(flat: Dict[str, Any], spec: Dict[str, Any]) -> bool:
    """The uncompiled matcher, kept as the reference the compiled one is held to.

    tests/test_rule_matcher_compiled.py runs both over every event of every
    sample corpus and every shipped rule, and fails on a single disagreement.
    """
    for key, expected in spec.items():
        if key == "any_of":
            if not any(matches_reference(flat, sub) for sub in expected):
                return False
            continue
        if key == "none_of":
            if any(matches_reference(flat, sub) for sub in expected):
                return False
            continue
        if key == "all_of":
            if not all(matches_reference(flat, sub) for sub in expected):
                return False
            continue
        op = "eq"
        name = key
        if ":" in key:
            name, _, op = key.rpartition(":")
            if op not in _OPERATORS:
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
    # Compile the conditions now, so a pattern that does not compile is a load
    # error naming its rule rather than a surprise on the first event that
    # happens to carry a value for the field.
    for spec in (payload.get("match", {}), (payload.get("follows") or {}).get("match", {})):
        try:
            compile_spec(spec or {})
        except re.error as error:
            raise ValueError("rule %s has a pattern that does not compile: %s"
                             % (payload["id"], error))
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
