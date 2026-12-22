"""The triage engine: parse -> detect -> score -> correlate -> ticket."""
from __future__ import annotations

import collections
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from . import scoring
from .model import Alert, Event, Incident
from .parsers import parse_file
from .rules import Rule, matches

SortKey = float


def sort_key(event: Event, fallback: int) -> SortKey:
    if event.ts is not None:
        return event.ts.timestamp()
    return float(fallback)


@dataclass
class RunResult:
    alerts: List[Alert] = field(default_factory=list)
    incidents: List[Incident] = field(default_factory=list)
    events: int = 0
    files: List[str] = field(default_factory=list)
    by_source: Dict[str, int] = field(default_factory=dict)
    by_event_type: Dict[str, int] = field(default_factory=dict)
    rule_hits: Dict[str, int] = field(default_factory=dict)
    unmatched: int = 0
    elapsed_seconds: float = 0.0

    def stats(self) -> Dict[str, object]:
        return {
            "events": self.events,
            "files": self.files,
            "by_source": self.by_source,
            "by_event_type": dict(sorted(self.by_event_type.items(), key=lambda kv: -kv[1])[:20]),
            "alerts": len(self.alerts),
            "incidents": len(self.incidents),
            "rule_hits": dict(sorted(self.rule_hits.items(), key=lambda kv: -kv[1])),
            "unmatched": self.unmatched,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }


class Engine:
    """Stateful detector. One engine instance is one triage run."""

    def __init__(
        self,
        rules: Iterable[Rule],
        asset_weights: Optional[Dict[str, float]] = None,
        correlate_window: int = 3600,
    ) -> None:
        self.rules = [rule for rule in rules]
        self.by_source: Dict[str, List[Rule]] = collections.defaultdict(list)
        for rule in self.rules:
            for source in rule.sources or ["any"]:
                self.by_source[source].append(rule)
        self.asset_weights = asset_weights or {}
        self.correlate_window = correlate_window
        self.result = RunResult()
        self._windows: Dict[Tuple[str, str], collections.deque] = {}
        self._last_fired: Dict[Tuple[str, str], SortKey] = {}
        self._pre_history: Dict[Tuple[str, str], collections.deque] = {}
        self._counter = 0
        self._alert_seq = 0

    # ------------------------------------------------------------------ helpers
    def _rules_for(self, source: str) -> List[Rule]:
        return self.by_source.get(source, []) + (
            self.by_source.get("any", []) if source != "any" else []
        )

    def _group_key(self, rule: Rule, flat: Dict[str, object]) -> str:
        """Key used for windows and de-duplication.

        Rules that aggregate name their group. Rules that fire per event fall
        back to the affected host, account and source address, so two events on
        two different hosts are never suppressed as duplicates of each other.
        """
        if rule.group_by:
            return "|".join(str(flat.get(name) or "") for name in rule.group_by)
        return "|".join(str(flat.get(name) or "") for name in ("host", "user", "src_ip"))

    def _entities(self, rule: Rule, event: Event, flat: Dict[str, object]) -> Dict[str, str]:
        entities: Dict[str, str] = {}
        for name in rule.group_by:
            value = flat.get(name)
            if value:
                entities[name] = str(value)
        if rule.entity and flat.get(rule.entity) and rule.entity not in entities:
            entities[rule.entity] = str(flat[rule.entity])
        if event.src_ip and "src_ip" not in entities:
            entities["src_ip"] = event.src_ip
        if event.user and "user" not in entities:
            entities["user"] = event.user
        if event.host and "host" not in entities:
            entities["host"] = event.host
        return entities

    def _emit(self, rule: Rule, events: List[Event], key: SortKey) -> None:
        self._alert_seq += 1
        first = events[0]
        last = events[-1]
        flat = last.flat()
        entities = self._entities(rule, last, flat)
        count = len(events)
        distinct = 1
        if rule.distinct_field:
            distinct = len({str(e.flat().get(rule.distinct_field) or "") for e in events})
        weight = scoring.asset_weight(last.host or first.host, self.asset_weights)
        risk = scoring.score(rule.severity, rule.confidence, count, weight, distinct)
        evidence = []
        for event in events[:2] + events[-3:]:
            evidence.append(
                {
                    "ts": event.ts.isoformat() if event.ts else None,
                    "source": event.source,
                    "host": event.host,
                    "message": (event.message or "")[:300],
                    "raw": (event.raw or "")[:600],
                }
            )
        alert = Alert(
            alert_id="ALH-%04d" % self._alert_seq,
            rule_id=rule.id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity,
            confidence=rule.confidence,
            risk=risk,
            priority=scoring.priority(risk),
            ts=last.ts,
            first_seen=first.ts,
            last_seen=last.ts,
            count=count,
            entities=entities,
            mitre=rule.mitre,
            evidence=evidence,
            false_positives=rule.false_positives,
            response=rule.response,
            data_source=rule.data_source,
        )
        self.result.alerts.append(alert)
        self.result.rule_hits[rule.id] = self.result.rule_hits.get(rule.id, 0) + 1
        self._last_fired[(rule.id, self._group_key(rule, flat))] = key

    # --------------------------------------------------------------------- run
    def process(self, event: Event) -> None:
        self._counter += 1
        self.result.events += 1
        self.result.by_source[event.source] = self.result.by_source.get(event.source, 0) + 1
        self.result.by_event_type[event.event_type] = (
            self.result.by_event_type.get(event.event_type, 0) + 1
        )
        flat = event.flat()
        key = sort_key(event, self._counter)

        for rule in self._rules_for(event.source):
            if not matches(flat, rule.match):
                continue
            group = self._group_key(rule, flat)
            pre_key = (rule.id, group)

            if rule.follows:
                history = self._pre_history.get(pre_key)
                horizon = key - rule.window
                if history:
                    while history and history[0][0] < horizon:
                        history.popleft()
                if not history:
                    continue
                if rule.threshold and len(history) < rule.threshold:
                    continue
                last_fired = self._last_fired.get(pre_key)
                if last_fired is not None and key - last_fired < rule.dedupe:
                    continue
                self._emit(rule, [item[1] for item in history][-3:] + [event], key)
                continue

            if rule.threshold:
                window = self._windows.setdefault(pre_key, collections.deque())
                window.append((key, event))
                horizon = key - rule.window
                while window and window[0][0] < horizon:
                    window.popleft()
                if rule.distinct_field:
                    distinct = {str(e.flat().get(rule.distinct_field) or "") for _, e in window}
                    ready = len(distinct) >= rule.threshold
                else:
                    ready = len(window) >= rule.threshold
                if not ready:
                    continue
                last_fired = self._last_fired.get(pre_key)
                if last_fired is not None and key - last_fired < rule.dedupe:
                    continue
                self._emit(rule, [e for _, e in window], key)
                window.clear()
            else:
                last_fired = self._last_fired.get(pre_key)
                if last_fired is not None and key - last_fired < rule.dedupe:
                    continue
                self._emit(rule, [event], key)

        # Remember events that later rules may require as a precondition.
        for rule in self._rules_for(event.source):
            if rule.follows and matches(flat, rule.follows.get("match", {})):
                pre_key = (rule.id, self._group_key(rule, flat))
                history = self._pre_history.setdefault(pre_key, collections.deque(maxlen=500))
                history.append((key, event))

    def run(self, events: Iterable[Event]) -> RunResult:
        started = datetime.now()
        for event in events:
            self.process(event)
        self.result.elapsed_seconds = (datetime.now() - started).total_seconds()
        self.result.alerts.sort(key=lambda a: (-a.risk, a.alert_id))
        self.result.incidents = self.correlate(self.result.alerts)
        return self.result

    # -------------------------------------------------------------- correlation
    def correlate(self, alerts: List[Alert]) -> List[Incident]:
        """Group alerts that share an entity and happen close together."""
        parent = list(range(len(alerts)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        def time_of(alert: Alert) -> float:
            stamp = alert.last_seen or alert.first_seen
            return stamp.timestamp() if stamp else 0.0

        def keys(alert: Alert) -> set:
            """Identity keys that mean two alerts describe the same thing.

            A shared source address is strong. A shared account is only strong
            together with the host it acted on, otherwise every alert naming
            "Administrator" across a fleet would merge into one incident.
            """
            found = set()
            source = alert.entities.get("src_ip")
            if source:
                found.add(("ip", source))
            user = (alert.entities.get("user") or "").lower()
            host = (alert.entities.get("host") or "").lower()
            if user and host:
                found.add(("user+host", user + "|" + host))
            if host and not user:
                found.add(("host", host))
            return found

        alert_keys = [keys(alert) for alert in alerts]
        for i, left in enumerate(alerts):
            for j in range(i + 1, len(alerts)):
                right = alerts[j]
                if abs(time_of(left) - time_of(right)) > self.correlate_window:
                    continue
                if alert_keys[i] & alert_keys[j]:
                    union(i, j)

        groups: Dict[int, List[Alert]] = collections.defaultdict(list)
        for index, alert in enumerate(alerts):
            groups[find(index)].append(alert)

        incidents: List[Incident] = []
        for number, (_, group) in enumerate(
            sorted(groups.items(), key=lambda kv: -max(a.risk for a in kv[1])), start=1
        ):
            group.sort(key=lambda a: (a.first_seen or datetime.min))
            techniques: List[str] = []
            tactics: List[str] = []
            entities: Dict[str, str] = {}
            sources: List[str] = []
            for alert in group:
                for entry in alert.mitre:
                    if entry.get("id") and entry["id"] not in techniques:
                        techniques.append(entry["id"])
                    if entry.get("tactic") and entry["tactic"] not in tactics:
                        tactics.append(entry["tactic"])
                for name, value in alert.entities.items():
                    entities.setdefault(name, value)
                if alert.data_source not in sources:
                    sources.append(alert.data_source)
            top = max(group, key=lambda a: a.risk)
            risk = min(100.0, top.risk + 4.0 * max(0, len(techniques) - 1))
            first = min((a.first_seen for a in group if a.first_seen), default=None)
            last = max((a.last_seen for a in group if a.last_seen), default=None)
            incidents.append(
                Incident(
                    incident_id="INC-%04d" % number,
                    title=top.title,
                    severity=top.severity,
                    priority=scoring.priority(risk),
                    risk=risk,
                    alerts=group,
                    entities=entities,
                    techniques=techniques,
                    tactics=tactics,
                    first_seen=first,
                    last_seen=last,
                    event_count=sum(a.count for a in group),
                    data_sources=sources,
                )
            )
        return incidents


def triage_files(
    paths: List[str],
    rules: Iterable[Rule],
    fmt: str = "auto",
    asset_weights: Optional[Dict[str, float]] = None,
    correlate_window: int = 3600,
    assume_year: int = 2024,
) -> RunResult:
    engine = Engine(rules, asset_weights=asset_weights, correlate_window=correlate_window)

    def stream() -> Iterator[Event]:
        for path in paths:
            engine.result.files.append(path)
            for event in parse_file(path, fmt=fmt, assume_year=assume_year):
                yield event

    return engine.run(stream())


def write_run(result: RunResult, out_dir: str, meta: Optional[Dict[str, object]] = None) -> str:
    """Persist a run as JSON plus one markdown ticket per incident."""
    from . import tickets

    os.makedirs(out_dir, exist_ok=True)
    tickets_dir = os.path.join(out_dir, "tickets")
    os.makedirs(tickets_dir, exist_ok=True)
    for incident in result.incidents:
        with open(os.path.join(tickets_dir, "%s.md" % incident.incident_id), "w", encoding="utf-8") as handle:
            handle.write(tickets.render_markdown(incident))
    payload = {
        "meta": meta or {},
        "stats": result.stats(),
        "alerts": [alert.to_dict() for alert in result.alerts],
        "incidents": [incident.to_dict() for incident in result.incidents],
    }
    path = os.path.join(out_dir, "run.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return path
