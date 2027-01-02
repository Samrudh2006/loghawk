"""The triage engine: parse -> detect -> score -> correlate -> ticket."""
from __future__ import annotations

import collections
import json
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from . import scoring
from .baseline import PROFILE_BYTES, VALUE_BYTES, HostProfile
from .profile import RequestProfile, profile_fields
from .redact import redact as _redact
from .model import Alert, Event, Incident
from .parsers import ONE_LINE_PER_EVENT, nonblank_lines, parse_file, sniff
from .rules import Rule, matches_compiled

from .atomic_io import open_atomic

SortKey = float

# Per-item sizes used by ``Engine.state_bytes``. Measured, not guessed: see
# tests/test_stream_bounds.py, which fails when a measurement drifts past these.
WINDOW_RECORD_BYTES = 620      # a _Window: 300 chars of message, 600 of raw, key fields
GROUP_ENTRY_BYTES = 220        # a live group: the key string plus its two map slots
ALERT_BYTES = 4600             # an Alert with its five evidence lines, measured


def sort_key(event: Event, fallback: int) -> SortKey:
    if event.ts is not None:
        return event.ts.timestamp()
    return float(fallback)


class _Window:
    """One event held inside a rule's window, kept small on purpose.

    A window only ever needs to fire at its threshold and carry evidence, so a
    whole Event - with its parsed fields and its raw line - is the wrong thing to
    keep for weeks of traffic. This holds the fields the rule's own key, entity
    and distinct count read, plus the two evidence lines trimmed to the length
    the ticket prints. Nothing else survives the append.
    """

    # `sensor` is here because the group key includes it: without it the key a
    # window reports back has no sensor in it, so a rule's last-fired record (stored
    # from the window's event) never matched the key the next event was checked
    # under. Measured on samples/openssh-sample.txt through the stream runner: 11
    # alerts where the batch engine reports 4, six of them one rule firing every ten
    # seconds inside a 3,600-second dedupe window.
    __slots__ = ("ts", "source", "sensor", "host", "user", "src_ip", "dst_ip",
                 "service", "status", "message", "raw", "values")

    def __init__(self, event: Event, values: Dict[str, object]) -> None:
        self.ts = event.ts
        self.source = event.source
        self.sensor = getattr(event, "sensor", "")
        self.host = event.host
        self.user = event.user
        self.src_ip = event.src_ip
        self.dst_ip = event.dst_ip
        self.service = event.service
        self.status = event.status
        self.message = (event.message or "")[:300]
        self.raw = (event.raw or "")[:600]
        self.values = values

    def flat(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "sensor": self.sensor,
            "host": self.host,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "service": self.service,
            "status": self.status,
            "ts": self.ts.isoformat() if self.ts else None,
        }
        out.update(self.values)
        return out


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
    # Evidence quotes real traffic, so secret-looking values are masked before
    # they are written down. The count says how many, so a shared run.json states
    # what was done to it.
    redaction: bool = True
    redacted_values: int = 0
    # Files where the format promised one event per line and some lines produced
    # none. A dropped line is a missed attack that looks like clean traffic.
    parse_gaps: List[Dict[str, object]] = field(default_factory=list)
    # Entries inside a directory that are not files at all - a pipe, a socket, a
    # device. They are not logs and cannot be read, but skipping them in silence
    # means a directory was only partly covered without saying so.
    skipped_inputs: List[Dict[str, str]] = field(default_factory=list)
    # Files whose size changed between opening and finishing the read. A log being
    # rotated under the reader is normal on a live host, and the run then covers only
    # the part that was there - which a bare event count cannot show.
    changed_inputs: List[Dict[str, object]] = field(default_factory=list)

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
            "redaction": "on" if self.redaction else "off",
            "redacted_values": self.redacted_values,
            "dropped_lines": sum(int(gap["dropped"]) for gap in self.parse_gaps),
            "parse_gaps": self.parse_gaps,
            "skipped_inputs": self.skipped_inputs,
            "changed_inputs": self.changed_inputs,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }


class Engine:
    """Stateful detector. One engine instance is one triage run."""

    def __init__(
        self,
        rules: Iterable[Rule],
        asset_weights: Optional[Dict[str, float]] = None,
        correlate_window: int = 3600,
        max_groups: Optional[int] = None,
        max_alerts: Optional[int] = None,
        alert_sink: Optional[Any] = None,
        sweep_every: int = 4096,
        profile: Optional[RequestProfile] = None,
        redact: bool = True,
    ) -> None:
        # Bounds are opt-in so a batch run over a finite capture behaves exactly
        # as it always has. The streaming path sets them, and ``bounds()``
        # reports what they held to.
        self.max_groups = max_groups
        self.max_alerts = max_alerts
        self.alert_sink = alert_sink
        self.sweep_every = sweep_every
        self._live: "collections.OrderedDict[str, SortKey]" = collections.OrderedDict()
        self._profiles: Dict[tuple, HostProfile] = {}
        self._recent: Dict[tuple, "collections.deque[SortKey]"] = {}
        self._sweep_horizon = 3600
        self.bound_stats = {
            "groups_evicted": 0,
            "groups_swept": 0,
            "alerts_not_retained": 0,
            "windows_pruned": 0,
        }
        self.rules = [rule for rule in rules]
        self._sweep_horizon = max([rule.window for rule in self.rules] + [correlate_window])
        self.by_source: Dict[str, List[Rule]] = collections.defaultdict(list)
        for rule in self.rules:
            for source in rule.sources or ["any"]:
                self.by_source[source].append(rule)
        # A request profile annotates web requests with "does this look like
        # traffic this application receives". It is never loaded implicitly: a
        # profile learned from one application fires on ordinary requests in
        # another, so the caller names it, and the rules that read it are off
        # until it does.
        self.profile = profile
        # Masking happens where evidence is written, not on the event: rules must
        # read the real bytes or a detection would change with the setting.
        self.redact_evidence = redact
        self.rules_without_profile = [
            rule.id for rule in self.rules
            if self.profile is None and profile_fields(rule.match)
        ]
        self.asset_weights = asset_weights or {}
        self.correlate_window = correlate_window
        # The stats field has to record the mode that ran, not the default: with
        # --no-redact the run still said "redaction is on" and told the reader that
        # --no-redact turns the mode off, in the same sentence.
        self.result = RunResult(redaction=redact)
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

    # ----------------------------------------------------------------- bounds
    def _window_record(self, rule: Rule, event: Event, flat: Dict[str, object]) -> _Window:
        keep: List[str] = list(rule.group_by)
        for name in (rule.entity, rule.distinct_field):
            if name and name not in keep:
                keep.append(name)
        return _Window(event, {name: flat.get(name) for name in keep})

    def _touch(self, pre_key: str, key: SortKey) -> None:
        """Mark a group live and hold the live table to its cap."""
        live = self._live
        if pre_key in live:
            live.move_to_end(pre_key)
            live[pre_key] = key
            return
        live[pre_key] = key
        if self.max_groups is not None and len(live) > self.max_groups:
            self._evict_one()

    def _drop_group(self, pre_key: str) -> None:
        self._windows.pop(pre_key, None)
        self._last_fired.pop(pre_key, None)
        self._pre_history.pop(pre_key, None)
        self._profiles.pop(pre_key, None)
        self._recent.pop(pre_key, None)

    def _evict_one(self) -> None:
        """Drop the least recently seen group. Counted, never silent."""
        if not self._live:
            return
        pre_key, _ = self._live.popitem(last=False)
        self._drop_group(pre_key)
        self.bound_stats["groups_evicted"] += 1

    def _sweep(self, key: SortKey) -> None:
        """Drop groups that have been idle longer than the longest window."""
        while self._live:
            pre_key, seen = next(iter(self._live.items()))
            if key - seen <= self._sweep_horizon:
                break
            self._live.popitem(last=False)
            self._drop_group(pre_key)
            self.bound_stats["groups_swept"] += 1

    def bounds(self) -> Dict[str, object]:
        """What the state holds now, and the caps it is held to."""
        return {
            "max_groups": self.max_groups,
            "groups_live": len(self._live),
            "groups_evicted": self.bound_stats["groups_evicted"],
            "groups_swept": self.bound_stats["groups_swept"],
            "max_alerts": self.max_alerts,
            "alerts_retained": len(self.result.alerts),
            "alerts_not_retained": self.bound_stats["alerts_not_retained"],
            "state_bytes_estimate": self.state_bytes(),
        }

    def state_bytes(self) -> int:
        """Rough size of the retained state, in bytes.

        Windows and pre-history hold trimmed records, the live table and the
        last-fired map hold keys, and alerts hold their evidence. The constants
        are measured in tests/test_stream_bounds.py rather than guessed here.
        """
        windows = sum(len(window) for window in self._windows.values())
        pre = sum(len(history) for history in self._pre_history.values())
        profiles = sum(profile.bytes_held() for profile in self._profiles.values())
        recent = sum(len(ring) for ring in self._recent.values())
        return (
            windows * WINDOW_RECORD_BYTES
            + pre * WINDOW_RECORD_BYTES
            + len(self._live) * GROUP_ENTRY_BYTES
            + len(self._last_fired) * GROUP_ENTRY_BYTES
            + len(self.result.alerts) * ALERT_BYTES
            + profiles
            + recent * 24
        )

    def _group_key(self, rule: Rule, flat: Dict[str, object]) -> str:
        """Key used for windows and de-duplication.

        Rules that aggregate name their group. Rules that fire per event fall
        back to the affected host, account and source address, so two events on
        two different hosts are never suppressed as duplicates of each other.
        """
        if rule.group_by:
            key = "|".join(str(flat.get(name) or "") for name in rule.group_by)
        else:
            key = "|".join(str(flat.get(name) or "") for name in ("host", "user", "src_ip"))
        # Two sensors can carry a host with the same name. A window or a
        # last-fired record shared between them would suppress one feed's alert
        # because the other fired, so the sensor namespaces the key.
        sensor = str(flat.get("sensor") or "")
        return sensor + "::" + key if sensor else key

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
            full_message = event.message or ""
            full_raw = event.raw or ""
            message = full_message[:300]
            raw = full_raw[:600]
            if self.redact_evidence:
                message, masked_message = _redact(message)
                raw, masked_raw = _redact(raw)
                self.result.redacted_values += masked_message + masked_raw
            evidence.append(
                {
                    "ts": event.ts.isoformat() if event.ts else None,
                    "source": event.source,
                    "host": event.host,
                    "message": message,
                    "raw": raw,
                    # What the line was before it was cut, so a reader is told the
                    # quote is partial instead of assuming it is whole.
                    "message_chars": len(full_message),
                    "raw_chars": len(full_raw),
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
        if self.alert_sink is not None:
            self.alert_sink(alert)
        self.result.alerts.append(alert)
        if self.max_alerts is not None and len(self.result.alerts) > self.max_alerts:
            # Trim in batches so the cost is amortised, and count what left
            # memory: an alert that is not retained is still on the sink.
            excess = len(self.result.alerts) - self.max_alerts
            batch = min(len(self.result.alerts), max(excess, max(8, self.max_alerts // 10)))
            del self.result.alerts[:batch]
            self.bound_stats["alerts_not_retained"] += batch
        self.result.rule_hits[rule.id] = self.result.rule_hits.get(rule.id, 0) + 1
        self._last_fired[(rule.id, self._group_key(rule, flat))] = key

    # -------------------------------------------------------------- baseline
    def _check_baseline(self, rule: Rule, event: Event, flat: Dict[str, object],
                        key: SortKey) -> None:
        """Judge one event against what this host has done before.

        The profile is read before it is updated: a value the host has not
        produced yet is a finding only if the host already has enough history for
        "not seen before" to mean something, and the event that establishes a new
        baseline is never its own evidence.
        """
        spec = rule.baseline or {}
        metric = str(spec.get("metric", ""))
        min_history = int(spec.get("min_history", 1))
        # A profile belongs to a host, not to a rule's grouping: a rule that
        # groups by process would otherwise keep one profile per process name,
        # each with a single event, and nothing would ever be warm.
        pre_key = (rule.id, str(flat.get("sensor") or ""), str(flat.get("host") or ""))
        profile = self._profiles.get(pre_key)
        if profile is None:
            profile = HostProfile()
            self._profiles[pre_key] = profile
        self._touch(pre_key, key)

        fired = False
        if metric == "new_value":
            field = str(spec.get("field", ""))
            value = flat.get(field)
            if value in (None, ""):
                return
            value = str(value)
            warm = profile.events >= min_history
            if warm and not profile.seen(field, value):
                fired = True
            profile.record(field, value)
        elif metric == "rate_spike":
            window = int(spec.get("window", 60))
            multiplier = float(spec.get("multiplier", 3.0))
            ring = self._recent.get(pre_key)
            if ring is None:
                ring = collections.deque(maxlen=64)
                self._recent[pre_key] = ring
            ring.append(key)
            while ring and key - ring[0] > window:
                ring.popleft()
            # Events inside the window, against what this host's own rate says to
            # expect inside it. Counting events rather than dividing by the span
            # is what makes a burst visible: a span that still holds the quiet
            # traffic before it dilutes the rate back towards the baseline.
            observed = float(len(ring))
            expected = max(1.0, profile.rate * window)
            if profile.events >= min_history and observed > multiplier * expected:
                fired = True
        profile.observe_rate(key)

        if not fired:
            return
        dedupe_key = (rule.id, self._group_key(rule, flat))
        last_fired = self._last_fired.get(dedupe_key)
        if last_fired is not None and key - last_fired < rule.dedupe:
            return
        self._emit(rule, [event], key)

    # --------------------------------------------------------------------- run
    def process(self, event: Event) -> None:
        self._counter += 1
        self.result.events += 1
        self.result.by_source[event.source] = self.result.by_source.get(event.source, 0) + 1
        self.result.by_event_type[event.event_type] = (
            self.result.by_event_type.get(event.event_type, 0) + 1
        )
        if self.profile is not None:
            self.profile.annotate_event(event)
        flat = event.flat()
        key = sort_key(event, self._counter)

        if self.sweep_every and self._counter % self.sweep_every == 0:
            self._sweep(key)

        for rule in self._rules_for(event.source):
            if rule.kind == "baseline":
                self._check_baseline(rule, event, flat, key)
                continue
            if not matches_compiled(flat, rule.compiled_match):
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
                window = self._windows.get(pre_key)
                if window is None:
                    # A rule fires at its threshold, so a window never needs to
                    # hold more than that; a distinct-count rule needs room for
                    # the repeats that lead to distinct values.
                    depth = rule.threshold * 8 if rule.distinct_field else rule.threshold
                    window = collections.deque(maxlen=max(1, depth))
                    self._windows[pre_key] = window
                self._touch(pre_key, key)
                window.append((key, self._window_record(rule, event, flat)))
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
            if rule.follows and matches_compiled(flat, rule.compiled_follows):
                pre_key = (rule.id, self._group_key(rule, flat))
                if pre_key not in self._pre_history:
                    self._pre_history[pre_key] = collections.deque(
                        maxlen=max(3, rule.threshold or 3))
                self._touch(pre_key, key)
                self._pre_history[pre_key].append((key, self._window_record(rule, event, flat)))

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
        times = [time_of(alert) for alert in alerts]
        # Two alerts merge when they share an identity key and sit inside the
        # window. Sweeping every pair answered that with n^2/2 comparisons, which
        # is 11 million at 4,782 alerts and 300 million at the 24,000 a 250,000
        # -line profile-loaded run produces - the reason that measurement could
        # not finish. Within one key, "inside the window" is exactly "the gap to
        # the next alert on that key is inside the window": if any two alerts on a
        # key are within the window then every consecutive gap between them is
        # too, so chaining neighbours unions the same alerts. Bucketing by key and
        # walking each bucket in time order computes the identical relation.
        by_key: Dict[tuple, List[int]] = collections.defaultdict(list)
        for index, found in enumerate(alert_keys):
            for key in found:
                by_key[key].append(index)
        for members in by_key.values():
            if len(members) < 2:
                continue
            members.sort(key=lambda index: times[index])
            for left, right in zip(members, members[1:]):
                if times[right] - times[left] <= self.correlate_window:
                    union(left, right)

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
            # alert.data_source is the rule's family, not where the events came from, so a
            # Suricata capture raised web-application rules and the incident reported
            # "across weblog" - a sentence about the rules that reads as a sentence about
            # the evidence. When the run read exactly one source, the events and the source
            # are the same thing, so name the events; a mixed run keeps the rule families
            # because there is no single source to name.
            if len(self.result.by_source) == 1:
                sources = list(self.result.by_source)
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


# A gap worth warning about: at least this many non-empty lines, and more than this
# share of them producing no event. Every dropped line is counted regardless - the
# floor governs the warning and the exit code, never the count.
GAP_MIN_LINES = 20
GAP_MIN_SHARE = 0.1


# A directory is the documented way in - the landing page says "LogHawk reads a directory
# of real logs" and the limits say "You point it at a directory of logs" - and until this
# existed, pointing triage at one raised IsADirectoryError from the format sniffer. It
# expands to the files inside, in a stable order, so the run is reproducible.
SKIP_NAMES = {".DS_Store", "Thumbs.db", "README.md", "PROVENANCE.md", "LICENSE", "LICENSE.GPL",
              "LICENSE.md", "NOTICE", "NOTICE.md"}


def _is_documentation(name: str) -> bool:
    """A note filed beside a capture is not a log, and must not be read as one.

    Measured: adding samples/evtx/PROVENANCE.md made `triage --input samples/evtx`
    read seven files instead of six, and the note was parsed as a log with no
    events. Notes and licences sit beside captures in every corpus directory, so
    the walk skips them by name and by the .md suffix.
    """
    return name in SKIP_NAMES or name.lower().endswith(".md")


class NoInputFiles(Exception):
    """The input named a directory with nothing in it, or nothing readable."""


class NoSuchInput(Exception):
    """An input path does not exist, so nothing could be read from it."""


class NotARegularFile(Exception):
    """An input is a pipe, socket or device, which is not a log file to read.

    Measured: `triage --input some.fifo` hung with no output at all, because reading
    a named pipe with no writer blocks forever. A stranger pointing the tool at the
    wrong path got a silent hang rather than a sentence, which is the worst of both.
    """


def _size(path: str) -> Optional[int]:
    """Size in bytes, or None when it cannot be read now (deleted mid-run, say)."""
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def _file_kind(mode: int) -> str:
    """What kind of thing a path is, in words, for a reader who pointed at it."""
    for test, name in ((stat.S_ISFIFO, "a named pipe"), (stat.S_ISSOCK, "a socket"),
                       (stat.S_ISCHR, "a character device"),
                       (stat.S_ISBLK, "a block device")):
        if test(mode):
            return name
    return "not a regular file"


def expand_paths(paths: List[str], skipped: Optional[List[Dict[str, str]]] = None,
                 discovered: Optional[set] = None) -> List[str]:
    """Files in, files out: directories become the regular files inside them.

    A directory can hold things that are not files - a pipe a capture is writing
    into, a socket. They are left out of the run, and named in `skipped` when the
    caller asks for them, because a directory that was only partly read must not
    look like a directory that was fully read.
    """
    missing = [path for path in paths if not os.path.isdir(path) and not os.path.exists(path)]
    if missing:
        # A typo in a path used to surface as a FileNotFoundError traceback from
        # inside a parser, halfway through a run: the analyst saw Python internals
        # and no statement of which file was missing. Nothing is read from a path
        # that is not there, so the run stops before it starts and names them.
        raise NoSuchInput("no such file: %s (nothing was read)" % ", ".join(sorted(missing)))
    expanded: List[str] = []
    odd = []
    for path in paths:
        if not os.path.isdir(path):
            try:
                mode = os.stat(path).st_mode
            except OSError:
                mode = None
            if mode is not None and not stat.S_ISREG(mode):
                odd.append((path, _file_kind(mode)))
    if odd:
        # A named pipe has no end until a writer closes it, so the run would block with
        # no output. Name the kind and stop, rather than hang. The reason fits the kind:
        # reading /dev/null returns at once, so only a pipe can be said to wait forever.
        lines = ["cannot read %s: %s is not a regular file."
                 % (path, kind) for path, kind in odd]
        lines.append("  a run would wait on a pipe forever, because nothing has opened "
                     "the other end." if any(kind == "a named pipe" for _, kind in odd)
                     else "  loghawk reads files, and this is not one.")
        lines.append("  point --input at the file the log is written to, or copy the "
                     "stream into one first (cat %s > capture.log)." % odd[0][0])
        raise NotARegularFile("\n".join(lines))
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for name in sorted(files):
                    if name.startswith(".") or _is_documentation(name):
                        continue
                    candidate = os.path.join(root, name)
                    if os.path.isfile(candidate):
                        expanded.append(candidate)
                        if discovered is not None:
                            discovered.add(candidate)
                    elif skipped is not None:
                        try:
                            skipped.append({"path": candidate,
                                            "kind": "it is %s, not a regular file"
                                                    % _file_kind(os.stat(candidate).st_mode)})
                        except OSError:
                            skipped.append({"path": candidate, "kind": "it could not be inspected"})
        else:
            expanded.append(path)
    return expanded


def triage_files(
    paths: List[str],
    rules: Iterable[Rule],
    fmt: str = "auto",
    asset_weights: Optional[Dict[str, float]] = None,
    correlate_window: int = 3600,
    assume_year: int = 2024,
    profile: Optional[RequestProfile] = None,
    redact: bool = True,
) -> RunResult:
    engine = Engine(rules, asset_weights=asset_weights, correlate_window=correlate_window,
                    profile=profile, redact=redact)
    skipped: List[Dict[str, str]] = []
    discovered: set = set()
    paths = expand_paths(list(paths), skipped, discovered)
    if not paths:
        raise NoInputFiles("no files to read: that path is a directory with nothing in it")
    if fmt == "auto":
        # One message for every file that cannot be read, before anything is parsed.
        # Stopping at the first one made a batch of three unknown files take three runs
        # to diagnose, and skipping them silently would report a clean host.
        from . import parsers as parsers_mod

        unreadable = []
        empty_in_walk: set = set()
        # The pre-pass already sniffed every file that has a shape. Sniffing again in
        # the stream opens each file a second time: measured on 50,000 single-line
        # files, that was part of 3.07 s of per-file overhead over the same events in
        # one file. The answer is carried over instead of recomputed.
        detected_by_path: Dict[str, str] = {}
        needs_format_advice = False
        for path in paths:
            try:
                # Size first: a sniffer that matches on the file name ("auth.log.1")
                # claims an empty file happily, and the run then reads zero events from
                # it and says nothing - an empty log that was never mentioned.
                size = os.path.getsize(path)
                head = [] if size == 0 else parsers_mod._head(path, 1)
                first = head[0] if head else ""
                if size > 0:
                    shape = parsers_mod.sniff(path)
                    if shape is not None:
                        detected_by_path[path] = shape
                        continue
            except PermissionError:
                # Measured: a file the run may not open fell through this pre-pass and
                # raised a bare traceback from inside the sniffer - Python internals and
                # no statement of which file. Nothing was read from it, so the run stops
                # and says so. An empty file is different: it has nothing to read.
                unreadable.append((path, "the file cannot be opened: permission denied; "
                                         "check its permissions, or run as a user that can "
                                         "read it"))
                continue
            except OSError as exc:
                unreadable.append((path, "the file could not be read: %s" % exc))
                continue
            # The reason travels with the file: "pass --format" cannot help an empty
            # file, and a binary file is better described than named.
            if size == 0 and path in discovered:
                # A rotated log left at 0 bytes beside real captures is common, and an
                # empty file cannot hide an attack. Stopping a whole directory scan for
                # one is disproportionate; it is named instead. An empty file the user
                # asked for by name still stops the run, because that is the file they
                # meant to read.
                skipped.append({"path": path, "kind": "the file is empty (0 bytes)"})
                empty_in_walk.add(path)
                continue
            if size == 0:
                unreadable.append((path, "the file is empty (0 bytes); check the path and "
                                         "that the log is being written"))
            elif "\x00" in first:
                unreadable.append((path, parsers_mod.binary_detail(path)))
            else:
                unreadable.append((path, "first line: %s" % parsers_mod.preview_line(first)))
                needs_format_advice = True
        if unreadable:
            raise parsers_mod.UnknownInputs(unreadable, parsers_mod.available(), len(paths),
                                            needs_format_advice=needs_format_advice)
        # A named empty file is out of the run, not just out of the message: it would
        # otherwise reach the sniffer and raise the same refusal from inside the stream.
        if empty_in_walk:
            paths = [path for path in paths if path not in empty_in_walk]

    def stream() -> Iterator[Event]:
        for path in paths:
            engine.result.files.append(path)
            detected = fmt if fmt != "auto" else (detected_by_path.get(path) or sniff(path))
            size_at_open = _size(path)
            produced = 0
            # parse_file sniffs again when it is handed "auto", so the detection made
            # here is passed through instead: one sniff per file, not two.
            for event in parse_file(path, fmt=detected or fmt, assume_year=assume_year):
                produced += 1
                yield event
            size_after = _size(path)
            if size_at_open is not None and size_after is not None and size_after != size_at_open:
                # Measured: a 17.6 MB capture truncated to 0 bytes during the read
                # produced 3,817 events, dropped_lines 0 and exit 0 - a partial read
                # reported as a clean one. Say the file changed and fail, because the
                # run covered less than the file it was pointed at.
                engine.result.changed_inputs.append(
                    {"file": path, "bytes_at_open": size_at_open, "bytes_after": size_after})
            if detected in ONE_LINE_PER_EVENT:
                lines = nonblank_lines(path)
                dropped = lines - produced
                # A line that yields nothing is either a format this parser does
                # not read or a record it half-understood. Both hide attacks.
                # The count is exact and the warning is proportional: one dropped
                # line in a 10,000-line capture is not worth a warning, but
                # reporting dropped_lines = 0 when a line was dropped is a false
                # number in the run record. The floor decides "warn", never
                # "count", so a script reading run.json is told the truth either way.
                if dropped > 0:
                    share = dropped / lines if lines else 0.0
                    engine.result.parse_gaps.append(
                        {
                            "file": path,
                            "format": detected,
                            "lines": lines,
                            "events": produced,
                            "dropped": dropped,
                            "share": round(share, 4),
                            "warn": bool(lines >= GAP_MIN_LINES and share > GAP_MIN_SHARE),
                        }
                    )

    result = engine.run(stream())
    result.skipped_inputs = skipped
    return result


def write_run(result: RunResult, out_dir: str, meta: Optional[Dict[str, object]] = None,
              write_tickets: bool = True) -> str:
    """Persist a run as JSON, plus one ticket per incident unless `write_tickets` is false."""
    from . import tickets

    os.makedirs(out_dir, exist_ok=True)
    tickets_dir = os.path.join(out_dir, "tickets")
    if write_tickets:
        os.makedirs(tickets_dir, exist_ok=True)
    for incident in result.incidents if write_tickets else ():
        with open_atomic(os.path.join(tickets_dir, "%s.md" % incident.incident_id), "w", encoding="utf-8") as handle:
            handle.write(tickets.render_markdown(incident))
        # The printable page and its JSON sit beside the markdown: the page is
        # what a browser prints to PDF, the JSON is what a case store or a
        # script consumes, and neither needs a server to exist.
        with open_atomic(os.path.join(tickets_dir, "%s.html" % incident.incident_id), "w", encoding="utf-8") as handle:
            handle.write(tickets.render_html(incident))
        with open_atomic(os.path.join(tickets_dir, "%s.json" % incident.incident_id), "w", encoding="utf-8") as handle:
            json.dump(incident.to_dict(), handle, indent=2)
    payload = {
        "meta": meta or {},
        "stats": result.stats(),
        "alerts": [alert.to_dict() for alert in result.alerts],
        "incidents": [incident.to_dict() for incident in result.incidents],
    }
    path = os.path.join(out_dir, "run.json")
    with open_atomic(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return path
