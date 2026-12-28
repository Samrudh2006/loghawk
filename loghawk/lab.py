"""Try a candidate rule against a capture, before anything is committed.

The console runs the engine on a capture, but a rule the reader writes has
nowhere to be tried: the rule files ship with the site. This is the harness
behind the rule lab in the console. It validates a candidate through the same
``load_rule`` the engine uses, runs it over a capture, and reports what the
engine would have done - how many events the condition matched, how many alerts
the window and threshold turned them into, and the first matched events with the
values that matched.

The save path is deliberately not a button that commits. ``export_rule`` returns
the file text and the git command; the reader commits it from their own clone.
No token reaches the page, and no rule lands in this repository unread.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .engine import Engine
from .model import Event
from .parsers import available, parse_file
from .rules import load_rule, matches

# The order rules/*.json uses, so an exported rule diffs cleanly beside them.
KEY_ORDER = (
    "id", "title", "description", "source", "match", "group_by", "window",
    "threshold", "distinct_field", "follows", "mitre", "severity", "confidence",
    "entity", "false_positives", "response", "tags", "dedupe", "enabled",
)


def _field_names(spec: Dict[str, Any]) -> List[str]:
    """The event fields a condition reads, with any operator suffix stripped."""
    names: List[str] = []
    for key in spec:
        if key in ("any_of", "none_of"):
            for sub in spec[key] or []:
                if isinstance(sub, dict):
                    for name in _field_names(sub):
                        if name not in names:
                            names.append(name)
            continue
        name = key.rpartition(":")[0] or key
        if name not in names:
            names.append(name)
    return names


def _warnings(rule, known_ids: Sequence[str]) -> List[str]:
    out: List[str] = []
    if rule.id in known_ids:
        out.append("%s already ships in rules/. Exporting it as a new file makes the "
                   "engine refuse both; edit the file that has it instead." % rule.id)
    if not rule.mitre:
        out.append("No ATT&CK mapping: the coverage matrix and the detections page read "
                   "the mapping from the rule, so a rule without one covers nothing there.")
    missing = [s for s in rule.sources if s != "any" and s not in available()]
    if missing:
        out.append("Source %s is not one the parsers produce (%s)."
                   % (", ".join(missing), ", ".join(available())))
    if not rule.match:
        out.append("An empty match fires on every event of its source.")
    if rule.group_by and rule.threshold is None:
        out.append("group_by with no threshold does nothing: one matching event is one alert.")
    if rule.threshold is not None and not rule.group_by:
        out.append("A threshold with no group_by counts every match together, whatever host "
                   "or address it came from.")
    if not rule.false_positives:
        out.append("No false positives listed: RULE-FALSE-POSITIVES.md prints this line beside "
                   "the rule's measured rate.")
    return out


def _cannot_exercise(rule, wanted_sources: Sequence[str], present: Sequence[str]) -> Optional[str]:
    """The sentence that says the zero is the capture, not the rule, or None."""
    if not wanted_sources:
        return None
    if any(source in present for source in wanted_sources):
        return None
    return ("It holds %s events and the rule is written for %s, so the 0 above is the "
            "capture, not the rule."
            % (", ".join(present) or "no parsed", ", ".join(wanted_sources)))


def evaluate(payload: Dict[str, Any], events: Iterable[Event], limit: int = 20,
             known_ids: Sequence[str] = ()) -> Dict[str, Any]:
    """Validate a candidate rule and report what it does to already-parsed events."""
    if not isinstance(payload, dict):
        return {"ok": False, "error": "the rule has to be one JSON object", "warnings": []}
    try:
        rule = load_rule(payload, path="the rule lab")
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "warnings": []}

    events = list(events)
    # Which sources the capture actually holds. A rule written for windows cannot
    # fire on a web capture, and the lab used to say "nothing matched" for that,
    # which reads as a clean measurement of the rule when it is a measurement of
    # the input. Measured in the console: LH-WIN-019 on the benign HTTP capture
    # reported 0 alerts, 0.0 per 1,000, and nothing said the capture held no
    # windows event for the rule to look at.
    present = sorted({event.source for event in events if event.source})
    wanted_sources = [source for source in rule.sources if source and source != "any"]
    exercised = not wanted_sources or any(source in present for source in wanted_sources)
    wanted = _field_names(rule.match)
    matched: List[Dict[str, Any]] = []
    total = 0
    for event in events:
        if not rule.applies_to(event.source):
            continue
        flat = event.flat()
        if not matches(flat, rule.match):
            continue
        total += 1
        if len(matched) < limit:
            matched.append({
                "ts": flat.get("ts"),
                "source": event.source,
                "host": flat.get("host"),
                "user": flat.get("user"),
                "message": (event.message or "")[:300],
                "values": {name: flat.get(name) for name in wanted},
            })

    engine = Engine([rule])
    for event in events:
        engine.process(event)
    alerts = engine.result.alerts

    return {
        "ok": True,
        "error": None,
        "rule": {
            "id": rule.id,
            "title": rule.title,
            "source": rule.sources,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "threshold": rule.threshold,
            "window": rule.window,
            "group_by": rule.group_by,
            "mitre": [m.get("id") for m in rule.mitre],
        },
        "events": len(events),
        "matched": total,
        "alerts": len(alerts),
        "per_1000": round(1000.0 * len(alerts) / len(events), 3) if events else 0.0,
        "samples": matched,
        "alert_risk": [{"risk": a.risk, "priority": a.priority, "count": a.count} for a in alerts[:5]],
        "exercised": exercised,
        "capture_sources": present,
        # Kept out of `warnings` on purpose: the console prints this one under the
        # counts, where the zero is, and printing it in both places said the same
        # sentence twice on one screen.
        "exercise_note": _cannot_exercise(rule, wanted_sources, present),
        "warnings": _warnings(rule, known_ids),
    }


def run_on_text(payload: Dict[str, Any], text: str, fmt: str = "auto",
                name: str = "input.log", limit: int = 20,
                known_ids: Sequence[str] = ()) -> Dict[str, Any]:
    """Parse a capture and evaluate the candidate rule against it."""
    path = "/tmp/lab-" + (name or "input.log").replace("/", "_")
    with open(path, "w", encoding="utf-8", errors="replace") as handle:
        handle.write(text or "")
    try:
        events = list(parse_file(path, fmt=fmt))
    except Exception as exc:  # a format that does not parse is a result, not a crash
        return {"ok": False, "error": "could not parse %s as %s: %s" % (name, fmt, exc),
                "warnings": []}
    if not events:
        # A capture the parser reads nothing out of is not a quiet rule: it is the
        # wrong format for this input, and saying "no matches" would read as a
        # measurement. Refuse instead, and name the selector that fixes it.
        return {"ok": False, "warnings": [],
                "error": "%s parsed to 0 events as %s. Check the format selector: an access "
                         "log needs weblog, a raw request capture needs httpraw, and Windows "
                         "EVTX XML needs windows." % (name, fmt)}
    report = evaluate(payload, events, limit=limit, known_ids=known_ids)
    report["format"] = fmt
    report["input"] = name
    return report


def export_rule(payload: Dict[str, Any]) -> Dict[str, Any]:
    """The rule as a file the reader commits themselves, plus the command."""
    if not isinstance(payload, dict):
        return {"ok": False, "error": "the rule has to be one JSON object"}
    try:
        rule = load_rule(payload, path="the rule lab")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    ordered = {key: payload[key] for key in KEY_ORDER if key in payload}
    for key, value in payload.items():
        if key not in ordered:
            ordered[key] = value
    text = json.dumps(ordered, indent=2, ensure_ascii=False) + "\n"
    filename = "%s.json" % rule.id
    return {
        "ok": True,
        "error": None,
        "filename": filename,
        "text": text,
        "command": "git add rules/%s && git commit -m 'rule: %s'" % (filename, rule.title.replace("'", "")),
        "note": ("load_rules reads a directory of JSON files and accepts a single rule per file, "
                 "so this file drops straight into rules/ beside the shipped ones."),
    }
