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
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .engine import Engine
from .model import Event
from .parsers import available, parse_file
from .rules import load_rule, matches

from .atomic_io import open_atomic

# The rule the page offers as a starting point. It lives here rather than in
# console.html because nothing could measure it there: a template that stops
# matching, or that the loader refuses, would have taught a reader the wrong thing
# silently. tests/test_lab.py runs it over the capture this repository ships for
# its source, and the console asks the engine for it.
TEMPLATE: Dict[str, Any] = {
    "id": "LH-LAB-001",
    "title": "One address, many accounts, one password",
    "description": "A single source address tried the same password against several "
                   "accounts in a short window.",
    "source": ["sshd"],
    "match": {"event_type": "auth_failure", "service": "ssh"},
    "group_by": ["src_ip"],
    "window": 300,
    "threshold": 8,
    "mitre": [{"id": "T1110.001", "tactic": "Credential Access",
               "name": "Brute Force: Password Guessing"}],
    "severity": "medium",
    "confidence": 0.6,
    "entity": "src_ip",
    "false_positives": ["a provisioning script that reuses a bootstrap password"],
    "response": ["Check whether any attempted account exists and is in use."],
}


def template() -> Dict[str, Any]:
    """A copy of the starting rule the console fills the editor with."""
    return json.loads(json.dumps(TEMPLATE))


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


def _required_fields(spec: Dict[str, Any]) -> Optional[List[str]]:
    """The fields an event must carry for this condition to have a chance of matching.

    ``None`` when the spec has an ``any_of`` at any level: there a branch may match
    without the other branches' fields, and a simple intersection would claim a rule
    cannot fire when it can.
    """
    names: List[str] = []
    for key in spec:
        if key == "none_of":
            continue
        if key == "any_of":
            return None
        name = key.rpartition(":")[0] or key
        if name not in names:
            names.append(name)
    return names


def _cannot_read_fields(rule, events: Sequence[Event], required: Optional[List[str]]) -> Optional[str]:
    """The sentence for a capture that holds the source but none of the fields.

    Measured on the rule lab: LH-WIN-019 reads event_id, process_name and
    command_line; the Kerberos 4771 capture holds 12 windows events and not one of
    them carries process_name or command_line. The lab reported 0 matched, 0 alerts
    and nothing else, which reads as a rule that found nothing rather than a rule
    the capture could not have satisfied.
    """
    if not required:
        return None
    carriers = 0
    seen = set()
    for event in events:
        if not rule.applies_to(event.source):
            continue
        flat = event.flat()
        carried = {name for name in required if flat.get(name) not in (None, "")}
        seen |= carried
        if len(carried) == len(required):
            carriers += 1
    if carriers:
        return None
    absent = [name for name in required if name not in seen]
    if absent:
        # Name only the fields no event carries. Saying "event_id, process_name,
        # command_line" when the capture does carry event_id would be the same
        # describing-the-data-instead-of-the-tool mistake in the other direction.
        gap = "No event in this capture carries %s, which this rule reads" % ", ".join(absent)
    else:
        gap = ("No event in this capture carries all of %s at once, which this rule reads"
               % ", ".join(required))
    return gap + ", so it cannot match here: the 0 above is the capture, not the rule."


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

    # One level finer than the source check: the capture can hold the right source
    # and still not carry a field the rule reads.
    required = _required_fields(rule.match)
    field_note = _cannot_read_fields(rule, events, required) if exercised else None
    if field_note:
        exercised = False
    source_note = _cannot_exercise(rule, wanted_sources, present)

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
        # Which gap the note is about, so the page can give the right next step: a
        # capture of that source, or one that carries the fields the rule reads.
        "exercise_gap": "fields" if field_note else ("source" if source_note else None),
        "exercise_note": field_note or source_note,
        "warnings": _warnings(rule, known_ids),
    }


def run_on_text(payload: Dict[str, Any], text: str, fmt: str = "auto",
                name: str = "input.log", limit: int = 20,
                known_ids: Sequence[str] = ()) -> Dict[str, Any]:
    """Parse a capture and evaluate the candidate rule against it."""
    # A file per rule-lab run, removed when the run ends: the lab is used repeatedly from the
    # console and from the tests, and leaving one file per attempt is how /tmp fills up.
    path = "/tmp/lab-" + (name or "input.log").replace("/", "_")
    try:
        with open_atomic(path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(text or "")
        try:
            events = list(parse_file(path, fmt=fmt))
        except Exception as exc:  # a format that does not parse is a result, not a crash
            return {"ok": False, "error": "could not parse %s as %s: %s" % (name, fmt, exc),
                    "warnings": []}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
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
