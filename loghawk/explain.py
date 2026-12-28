"""Plain language for a finding, generated from the finding itself.

A queue row says "P2 66.0 SSH password guessing". A person on their first shift
needs the sentence after it: what was seen, why it scored what it scored, what
would make it a false positive, and what to do next.

Every number here is read off the alert or incident it describes - the base
severity, the confidence, the volume bonus, the asset weight, the band floor it
crossed - so the paragraph cannot drift from the score. If the score changes the
paragraph changes, and there is a test that says so.
"""
from __future__ import annotations

from typing import List

from . import scoring
from .model import SEVERITY_BASE, PRIORITY_BANDS, Alert, Incident, priority_for


def _band_line(risk: float) -> str:
    """Which priority band the score landed in, and how close the next one is."""
    band = priority_for(risk)
    floors = [floor for floor, name in PRIORITY_BANDS if name == band]
    floor = floors[0] if floors else 0
    higher = [f for f, _ in PRIORITY_BANDS if f > risk]
    if higher:
        return ("%.1f puts it in %s (the band starts at %d); %.1f more would reach %s."
                % (risk, band, floor, min(higher) - risk, priority_for(min(higher))))
    return "%.1f puts it in %s, the top band." % (risk, band)


def explain_alert(alert: Alert) -> str:
    base = SEVERITY_BASE.get(alert.severity.lower(), 30)
    volume = scoring.volume_bonus(alert.count)
    implied_weight = 1.0
    if alert.risk and base and alert.confidence:
        raw = base * max(0.0, min(1.0, alert.confidence)) + volume
        if raw:
            implied_weight = round(alert.risk / raw, 2)
    lines: List[str] = []
    lines.append("%s (%s) fired on %d %s." % (
        alert.title, alert.rule_id, alert.count,
        "event" if alert.count == 1 else "events"))
    if alert.description:
        lines.append(alert.description.strip())
    # One event is the floor the rule starts from, so there is no volume to reward: saying
    # "1 events add a volume bonus of 0.0" both miscounts the noun and describes an addition
    # that added nothing. The clause is dropped when the bonus is zero, and the sentence
    # still carries every term that moved the number.
    weighted = base * max(0.0, min(1.0, alert.confidence))
    chain = ("Why it scored %.1f: a %s rule starts at %d, confidence %.2f multiplies that to %.1f"
             % (alert.risk, alert.severity, base, alert.confidence, weighted))
    chain += ", %d %s add%s %s" % (
        alert.count, "event" if alert.count == 1 else "events",
        "s" if alert.count == 1 else "",
        ("a volume bonus of %.1f" % volume) if volume else "no volume bonus")
    chain += ", and the asset weight of %.2f takes it to %.1f." % (implied_weight, alert.risk)
    lines.append(chain)
    lines.append(_band_line(alert.risk))
    if alert.false_positives:
        lines.append("What would make this benign: " + "; ".join(alert.false_positives) + ".")
    else:
        lines.append("The rule records no benign explanation, so a decision here needs the host's own history.")
    if alert.response:
        lines.append("What to do next: " + " ".join(alert.response))
    return "\n".join(lines)


def explain_incident(incident: Incident) -> str:
    """The whole incident, with the arithmetic of its strongest alert."""
    lines: List[str] = []
    lines.append("%s - %s" % (incident.incident_id, incident.title))
    span = ("first at %s, last at %s" % (incident.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
                                         incident.last_seen.strftime("%Y-%m-%d %H:%M:%S"))
            if incident.first_seen and incident.last_seen
            else "no timestamps in this capture, so first and last seen are unknown")
    lines.append("%d %s over %d %s, %s, across %s." % (
        len(incident.alerts), "alert" if len(incident.alerts) == 1 else "alerts",
        incident.event_count, "event" if incident.event_count == 1 else "events",
        span, ", ".join(incident.data_sources) or "an unrecorded source"))
    if incident.entities:
        lines.append("What it touches: " + ", ".join(
            "%s %s" % (name, value) for name, value in sorted(incident.entities.items())) + ".")
    if incident.techniques:
        lines.append("What behaviour it maps to: " + ", ".join(incident.techniques) + ".")
    lines.append("")
    strongest = max(incident.alerts, key=lambda a: a.risk) if incident.alerts else None
    if strongest is not None:
        lines.append("The strongest alert in it, in full:")
        lines.append(explain_alert(strongest))
        others = [a for a in incident.alerts if a is not strongest]
        if others:
            # The same rule can fire more than once in one incident, and listing it twice at
            # the same score reads as a duplicate alert rather than as two events. Grouped by
            # rule, with the count said out loud, and ordered by score like the queue.
            grouped: List[tuple] = []
            for alert in others:
                for index, (rule_id, title, risk, count) in enumerate(grouped):
                    if rule_id == alert.rule_id:
                        grouped[index] = (rule_id, title, risk, count + 1)
                        break
                else:
                    grouped.append((alert.rule_id, alert.title, alert.risk, 1))
            grouped.sort(key=lambda item: -item[2])
            lines.append("")
            lines.append("The rest of the incident: " + "; ".join(
                "%s %s at %.1f%s" % (rule_id, title, risk,
                                     " (%d alerts)" % count if count > 1 else "")
                for rule_id, title, risk, count in grouped) + ".")
    lines.append("")
    lines.append(
        "The incident's own risk is %.1f (%s), which is the strongest alert's score raised by the "
        "incident's correlation: it is what the queue sorts on, not a second opinion about the alert."
        % (incident.risk, incident.priority))
    return "\n".join(lines)
