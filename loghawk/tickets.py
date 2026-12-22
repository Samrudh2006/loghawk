"""Incident ticket rendering.

A ticket is the artefact a queue actually consumes: what happened, what it
touches, which ATT&CK behaviour it maps to, the evidence, and what the analyst
should do next. Markdown is the default; the same object also renders to JSON
through :meth:`loghawk.model.Incident.to_dict`.
"""
from __future__ import annotations

from typing import List

from .model import Alert, Incident

MITRE_URL = "https://attack.mitre.org/techniques/%s/"


def _when(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "unknown time"


def _technique_lines(incident: Incident) -> List[str]:
    lines: List[str] = []
    seen = set()
    for alert in incident.alerts:
        for entry in alert.mitre:
            ident = entry.get("id", "")
            if not ident or ident in seen:
                continue
            seen.add(ident)
            base = ident.split(".")[0]
            link = MITRE_URL % (ident.replace(".", "/") if "." in ident else base)
            lines.append(
                "- **%s** %s (%s) - [ATT&CK](%s)"
                % (ident, entry.get("name", ""), entry.get("tactic", ""), link)
            )
    return lines or ["- No ATT&CK mapping on this incident"]


def render_markdown(incident: Incident) -> str:
    lines: List[str] = []
    lines.append("# %s - %s" % (incident.incident_id, incident.title))
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append("| Severity | %s |" % incident.severity.upper())
    lines.append("| Priority | %s |" % incident.priority)
    lines.append("| Risk score | %.1f / 100 |" % incident.risk)
    lines.append("| Status | Open - triage required |")
    lines.append("| First seen | %s |" % _when(incident.first_seen))
    lines.append("| Last seen | %s |" % _when(incident.last_seen))
    lines.append("| Events behind alerts | %d |" % incident.event_count)
    lines.append("| Data sources | %s |" % ", ".join(incident.data_sources))
    lines.append("")
    lines.append("## Entities")
    for name, value in incident.entities.items():
        lines.append("- `%s`: %s" % (name, value))
    if not incident.entities:
        lines.append("- none identified")
    lines.append("")
    lines.append("## ATT&CK")
    lines.extend(_technique_lines(incident))
    lines.append("")
    lines.append("## Alerts")
    lines.append("")
    lines.append("| Alert | Rule | What fired | Count | Risk |")
    lines.append("| --- | --- | --- | --- | --- |")
    for alert in incident.alerts:
        lines.append(
            "| %s | %s | %s | %d | %.1f |"
            % (alert.alert_id, alert.rule_id, alert.title, alert.count, alert.risk)
        )
    lines.append("")
    lines.append("## Timeline")
    lines.append("")
    lines.append("| Time | Source | Host | Event |")
    lines.append("| --- | --- | --- | --- |")
    for alert in incident.alerts:
        for item in alert.evidence:
            lines.append(
                "| %s | %s | %s | %s |"
                % (
                    item.get("ts") or "unknown",
                    item.get("source", ""),
                    item.get("host", ""),
                    (item.get("message") or "").replace("|", "\\|")[:160],
                )
            )
    lines.append("")
    lines.append("## Evidence")
    for alert in incident.alerts:
        for item in alert.evidence[:2]:
            lines.append("```")
            lines.append((item.get("raw") or item.get("message") or "").strip()[:600])
            lines.append("```")
    lines.append("")
    lines.append("## Recommended actions")
    seen = set()
    for alert in incident.alerts:
        for step in alert.response:
            if step not in seen:
                seen.add(step)
                lines.append("- %s" % step)
    if not seen:
        lines.append("- Review the evidence above and confirm whether the activity is expected.")
    lines.append("")
    lines.append("## Detection notes")
    seen = set()
    for alert in incident.alerts:
        for note in alert.false_positives:
            if note not in seen:
                seen.add(note)
                lines.append("- Known benign explanation: %s" % note)
    lines.append("")
    return "\n".join(lines)


def render_queue(incidents: List[Incident]) -> str:
    lines = ["# LogHawk triage queue", "", "| Incident | Priority | Risk | Severity | Title | Techniques |", "| --- | --- | --- | --- | --- | --- |"]
    for incident in incidents:
        lines.append(
            "| %s | %s | %.1f | %s | %s | %s |"
            % (
                incident.incident_id,
                incident.priority,
                incident.risk,
                incident.severity,
                incident.title.replace("|", "\\|"),
                ", ".join(incident.techniques),
            )
        )
    lines.append("")
    return "\n".join(lines)
