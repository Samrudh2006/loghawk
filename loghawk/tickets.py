"""Incident ticket rendering.

A ticket is the artefact a queue actually consumes: what happened, what it
touches, which ATT&CK behaviour it maps to, the evidence, and what the analyst
should do next. Markdown is the default; the same object also renders to JSON
through :meth:`loghawk.model.Incident.to_dict`.
"""
from __future__ import annotations

import html

from . import quote
from typing import List

from . import __version__
from .model import Alert, Incident

MITRE_URL = "https://attack.mitre.org/techniques/%s/"


def _esc(value) -> str:
    """Escape a field value for a Markdown document that may be rendered as HTML.

    Tickets are pasted into GitHub, Confluence and wikis, all of which render
    inline HTML. A host name or a log message is attacker-controlled text, so a
    message containing ``<script>`` must arrive as text, not as markup.
    """
    return html.escape(str(value), quote=False)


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


def _cell(text: str, limit: int, full_length=None) -> str:
    """A table cell: pipes escaped so a payload cannot add a column, and a cut
    marked with the tool's own token rather than a bare ellipsis."""
    shown, total = quote.cut(text, limit)
    total = int(full_length or total)
    shown, _ = quote.sanitize_controls(shown)
    value = shown.replace("|", "\\|")
    if total > len(shown):
        value += " " + quote.cut_marker(len(shown), total)
    return value


def render_markdown(incident: Incident) -> str:
    """Render one incident as Markdown.

    Escaping is per context, and the difference matters: a table cell is
    rendered, so captured text in it is HTML-escaped and its pipes escaped; a
    fenced code block is not rendered, so the evidence inside it is written
    literally. Adding escaping back inside the fence would not protect anything
    (CommonMark does not decode entities in a code block) and would corrupt the
    bytes an analyst is checking. loghawk.quote owns both rules - read it before
    changing either.
    """
    lines: List[str] = []
    lines.append("# %s - %s" % (incident.incident_id, _esc(incident.title)))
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
        lines.append("- `%s`: %s" % (_esc(name), _esc(value)))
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
                    _esc(item.get("ts") or "unknown"),
                    _esc(item.get("source", "")),
                    _esc(item.get("host", "")),
                    _esc(_cell(item.get("message") or "", 160, item.get("message_chars"))),
                )
            )
    lines.append("")
    lines.append("## Evidence")
    lines.append("")
    lines.append("_Values that look like secrets are masked as `[redacted:N chars]`; "
                 "`--no-redact` keeps the exact bytes._")
    lines.append("")
    for alert in incident.alerts:
        for item in alert.evidence[:2]:
            raw = item.get("raw") or item.get("message") or ""
            # The engine already cut the quote; the length it started from is
            # what says whether this is the whole line.
            total = int(item.get("raw_chars") or len(raw))
            shown, _ = quote.cut(raw.strip(), 600)
            # A log line can carry ANSI escapes, and this file gets opened in a
            # terminal. They stay visible as \xNN rather than executing.
            shown, controls = quote.sanitize_controls(shown)
            # The fence is longer than any backtick run in the payload, so the
            # capture cannot close the block and write the rest of the ticket.
            lines.append(quote.fence(shown).rstrip("\n"))
            for note in (quote.truncation_note(len(shown.strip()), total),
                         quote.control_note(controls)):
                if note:
                    lines.append("")
                    lines.append(note)
            lines.append("")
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


# ---------------------------------------------------------------------------
# A printable page
# ---------------------------------------------------------------------------
#
# A ticket a SOC can hand to a person is often a PDF, and the honest way to get
# one without a dependency is to let the browser print a page that was designed
# for paper. This renders a single self-contained document: no stylesheet to
# fetch, no font to download, no script at all, so it prints the same offline as
# it does online and nothing in an attacker-controlled field can execute.

PRINT_CSS = """
@page { size: A4; margin: 16mm 14mm 18mm 14mm; }
* { box-sizing: border-box; }
body { font: 10.5pt/1.45 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       color: #14181d; margin: 0; }
h1 { font-size: 17pt; line-height: 1.2; margin: 0 0 2mm; }
h2 { font-size: 11pt; text-transform: uppercase; letter-spacing: .06em;
     margin: 7mm 0 2mm; padding-bottom: 1mm; border-bottom: .4mm solid #14181d; }
.sub { color: #4a5560; font-size: 9.5pt; margin: 0 0 5mm; }
.band { display: flex; gap: 4mm; flex-wrap: wrap; margin: 0 0 5mm; }
.cell { border: .35mm solid #9aa4ae; padding: 2mm 3mm; min-width: 34mm; }
.cell dt { font-size: 8pt; text-transform: uppercase; letter-spacing: .05em; color: #4a5560; margin: 0; }
.cell dd { margin: .5mm 0 0; font-weight: 600; font-size: 11pt; }
.pri-P1 { border-left: 2mm solid #8c1d18; }
.pri-P2 { border-left: 2mm solid #7a4a00; }
.pri-P3 { border-left: 2mm solid #1f4d7a; }
table { width: 100%; border-collapse: collapse; font-size: 9.5pt; }
th, td { text-align: left; padding: 1.4mm 2mm; border-bottom: .25mm solid #c8ced5;
         vertical-align: top; }
th { font-size: 8.5pt; text-transform: uppercase; letter-spacing: .05em; color: #4a5560; }
tr { break-inside: avoid; }
.mono { font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 9pt; }
td.mono { white-space: nowrap; }
.foot { margin-top: 8mm; padding-top: 2mm; border-top: .35mm solid #9aa4ae;
        color: #4a5560; font-size: 8.5pt; }
/* On paper the @page margins do the work; on a screen nothing did, so the page
   ran to the edge of the window and the first letter of every heading sat on
   the border. */
@media screen { body { padding: 7mm 6mm 10mm; max-width: 210mm; margin: 0 auto; } }
@media print { .noprint { display: none; } body { color: #000; } }
/* A ticket is also read on a phone, in the queue, before it is ever printed.
   At a phone width the six-column alert table and the four-column timeline used
   to run off the right edge: a 390px render cut the risk column in half. The
   rows become blocks and each cell prints the column name it came from, taken
   from data-label, so nothing is off-screen and nothing needs a sideways drag. */
@media screen and (max-width: 520px) {
  body { font-size: 10pt; }
  h1 { font-size: 14pt; }
  .cell { min-width: 0; flex: 1 1 38%; }
  table { font-size: 9pt; }
  thead { display: none; }
  tbody tr { display: block; padding: 2mm 0; border-bottom: .35mm solid #c8ced5; }
  tbody td { display: block; border: none; padding: .4mm 0; }
  tbody td[data-label]:before { content: attr(data-label); display: block; font-size: 7.5pt;
    text-transform: uppercase; letter-spacing: .05em; color: #4a5560; }
  td.mono { white-space: normal; overflow-wrap: anywhere; }
}
"""


def _e(value) -> str:
    """Escape for HTML text and attributes alike.

    Unlike the Markdown escaper this quotes too, because values also land inside
    attributes and a quote would end one.
    """
    return html.escape(str(value), quote=True)


def _technique_rows(incident: Incident) -> str:
    """One row per technique, named from the alert that mapped it.

    The incident carries technique ids; the names live on the alerts' mitre
    entries. Reading the names from there is the difference between a table that
    says what the behaviour is and one that says "mapped by the rule".
    """
    names = {}
    for alert in incident.alerts:
        for entry in alert.mitre or []:
            if isinstance(entry, dict) and entry.get("id"):
                names.setdefault(entry["id"], entry.get("name", ""))
    ids = list(dict.fromkeys(list(incident.techniques) + list(names)))
    rows = [
        '<tr><td class="mono" data-label="Technique">%s</td>'
        '<td data-label="Name">%s</td></tr>'
        % (_e(ident), _e(names.get(ident) or "mapped by the rule that fired"))
        for ident in ids
    ]
    return "".join(rows) or '<tr><td colspan="2">none mapped</td></tr>'


def render_html(incident: Incident) -> str:
    """A single printable page for one incident.

    Everything is inline and every field is escaped: the page is meant to be
    opened from a file, printed, and attached to a case, so it must not need a
    network and must not be a way to run something in the reader's browser.
    """
    entities = "".join(
        '<tr><td data-label="Entity">%s</td><td class="mono" data-label="Value">%s</td></tr>'
        % (_e(name), _e(value))
        for name, value in sorted(incident.entities.items())
    ) or '<tr><td colspan="2">none identified</td></tr>'
    alerts = "".join(
        '<tr><td class="mono" data-label="Alert">%s</td>'
        '<td class="mono" data-label="Rule">%s</td>'
        '<td data-label="What fired">%s</td>'
        '<td data-label="Priority">%s</td>'
        '<td data-label="Count">%d</td>'
        '<td data-label="Risk">%.1f</td></tr>'
        % (_e(alert.alert_id), _e(alert.rule_id), _e(alert.title), _e(alert.priority),
           alert.count, alert.risk)
        for alert in incident.alerts
    )
    timeline = []
    for alert in incident.alerts:
        for item in alert.evidence:
            timeline.append(
                '<tr><td class="mono" data-label="Time">%s</td>'
                '<td data-label="Rule">%s</td>'
                '<td class="mono" data-label="Host">%s</td>'
                '<td data-label="Event">%s</td></tr>'
                % (_e(str(item.get("ts") or "unknown").replace("T", " ")), _e(alert.rule_id),
                   _e(item.get("host") or item.get("source") or ""),
                   _e(item.get("message") or item.get("raw") or ""))
            )
    timeline_html = "".join(timeline) or '<tr><td colspan="4">no evidence rows recorded</td></tr>'
    next_steps = []
    for alert in incident.alerts:
        next_steps.extend(alert.response or [])
    steps_html = "".join("<li>%s</li>" % _e(step) for step in dict.fromkeys(next_steps)) \
        or "<li>triage the alerts above against the host's own history</li>"

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%(title)s - %(ident)s</title>
<style>%(css)s</style>
</head>
<body>
<h1>%(title)s</h1>
<p class="sub">Incident %(ident)s &middot; rendered by LogHawk %(version)s &middot; open &mdash; triage required</p>

<div class="band">
  <dl class="cell pri-%(priority)s"><dt>Priority</dt><dd>%(priority)s</dd></dl>
  <dl class="cell"><dt>Severity</dt><dd>%(severity)s</dd></dl>
  <dl class="cell"><dt>Risk</dt><dd>%(risk).1f / 100</dd></dl>
  <dl class="cell"><dt>First seen</dt><dd class="mono">%(first)s</dd></dl>
  <dl class="cell"><dt>Last seen</dt><dd class="mono">%(last)s</dd></dl>
  <dl class="cell"><dt>Events</dt><dd>%(events)d</dd></dl>
</div>

<h2>Entities</h2>
<table><tbody>%(entities)s</tbody></table>

<h2>ATT&amp;CK</h2>
<table><thead><tr><th>Technique</th><th>Name</th></tr></thead><tbody>%(techniques)s</tbody></table>

<h2>Alerts</h2>
<table><thead><tr><th>Alert</th><th>Rule</th><th>What fired</th><th>Priority</th><th>Count</th><th>Risk</th></tr></thead>
<tbody>%(alerts)s</tbody></table>

<h2>Timeline</h2>
<table><thead><tr><th>Time</th><th>Rule</th><th>Host</th><th>Event</th></tr></thead><tbody>%(timeline)s</tbody></table>

<h2>What to do next</h2>
<ul>%(steps)s</ul>

<p class="foot">Data sources: %(sources)s. Every number here comes from the run that produced this incident;
this page is a rendering, not a second opinion. Print to PDF from the browser &mdash; the page carries
its own stylesheet and needs no network.</p>
</body>
</html>
""" % {
        "title": _e(incident.title),
        "ident": _e(incident.incident_id),
        "css": PRINT_CSS,
        "version": _e(__version__),
        "priority": _e(incident.priority),
        "severity": _e(incident.severity.upper()),
        "risk": float(incident.risk),
        "first": _e(_when(incident.first_seen)),
        "last": _e(_when(incident.last_seen)),
        "events": int(incident.event_count),
        "entities": entities,
        "techniques": _technique_rows(incident),
        "alerts": alerts,
        "timeline": timeline_html,
        "steps": steps_html,
        "sources": _e(", ".join(incident.data_sources) or "not recorded"),
    }
