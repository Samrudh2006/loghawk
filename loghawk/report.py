"""Static dashboard builder.

``loghawk report`` turns one run into a single self-contained HTML file: no
CDN, no build step, works from a file:// path or GitHub Pages. The page is the
triage queue an analyst would actually use: incidents sorted by risk, the
ATT&CK techniques behind them, the evidence, and the measured detection numbers
when an evaluation result is available.
"""
from __future__ import annotations

import html

from . import quote
import json
import os
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, List, Optional

# Gold and near-black on paper, the same tokens the site uses. The dashboard was the last
# dark surface in the product: a cyan-on-#FCFAF3 panel that a reader reached from a paper
# page, which is the family boundary this whole pass is about.
SEVERITY_COLORS = {
    "critical": "#8E3B1F",
    "high": "#A85B12",
    "medium": "#B8912A",
    "low": "#6E6656",
    "info": "#8C8574",
}

TACTIC_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""))


def _fmt_ts(value: Optional[str]) -> str:
    if not value:
        return "-"
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return value
    return stamp.strftime("%d %b %H:%M:%S")


def _risk_bar(risk: float) -> str:
    width = max(2, min(100, risk))
    color = "#8E3B1F" if risk >= 85 else "#A85B12" if risk >= 65 else "#B8912A" if risk >= 45 else "#6E6656"
    return (
        '<span class="riskbar"><span class="riskfill" style="width:%.0f%%;background:%s"></span></span>'
        '<span class="risknum">%.0f</span>' % (width, color, risk)
    )


def _timeline_labels(incidents: List[Dict]) -> Dict[str, str]:
    stamps = []
    for incident in incidents:
        for alert in incident.get("alerts", []):
            value = alert.get("last_seen") or alert.get("first_seen")
            if value:
                try:
                    stamps.append(datetime.fromisoformat(value))
                except ValueError:
                    pass
    if not stamps:
        return {}
    stamps.sort()
    return {"start": stamps[0].strftime("%d %b %Y"), "end": stamps[-1].strftime("%d %b %Y")}


def _timeline_series(incidents: List[Dict], buckets: int = 32) -> List[Dict]:
    stamps = []
    for incident in incidents:
        for alert in incident.get("alerts", []):
            value = alert.get("last_seen") or alert.get("first_seen")
            if value:
                try:
                    stamps.append(datetime.fromisoformat(value))
                except ValueError:
                    pass
    if not stamps:
        return []
    stamps.sort()
    start, end = stamps[0], stamps[-1]
    span = (end - start).total_seconds() or 1
    counts = [0] * buckets
    for stamp in stamps:
        position = int(((stamp - start).total_seconds() / span) * (buckets - 1))
        counts[position] += 1
    return [
        {"label": (start.timestamp() + (span * i / max(1, buckets - 1))), "count": counts[i]}
        for i in range(buckets)
    ]


def _spark(series: List[Dict], labels: Dict[str, str], width: int = 620, height: int = 96) -> str:
    if not series:
        return '<div class="muted">no timestamped alerts</div>'
    peak = max(point["count"] for point in series) or 1
    step = width / max(1, len(series) - 1)
    bars = []
    for index, point in enumerate(series):
        bar_height = (point["count"] / peak) * (height - 26)
        x = index * step
        y = height - bar_height - 16
        bars.append(
            '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="1.5" fill="url(#grad)"></rect>'
            % (x, y, max(3.0, step - 3), max(1.5, bar_height))
        )
    axis = (
        '<div class="axis"><span>%s</span><span>peak %d alert%s per bucket</span><span>%s</span></div>'
        % (_esc(labels.get("start", "")), peak, "" if peak == 1 else "s", _esc(labels.get("end", "")))
    )
    return (
        '<svg viewBox="0 0 %d %d" class="spark" preserveAspectRatio="none">'
        '<defs><linearGradient id="grad" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%%" stop-color="#C29A2A"/><stop offset="100%%" stop-color="#8A6A00"/>'
        "</linearGradient></defs>%s</svg>%s" % (width, height, "".join(bars), axis)
    )


def _technique_grid(incidents: List[Dict]) -> str:
    by_tactic: Dict[str, Counter] = defaultdict(Counter)
    for incident in incidents:
        for alert in incident.get("alerts", []):
            for entry in alert.get("mitre", []):
                tactic = entry.get("tactic") or "Other"
                by_tactic[tactic][entry.get("id", "")] += 1
    if not by_tactic:
        return '<div class="muted">no ATT&CK mappings</div>'
    rows = []
    for tactic in TACTIC_ORDER + sorted(set(by_tactic) - set(TACTIC_ORDER)):
        if tactic not in by_tactic:
            continue
        chips = "".join(
            '<span class="tech" title="%s">%s</span>' % (_esc(count), _esc(tech))
            for tech, count in sorted(by_tactic[tactic].items())
        )
        rows.append('<div class="tacrow"><span class="tacname">%s</span><span class="techs">%s</span></div>' % (_esc(tactic), chips))
    return "".join(rows)


def _rule_table(alerts: List[Dict]) -> str:
    counts = Counter()
    for alert in alerts:
        counts[alert["rule_id"]] += 1
    if not counts:
        return '<div class="muted">no alerts</div>'
    peak = max(counts.values())
    rows = []
    for rule_id, count in counts.most_common(8):
        width = (count / peak) * 100
        rows.append(
            '<div class="barrow"><span class="barlabel">%s</span>'
            '<span class="bar"><span style="width:%.0f%%"></span></span>'
            '<span class="barcount">%d</span></div>' % (_esc(rule_id), width, count)
        )
    return "".join(rows)


def _source_table(stats: Dict) -> str:
    sources = stats.get("by_source", {}) or {}
    if not sources:
        return ""
    total = sum(sources.values()) or 1
    rows = []
    for name, count in sorted(sources.items(), key=lambda kv: -kv[1]):
        share = 100.0 * count / total
        rows.append(
            '<div class="barrow"><span class="barlabel">%s</span>'
            '<span class="bar"><span style="width:%.0f%%"></span></span>'
            '<span class="barcount">%d</span></div>' % (_esc(name), share, count)
        )
    return "".join(rows)


def _incident_rows(incidents: List[Dict]) -> str:
    rows = []
    for incident in incidents:
        techniques = ", ".join(incident.get("techniques", [])[:4]) or "-"
        entities = ", ".join(
            "%s=%s" % (k, (v if len(v) <= 34 else v[:31] + "..."))
            for k, v in list(incident.get("entities", {}).items())[:2]
        )
        rows.append(
            '<tr class="inc" data-id="%s" data-sev="%s">'
            '<td><span class="chip %s">%s</span></td>'
            '<td class="mono">%s</td>'
            '<td class="title">%s<div class="sub">%s</div></td>'
            '<td class="mono small">%s</td>'
            '<td>%s</td>'
            '<td class="mono small">%s</td>'
            "</tr>"
            % (
                _esc(incident["incident_id"]),
                _esc(incident["severity"]),
                _esc(incident["severity"]),
                _esc(incident["priority"]),
                _esc(incident["incident_id"]),
                _esc(incident["title"]),
                _esc(entities),
                _esc(techniques),
                _risk_bar(float(incident["risk"])),
                _esc(_fmt_ts(incident.get("last_seen"))),
            )
        )
    return "".join(rows)


def _detail_panels(incidents: List[Dict]) -> str:
    panels = []
    for incident in incidents:
        alerts = incident.get("alerts", [])
        seen_events = {}
        actions = []
        seen_actions = set()
        for alert in alerts:
            for item in alert.get("evidence", []):
                key = (item.get("ts"), (item.get("message") or "")[:120], item.get("host"))
                if key not in seen_events:
                    seen_events[key] = item
            for step in alert.get("response", []):
                if step not in seen_actions:
                    seen_actions.add(step)
                    actions.append("<li>%s</li>" % _esc(step))
        ordered = sorted(
            seen_events.values(),
            key=lambda item: item.get("ts") or "",
        )
        timeline = "".join(
            '<tr><td class="mono small">%s</td><td class="mono small">%s</td><td class="mono small">%s</td><td>%s</td></tr>'
            % (
                _esc(_fmt_ts(item.get("ts"))),
                _esc(item.get("source", "")),
                _esc(item.get("host", "")),
                _esc(quote.sanitize_controls((item.get("message") or "")[:200])[0]),
            )
            for item in ordered[:14]
        )
        evidence = "".join(
            "<pre>%s</pre>%s" % (
                _esc(quote.sanitize_controls((item.get("raw") or item.get("message") or "").strip()[:700])[0]),
                ('<div class="muted small">%s</div>' % _esc(quote.truncation_note(
                    min(700, len((item.get("raw") or "").strip())),
                    int(item.get("raw_chars") or len(item.get("raw") or "")))))
                if int(item.get("raw_chars") or 0) > min(700, len((item.get("raw") or "").strip()))
                else "")
            for item in ordered[:2]
        ) or '<div class="muted">no raw evidence</div>'
        if evidence.startswith("<pre>"):
            evidence += ('<div class="muted small">Values that look like secrets are masked as '
                         '[redacted:N chars]; <code>--no-redact</code> keeps the exact bytes.</div>')
        techniques = "".join(
            '<span class="tech">%s</span>' % _esc(t) for t in incident.get("techniques", [])
        ) or '<span class="muted">none</span>'
        alerts_table = "".join(
            '<tr><td class="mono small">%s</td><td>%s</td><td class="mono small">%d</td><td class="mono small">%.0f</td></tr>'
            % (_esc(a["rule_id"]), _esc(a["title"]), a["count"], a["risk"])
            for a in alerts[:10]
        )
        panels.append(
            '<section class="detail" id="detail-%s">'
            '<header><h2>%s <span class="chip pri-%s">%s</span></h2>'
            '<div class="detailmeta mono small">%s &rarr; %s &middot; %d events &middot; risk %.0f</div>'
            '<button class="close" onclick="closeDetail()">close</button></header>'
            '<div class="detailgrid">'
            '<div><h3>Summary</h3><p class="lede">%s</p>'
            '<h3>Entities</h3><div class="kv">%s</div>'
            '<h3>ATT&amp;CK</h3><div class="techwrap">%s</div>'
            '<h3>Alerts</h3><table class="mini"><thead><tr><th>Rule</th><th>Detection</th><th>Events</th><th>Risk</th></tr></thead><tbody>%s</tbody></table>'
            "</div>"
            '<div><h3>Timeline</h3><table class="mini"><thead><tr><th>Time</th><th>Source</th><th>Host</th><th>Event</th></tr></thead><tbody>%s</tbody></table>'
            "<h3>Evidence</h3>%s"
            "<h3>Recommended actions</h3><ul class=\"actions\">%s</ul>"
            "</div></div></section>"
            % (
                _esc(incident["incident_id"]),
                _esc(incident["title"]),
                _esc(incident["priority"]),
                _esc(incident["priority"]),
                _esc(_fmt_ts(incident.get("first_seen"))),
                _esc(_fmt_ts(incident.get("last_seen"))),
                incident.get("event_count", 0),
                float(incident.get("risk", 0)),
                _esc((alerts[0]["description"] if alerts else "")[:400]),
                "".join(
                    '<span class="kvpair"><b>%s</b> %s</span>' % (_esc(k), _esc(v))
                    for k, v in incident.get("entities", {}).items()
                ),
                techniques,
                alerts_table,
                timeline,
                evidence,
                "".join(actions) or "<li>Review the evidence and confirm whether the activity is expected.</li>",
            )
        )
    return "".join(panels)


def _eval_block(eval_payload: Optional[Dict]) -> str:
    if not eval_payload:
        return ""
    rows = []
    for suite in eval_payload.get("suites", []):
        def _num(value, label):
            return "%s %.3f" % (label, float(value)) if value is not None else "%s n/a" % label

        rows.append(
            '<div class="evalrow"><span class="evalname">%s</span>'
            '<span class="evalnum">%s</span><span class="evalnum">%s</span>'
            '<span class="evalnum">%s</span><span class="evalsub">%s</span></div>'
            % (
                _esc(suite.get("name", "")),
                _num(suite.get("precision"), "P"),
                _num(suite.get("recall"), "R"),
                _num(suite.get("f1"), "F1"),
                _esc(suite.get("detail", "")),
            )
        )
    return (
        '<div class="panel"><h3>Measured on labelled data</h3>%s'
        '<p class="muted small">%s</p></div>'
        % ("".join(rows), _esc(eval_payload.get("note", "")))
    )


def build(run_dir: str, title: str = "LogHawk", eval_path: str = "") -> str:
    with open(os.path.join(run_dir, "run.json"), "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    stats = payload.get("stats", {})
    incidents = payload.get("incidents", [])
    alerts = payload.get("alerts", [])
    meta = payload.get("meta", {})

    eval_payload = None
    candidate = eval_path or os.path.join(run_dir, "..", "..", "eval", "results.json")
    if os.path.exists(candidate):
        try:
            with open(candidate, "r", encoding="utf-8") as handle:
                eval_payload = json.load(handle)
        except (OSError, json.JSONDecodeError):
            eval_payload = None

    severity_counts = Counter(incident["severity"] for incident in incidents)
    p1 = sum(1 for incident in incidents if incident["priority"] == "P1")
    techniques = sorted({t for incident in incidents for t in incident.get("techniques", [])})
    series = _timeline_series(incidents)
    generated = datetime.now().strftime("%d %b %Y %H:%M")

    sev_strip = "".join(
        '<div class="sevbox"><span class="chip %s">%s</span><b>%d</b></div>'
        % (name, name, severity_counts.get(name, 0))
        for name in ("critical", "high", "medium", "low")
    )

    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - triage dashboard</title>
<style>
:root {{
  --bg:#FCFAF3; --panel:#FFFDF7; --panel2:#F7F2E6; --line:#DCD2BC; --text:#141109;
  --muted:#6E6656; --accent:#8A6A00; --critical:#8E3B1F; --high:#A85B12;
  --medium:#B8912A; --low:#6E6656; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg);
  color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; font-size:14px; }}
a {{ color:var(--accent); }}
.top {{ display:flex; align-items:center; justify-content:space-between; padding:22px 28px 10px; }}
.brand {{ display:flex; align-items:center; gap:12px; }}
.logo {{ width:34px; height:34px; border-radius:9px; background:linear-gradient(135deg,#C29A2A,#8A6A00);
  display:grid; place-items:center; font-weight:700; color:#FFFDF7; font-size:17px; }}
h1 {{ font-size:20px; margin:0; letter-spacing:.3px; }}
.tag {{ color:var(--muted); font-size:12px; margin-top:2px; }}
.meta {{ text-align:right; color:var(--muted); font-size:12px; line-height:1.5; }}
.meta b {{ color:var(--text); font-weight:600; }}
.wrap {{ padding:8px 28px 40px; max-width:1500px; margin:0 auto; }}
.kpis {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin:12px 0 16px; }}
.kpi {{ background:linear-gradient(180deg,var(--panel2),var(--panel)); border:1px solid var(--line);
  border-radius:12px; padding:14px 16px; }}
.kpi .n {{ font-size:26px; font-weight:650; letter-spacing:.4px; }}
.kpi .l {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; margin-top:2px; }}
.grid {{ display:grid; grid-template-columns:1.55fr 1fr; gap:14px; align-items:start; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px 18px; margin-bottom:14px; }}
.panel h3 {{ margin:0 0 12px; font-size:12px; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); }}
table {{ width:100%; border-collapse:collapse; }}
th {{ text-align:left; font-size:11px; text-transform:uppercase; letter-spacing:.07em; color:var(--muted);
  padding:6px 8px; border-bottom:1px solid var(--line); font-weight:600; }}
td {{ padding:9px 8px; border-bottom:1px solid #EFE7D5; vertical-align:middle; }}
tr.inc {{ cursor:pointer; }}
tr.inc:hover {{ background:#F7F2E6; }}
.title {{ font-weight:550; }}
.sub {{ color:var(--muted); font-size:11.5px; margin-top:2px; }}
.mono {{ font-family:var(--mono); font-size:12px; }}
.small {{ font-size:11.5px; }}
.chip {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:650;
  text-transform:uppercase; letter-spacing:.05em; }}
.chip.critical {{ background:rgba(240,68,107,.16); color:var(--critical); border:1px solid rgba(240,68,107,.4); }}
.chip.high {{ background:rgba(255,138,61,.14); color:var(--high); border:1px solid rgba(255,138,61,.38); }}
.chip.medium {{ background:rgba(245,196,81,.14); color:var(--medium); border:1px solid rgba(245,196,81,.36); }}
.chip.low {{ background:rgba(76,201,240,.14); color:var(--low); border:1px solid rgba(76,201,240,.36); }}
.chip.pri-P1 {{ background:rgba(240,68,107,.18); color:#ff8ba4; border:1px solid rgba(240,68,107,.55); }}
.chip.pri-P2 {{ background:rgba(255,138,61,.16); color:#ffb27d; border:1px solid rgba(255,138,61,.45); }}
.chip.pri-P3 {{ background:rgba(245,196,81,.13); color:#f5d38a; border:1px solid rgba(245,196,81,.35); }}
.chip.pri-P4 {{ background:rgba(76,201,240,.12); color:#8fd8ea; border:1px solid rgba(76,201,240,.3); }}
.riskbar {{ display:inline-block; width:70px; height:6px; border-radius:4px; background:#EFE7D5; vertical-align:middle; overflow:hidden; }}
.riskfill {{ display:block; height:100%; }}
.risknum {{ font-family:var(--mono); font-size:11.5px; color:var(--muted); margin-left:6px; }}
.spark {{ width:100%; height:96px; display:block; }}
.axis {{ display:flex; justify-content:space-between; color:var(--muted); font-size:10.5px;
  font-family:var(--mono); margin-top:2px; }}
.sevrow {{ display:flex; gap:10px; margin-top:6px; }}
.sevbox {{ display:flex; align-items:center; gap:7px; background:var(--panel2); border:1px solid var(--line);
  border-radius:9px; padding:7px 10px; font-size:12px; }}
.tacrow {{ display:flex; gap:10px; align-items:flex-start; padding:5px 0; border-bottom:1px dashed #EFE7D5; }}
.tacname {{ width:150px; flex:none; color:var(--muted); font-size:11.5px; }}
.techs {{ display:flex; flex-wrap:wrap; gap:5px; }}
.tech {{ font-family:var(--mono); font-size:10.5px; background:#F4EFE2; border:1px solid #DCD2BC;
  color:#3A3222; padding:1px 6px; border-radius:5px; }}
.barrow {{ display:flex; align-items:center; gap:10px; margin:7px 0; font-size:12px; }}
.barlabel {{ width:110px; flex:none; font-family:var(--mono); font-size:11.5px; color:#3A3222; }}
.bar {{ flex:1; height:8px; background:#EFE7D5; border-radius:5px; overflow:hidden; }}
.bar > span {{ display:block; height:100%; background:linear-gradient(90deg,#C29A2A,#8A6A00); }}
.barcount {{ width:44px; text-align:right; font-family:var(--mono); font-size:11.5px; color:var(--muted); }}
.evalrow {{ display:flex; gap:12px; align-items:baseline; padding:7px 0; border-bottom:1px dashed #EFE7D5; }}
.evalname {{ width:180px; font-weight:600; }}
.evalnum {{ font-family:var(--mono); font-size:12px; color:var(--accent); }}
.evalsub {{ color:var(--muted); font-size:11.5px; }}
.detail {{ display:none; position:fixed; inset:4% 6% auto 6%; max-height:88vh; overflow:auto; z-index:20;
  background:#FFFDF7; border:1px solid #DCD2BC; border-radius:14px; padding:22px 24px;
  box-shadow:0 24px 70px rgba(20,17,9,.18); }}
.detail.open {{ display:block; }}
.detail header {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; }}
.detail h2 {{ font-size:17px; margin:0; }}
.detailmeta {{ color:var(--muted); margin:6px 0 0; }}
.detail h3 {{ margin:16px 0 8px; font-size:11px; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); }}
.detailgrid {{ display:grid; grid-template-columns:1fr 1.2fr; gap:24px; }}
.close {{ background:#F4EFE2; color:var(--text); border:1px solid var(--line); border-radius:8px;
  padding:5px 12px; cursor:pointer; font-size:12px; }}
pre {{ background:#F4EFE2; border:1px solid var(--line); border-radius:8px; padding:10px 12px;
  font-family:var(--mono); font-size:11.5px; white-space:pre-wrap; color:#3A3222; }}
.mini th, .mini td {{ padding:6px 7px; }}
.kv {{ display:flex; flex-wrap:wrap; gap:8px; }}
.kvpair {{ background:#F4EFE2; border:1px solid var(--line); border-radius:7px; padding:4px 9px; font-size:12px; }}
.kvpair b {{ color:var(--muted); font-weight:600; margin-right:5px; }}
.actions li {{ margin:4px 0; }}
.lede {{ color:#3A3222; line-height:1.55; margin:0; }}
.muted {{ color:var(--muted); }}
.footer {{ color:var(--muted); font-size:11.5px; padding:6px 28px 30px; max-width:1500px; margin:0 auto; }}
.filters {{ display:flex; gap:6px; margin-bottom:10px; }}
.filters button {{ background:#F4EFE2; color:var(--muted); border:1px solid var(--line); border-radius:999px;
  padding:4px 11px; font-size:11.5px; cursor:pointer; }}
.filters button.active {{ color:#FFFDF7; background:var(--accent); border-color:var(--accent); font-weight:650; }}
@media (max-width:1100px) {{ .grid {{ grid-template-columns:1fr; }} .kpis {{ grid-template-columns:repeat(2,1fr); }}
  .detailgrid {{ grid-template-columns:1fr; }} .detail {{ inset:2% 2% auto 2%; }} }}
</style></head><body>
<div class="top">
  <div class="brand"><div class="logo">LH</div>
    <div><h1>{title}</h1><div class="tag">SOC log triage engine &middot; alert queue, ATT&amp;CK mapping, incident tickets</div></div>
  </div>
  <div class="meta">generated {generated}<br>
    <b>{files}</b> files &middot; <b>{events}</b> events &middot; <b>{rules}</b> rules &middot; <b>{elapsed}s</b> triage time on this machine
  </div>
</div>
<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="n">{events}</div><div class="l">events triaged</div></div>
    <div class="kpi"><div class="n">{nalerts}</div><div class="l">alerts raised</div></div>
    <div class="kpi"><div class="n">{ninc}</div><div class="l">incidents</div></div>
    <div class="kpi"><div class="n" style="color:var(--critical)">{p1}</div><div class="l">P1 to triage</div></div>
    <div class="kpi"><div class="n">{ntech}</div><div class="l">ATT&amp;CK techniques</div></div>
  </div>
  <div class="grid">
    <div>
      <div class="panel">
        <h3>Triage queue</h3>
        <div class="filters">
          <button class="active" onclick="filterRows(this,'all')">all</button>
          <button onclick="filterRows(this,'critical')">critical</button>
          <button onclick="filterRows(this,'high')">high</button>
          <button onclick="filterRows(this,'medium')">medium</button>
          <button onclick="filterRows(this,'low')">low</button>
        </div>
        <table id="queue"><thead><tr><th>Pri</th><th>Incident</th><th>What happened</th><th>ATT&amp;CK</th><th>Risk</th><th>Last seen</th></tr></thead>
        <tbody>{rows}</tbody></table>
      </div>
      <div class="panel"><h3>Alerts over time</h3>{spark}</div>
    </div>
    <div>
      <div class="panel"><h3>Severity mix</h3><div class="sevrow">{sevstrip}</div></div>
      <div class="panel"><h3>ATT&amp;CK coverage hit</h3>{techgrid}</div>
      <div class="panel"><h3>Top detections</h3>{ruletable}</div>
      <div class="panel"><h3>Log sources</h3>{sourcetable}</div>
    </div>
  </div>
  {evalblock}
</div>
<div class="footer">LogHawk {version} &middot; every alert above comes from real public log data, not generated events.
  Rules and evaluation method are in the repository README.</div>
{panels}
<script>
function openDetail(id, remember) {{
  document.querySelectorAll('.detail').forEach(function (el) {{ el.classList.remove('open'); }});
  var el = document.getElementById('detail-' + id);
  if (!el) {{ return false; }}
  el.classList.add('open'); el.scrollTop = 0;
  if (remember) {{ location.hash = id; }}
  return true;
}}
function closeDetail() {{
  document.querySelectorAll('.detail').forEach(function (el) {{ el.classList.remove('open'); }});
  if (location.hash) {{ location.hash = ''; }}
}}
document.querySelectorAll('tr.inc').forEach(function (row) {{
  row.addEventListener('click', function () {{ openDetail(row.dataset.id, true); }});
}});
function filterRows(btn, sev) {{
  document.querySelectorAll('.filters button').forEach(function (b) {{ b.classList.remove('active'); }});
  btn.classList.add('active');
  document.querySelectorAll('tr.inc').forEach(function (row) {{
    row.style.display = (sev === 'all' || row.dataset.sev === sev) ? '' : 'none';
  }});
}}
document.addEventListener('keydown', function (event) {{ if (event.key === 'Escape') closeDetail(); }});
var wanted = decodeURIComponent(location.hash.slice(1));
if (wanted.length > 0) {{ openDetail(wanted); }}
</script>
</body></html>
""".format(
        title=_esc(title),
        generated=generated,
        files=len(meta.get("inputs", []) or stats.get("files", [])),
        events=stats.get("events", 0),
        rules=meta.get("rules", 0),
        elapsed=stats.get("elapsed_seconds", 0),
        nalerts=len(alerts),
        ninc=len(incidents),
        p1=p1,
        ntech=len(techniques),
        rows=_incident_rows(incidents),
        spark=_spark(series, _timeline_labels(incidents)),
        sevstrip=sev_strip,
        techgrid=_technique_grid(incidents),
        ruletable=_rule_table(alerts),
        sourcetable=_source_table(stats),
        evalblock=_eval_block(eval_payload),
        panels=_detail_panels(incidents),
        version=_esc(__import__("loghawk").__version__),
    )
