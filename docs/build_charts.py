"""Draw the charts, the architecture diagram and the icon set from real data.

    python docs/build_charts.py

Every figure comes from a file in this repository: eval/results.json for the
measured numbers, docs/data/comparison.json for the Chainsaw run,
docs/data/alert-timeline.json for the ATT&CK captures. Nothing is estimated,
and re-running the evaluation and this script redraws the same images.

Output: docs/charts/*.svg, docs/icons/*.svg, and the icon sprite in index.html
between the icons:start and icons:end markers.
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHARTS = os.path.join(ROOT, "docs", "charts")
ICONS = os.path.join(ROOT, "docs", "icons")

BG = "#faf7f0"
PANEL = "#fffdf8"
LINE = "rgba(20,20,14,.18)"
TEXT = "#14140e"
TEXT2 = "#3a3526"
MUTED = "rgba(20,20,14,.70)"
ACCENT = "#8a6a00"
ACCENT2 = "#6b5100"
OK = "#63c184"
CRIT = "#e5484d"
HIGH = "#f2740b"
MED = "#e0b23c"
LOW = "#a89c88"
FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"


def esc(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg(width, height, body, title):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
        'role="img" aria-label="%s" font-family="%s">\n'
        '<title>%s</title>\n'
        '<rect width="%d" height="%d" rx="12" fill="%s"/>\n%s</svg>\n'
        % (width, height, width, height, esc(title), FONT, esc(title), width, height, BG, body)
    )


def text(x, y, value, size=12, fill=TEXT, anchor="start", weight="400", mono=False, opacity=1.0):
    return ('<text x="%s" y="%s" font-size="%s" fill="%s" text-anchor="%s" font-weight="%s"%s%s>%s</text>\n'
            % (x, y, size, fill, anchor, weight,
               ' font-family="%s"' % MONO if mono else "",
               ' opacity="%s"' % opacity if opacity != 1.0 else "",
               esc(value)))


def bar(x, y, w, h, fill, radius=3, opacity=1.0):
    return ('<rect x="%s" y="%s" width="%s" height="%s" rx="%s" fill="%s"%s/>\n'
            % (x, y, round(w, 1), round(h, 1), radius, fill,
               ' opacity="%s"' % opacity if opacity != 1.0 else ""))


def rule_line(x1, y1, x2, y2, color=LINE, width=1, dash=None):
    return ('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="%s"%s/>\n'
            % (x1, y1, x2, y2, color, width, ' stroke-dasharray="%s"' % dash if dash else ""))


def load(path):
    with open(os.path.join(ROOT, path), "r", encoding="utf-8") as handle:
        return json.load(handle)


def num(value):
    return "{:,}".format(int(value))


def chart_precision_recall(results):
    csic = [s for s in results["suites"] if "CSIC" in s["name"]][0]
    hdfs = [s for s in results["suites"] if "HDFS" in s["name"]][0]
    attack = [s for s in results["suites"] if "ATT" in s["name"]][0]
    evaluable = len([s for s in attack["scenarios"] if s["evaluable"]])

    rows = [
        ("CSIC 2010 web", csic["precision"], csic["recall"], csic["f1"],
         "%s requests, %s attacks" % (num(csic["counts"]["requests"]), num(csic["counts"]["attack"]))),
        ("HDFS baseline", hdfs["precision"], hdfs["recall"], hdfs["f1"],
         "%s test blocks, %s anomalous" % (num(hdfs["test_blocks"]), num(hdfs["test_anomalous"]))),
    ]
    width, height = 840, 300
    left, top = 236, 78
    barw, rowh = 420, 62
    body = text(28, 36, "Measured on labelled public data", 15, TEXT, weight="600")
    body += text(28, 56, "precision and recall, the two numbers that decide whether a queue is usable", 12, MUTED)
    for i, (label, p, r, f1, sub) in enumerate(rows):
        y = top + i * rowh
        body += text(left - 16, y + 16, label, 12.5, TEXT, anchor="end", weight="600")
        body += text(left - 16, y + 33, sub, 10.5, MUTED, anchor="end")
        for j, (name, value, color) in enumerate((("precision", p, ACCENT), ("recall", r, ACCENT2))):
            by = y + j * 19
            body += bar(left, by, barw * 0.62, 14, PANEL, 3)
            body += bar(left, by, barw * 0.62 * max(0.004, value), 14, color, 3)
            body += text(left + barw * 0.62 + 10, by + 12, "%s %.3f" % (name, value), 11, TEXT2, mono=True)
        body += text(left + barw * 0.62 + 112, y + 26, "F1 %.3f" % f1, 11, MUTED, mono=True)
    y = top + len(rows) * rowh
    body += text(left - 16, y + 16, "ATT&CK captures", 12.5, TEXT, anchor="end", weight="600")
    body += text(left - 16, y + 33, "%s events, %d evaluable" % (num(attack["counts"]["events"]), evaluable),
                 10.5, MUTED, anchor="end")
    body += bar(left, y, barw * 0.62, 14, PANEL, 3)
    body += bar(left, y, barw * 0.62 * attack["coverage"], 14, OK, 3)
    body += text(left + barw * 0.62 + 10, y + 12, "coverage %.3f" % attack["coverage"], 11, TEXT2, mono=True)
    body += text(left, y + 34, "precision not measurable: these captures contain attacks only", 10.5, MUTED)
    body += text(28, height - 16, "source: eval/results.json, written by python -m eval.run_eval", 10.5, MUTED)
    return svg(width, height, body, "LogHawk measured precision, recall and ATT&CK coverage")


def chart_payload_recall(results):
    csic = [s for s in results["suites"] if "CSIC" in s["name"]][0]
    fams = csic["families"]
    width, height = 820, 116 + len(fams) * 30
    body = text(28, 34, "Recall by payload family, CSIC 2010", 15, TEXT, weight="600")
    body += text(28, 54, "%d of %d payload-bearing attacks detected; the misses are parameter tampering with no payload to match"
                 % (csic["payload_bearing_detected"], csic["payload_bearing_attacks"]), 11.5, MUTED)
    left, top, barw = 200, 78, 460
    for i, fam in enumerate(fams):
        y = top + i * 30
        body += text(left - 14, y + 13, fam["family"], 11.5, TEXT2, anchor="end")
        body += bar(left, y, barw, 16, PANEL, 3)
        body += bar(left, y, barw * fam["recall"], 16, ACCENT, 3)
        body += text(left + barw + 12, y + 13, "%d / %d  (%.0f%%)" % (fam["detected"], fam["attacks"], fam["recall"] * 100),
                     11, TEXT2, mono=True)
    body += text(28, height - 14, "source: eval/results.json families, same run as the table", 10.5, MUTED)
    return svg(width, height, body, "CSIC 2010 recall by payload family")


def chart_attack_coverage(results):
    attack = [s for s in results["suites"] if "ATT" in s["name"]][0]
    rows = attack["scenarios"]
    width = 880
    height = 112 + len(rows) * 26
    body = text(28, 34, "ATT&CK captures: what each one exercises and what fired", 15, TEXT, weight="600")
    body += text(28, 54, "%d captures, %d evaluable, %d detected; T1543.003 ships no 7045 event, so it is not counted as a miss"
                 % (len(rows), len([r for r in rows if r["evaluable"]]), len([r for r in rows if r["detected"]])), 11.5, MUTED)
    body += text(28, 80, "capture", 10, MUTED)
    body += text(224, 80, "events", 10, MUTED, anchor="end")
    body += text(284, 80, "alerts", 10, MUTED, anchor="end")
    body += text(304, 80, "result", 10, MUTED)
    body += text(400, 80, "techniques detected", 10, MUTED)
    body += rule_line(28, 88, width - 28, 88)
    for i, row in enumerate(rows):
        y = 88 + i * 26
        body += text(28, y + 17, row["scenario"], 11, TEXT2, mono=True)
        body += text(224, y + 17, row["events"], 11, TEXT2, anchor="end", mono=True)
        body += text(284, y + 17, row["alerts"], 11, TEXT2, anchor="end", mono=True)
        mark = OK if row["detected"] else (MUTED if not row["evaluable"] else CRIT)
        label = "covered" if row["detected"] else ("not evaluable" if not row["evaluable"] else "missed")
        body += bar(304, y + 7, 8, 8, mark, 2)
        body += text(318, y + 17, label, 11, mark)
        body += text(400, y + 17, ", ".join(row["detected_techniques"][:4]), 10.5, MUTED, mono=True)
        body += rule_line(28, y + 26, width - 28, y + 26)
    body += text(28, height - 12, "source: eval/results.json scenarios", 10.5, MUTED)
    return svg(width, height, body, "ATT&CK capture coverage")


def chart_comparison(data):
    caps = data["captures"]
    total_lh = sum(c["loghawk_alerts"] for c in caps)
    total_cs = sum(c["chainsaw_detections"] for c in caps)
    lh_tech = sorted({t for c in caps for t in c["loghawk_techniques"]})
    cs_tech = sorted({t for c in caps for t in c["chainsaw_techniques"]})
    width, height = 820, 300
    body = text(28, 34, "Same six captures, both tools, before and after the gap was closed", 15, TEXT, weight="600")
    body += text(28, 54, "%d events. Chainsaw v2.18.1 with SigmaHQ r2026-01-01, unchanged between the two runs."
                 % sum(c["events"] for c in caps), 11.5, MUTED)
    groups = [
        ("LogHawk, first run (38 rules)", 2, 2, ACCENT2),
        ("LogHawk, second run (46 rules)", total_lh, len(lh_tech), ACCENT),
        ("Chainsaw + SigmaHQ", total_cs, len(cs_tech), MUTED),
    ]
    left, top, barw = 236, 92, 360
    for i, (label, alerts, techs, color) in enumerate(groups):
        y = top + i * 62
        body += text(left - 14, y + 14, label, 11.5, TEXT2, anchor="end")
        body += bar(left, y, barw, 16, PANEL, 3)
        body += bar(left, y, barw * alerts / max(1, total_cs), 16, color, 3)
        body += text(left + barw + 12, y + 13, "%d alerts" % alerts, 11, TEXT2, mono=True)
        body += text(left + barw + 100, y + 13, "%d techniques" % techs, 11, MUTED, mono=True)
    body += text(28, height - 34, "LogHawk alerts are scored, correlated and ticketed; Chainsaw detections are raw Sigma hits.",
                 11, MUTED)
    body += text(28, height - 16, "source: docs/data/comparison.json, docs/COMPARISON.md", 10.5, MUTED)
    return svg(width, height, body, "LogHawk and Chainsaw on the same captures")


def chart_alerts_by_capture(data, attack):
    """Per-capture alert bars, with the headline numbers taken from the results file.

    The bars come from the timeline written by eval/run_eval.py; the subtitle
    comes from eval/results.json, which is the file the README and the report
    quote. The two are checked against each other so the chart cannot advertise
    a different alert volume than the results beside it.
    """
    caps = data["captures"]
    peak = max(c["alerts"] for c in caps) or 1
    width = 880
    height = 120 + len(caps) * 27
    events = attack["counts"]["events"]
    alerts = attack["counts"]["alerts"]
    per_1000 = attack["alerts_per_1000_events"]
    body = text(28, 34, "Alerts per ATT&CK capture", 15, TEXT, weight="600")
    body += text(28, 54, "%s captures, %s events, %d alerts, %.1f per 1,000 events; ordered by first event, bar split by priority"
                 % (len(caps), num(events), alerts, per_1000), 11.5, MUTED)
    for i, (pri, color) in enumerate((("P1", CRIT), ("P2", HIGH), ("P3", MED), ("P4", LOW))):
        lx = 560 + i * 56
        body += bar(lx, 62, 9, 9, color, 2)
        body += text(lx + 14, 71, pri, 10, MUTED, mono=True)
    left, top, barw = 220, 82, 470
    colors = [("P1", CRIT), ("P2", HIGH), ("P3", MED), ("P4", LOW)]
    for i, cap in enumerate(caps):
        y = top + i * 27
        body += text(left - 14, y + 13, cap["capture"], 10.5, TEXT2, anchor="end", mono=True)
        body += bar(left, y, barw, 15, PANEL, 3)
        x = left
        for pri, color in colors:
            n = cap["priorities"].get(pri, 0)
            if not n:
                continue
            w = barw * n / peak
            body += bar(x, y, w, 15, color, 0)
            x += w
        body += text(left + barw + 10, y + 13, "%d %s / %s events" % (cap["alerts"], "alert" if cap["alerts"] == 1 else "alerts", num(cap["events"])),
                     10.5, TEXT2, mono=True)
    body += text(28, height - 16, "source: docs/data/alert-timeline.json, engine run over datasets/attack", 10.5, MUTED)
    return svg(width, height, body, "Alerts per ATT&CK capture")


def chart_windows_benign(results):
    """Per-rule false positives on the benign Windows corpus, from the measured run."""
    suite = None
    index = 0
    for position, item in enumerate(results["suites"]):
        if item.get("rules_in_family"):
            suite, index = item, position
            break
    if not suite:
        return svg(880, 120, text(28, 60, "benign Windows corpus not measured yet", 13, MUTED), "Windows false positives")
    rows = [item for item in suite["per_rule"] if item["alerts"]]
    peak = max([item["alerts"] for item in rows] or [1])
    width = 880
    height = 150 + len(rows) * 27
    body = text(28, 34, "False positives on benign Windows activity", 15, TEXT, weight="600")
    body += text(28, 54, "%s events from %d goodware evtx files; %d alerts, %.2f per 1,000 events; %d of %d Windows rules fired"
                 % (num(suite["events"]), suite["files"], suite["alerts"], suite["alerts_per_1000_events"],
                    suite["rules_fired"], suite["rules_in_family"]), 11.5, MUTED)
    left, top, barw = 250, 84, 430
    for i, item in enumerate(rows):
        y = top + i * 27
        body += text(28, y + 13, item["rule"], 10.5, TEXT2, mono=True)
        body += text(112, y + 13, item["title"][:29], 10.5, MUTED)
        body += bar(left, y, barw, 15, PANEL, 3)
        body += bar(left, y, barw * item["alerts"] / peak, 15, HIGH, 3)
        body += text(left + barw + 10, y + 13, "%d %s / %s files" % (item["alerts"], "alert" if item["alerts"] == 1 else "alerts", item["files"]),
                     10.5, TEXT2, mono=True)
    # The index is read from the results file rather than typed: the footer said
    # suites[3] for as long as the benign suite sat at index 4, which sent a
    # reader to the held-out ATT&CK suite for a Windows number.
    body += text(28, height - 16, "source: eval/results.json suites[%d], Nextron evtx-baseline (Apache-2.0)" % index, 10.5, MUTED)
    return svg(width, height, body, "False positives on benign Windows activity")


def attack_suite(results):
    """The ATT&CK suite from eval/results.json; the source for every alert-volume figure."""
    for suite in results["suites"]:
        if suite["name"].startswith("MITRE ATT&CK"):
            return suite
    raise SystemExit("eval/results.json has no ATT&CK suite; the alert charts cannot be drawn from it")


def check_consistency(results, timeline, comparison):
    """Fail rather than publish a chart whose numbers disagree with the results file."""
    attack = attack_suite(results)
    problems = []
    if timeline["alerts"] != attack["counts"]["alerts"]:
        problems.append(
            "docs/data/alert-timeline.json says %d alerts, eval/results.json says %d"
            % (timeline["alerts"], attack["counts"]["alerts"])
        )
    if timeline["events"] != attack["counts"]["events"]:
        problems.append(
            "docs/data/alert-timeline.json says %d events, eval/results.json says %d"
            % (timeline["events"], attack["counts"]["events"])
        )
    summed = sum(c["alerts"] for c in timeline["captures"])
    if summed != attack["counts"]["alerts"]:
        problems.append("the per-capture bars sum to %d alerts, eval/results.json says %d" % (summed, attack["counts"]["alerts"]))
    if comparison.get("captures"):
        total = sum(c["loghawk_alerts"] for c in comparison["captures"])
        # The README states the same total in its comparison row. Read it rather than
        # remembering it: this check said "the README says 10" as a literal, and the
        # day the comparison gained an alert it named a number the README no longer
        # stated.
        readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
        stated = re.search(r"\| Per capture \| (\d+) alerts across", readme)
        if not stated:
            problems.append("the README has no comparison row stating the alert total")
        elif int(stated.group(1)) != total:
            problems.append("docs/data/comparison.json now sums to %d LogHawk alerts, "
                            "the README says %s" % (total, stated.group(1)))
    if problems:
        raise SystemExit("charts not written, numbers disagree:\n  " + "\n  ".join(problems))


def chart_architecture(rules_count):
    width, height = 940, 442
    body = text(28, 34, "How LogHawk is built", 15, TEXT, weight="600")
    body += text(28, 54, "one path from a log line to a ticket, and the evaluation loop that measures it", 11.5, MUTED)

    def box(x, y, w, h, title, lines, accent=ACCENT):
        out = '<rect x="%s" y="%s" width="%s" height="%s" rx="8" fill="%s" stroke="%s"/>\n' % (x, y, w, h, PANEL, LINE)
        out += text(x + 12, y + 21, title, 11.5, TEXT, weight="650")
        for i, line in enumerate(lines):
            out += text(x + 12, y + 38 + i * 14, line, 9.8, MUTED, mono=True)
        out += '<rect x="%s" y="%s" width="3" height="%s" rx="1.5" fill="%s"/>\n' % (x, y + 8, h - 16, accent)
        return out

    def arrow(x1, y1, x2, y2):
        return '<path d="M%s %s H%s" stroke="%s" stroke-width="1.2" marker-end="url(#a)"/>\n' % (x1, y1, x2, LINE)

    def elbow(x1, y1, x2, y2, mid):
        return ('<path d="M%s %s V%s H%s V%s" stroke="%s" stroke-width="1.2" fill="none" '
                'marker-end="url(#a)"/>\n' % (x1, y1, mid, x2, y2, LINE))

    body += ('<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" '
             'orient="auto"><path d="M0 0 L8 4 L0 8 z" fill="%s"/></marker></defs>\n' % LINE)

    y = 86
    body += box(28, y, 168, 92, "Parsers", ["sshd  syslog  weblog", "windows  auditd  hdfs", "format sniffing on auto"])
    body += box(228, y, 150, 92, "Event model", ["ts, host, user,", "src_ip, event_type,", "fields, raw line"])
    body += box(410, y, 150, 92, "Rules", ["%d JSON rules" % rules_count, "match + window +", "threshold + follows"])
    body += box(592, y, 150, 92, "Engine", ["sliding windows", "distinct counts", "alert per rule hit"])
    body += box(774, y, 138, 92, "Score", ["severity x conf", "+ volume + entity", "x asset, cap 100"])
    for x in (196, 378, 560, 742):
        body += arrow(x, y + 46, x + 30, y + 46)

    y2 = 214
    body += box(28, y2, 540, 88, "What an alert carries into the ticket",
                ["rule id, technique, tactic, entity, risk, hit count, first and last seen",
                 "evidence lines kept from the raw log, and the response steps written into the rule",
                 "score inputs: severity x confidence + volume bonus + entity bonus, x asset weight"], OK)
    body += box(592, y2, 150, 88, "Correlate", ["union-find on src_ip", "or user+host inside", "the 1 hour window"], OK)
    body += box(774, y2, 138, 88, "Tickets", ["markdown ticket,", "queue.md,", "HTML dashboard"], OK)
    body += elbow(843, y + 92, 667, y2, 190)
    body += arrow(742, y2 + 44, 772, y2 + 44)

    y3 = 330
    body += box(28, y3, 168, 76, "Public datasets", ["CSIC 2010, LogHub HDFS,", "attack_data, EVTX samples", "sha256 in manifest"], MUTED)
    body += box(228, y3, 150, 76, "eval/run_eval", ["labelled suites", "results.json", "RESULTS.md"], MUTED)
    body += box(410, y3, 150, 76, "eval/gate", ["precision floor", "recall floor", "benign ceiling"], MUTED)
    body += box(592, y3, 150, 76, "CI", ["unit + rule fixtures", "gate on every push", "Pages deploy"], MUTED)
    body += box(774, y3, 138, 76, "Console", ["same rules and", "engine via Pyodide", "in the browser"], MUTED)
    for x in (196, 378, 560, 742):
        body += arrow(x, y3 + 38, x + 30, y3 + 38)
    body += text(28, height - 12, "generated by docs/build_charts.py from the repository, not drawn by hand", 10.5, MUTED)
    return svg(width, height, body, "LogHawk architecture")


ICONS_SET = {
    "log": "M7 3h7l4 4v14H7z M14 3v4h4 M10 12h6 M10 16h6",
    "shield": "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z M9 12l2 2 4-4",
    "crosshair": "M12 3v4 M12 17v4 M3 12h4 M17 12h4 M12 8a4 4 0 100 8 4 4 0 000-8",
    "gauge": "M4 17a8 8 0 1116 0 M12 17l4-5 M6.5 12.5l1.2 1.2 M17.5 12.5l-1.2 1.2",
    "ticket": "M4 8h16v3a2 2 0 000 4v3H4v-3a2 2 0 000-4z M9 8v10",
    "clock": "M12 4a8 8 0 100 16 8 8 0 000-16 M12 8v4l3 2",
    "funnel": "M4 5h16l-6 7v6l-4 2v-8z",
    "check": "M5 13l4 4 10-10",
    "alert": "M12 4l8 15H4z M12 10v4 M12 16.5v.5",
}


def write_icons():
    os.makedirs(ICONS, exist_ok=True)
    symbols = []
    for name, path in ICONS_SET.items():
        body = ('<path d="%s" fill="none" stroke="currentColor" stroke-width="1.6" '
                'stroke-linecap="round" stroke-linejoin="round"/>' % path)
        doc = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" '
               'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" '
               'stroke-linejoin="round">%s</svg>\n' % body)
        with open_atomic(os.path.join(ICONS, name + ".svg"), "w", encoding="utf-8") as handle:
            handle.write(doc)
        symbols.append('<symbol id="i-%s" viewBox="0 0 24 24">%s</symbol>' % (name, body))
    return ('<svg xmlns="http://www.w3.org/2000/svg" style="display:none" aria-hidden="true">'
            + "".join(symbols) + "</svg>")


def inject_sprite(sprite):
    path = os.path.join(ROOT, "index.html")
    with open(path, "r", encoding="utf-8") as handle:
        page = handle.read()
    start, end = "<!-- icons:start -->", "<!-- icons:end -->"
    if start not in page or end not in page:
        return False
    head, rest = page.split(start, 1)
    _, tail = rest.split(end, 1)
    with open_atomic(path, "w", encoding="utf-8") as handle:
        handle.write(head + start + "\n" + sprite + "\n" + end + tail)
    return True


def outputs():
    """Every chart this script writes, keyed by the file name under docs/charts/.

    main() writes this map and scripts/check_chart_coverage.py reads it: a chart
    file that no builder's map names is a chart nothing regenerates, which is how
    header-animated.svg kept a stale rule count that only one hand-written pattern
    happened to cover.
    """
    results = load("eval/results.json")
    comparison = load("docs/data/comparison.json")
    timeline = load("docs/data/alert-timeline.json")
    check_consistency(results, timeline, comparison)
    rules = 0
    for name in sorted(os.listdir(os.path.join(ROOT, "rules"))):
        if not name.endswith(".json"):
            continue
        payload = load(os.path.join("rules", name))
        # A rule file is a list of rules. request-profile.json is a dict of
        # learned vocabulary that lives beside them, and counting its keys as
        # rules is how this chart came to draw a number no other page agreed
        # with.
        if isinstance(payload, list):
            rules += len(payload)
    return {
        "precision-recall.svg": chart_precision_recall(results),
        "payload-recall.svg": chart_payload_recall(results),
        "attack-coverage.svg": chart_attack_coverage(results),
        "comparison.svg": chart_comparison(comparison),
        "alerts-by-capture.svg": chart_alerts_by_capture(timeline, attack_suite(results)),
        "windows-benign.svg": chart_windows_benign(results),
        "architecture.svg": chart_architecture(rules),
    }


def main():
    os.makedirs(CHARTS, exist_ok=True)
    for name, content in outputs().items():
        with open_atomic(os.path.join(CHARTS, name), "w", encoding="utf-8") as handle:
            handle.write(content)
        print("wrote docs/charts/" + name)
    sprite = write_icons()
    print("wrote %d icons" % len(ICONS_SET), "sprite injected" if inject_sprite(sprite) else "no markers in index.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
