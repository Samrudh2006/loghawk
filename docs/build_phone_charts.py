#!/usr/bin/env python3
"""Draw the phone-width version of every chart the landing page shows.

A chart drawn for an 820-940px column and then rendered into a 390px one arrives
at about a third of its size: a 12.5px label lands near 4px, so the evidence is a
grey shape. Every check the page had passed on that - the file loads, naturalWidth
is right, it renders at a non-zero size, contrast is fine, nothing overflows - and
a phone reader still cannot read the number.

So each chart is drawn twice from the same data: the wide one for the desktop
column, and this one for one column at a time. Nothing here is a picture of a
chart: the same eval/results.json keys and the same recorded stdout feed both.

    python3 docs/build_phone_charts.py

Writes docs/charts/<name>-390.svg for every chart index.html serves.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHARTS = os.path.join(ROOT, "docs", "charts")

BG = "#faf7f0"
PANEL = "#fffdf8"
LINE = "rgba(20,20,14,.18)"
TEXT = "#14140e"
TEXT2 = "#3a3526"
MUTED = "rgba(20,20,14,.70)"
ACCENT = "#8a6a00"
ACCENT2 = "#6b5100"
OK = "#63c184"
FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"

DARK = "#171410"
DARK_TEXT = "#d3c8b6"
DARK_TEXT2 = "#f5f0e7"
DARK_MUTED = "#b2a48e"
DARK_ACCENT = "#f0a726"

W = 390
M = 16
CW = W - 2 * M
# Nothing on a phone chart is drawn below this, so no label arrives smaller than
# a reader can resolve. check_phone_charts.py enforces it on the files.
MIN_FONT = 9.8


def esc(value):
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg(height, body, title):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
        'role="img" aria-label="%s" font-family="%s">\n<title>%s</title>\n'
        '<rect width="%d" height="%d" rx="12" fill="%s"/>\n%s</svg>\n'
        % (W, height, W, height, esc(title), FONT, esc(title), W, height, BG, body)
    )


def t(x, y, value, size=11, fill=TEXT, anchor="start", weight="400", mono=False):
    return ('<text x="%s" y="%s" font-size="%s" fill="%s" text-anchor="%s" font-weight="%s"%s>%s</text>\n'
            % (x, y, size, fill, anchor, weight, ' font-family="%s"' % MONO if mono else "", esc(value)))


def bar(x, y, w, h, fill, radius=3):
    return '<rect x="%s" y="%s" width="%s" height="%s" rx="%s" fill="%s"/>\n' % (
        x, y, round(w, 1), h, radius, fill)


def rule_line(x1, y1, x2, y2):
    return '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="1"/>\n' % (
        x1, y1, x2, y2, LINE)


def load(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as handle:
        return json.load(handle)


def num(value):
    return "{:,}".format(int(value))


def suite(results, word):
    return [s for s in results["suites"] if word in s["name"]][0]


def rules_count():
    """Rules are the objects in rules/*.json lists, not the keys of the profile."""
    total = 0
    for name in sorted(os.listdir(os.path.join(ROOT, "rules"))):
        if not name.endswith(".json"):
            continue
        payload = load(os.path.join("rules", name))
        if isinstance(payload, list):
            total += len(payload)
    return total


# ---------------------------------------------------------------------------
# One chart per function, each laid out for a single 358px column.
# ---------------------------------------------------------------------------

def precision_recall(results):
    csic, hdfs, attack = suite(results, "CSIC"), suite(results, "HDFS"), suite(results, "ATT")
    evaluable = len([s for s in attack["scenarios"] if s["evaluable"]])
    rows = [
        ("CSIC 2010 web",
         "%s requests, %s attacks" % (num(csic["counts"]["requests"]), num(csic["counts"]["attack"])),
         [("precision", csic["precision"], ACCENT), ("recall", csic["recall"], ACCENT2)],
         "F1 %.3f" % csic["f1"]),
        ("HDFS baseline",
         "%s test blocks, %s anomalous" % (num(hdfs["test_blocks"]), num(hdfs["test_anomalous"])),
         [("precision", hdfs["precision"], ACCENT), ("recall", hdfs["recall"], ACCENT2)],
         "F1 %.3f" % hdfs["f1"]),
        ("ATT&CK captures",
         "%s events, %d evaluable" % (num(attack["counts"]["events"]), evaluable),
         [("coverage", attack["coverage"], OK)],
         "precision not measurable: attacks only"),
    ]
    row_h = [30 + len(bars) * 26 + 16 for _, _, bars, _ in rows]
    height = 70 + sum(row_h) + 30
    body = t(M, 26, "Measured on labelled public data", 13.5, TEXT, weight="600")
    body += t(M, 44, "precision and recall, the two numbers that decide a queue", 10.5, MUTED)
    y = 70
    for (label, sub, bars, foot), h in zip(rows, row_h):
        body += t(M, y, label, 12, TEXT, weight="600")
        body += t(M, y + 15, sub, 10, MUTED)
        for i, (name, value, colour) in enumerate(bars):
            by = y + 24 + i * 26
            body += t(M, by + 8, "%s %.3f" % (name, value), 10.5, TEXT2, mono=True)
            body += bar(M, by + 13, CW, 8, PANEL)
            body += bar(M, by + 13, max(3, CW * value), 8, colour)
        body += t(M, y + h - 4, foot, MIN_FONT, MUTED)
        if h is not row_h[-1]:
            body += rule_line(M, y + h - 0.5, W - M, y + h - 0.5)
        y += h
    body += t(M, height - 10, "source: eval/results.json, written by python -m eval.run_eval", MIN_FONT, MUTED)
    return svg(height, body, "LogHawk measured precision, recall and ATT&CK coverage")


def payload_recall(results):
    csic = suite(results, "CSIC")
    fams = csic["families"]
    height = 100 + len(fams) * 42 + 28
    body = t(M, 26, "Recall by payload family, CSIC 2010", 13.5, TEXT, weight="600")
    body += t(M, 44, "%d of %d payload-bearing attacks detected"
              % (csic["payload_bearing_detected"], csic["payload_bearing_attacks"]), 10.5, MUTED)
    body += t(M, 60, "the misses are parameter tampering with no payload to match", 10.5, MUTED)
    y = 100
    for fam in fams:
        body += t(M, y, fam["family"], 11, TEXT2)
        body += t(W - M, y, "%d / %d  (%.0f%%)"
                  % (fam["detected"], fam["attacks"], fam["recall"] * 100),
                  10.5, MUTED, anchor="end", mono=True)
        body += bar(M, y + 7, CW, 9, PANEL)
        body += bar(M, y + 7, max(3, CW * fam["recall"]), 9, ACCENT)
        y += 42
    body += t(M, height - 10, "source: eval/results.json families, same run as the table", MIN_FONT, MUTED)
    return svg(height, body, "CSIC 2010 recall by payload family")


def comparison(data):
    caps = data["captures"]
    total_lh = sum(c["loghawk_alerts"] for c in caps)
    total_cs = sum(c["chainsaw_detections"] for c in caps)
    lh_tech = len(sorted({t for c in caps for t in c["loghawk_techniques"]}))
    cs_tech = len(sorted({t for c in caps for t in c["chainsaw_techniques"]}))
    groups = [
        ("LogHawk, first run (38 rules)", 2, 2, ACCENT2),
        ("LogHawk, second run (46 rules)", total_lh, lh_tech, ACCENT),
        ("Chainsaw + SigmaHQ", total_cs, cs_tech, MUTED),
    ]
    peak = max(total_cs, total_lh, 2)
    height = 96 + len(groups) * 66 + 50
    body = t(M, 26, "Same six captures, both tools", 13.5, TEXT, weight="600")
    body += t(M, 44, "%s events, before and after the gap was closed"
              % num(sum(c["events"] for c in caps)), 10.5, MUTED)
    body += t(M, 60, "Chainsaw v2.18.1 with SigmaHQ r2026-01-01, unchanged between runs", MIN_FONT, MUTED)
    y = 96
    for label, alerts, techs, colour in groups:
        body += t(M, y, label, 11.5, TEXT2)
        body += bar(M, y + 7, CW, 12, PANEL)
        body += bar(M, y + 7, max(3, CW * alerts / peak), 12, colour)
        body += t(M, y + 36, "%d alerts, %d techniques" % (alerts, techs), 10.5, TEXT2, mono=True)
        y += 66
    body += t(M, height - 30, "LogHawk alerts are scored, correlated and ticketed;", MIN_FONT, MUTED)
    body += t(M, height - 16, "Chainsaw detections are raw Sigma hits.", MIN_FONT, MUTED)
    return svg(height, body, "LogHawk and Chainsaw on the same captures")


def architecture(rules):
    """The pipeline read top to bottom, because a phone column has one direction."""
    stages = [
        ("Parsers", "sshd syslog weblog windows auditd hdfs"),
        ("Event model", "ts, host, user, src_ip, event_type, raw line"),
        ("Rules", "%d JSON rules: match + window + threshold" % rules),
        ("Engine", "sliding windows, distinct counts, alert per hit"),
        ("Score", "severity x confidence + volume + entity, x asset"),
        ("Alert into the ticket", "rule id, technique, tactic, entity, risk, count"),
        ("Evidence on the alert", "lines from the raw log, steps from the rule"),
        ("Correlate", "union-find on src_ip or user+host in 1 hour"),
        ("Tickets", "markdown ticket, queue.md, HTML dashboard"),
        ("Public datasets", "CSIC 2010, LogHub HDFS, attack_data, EVTX"),
        ("eval/run_eval", "labelled suites, results.json, RESULTS.md"),
        ("eval/gate", "precision floor, recall floor, benign ceiling"),
        ("CI", "unit + rule fixtures, gate on every push"),
        ("Console", "same rules and engine via Pyodide in the browser"),
    ]
    box_h, gap = 50, 12
    height = 72 + len(stages) * box_h + (len(stages) - 1) * gap + 30
    body = t(M, 26, "How LogHawk is built", 13.5, TEXT, weight="600")
    body += t(M, 44, "one path from a log line to a ticket, then the loop that measures it",
              10.5, MUTED)
    body += ('<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" '
             'markerHeight="7" orient="auto"><path d="M0 0 L8 4 L0 8 z" fill="%s"/></marker></defs>\n'
             % "rgba(20,20,14,.45)")
    y = 72
    for i, (title, line) in enumerate(stages):
        accent = ACCENT if i < 5 else (OK if i < 9 else MUTED)
        body += '<rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="%s" stroke="%s"/>\n' % (
            M, y, CW, box_h, PANEL, LINE)
        body += '<rect x="%d" y="%d" width="3" height="%d" rx="1.5" fill="%s"/>\n' % (
            M, y + 8, box_h - 16, accent)
        body += t(M + 12, y + 20, title, 11.5, TEXT, weight="650")
        body += t(M + 12, y + 37, line, 9.8, MUTED, mono=True)
        if i + 1 < len(stages):
            body += ('<path d="M%d %d V%d" stroke="rgba(20,20,14,.45)" stroke-width="1.2" '
                     'marker-end="url(#a)"/>\n' % (W // 2, y + box_h, y + box_h + gap - 1))
        y += box_h + gap
    body += t(M, height - 10, "generated by docs/build_phone_charts.py from the repository", MIN_FONT, MUTED)
    return svg(height, body, "LogHawk architecture")


def terminal():
    """The recorded stdout, wrapped to the column instead of scaled into it."""
    lines = open(os.path.join(ROOT, "docs", "data", "cli-run.txt"), encoding="utf-8").read().rstrip("\n").split("\n")
    command = ("python -m loghawk.cli triage --input samples/evtx/rundll32_cmd_schtask.evtx.xml "
               "--format windows --out runs/demo")
    wrap = 48

    def wrapped(text, indent=""):
        out, line = [], ""
        for word in text.split(" "):
            candidate = (line + " " + word).strip()
            if len(candidate) > wrap and line:
                out.append(indent + line)
                line = word
            else:
                line = candidate
        if line:
            out.append(indent + line)
        return out

    body_lines = [("$ " + wrapped(command)[0], DARK_TEXT2)]
    for extra in wrapped(command)[1:]:
        body_lines.append((extra, DARK_TEXT2))
    for line in lines:
        colour = DARK_ACCENT if ("P1" in line or "P2" in line) else (
            DARK_MUTED if line.startswith("  ") else DARK_TEXT)
        for piece in wrapped(line.strip() if not line.startswith("  ") else line):
            body_lines.append((piece, colour))
    line_h = 17
    height = 38 + 22 + len(body_lines) * line_h + 26
    body = '<rect width="%d" height="%d" rx="12" fill="%s"/>\n' % (W, height, DARK)
    body += '<rect x="0.5" y="0.5" width="%d" height="%d" rx="12" fill="none" stroke="#2f2820"/>\n' % (W - 1, height - 1)
    body += '<rect x="0" y="0" width="%d" height="34" rx="12" fill="#1f1a14"/>\n' % W
    for i, colour in enumerate(("#e5484d", "#e0b23c", "#63c184")):
        body += '<circle cx="%d" cy="17" r="5" fill="%s" opacity="0.8"/>\n' % (22 + i * 18, colour)
    body += ('<text x="%d" y="21" font-size="10.5" fill="%s" font-family="%s">a real run on a captured sample</text>\n'
             % (W // 2 + 20, DARK_MUTED, FONT))
    y = 56
    for line, colour in body_lines:
        body += ('<text x="16" y="%d" font-size="11.5" fill="%s" font-family="%s" xml:space="preserve">%s</text>\n'
                 % (y, colour, MONO, esc(line)))
        y += line_h
    body += ('<text x="16" y="%d" font-size="9.8" fill="%s" font-family="%s">recorded stdout, stored in docs/data/cli-run.txt</text>\n'
             % (height - 9, DARK_MUTED, FONT))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
            'aria-label="A real LogHawk run" font-family="%s">\n<title>A real LogHawk run</title>\n%s</svg>\n'
            % (W, height, W, height, FONT, body))

def chart_map():
    """Every phone chart this script writes, keyed by the file name.

    main() writes this map and scripts/check_chart_coverage.py reads it, so a chart
    that drops out of the map is reported rather than silently left unchecked.
    """
    results = load("eval/results.json")
    data = load("docs/data/comparison.json")
    return {
        "precision-recall-390.svg": precision_recall(results),
        "payload-recall-390.svg": payload_recall(results),
        "comparison-390.svg": comparison(data),
        "architecture-390.svg": architecture(rules_count()),
        "terminal-390.svg": terminal(),
    }

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail when a committed phone chart differs from what this draws")
    args = parser.parse_args(argv)
    os.makedirs(CHARTS, exist_ok=True)
    outputs = chart_map()
    stale = []
    for name, content in outputs.items():
        path = os.path.join(CHARTS, name)
        if args.check:
            try:
                on_disk = open(path, encoding="utf-8").read()
            except OSError:
                stale.append(name + " (missing)")
                continue
            if on_disk != content:
                stale.append(name)
            continue
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        print("wrote docs/charts/" + name)
    if args.check:
        if stale:
            print("phone charts differ from the data they are drawn from: %s"
                  % ", ".join(stale), file=sys.stderr)
            print("  fix: python3 docs/build_phone_charts.py", file=sys.stderr)
            return 1
        print("%d phone chart(s) match the data they are drawn from" % len(outputs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
