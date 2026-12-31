"""Draw the README header and the terminal recording from real data.

    python docs/build_readme_assets.py

The header animates a line of text; the terminal card replays the output of a
real run, read from docs/data/cli-run.txt, which is the captured stdout of

    python -m loghawk.cli triage --input samples/evtx/rundll32_cmd_schtask.evtx.xml --format windows --out runs/demo

Nothing here is invented: the terminal lines are that file, and the icon row in
the header is the icon set the console uses (docs/icons/).
"""
from __future__ import annotations

import json
import os
import xml.sax.saxutils as su

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHARTS = os.path.join(ROOT, "docs", "charts")

BG = "#12100e"
PANEL = "#171410"
LINE = "#2f2820"
TEXT = "#f5f0e7"
TEXT2 = "#d3c8b6"
MUTED = "#b2a48e"
ACCENT = "#f0a726"
OK = "#63c184"
FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"

ICONS = {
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


def esc(text):
    return su.escape(str(text))


def typing_reveal(clip_id, width, chars, start=0.0, duration=2.6, hold=3.4, repeat="indefinite", x=0, y=0, height=40, fill=BG):
    """A cover that slides off the line, revealing it one character at a time.

    The text underneath is always drawn at full opacity, so a renderer that
    drops the animation shows the whole line instead of an empty space.
    """
    steps = max(chars, 1)
    key_times = []
    values = []
    total = duration + hold
    for i in range(steps + 1):
        key_times.append("%.4f" % (duration / total * i / steps))
        values.append("%.2f" % (x + width * i / steps))
    key_times.append("1")
    values.append("%.2f" % (x + width))
    return (
        '<clipPath id="%s"><rect x="0" y="0" width="0" height="0"/></clipPath>'
        % clip_id,
        '<rect x="%.2f" y="%d" width="%.2f" height="%d" fill="%s">'
        '<animate attributeName="x" values="%s" keyTimes="%s" calcMode="discrete" '
        'dur="%.2fs" begin="%.2fs" repeatCount="%s" fill="remove"/>'
        "</rect>" % (x, y, width + 4, height, fill, ";".join(values), ";".join(key_times), total, start, repeat),
    )


def header():
    width, height = 940, 210
    tagline = "SOC log triage engine: real logs, ATT&CK-mapped detections, scored incidents, a ticket to work."
    body = '<rect width="%d" height="%d" rx="14" fill="%s"/>\n' % (width, height, BG)
    body += '<rect x="0.5" y="0.5" width="%d" height="%d" rx="14" fill="none" stroke="%s"/>\n' % (width - 1, height - 1, LINE)
    # mark
    body += ('<g transform="translate(44,42)">'
             '<rect width="64" height="64" rx="14" fill="#1a1612"/>'
             '<path d="M14 22 L32 38 L50 22 L50 31 L32 47 L14 31 Z" fill="%s"/>'
             '<rect x="16" y="52" width="32" height="6" rx="3" fill="%s"/></g>\n' % (ACCENT, ACCENT))
    body += ('<text x="128" y="76" font-size="40" font-weight="700" fill="%s" font-family="%s">LogHawk</text>\n'
             % (TEXT, FONT))
    body += ('<text x="130" y="100" font-size="13" fill="%s" font-family="%s">a SOC log triage engine in one repository</text>\n'
             % (MUTED, FONT))
    # typed tagline: the text is always there, a cover slides off it
    cover = typing_reveal("typing", 800, len(tagline), start=0.2, duration=3.0, hold=3.0,
                          x=44, y=130, height=22)
    body += "<defs>%s</defs>\n" % cover[0]
    body += ('<text x="46" y="146" font-size="15" fill="%s" font-family="%s">%s</text>\n'
             % (TEXT2, FONT, esc(tagline)))
    body += cover[1]
    # icon row
    x = 46
    for name, path in ICONS.items():
        body += ('<g transform="translate(%d,168)" color="%s">'
                 '<path d="%s" fill="none" stroke="%s" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" transform="scale(0.75)"/>'
                 "</g>\n" % (x, MUTED, path, MUTED))
        x += 26
    body += ('<text x="%d" y="182" font-size="10.5" fill="%s" font-family="%s">the console icon set, one stroke weight</text>\n'
             % (x + 4, MUTED, FONT))
    body += ('<text x="%d" y="182" font-size="10.5" fill="%s" font-family="%s" text-anchor="end">no mock data · no generated events · no third-party runtime dependencies</text>\n'
             % (width - 44, MUTED, FONT))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
            'aria-label="LogHawk, a SOC log triage engine" font-family="%s">\n%s</svg>\n'
            % (width, height, width, height, FONT, body))


def terminal():
    lines = open(os.path.join(ROOT, "docs", "data", "cli-run.txt"), encoding="utf-8").read().rstrip("\n").split("\n")
    command = ("python -m loghawk.cli triage --input samples/evtx/rundll32_cmd_schtask.evtx.xml "
               "--format windows --out runs/demo")
    width = 940
    line_h = 22
    height = 96 + line_h * (len(lines) + 2)
    body = '<rect width="%d" height="%d" rx="14" fill="%s"/>\n' % (width, height, PANEL)
    body += '<rect x="0.5" y="0.5" width="%d" height="%d" rx="14" fill="none" stroke="%s"/>\n' % (width - 1, height - 1, LINE)
    body += '<rect x="0" y="0" width="%d" height="38" rx="14" fill="#1f1a14"/>\n' % width
    for i, color in enumerate(("#e5484d", "#e0b23c", "#63c184")):
        body += '<circle cx="%d" cy="19" r="5" fill="%s" opacity="0.8"/>\n' % (24 + i * 18, color)
    body += ('<text x="%d" y="23" font-size="11" fill="%s" font-family="%s">a real run on a capture committed in samples/evtx/</text>\n'
             % (width // 2, MUTED, FONT))
    # prompt, typed: drawn first, then covered and revealed
    prompt = "$ " + command
    body += ('<text x="26" y="70" font-size="12.5" fill="%s" font-family="%s">'
             '<tspan fill="%s">$ </tspan>%s</text>\n' % (TEXT2, MONO, ACCENT, esc(command)))
    cover = typing_reveal("cmd", 880, len(prompt), start=0.1, duration=2.4, hold=0.4,
                          x=24, y=54, height=22, fill=PANEL, repeat="1")
    body += "<defs>%s</defs>\n" % cover[0]
    body += cover[1]
    # output lines appear one by one, then the whole card repeats
    delay = 2.7
    for i, line in enumerate(lines):
        begin = delay + i * 0.35
        color = TEXT if not line.startswith("  ") else MUTED
        if "P1" in line or "P2" in line:
            color = ACCENT
        body += ('<text x="26" y="%d" font-size="12.5" fill="%s" font-family="%s" opacity="1">%s'
                 '<animate attributeName="opacity" values="0;0;1;1;0" keyTimes="0;%s;%s;0.86;0.9" '
                 'dur="9s" begin="0s" repeatCount="indefinite"/></text>\n'
                 % (96 + i * line_h, color, MONO, esc(line),
                    "%.3f" % (begin / 9.0), "%.3f" % ((begin + 0.25) / 9.0)))
    body += ('<text x="26" y="%d" font-size="10.5" fill="%s" font-family="%s">recorded stdout of the command above, stored in docs/data/cli-run.txt</text>\n'
             % (height - 14, MUTED, FONT))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
            'aria-label="A real LogHawk run" font-family="%s">\n%s</svg>\n'
            % (width, height, width, height, FONT, body))


def chart_map():
    """The two README pictures this script writes, keyed by the file name.

    scripts/check_chart_coverage.py reads this map: a picture no builder names is a
    picture nothing regenerates.
    """
    return {"header.svg": header(), "terminal.svg": terminal()}


def main():
    os.makedirs(CHARTS, exist_ok=True)
    for name, content in chart_map().items():
        with open(os.path.join(CHARTS, name), "w", encoding="utf-8") as handle:
            handle.write(content)
        print("wrote docs/charts/" + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
