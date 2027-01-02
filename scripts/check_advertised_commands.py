#!/usr/bin/env python3
"""Every command the page, the README and the docs show is one the CLI accepts, and one of them runs.

The landing page's first line - the thing a visitor copies - was `loghawk detect ./logs --rules
rules/ --errors --ticket`. `detect` was not a subcommand, and neither flag existed: a stranger's first
keystroke got a usage error, and no check on this repository read the page as a reader does.

So this reads every advertised command and parses it with the real argparse parser. Parsing covers
the subcommand and every flag without a list of allowed flags to keep in sync: an unknown flag fails
for free. Then it runs the command the page leads with, against the bundled sample, and requires a
non-empty result - a command that parses but produces nothing is the other half of a broken promise.

A command is read where a reader copies one from: a fenced block in Markdown, `<pre>` or `<code>` on
the page, or a line that starts with `$` once the tags are stripped. Prose that mentions a command is
not an instruction, and the first version of this scan named two sentences that were never commands.

The floor matters as much as the parse: an extractor that matches nothing parses nothing, fails
nothing and reports agreement. Measured on 2027-01-02 there are 13 such lines across the page, the
README and docs/; a document rewritten into a shape this does not understand has to fail loudly.

    0  every advertised command parses, and the page's own command produces alerts
    1  one does not parse, the lead command produces nothing, or the extractor found fewer than
       the floor
    3  there is no document to read, so nothing was examined

    python3 scripts/check_advertised_commands.py
"""
from __future__ import annotations

import contextlib
import glob
import html
import io
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TAG = re.compile(r"<[^>]+>")
COMMENT = re.compile(r"\s+#\s.*$")
CHAIN = re.compile(r"\s*(?:&&|\|\||\||;)\s*")
COMMAND = re.compile(r"^(?:python -m loghawk\.cli|loghawk)\s+([a-z][a-z-]*)(.*)$")
# The count measured when this guard was written, on the page, the README and docs/: 16 lines across
# 27 documents. It is a floor rather than an equality because adding a documented command is fine and
# losing the ability to read them is not.
FLOOR = 16
# What the page leads with, run against the bundled sample: the path it shows (./logs) is the
# reader's own, and the point here is that the command itself works on a real file.
LEAD = ["detect", os.path.join(ROOT, "samples", "openssh-sample.txt")]


def documents() -> list:
    found = [os.path.join(ROOT, "index.html"), os.path.join(ROOT, "README.md")]
    found += sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    found += sorted(glob.glob(os.path.join(ROOT, "*.md")))
    return [path for path in dict.fromkeys(found) if os.path.exists(path)]


def shown_as_commands(path: str, text: str) -> list:
    """(line number, text) for the lines a reader would copy as a command."""
    shown = []
    if path.endswith(".html"):
        for block in re.findall(r"<(?:pre|code)[^>]*>(.*?)</(?:pre|code)>", text, re.S | re.I):
            for line in html.unescape(TAG.sub(" ", block)).splitlines():
                if line.strip():
                    shown.append((0, line.strip()))
        for number, line in enumerate(text.splitlines(), 1):
            stripped = html.unescape(TAG.sub(" ", line)).strip()
            if stripped.startswith("$"):
                shown.append((number, stripped.lstrip("$").strip()))
        return shown
    inside = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("```"):
            inside = not inside
            continue
        if inside:
            shown.append((number, line))
        elif line.strip().startswith("$ "):
            shown.append((number, line.strip().lstrip("$").strip()))
    return shown


def advertised() -> list:
    """(document, line, argv) for every command shown in a document."""
    found = []
    for path in documents():
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        for number, line in shown_as_commands(path, text):
            if "loghawk" not in line:
                continue
            for part in CHAIN.split(COMMENT.sub("", line)):
                part = part.strip().lstrip("$").strip()
                match = COMMAND.match(part)
                if not match:
                    continue
                found.append((os.path.relpath(path, ROOT), number,
                              [match.group(1)] + match.group(2).split()))
    return found


def main() -> int:
    from loghawk.cli import build_parser

    commands = advertised()
    print("advertised commands: %d line(s) across %d document(s)"
          % (len(commands), len(documents())))
    if not commands:
        print("FAIL no advertised command was found in any document, so this examined nothing",
              file=sys.stderr)
        return 3
    if len(commands) < FLOOR:
        print("FAIL the scan found %d advertised command(s) and the floor is %d: the extractor no "
              "longer reads these documents the way a reader copies from them, so a command that "
              "does not parse would pass unnoticed" % (len(commands), FLOOR), file=sys.stderr)
        return 1
    parser = build_parser()
    problems = []
    for document, line, argv in commands:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(argv)
        except SystemExit as exc:
            if exc.code:
                problems.append("%s:%d  %s  (the CLI refuses it)" % (document, line, " ".join(argv)))
    with tempfile.TemporaryDirectory() as scratch:
        out = os.path.join(scratch, "run")
        run = subprocess.run([sys.executable, "-m", "loghawk.cli"] + LEAD + ["--out", out],
                             cwd=ROOT, capture_output=True, text=True)
        output = (run.stdout or "") + (run.stderr or "")
        if run.returncode != 0:
            problems.append("the command the page leads with failed: %s"
                            % output.strip().splitlines()[-1:] or "")
        elif not re.search(r"alerts: [1-9]", output):
            problems.append("the command the page leads with parsed but produced no alert on the "
                            "bundled sample, which is the other half of a broken promise")
    if problems:
        print("FAIL %d advertised command(s) are not what the tool does" % len(problems),
              file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every advertised command parses, and the one the page leads with produces alerts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
