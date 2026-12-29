#!/usr/bin/env python3
"""Every colour token the light theme defines has a dark-theme value.

The page shipped a light-theme ink into the dark theme and nobody saw it for a day:
``.cell h3`` and ``.limits h3`` take ``--accent-ink``, the light theme sets it to
``#7a5c00``, and the dark theme block never overrode it, so three interoperability
labels painted at 2.79:1 on the dark panel and two section headings at 2.99:1.

A contrast scan cannot catch that on its own, because it only sees the tokens a
page happens to use, and only in the theme it happens to be measuring. This is the
cheap structural half: a token defined in ``:root`` and missing from
``html[data-theme="dark"]`` is a light-theme value about to be painted on dark.

    python3 scripts/check_theme_tokens.py            # the working tree
    python3 scripts/check_theme_tokens.py --file X   # any page, for a control
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")

STYLE = re.compile(r"<style>(.*?)</style>", re.S)
ROOT_BLOCK = re.compile(r":root\{([^}]*)\}")
DARK_BLOCK = re.compile(r'html\[data-theme="dark"\]\{([^}]*)\}')
TOKEN = re.compile(r"(--[a-z0-9-]+)\s*:")
# Tokens that are deliberately the same in both themes. Each one says why, so the
# list cannot grow into a place where a missing colour hides.
ALLOWED = {
    "--display": "a font stack, not a colour: it is the same face in both themes",
    "--mono": "a font stack, not a colour: it is the same face in both themes",
}


def tokens(block: str) -> dict:
    return {name: value.strip() for name, value in
            re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;}]+)", block)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", default=PAGE)
    args = parser.parse_args(argv)
    html = open(args.file, encoding="utf-8").read()
    styles = STYLE.findall(html)
    if not styles:
        print("FAIL %s has no <style> block" % os.path.basename(args.file), file=sys.stderr)
        return 1
    problems = 0
    checked = 0
    for css in styles:
        roots = ROOT_BLOCK.findall(css)
        darks = DARK_BLOCK.findall(css)
        if not roots or not darks:
            continue
        light = {}
        for block in roots:
            light.update(tokens(block))
        dark = {}
        for block in darks:
            dark.update(tokens(block))
        for name in sorted(light):
            if name in ALLOWED:
                continue
            checked += 1
            if name not in dark:
                print("FAIL %s is set in :root (%s) and never in the dark theme, so the "
                      "light value paints on the dark page" % (name, light[name]),
                      file=sys.stderr)
                problems += 1
    # A palette nobody can reach is not a feature. The page must carry a control
    # for it and must fall back to the operating system's preference, or the dark
    # theme is dead code that only a forced attribute can show.
    if not re.search(r"className\s*=\s*'sys-theme'|class=\"sys-theme\"", html):
        print("FAIL no theme control: nothing on the page can switch the palette",
              file=sys.stderr)
        problems += 1
    if not re.search(r"localStorage\.setItem\(['\"]theme", html):
        print("FAIL the theme control never records the choice, so the next page "
              "cannot follow it", file=sys.stderr)
        problems += 1
    # Not the <meta name="theme-color" media="(prefers-color-scheme: dark)"> tag:
    # that colours the browser chrome and decides nothing. The fallback has to be
    # in the script that sets the attribute.
    if not re.search(r"matchMedia\(\s*['\"]\(prefers-color-scheme:\s*dark\)", html):
        print("FAIL the theme is only ever read from storage: a visitor whose system "
              "is dark gets light", file=sys.stderr)
        problems += 1
    if problems:
        print("  fix: give the dark theme its own value for each token, and a control "
              "that reaches it", file=sys.stderr)
        return 1
    print("%d colour token(s) in both themes; theme control present, records its choice, "
          "and falls back to the system preference" % checked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
