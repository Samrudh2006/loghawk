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


PAGES = ("index.html", "privacy.html", "terms.html", "404.html", "console.html", "facts.html")


def page_problems(path: str) -> tuple:
    """What a page is missing, and whether it has a dark palette to hold at all."""
    html = open(os.path.join(ROOT, path), encoding="utf-8").read()
    problems = []
    styles = STYLE.findall(html)
    dark_palette = bool(re.search(r'html\[data-theme="dark"\]', html))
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
                problems.append("%s is set in :root (%s) and never in the dark theme, so the "
                                "light value paints on the dark page" % (name, light[name]))
    if not dark_palette:
        return problems, checked, False
    # A palette nobody can reach is not a feature: the page needs a control, a
    # stored choice, and the system preference as the fallback.
    if not re.search(r"className\s*=\s*'sys-theme'|class=\"sys-theme\"", html):
        problems.append("no theme control: nothing on the page can switch the palette")
    if not re.search(r"localStorage\.setItem\(['\"]theme", html):
        problems.append("the theme control never records the choice, so the next page "
                        "cannot follow it")
    # Not the <meta name="theme-color" media="(prefers-color-scheme: dark)"> tag: that
    # colours the browser chrome and decides nothing. The fallback has to be the
    # matchMedia call in the script that sets the attribute.
    if not re.search(r"matchMedia\(\s*['\"]\(prefers-color-scheme:\s*dark\)", html):
        problems.append("the theme is only ever read from storage: a visitor whose system "
                        "is dark gets light")
    return problems, checked, True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", default=None,
                        help="check one page instead of the six the site ships")
    args = parser.parse_args(argv)
    # The generator that writes the control is checked here rather than being left
    # with a --check nothing runs: a patch script whose drift is unmeasured is a
    # patch script that will drift.
    if args.file is None:
        import subprocess
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "apply_theme_control.py"),
                              "--check"], capture_output=True, text=True)
        if run.returncode != 0:
            print(run.stdout.strip() or run.stderr.strip(), file=sys.stderr)
            return 1
    pages = (args.file,) if args.file else PAGES
    problems = 0
    themed = 0
    tokens_checked = 0
    for path in pages:
        full = os.path.join(ROOT, path) if args.file is None else args.file
        if not os.path.exists(full):
            continue
        found, checked, dark = page_problems(path if args.file is None else path)
        tokens_checked += checked
        if not dark:
            # A statement of fact, not a fault: this site's rule is that a page
            # shipping a palette must let a visitor reach it, not that every page
            # must ship one. docs/CHECKS.md records the decision for these two.
            print("note %s has no dark palette, so it has no control to hold" % path)
            continue
        themed += 1
        for line in found:
            print("FAIL %s: %s" % (path, line), file=sys.stderr)
            problems += 1
    if problems:
        print("  fix: give the dark theme its own value for each token, and a control "
              "that reaches it (scripts/apply_theme_control.py)", file=sys.stderr)
        return 1
    print("%d page(s) with a dark palette, each with a control that records its choice "
          "and falls back to the system preference; %d colour token(s) in both themes"
          % (themed, tokens_checked))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
