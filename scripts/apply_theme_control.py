#!/usr/bin/env python3
"""Give every themed page the same theme control and the same preference order.

index.html got a control because its palette was unreachable; the other pages that
carry a dark palette were in the same state - a stylesheet rule for `.sys-theme`,
a read of localStorage, and no element that writes it. A visitor who set dark on
one page and then followed a link to another got light back.

This writes the same three things into every page that has a dark palette:

  1. the head script reads localStorage first, then prefers-color-scheme, so a
     system-dark visitor gets dark without clicking;
  2. a button with class `sys-theme` that flips the attribute and records the
     choice;
  3. the wiring, in one place, so the pages cannot drift apart.

index.html has the same three things written into its own script, beside the search
button it builds; this script leaves it alone and the guard checks all four.

Idempotent: re-running rewrites the block it owns and leaves the rest alone.

    python3 scripts/apply_theme_control.py
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import write_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The pages this script owns. index.html builds its control in its own script, next
# to the search button, so it is checked rather than rewritten here; facts.html and
# console.html have no dark palette yet, so a control there would switch nothing and
# they are named in check_theme_tokens.py instead of being given a dead button.
PAGES = ("privacy.html", "terms.html", "404.html")

OLD_HEAD = ('<script>try{if(localStorage.getItem("theme")==="dark")'
            'document.documentElement.setAttribute("data-theme","dark");}catch(e){}</script>')
NEW_HEAD = ('<script>try{var t=localStorage.getItem("theme");'
            'if(t==="dark"||(!t&&window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches))'
            'document.documentElement.setAttribute("data-theme","dark");}catch(e){}</script>')

MOON = ('<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">'
        '<path d="M13 10.2A5.6 5.6 0 0 1 5.8 3a5.6 5.6 0 1 0 7.2 7.2z" fill="none" '
        'stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg>')
SUN = ('<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">'
       '<circle cx="8" cy="8" r="3.1" fill="none" stroke="currentColor" stroke-width="1.5"/>'
       '<path d="M8 1v1.6M8 13.4V15M1 8h1.6M13.4 8H15M3 3l1.1 1.1M11.9 11.9 13 13M13 3l-1.1 1.1M4.1 11.9 3 13" '
       'stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>')

BUTTON = ('<button class="sys-theme" type="button" id="themetoggle" aria-pressed="false" '
          'aria-label="switch to dark theme" title="switch to dark theme">%s</button>' % MOON)

WIRING = """<script>(function(){
  var b=document.getElementById('themetoggle'); if(!b) return;
  var MOON=%s, SUN=%s;
  function paint(){
    var dark=document.documentElement.getAttribute('data-theme')==='dark';
    b.innerHTML=dark?SUN:MOON;
    b.setAttribute('aria-pressed',dark?'true':'false');
    b.setAttribute('aria-label',dark?'switch to light theme':'switch to dark theme');
    b.title=b.getAttribute('aria-label');
  }
  b.addEventListener('click',function(){
    var dark=document.documentElement.getAttribute('data-theme')==='dark';
    if(dark){document.documentElement.removeAttribute('data-theme');}
    else{document.documentElement.setAttribute('data-theme','dark');}
    try{localStorage.setItem('theme',dark?'light':'dark');}catch(e){}
    paint();
  });
  paint();
})();</script>""" % (
    "'" + MOON + "'", "'" + SUN + "'")

BLOCK = re.compile(r'<!-- theme control -->.*?<!-- /theme control -->', re.S)


def patch(path: str) -> list:
    full = os.path.join(ROOT, path)
    html = open(full, encoding="utf-8").read()
    changes = []
    if OLD_HEAD in html:
        html = html.replace(OLD_HEAD, NEW_HEAD, 1)
        changes.append("head script reads the system preference")
    elif NEW_HEAD not in html:
        raise SystemExit("%s has neither the old nor the new head script" % path)
    if "<!-- theme control -->" in html:
        html = BLOCK.sub("<!-- theme control -->" + BUTTON + WIRING + "<!-- /theme control -->", html, count=1)
        changes.append("control rewritten")
    else:
        # inside the header when there is one, before </body> otherwise
        m = re.search(r"</header>", html)
        block = "<!-- theme control -->" + BUTTON + WIRING + "<!-- /theme control -->"
        if m:
            html = html[:m.start()] + block + html[m.start():]
            changes.append("control added to the header")
        else:
            i = html.rindex("</body>")
            html = html[:i] + block + html[i:]
            changes.append("control added before </body>")
    write_text(full, html)
    return changes


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail when a page is not already patched")
    args = parser.parse_args(argv)
    stale = []
    for path in PAGES:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        html = open(full, encoding="utf-8").read()
        patched = NEW_HEAD in html and "<!-- theme control -->" in html
        if args.check:
            if not patched:
                stale.append(path)
            continue
        for change in patch(path):
            print("%s: %s" % (path, change))
    if args.check:
        if stale:
            print("not patched: %s" % ", ".join(stale), file=sys.stderr)
            print("  fix: python3 scripts/apply_theme_control.py", file=sys.stderr)
            return 1
        print("%d page(s) carry the theme control" % len(PAGES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
