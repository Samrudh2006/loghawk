#!/usr/bin/env python3
"""Drive the landing page's call-to-action states with real events and require them to work.

The hero's two buttons were flat until the design lane gave them pointer, press and focus
states. A stylesheet is not a state: the rule can be present and still lose on specificity,
or be overridden by a later rule, and nothing in this repository could tell. This drives a
real headless Chrome over the DevTools protocol - a real mouse press held down while the DOM
is read, real Tab presses from the top of the page, and a reduced-motion preference set
before the page loads - and fails when a state stops working.

    python3 scripts/check_cta_states.py
    python3 scripts/check_cta_states.py --page /tmp/mutated.html   # the mutation test

Chrome is not installed on every machine this runs on; when it is missing this skips with
the reason rather than failing, the same rule the other guards follow.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts import cdp  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

PAGE = os.path.join(ROOT, "index.html")
# The three desktop widths the page's note claims the control holds its size at.
WIDTHS = (1180, 1280, 1440)
RECORD = os.path.join(ROOT, "eval", "cta-states.json")

PROBE = """(() => {
  const style = el => { const c = getComputedStyle(el); const b = el.getBoundingClientRect();
    return {filter: c.filter, transform: c.transform, background: c.backgroundColor,
            borderColor: c.borderTopColor, color: c.color,
            outline: c.outlineStyle + ' ' + c.outlineWidth + ' ' + c.outlineColor,
            outlineOffset: c.outlineOffset,
            x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2),
            w: Math.round(b.width), h: Math.round(b.height)}; };
  const primary = [...document.querySelectorAll('a.btn')].find(a => /use now/i.test(a.textContent));
  const secondary = [...document.querySelectorAll('a.btn.alt')].find(a => /read the source/i.test(a.textContent));
  return {primary: primary ? style(primary) : null, secondary: secondary ? style(secondary) : null,
          active: document.activeElement ? (document.activeElement.textContent || '').trim() : null,
          primaryFocusVisible: primary ? primary.matches(':focus-visible') : null,
          primaryActive: primary ? primary.matches(':active') : null};
})()"""


CONTROLS = """(() => {
  const rect = el => { if (!el) return null; const b = el.getBoundingClientRect();
    return {x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2),
            w: Math.round(b.width), h: Math.round(b.height)}; };
  const theme = document.getElementById('themetoggle');
  const search = document.querySelector('.searchbtn');
  const box = document.querySelector('.syssearch');
  const input = box ? box.querySelector('input') : null;
  const bg = getComputedStyle(document.body).backgroundColor;
  const c = input ? getComputedStyle(input) : null;
  return {theme: rect(theme), search: rect(search),
          pressed: theme ? theme.getAttribute('aria-pressed') : null,
          attribute: document.documentElement.getAttribute('data-theme'),
          bodyBackground: bg,
          searchOpen: box ? box.hasAttribute('open') : null,
          searchFocused: input ? input === document.activeElement : null,
          inputOutline: c ? c.outlineStyle + ' ' + c.outlineWidth + ' ' + c.outlineColor : null,
          inputOffset: c ? c.outlineOffset : null};
})()"""


def probe(page):
    return page.evaluate(PROBE)


def controls(page):
    return page.evaluate(CONTROLS)


def click(page, point) -> None:
    """A real click: press and release at the same point."""
    page.mouse("mouseMoved", point["x"], point["y"])
    page.mouse("mousePressed", point["x"], point["y"])
    page.mouse("mouseReleased", point["x"], point["y"])


def lift(transform: str) -> bool:
    """Whether a computed transform moves the element up.

    The press rule writes translateY(0), which computes to the identity matrix rather
    than to "none", so the question is what the matrix does and not how it is spelled.
    """
    if not transform or transform == "none":
        return False
    if transform.startswith("matrix("):
        parts = [float(value) for value in transform[len("matrix("):-1].split(",")]
        return len(parts) == 6 and parts[5] != 0
    if transform.startswith("matrix3d("):
        parts = [float(value) for value in transform[len("matrix3d("):-1].split(",")]
        return len(parts) == 16 and parts[13] != 0
    return transform.strip() not in ("", "none")


def states(page_url: str) -> list:
    """Every state, as (name, ok, detail)."""
    out = []
    browser = cdp.Browser.launch()
    try:
        # --- rest, hover and press, in one page ---------------------------------
        page = browser.new_page()
        page.navigate(page_url)
        time.sleep(0.4)
        rest = probe(page)
        out.append(("rest", rest["primary"]["filter"] == "none"
                    and rest["primary"]["transform"] == "none",
                    "primary filter %s, transform %s at %dx%d"
                    % (rest["primary"]["filter"], rest["primary"]["transform"],
                       rest["primary"]["w"], rest["primary"]["h"])))

        page.mouse("mouseMoved", rest["primary"]["x"], rest["primary"]["y"])
        time.sleep(0.4)
        hovered = probe(page)
        out.append(("hover", "brightness(1.07)" in hovered["primary"]["filter"]
                    and lift(hovered["primary"]["transform"]),
                    "primary filter %s, transform %s"
                    % (hovered["primary"]["filter"], hovered["primary"]["transform"])))

        page.mouse("mouseMoved", rest["secondary"]["x"], rest["secondary"]["y"])
        time.sleep(0.4)
        alt = probe(page)
        out.append(("hover, secondary", "138, 106, 0" in alt["secondary"]["color"]
                    and "138, 106, 0" in alt["secondary"]["borderColor"],
                    "secondary label %s, border %s"
                    % (alt["secondary"]["color"], alt["secondary"]["borderColor"])))

        # A real press, held down while the DOM is read, then released away from the
        # element: releasing over a link navigates and ends the measurement.
        page.mouse("mousePressed", rest["primary"]["x"], rest["primary"]["y"])
        time.sleep(0.35)
        pressed = probe(page)
        page.mouse("mouseMoved", 5, 5)
        page.mouse("mouseReleased", 5, 5)
        out.append(("press", pressed["primaryActive"]
                    and "brightness(0.94)" in pressed["primary"]["filter"]
                    and not lift(pressed["primary"]["transform"]),
                    ":active %s, filter %s, transform %s"
                    % (pressed["primaryActive"], pressed["primary"]["filter"],
                       pressed["primary"]["transform"])))

        # --- the theme switch and the search box, the page's other controls ---
        page.navigate(page_url)
        time.sleep(0.4)
        before = controls(page)
        click(page, before["theme"])
        time.sleep(0.3)
        dark = controls(page)
        click(page, dark["theme"])
        time.sleep(0.3)
        back = controls(page)
        out.append(("theme switch", dark["attribute"] == "dark"
                    and dark["pressed"] == "true"
                    and dark["bodyBackground"] != before["bodyBackground"]
                    and back["attribute"] != "dark"
                    and back["bodyBackground"] == before["bodyBackground"],
                    "%s -> %s (%s -> %s) and back to %s"
                    % (before["attribute"] or "light", dark["attribute"],
                       before["bodyBackground"], dark["bodyBackground"],
                       back["attribute"] or "light")))

        click(page, before["search"])
        time.sleep(0.3)
        opened = controls(page)
        page.key("Escape", "Escape", 27)
        time.sleep(0.2)
        closed = controls(page)
        out.append(("search box", opened["searchOpen"] is True
                    and opened["searchFocused"] is True
                    and (opened["inputOutline"] or "").startswith("solid 2px")
                    and opened["inputOffset"] == "1px"
                    and closed["searchOpen"] is False,
                    "opens %s, input focused %s, outline %s at %s, closes on Escape %s"
                    % (opened["searchOpen"], opened["searchFocused"], opened["inputOutline"],
                       opened["inputOffset"], closed["searchOpen"] is False)))

        # --- geometry, at the three desktop widths the page claims -------------
        geometry = []
        for width in WIDTHS:
            page.call("Emulation.setDeviceMetricsOverride", width=width, height=720,
                      deviceScaleFactor=1, mobile=False)
            time.sleep(0.2)
            sized = probe(page)
            geometry.append((width, sized["primary"]["w"], sized["primary"]["h"],
                             sized["primary"]["x"]))
        page.call("Emulation.clearDeviceMetricsOverride")
        sizes = {(row[1], row[2]) for row in geometry}
        out.append(("geometry", len(sizes) == 1 and sizes == {(85, 48)},
                    "primary %s at %s"
                    % ("x".join(str(value) for value in sorted(sizes)[0]) if sizes else "?",
                       ", ".join("%d (x=%d)" % (row[0], row[3]) for row in geometry))))

        # --- focus, on a fresh page, by real Tab presses ------------------------
        focus_page = browser.new_page()
        focus_page.navigate(page_url)
        time.sleep(0.3)
        stops = 0
        for _ in range(24):
            focus_page.key("Tab", "Tab", 9)
            stops += 1
            time.sleep(0.05)
            if probe(focus_page)["active"] == "Use now":
                break
        state = probe(focus_page)
        out.append(("focus", state["primaryFocusVisible"]
                    and state["primary"]["outline"].startswith("solid 2px")
                    and state["primary"]["outlineOffset"] == "3px",
                    "reached after %d Tab press(es): :focus-visible %s, outline %s at %s"
                    % (stops, state["primaryFocusVisible"], state["primary"]["outline"],
                       state["primary"]["outlineOffset"])))

        # --- reduced motion, set before the page loads --------------------------
        calm = browser.new_page()
        calm.call("Emulation.setEmulatedMedia", features=[
            {"name": "prefers-reduced-motion", "value": "reduce"}])
        calm.navigate(page_url)
        time.sleep(0.4)
        calm_rest = probe(calm)
        calm.mouse("mouseMoved", calm_rest["primary"]["x"], calm_rest["primary"]["y"])
        time.sleep(0.4)
        calm_hover = probe(calm)
        out.append(("reduced motion", not lift(calm_hover["primary"]["transform"])
                    and calm_hover["primary"]["filter"] != calm_rest["primary"]["filter"],
                    "hover transform %s, filter %s -> %s"
                    % (calm_hover["primary"]["transform"], calm_rest["primary"]["filter"],
                       calm_hover["primary"]["filter"])))
    finally:
        browser.close()
    return out


MUTATIONS = [
    ("hover", r"\.btn:hover\{[^}]*\}"),
    ("press", r"\.btn:active\{[^}]*\}"),
    ("hover, secondary", r"\.btn\.alt:hover\{[^}]*\}"),
    ("focus", r"\.btn:focus-visible,\.btn\.alt:focus-visible\{[^}]*\}"),
    ("reduced motion", r"@media \(prefers-reduced-motion:reduce\)\{[^}]*\}"),
    ("search box", r"\.syssearch input:focus\{[^}]*\}"),
    ("theme switch", r"html\[data-theme=\"dark\"\]\{--bg:#0c1412;[^}]*\}"),
]


def self_test() -> int:
    """Prove the guard can fail: delete one rule at a time and require that state to go red.

    A guard that has never failed is a script that prints ok. Each mutation removes one
    declaration from a copy of the page, so the failure is attributable to that state and
    not to the page breaking.
    """
    import re
    import tempfile

    with open(PAGE, encoding="utf-8") as handle:
        original = handle.read()
    failures = 0
    for state, pattern in MUTATIONS:
        mutated, count = re.subn(pattern, "", original, count=1)
        if count == 0:
            print("FAIL the mutation for %r matched no rule in %s; the guard cannot be proven "
                  "against a rule that is not there" % (state, os.path.relpath(PAGE, ROOT)),
                  file=sys.stderr)
            failures += 1
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as handle:
            handle.write(mutated)
            path = handle.name
        try:
            results = states("file://" + path)
        finally:
            os.unlink(path)
        hit = [row for row in results if row[0] == state]
        if hit and not hit[0][1]:
            print("ok   removing the %s rule makes the guard fail: %s" % (state, hit[0][2]))
        else:
            print("FAIL removing the %s rule left the guard green" % state, file=sys.stderr)
            failures += 1
    if failures:
        print("%d mutation(s) not caught" % failures, file=sys.stderr)
        return 1
    print("every state is proven to fail when its rule is removed: %d mutations" % len(MUTATIONS))
    return 0


def record(results: list) -> None:
    """Write what was measured, so the page's claims about it come from a file.

    The page says the control is the same size at three widths and that the keyboard
    reaches it after twelve Tab presses. Those are numbers a reader can check only if
    something committed produces them, which is the rule every other figure here follows.
    """
    import json
    measured = {}
    for name, ok, detail in results:
        measured[name] = {"ok": ok, "detail": detail}
    focus = next((detail for name, _, detail in results if name == "focus"), "")
    stops = int(focus.split("after ")[1].split(" ")[0]) if "after " in focus else 0
    document = {
        "widths": list(WIDTHS),
        "control": {"width": 85, "height": 48},
        "tab_stops_to_the_button": stops,
        "states": measured,
        "note": ("driven by scripts/check_cta_states.py over the DevTools protocol: real "
                 "mouse press held down, real Tab presses, reduced motion set before load"),
    }
    with open_atomic(RECORD, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    print("wrote %s: %d states, %d Tab stops, widths %s"
          % (os.path.relpath(RECORD, ROOT), len(measured), stops,
             ", ".join(str(width) for width in WIDTHS)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--page", default=PAGE)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not os.path.exists(args.page):
        print("FAIL %s does not exist" % args.page, file=sys.stderr)
        return 1
    try:
        results = states("file://" + os.path.abspath(args.page))
    except cdp.CDPError as error:
        if "no chrome found" in str(error):
            print("skip no chrome on this machine, so the call-to-action states were not "
                  "driven; install google-chrome or chromium to make this a real run")
            return 3
        print("FAIL %s" % error, file=sys.stderr)
        return 1
    failures = [row for row in results if not row[1]]
    for name, ok, detail in results:
        print("%s %s  %s" % ("ok  " if ok else "FAIL", name, detail))
    if not failures and args.page == PAGE:
        record(results)
    if failures:
        print("FAIL %d of %d call-to-action states do not work" % (len(failures), len(results)),
              file=sys.stderr)
        return 1
    print("the call-to-action states work: %d driven with real mouse and keyboard events"
          % len(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
