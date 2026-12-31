"""Every chart in docs/charts/ must be a fresh draw of its own data, or say why not.

The charts carry the numbers a reader trusts most, and the ones in that directory were
covered unevenly: tests/test_charts.py rebuilt six of them, scripts/check_phone_charts.py
rebuilt five, and header.svg, terminal.svg and header-animated.svg were rebuilt by
nothing. header-animated.svg said "71 rules" while rules/ held 72, and the only reason it
was ever noticed is that one hand-written pattern in check_rule_count happened to match
its tspan - a file covered by luck is a file covered by nothing.

Each builder now exposes its output map, and this guard holds the directory to the union
of those maps:

* a chart no builder names is a chart nothing regenerates, so it is a problem unless it
  is declared hand-drawn with what is checked instead;
* a chart a builder names must be on disk and byte-identical to what that builder draws
  now, which is the same proof the chart tests make for their six;
* a name two builders write is a problem, because whichever runs last wins silently;
* a hand-drawn declaration for a file a builder now draws is stale and fails too.

    python3 scripts/check_chart_coverage.py
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHARTS = os.path.join(ROOT, "docs", "charts")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "docs") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "docs"))

# file -> what is checked about it, since no builder redraws it. An entry here is a
# statement about coverage, so it has to name the check rather than say "static".
HAND_DRAWN = {
    "header-animated.svg":
        "a hand-written animation; its rule count is read by scripts/check_rule_count.py "
        "(the tspan shape), and no other number in it is checked",
}


def builders():
    """(module name, map function) for every script that writes into docs/charts/."""
    import build_charts
    import build_phone_charts
    import build_readme_assets
    return [
        ("docs/build_charts.py", build_charts.outputs),
        ("docs/build_phone_charts.py", build_phone_charts.chart_map),
        ("docs/build_readme_assets.py", build_readme_assets.chart_map),
    ]


def coverage(directory: str, maps: dict, hand_drawn: dict) -> tuple:
    """(problems, counts) for one charts directory against the builders' maps."""
    problems = []
    on_disk = sorted(name for name in os.listdir(directory) if name.endswith(".svg"))
    owners: dict[str, list[str]] = {}
    for builder, drawn in maps.items():
        for name in drawn:
            owners.setdefault(name, []).append(builder)

    checked = 0
    for name in on_disk:
        who = owners.get(name, [])
        if len(who) > 1:
            problems.append("%s is drawn by %s; one of them wins and the other is never "
                            "seen" % (name, " and ".join(who)))
        if not who:
            if name in hand_drawn:
                continue
            problems.append(
                "%s is in docs/charts/ and no builder draws it; add it to a builder's map "
                "or to HAND_DRAWN with the check that covers it" % name)
            continue
        drawn = maps[who[0]][name]
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                committed = handle.read()
        except OSError:
            problems.append("%s is named by %s but is not in docs/charts/" % (name, who[0]))
            continue
        if committed != drawn:
            problems.append("%s differs from what %s draws now; re-run that script"
                            % (name, who[0]))
            continue
        checked += 1

    for name in sorted(owners):
        if name not in on_disk:
            problems.append("%s is named by %s but is not in docs/charts/" % (name, owners[name][0]))
        if name in hand_drawn:
            problems.append("%s is declared hand-drawn but %s draws it; drop the "
                            "declaration" % (name, owners[name][0]))
    for name in sorted(hand_drawn):
        if name not in on_disk:
            problems.append("%s is declared hand-drawn but is not in docs/charts/" % name)

    counts = {"files": len(on_disk), "checked": checked,
              "hand_drawn": sum(1 for name in on_disk if name in hand_drawn and name not in owners)}
    if not on_disk:
        problems.append("docs/charts/ holds no chart at all; a run that examined nothing "
                        "is not a pass")
    return problems, counts


def main() -> int:
    maps = {name: function() for name, function in builders()}
    problems, counts = coverage(CHARTS, maps, HAND_DRAWN)
    if problems:
        print("FAIL the charts directory is not all covered")
        for line in problems:
            print("     " + line)
        return 1
    print("ok   %d charts: %d match a fresh draw of their own data, %d declared hand-drawn (%s)"
          % (counts["files"], counts["checked"], counts["hand_drawn"],
             ", ".join(sorted(HAND_DRAWN))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
