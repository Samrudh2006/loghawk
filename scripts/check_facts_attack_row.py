"""Keep the facts page's ATT&CK row derived from the result file, not typed.

The row on ``facts.html`` that quotes the internal ATT&CK capture run said
"16 scenarios, 15 evaluable, 39,337 events ... 15 of 15 ... 64 alerts" while the
committed run had moved to 17 scenarios and 66 alerts, and then to 18 and 68
once a second service-installation capture was added. Every other number on that
page is derived by a generator; this row was typed by hand, so it went stale the
first time the capture set changed.

``--write`` rewrites the row and the "not evaluable" bullet from
``eval/results.json``. ``--check`` fails when the page disagrees with the result
file. It also refuses to derive a row from a run the harness marked unquotable.

    python3 scripts/check_facts_attack_row.py --write
    python3 scripts/check_facts_attack_row.py --check
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "facts.html")
README = os.path.join(ROOT, "README.md")
INDEX = os.path.join(ROOT, "index.html")
RESULTS = os.path.join(ROOT, "eval", "results.json")
SUITE = "MITRE ATT&CK captures"

ROW = re.compile(
    r'(<tr><th scope="row">MITRE ATT&amp;CK captures, internal</th>)'
    r"<td>(?P<data>.*?)</td><td>(?P<result>.*?)</td></tr>",
    re.S,
)
BULLET = re.compile(r"<li>[^<]*not evaluable and is excluded from the \d+\.</li>")
README_ROW = re.compile(r"^\| MITRE ATT&CK captures \|.*$", re.M)
# The cells carry a data-l label so the table stacks on a phone, and a row
# matcher that insisted on a bare <td> reported the row as missing the moment
# the label was added. Match the cell whatever attributes it carries.
# The README states the same two numbers twice: once in the table row and once in the
# prose bullet above it. The row was stamped and the bullet was typed, so a 68-alert run
# left "1.7 alerts per 1,000" in the prose beside a correct "1.8" in the row and
# check_page passed 831 checks. The bullet is stamped from the same suite now.
README_BULLET = re.compile(
    r"\((\d+) of (\d+) evaluable\) and how much noise the engine produces at realistic "
    r"volume \((\d+\.\d) alerts per 1,000 events\)"
)
INDEX_ROW = re.compile(
    r'(<tr><td[^>]*>MITRE ATT&amp;CK captures</td>)<td[^>]*>[^<]*</td>'
    r"<td[^>]*>coverage <b>[^<]*</b>, [^<]* alerts per 1,000 events</td>"
)


def attack_suite():
    with open(RESULTS, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("quotable") is False:
        raise SystemExit(
            "%s says quotable: false (%s); re-run the evaluation from a clean tree"
            % (RESULTS, data.get("quotable_note") or "no note")
        )
    for suite in data.get("suites", []):
        if SUITE in suite.get("name", ""):
            return suite
    raise SystemExit("%s has no %r suite" % (RESULTS, SUITE))


def cells(suite) -> tuple[str, str]:
    counts = suite["counts"]
    scenarios = counts["scenarios"]
    evaluable = counts["evaluable"]
    detected = counts["detected"]
    events = counts["events"]
    alerts = counts["alerts"]
    rate = alerts / events * 1000 if events else 0.0
    data = "%d scenarios, %d evaluable, %s events; rules were written against these captures" % (
        scenarios,
        evaluable,
        format(events, ","),
    )
    result = (
        "%d of %d evaluable scenarios detected, %d alerts, %.1f alerts per 1,000 events. "
        "Coverage only, not precision, and circular by construction" % (detected, evaluable, alerts, rate)
    )
    return data, result


def bullet(suite) -> str:
    counts = suite["counts"]
    evaluable = counts["evaluable"]
    missing = []
    for row in suite.get("scenarios", []):
        if row.get("evaluable", True):
            continue
        codes = "/".join(str(code) for code in row.get("expected_event_ids") or []) or "expected events"
        missing.append("%s (%s: no %s)" % (row["technique"], row.get("name") or row.get("scenario"), codes))
    if not missing:
        return (
            "<li>Every ATT&amp;CK capture carries the event IDs its technique needs, "
            "so all %d are evaluable.</li>" % evaluable
        )
    plural = "captures" if len(missing) > 1 else "capture"
    return (
        "<li>%d ATT&amp;CK %s carry none of the event IDs the technique needs (%s), so %s not "
        "evaluable and %s excluded from the %d.</li>"
        % (
            len(missing),
            plural,
            "; ".join(missing),
            "they are" if len(missing) > 1 else "it is",
            "are" if len(missing) > 1 else "is",
            evaluable,
        )
    )


def readme_row(suite) -> str:
    counts = suite["counts"]
    rate = counts["alerts"] / counts["events"] * 1000 if counts["events"] else 0.0
    return (
        "| MITRE ATT&CK captures | %d scenarios, %s events, %d evaluable techniques | "
        "technique coverage and alert volume, not precision | coverage **%d/%d**, "
        "**%.1f alerts per 1,000 events** | `eval/results.json` \u2192 `suites[2]` |"
        % (
            counts["scenarios"],
            format(counts["events"], ","),
            counts["evaluable"],
            counts["detected"],
            counts["evaluable"],
            rate,
        )
    )


def index_row(suite) -> str:
    counts = suite["counts"]
    rate = counts["alerts"] / counts["events"] * 1000 if counts["events"] else 0.0
    return (
        '<tr><td data-l="suite">MITRE ATT&amp;CK captures</td>'
        '<td data-l="what was measured">%d scenarios, %s events, %d evaluable</td>'
        '<td data-l="result">coverage <b>%d/%d</b>, %.1f alerts per 1,000 events</td>' 
        % (
            counts["scenarios"],
            format(counts["events"], ","),
            counts["evaluable"],
            counts["detected"],
            counts["evaluable"],
            rate,
        )
    )


def render_restatements(suite) -> list:
    """The same summary is restated on the README and the landing page."""
    problems = []
    for path, pattern, wanted in (
        (README, README_ROW, readme_row(suite)),
        (INDEX, INDEX_ROW, index_row(suite)),
    ):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if not pattern.search(text):
            raise SystemExit("%s has no ATT&CK summary row to stamp" % os.path.basename(path))
        stamped = pattern.sub(lambda m: wanted, text, count=1)
        if path == README:
            counts = suite["counts"]
            rate = counts["alerts"] / counts["events"] * 1000 if counts["events"] else 0.0
            if not README_BULLET.search(stamped):
                raise SystemExit("README has no ATT&CK prose bullet to stamp; a guard that "
                                 "silently checks nothing is worse than a missing guard")
            stamped = README_BULLET.sub(
                lambda m: "(%d of %d evaluable) and how much noise the engine produces at "
                          "realistic volume (%.1f alerts per 1,000 events)"
                          % (counts["detected"], counts["evaluable"], rate),
                stamped, count=1)
        if stamped != text:
            problems.append((path, stamped))
    return problems


def render(page: str, suite) -> str:
    data, result = cells(suite)
    if not ROW.search(page):
        raise SystemExit("facts.html has no ATT&CK measurement row to stamp")
    page = ROW.sub(
        lambda m: "%s<td>%s</td><td>%s</td></tr>" % (m.group(1), data, result), page, count=1
    )
    if not BULLET.search(page):
        raise SystemExit("facts.html has no 'not evaluable' bullet to stamp")
    page = BULLET.sub(lambda m: bullet(suite), page, count=1)
    return page


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not args.write and not args.check:
        # check_all runs every scripts/check_*.py with no arguments.
        args.check = True

    suite = attack_suite()
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    wanted = render(page, suite)

    if args.write:
        if wanted != page:
            with open_atomic(PAGE, "w", encoding="utf-8") as fh:
                fh.write(wanted)
            print("facts.html ATT&CK row rewritten from eval/results.json")
        else:
            print("facts.html ATT&CK row already current")
        for path, text in render_restatements(suite):
            with open_atomic(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("%s ATT&CK summary row rewritten" % os.path.basename(path))
        return 0

    problems = 0
    for path, _ in render_restatements(suite):
        print(
            "%s restates an ATT&CK summary that eval/results.json does not produce"
            % os.path.basename(path),
            file=sys.stderr,
        )
        problems += 1
    if wanted != page:
        data, result = cells(suite)
        print("facts.html ATT&CK row disagrees with eval/results.json", file=sys.stderr)
        print("  result file says: %s | %s" % (data, result), file=sys.stderr)
        print("  page bullet: %s" % bullet(suite), file=sys.stderr)
        problems += 1
    if problems:
        print("  fix: python3 scripts/check_facts_attack_row.py --write", file=sys.stderr)
        return 1
    print("ATT&CK summary rows match eval/results.json (facts page, README, landing page)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
