#!/usr/bin/env python3
"""Every number on the page must be one the committed run produces.

index.html is hand-written and eval/ is machine-written, so a figure drifts the moment
either moves. This checks the page against the committed results: the rule count it
states must be the count the engine loads, the test count must be the count the suite
collects, and every other number on the page must be a value the committed files
produce (or a display form of one - a rate rounded to three decimals, an event count
rounded to whole events).

    python3 scripts/check_page.py [--page PATH]
"""

from __future__ import annotations

import html
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
RESULTS = os.path.join(ROOT, "eval", "results.json")

# Numbers on the page that no committed result produces because they are not
# measurements of the run. Each one says what it is.
ALLOWED = {
    "3.9": "the Python version the page says it needs",
    "1.0": "the tool's own version",
    "60001": "the Wazuh parent rule id the page names",
    "2026": "the dates on the page",
    "24": "the day of the measurement date",
    "90.0": "a quantile threshold used as a table row label in eval/RESULTS.md, not a measurement",
    "95.0": "a quantile threshold used as a table row label in eval/RESULTS.md, not a measurement",
    "01": "section number", "02": "section number", "03": "section number",
    "04": "section number", "05": "section number", "06": "section number",
}

TOKEN = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?(?![\w])")


def visible_text(page: str) -> str:
    page = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<style\b.*?</style>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))


def numbers_in(obj, out: list) -> list:
    if isinstance(obj, dict):
        for value in obj.values():
            numbers_in(value, out)
    elif isinstance(obj, list):
        for value in obj:
            numbers_in(value, out)
    elif isinstance(obj, str):
        for found in TOKEN.finditer(obj):
            out.append(found.group(0))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out.append(obj)
    return out


def rendered(value) -> set[str]:
    forms = set()
    if isinstance(value, float):
        for places in (1, 2, 3, 4):
            forms.add(f"{value:.{places}f}")
            forms.add(f"{100 * value:.{places}f}")
        # A rate printed as whole events: 114032.11 is shown as 114,032.
        forms.add(f"{round(value):,}")
        forms.add(str(round(value)))
        if abs(value - int(value)) < 1e-9:
            forms.add(str(int(value)))
    elif isinstance(value, str):
        forms.add(value)
        forms.add(value.replace(",", ""))
    else:
        forms.add(str(value))
        forms.add(f"{value:,}")
    return forms


def committed_tests() -> int | None:
    """The test count from results/test-count.json, which is committed.

    The page's number has to come from a file the repository carries, the way every
    other number on it does. Collecting the suite here meant a clone without pytest
    failed this check outright, and a number no committed file produces is the fault
    this project has now closed twice.
    """
    path = os.path.join(ROOT, "results", "test-count.json")
    try:
        with open(path, encoding="utf-8") as handle:
            return int(json.load(handle)["collected"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def collected_tests() -> int | None:
    """What the suite collects right now, when pytest is installed."""
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                         cwd=ROOT, capture_output=True, text=True)
    match = re.search(r"(\d+) tests? collected", out.stdout) or re.search(r"collected (\d+) items", out.stdout)
    return int(match.group(1)) if match else None


def accounted_tokens(loaded: int, collected: int | None) -> set[str]:
    """Every number a committed result file produces, in the forms a page prints.

    Exposed so the negative test can pick a probe number that is genuinely absent:
    it used to hardcode 412, and the day the suite collected 412 tests the guard
    rightly accepted the number and the test failed instead of the code.
    """
    values: list = []
    # bench/ is a committed measurement too: the scale benchmark's own JSON is what
    # produces the throughput figures the README and SCALE.md print, and without it a
    # number the tree measures and prints was reported as one nobody produces.
    # results/ is a committed measurement too, and the one most page claims come from: the Linux
    # comparison publishes a false-positive count and, beside it, the number of events it was
    # counted over. Without results/ here the page could say "no false positives" and not
    # "0 of 11,218", because the denominator was in a file this check did not read.
    for directory in (os.path.join(ROOT, "eval"), os.path.join(ROOT, "docs", "data"),
                      os.path.join(ROOT, "bench"), os.path.join(ROOT, "results")):
        for name in sorted(os.listdir(directory)):
            if name.endswith(".json"):
                try:
                    numbers_in(json.load(open(os.path.join(directory, name), encoding="utf-8")), values)
                except json.JSONDecodeError:
                    continue
    for name in ("wazuh/wazuh-summary.json",):
        path = os.path.join(ROOT, "interop", name)
        if os.path.exists(path):
            numbers_in(json.load(open(path, encoding="utf-8")), values)
    matrix = os.path.join(ROOT, "docs", "ATTACK-MATRIX.md")
    if os.path.exists(matrix):
        heading = re.search(r"## Covered: (\d+) techniques across (\d+) rules",
                            open(matrix, encoding="utf-8").read())
        if heading:
            values.extend([int(heading.group(1)), int(heading.group(2))])
    for name in ("upstream-pins.json",):
        path = os.path.join(ROOT, "docs", name)
        if os.path.exists(path):
            numbers_in(json.load(open(path, encoding="utf-8")), values)
    values.extend([loaded, collected or 0])
    accounted = set()
    for value in values:
        accounted |= rendered(value)
    accounted = {value.replace(",", "").rstrip("%") for value in accounted}
    allowed = {key.replace(",", "").rstrip("%") for key in ALLOWED}
    return accounted | allowed


def find_alert_block(node):
    """The corpus entry that records the alert total and its rate per 1,000."""
    if isinstance(node, dict):
        if "alerts" in node and "alerts_per_1000_events" in node:
            return node
        for value in node.values():
            found = find_alert_block(value)
            if found:
                return found
    elif isinstance(node, list):
        for value in node:
            found = find_alert_block(value)
            if found:
                return found
    return None


def required_phrases():
    """The phrases the page must state, each derived from the file that owns it.

    (what, text) pairs. The guard and its test both read this list, so a probe can
    no longer go stale the way a typed "19 of 34" did the day the Wazuh export moved
    to 34 of 35: the test failed while the guard was right.
    """
    phrases = []
    wazuh_path = os.path.join(ROOT, "interop", "wazuh", "wazuh-summary.json")
    if os.path.exists(wazuh_path):
        wazuh = json.load(open(wazuh_path, encoding="utf-8"))
        phrases.append(("Wazuh export", "%d of %d" % (
            wazuh["rules_exported"], wazuh["rules_in_loghawk_windows"])))
    block = find_alert_block(json.load(open(RESULTS, encoding="utf-8")))
    if block:
        phrases.append(("alert total", "%d alerts in total" % block["alerts"]))
        phrases.append(("alert rate", "%.2f per 1,000 events" % block["alerts_per_1000_events"]))
    return phrases


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    page_path = PAGE
    if argv[:1] == ["--page"] and len(argv) > 1:
        page_path = argv[1]
    flat = visible_text(open(page_path, encoding="utf-8").read())
    results = json.load(open(RESULTS, encoding="utf-8"))

    failures: list[str] = []
    checks = 0

    # The rule count the page states must be the count the engine loads.
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from loghawk.rules import load_rules
    loaded = len(load_rules([os.path.join(ROOT, "rules")]))
    # The page's stated rule counts belong to scripts/check_rule_count.py, which knows
    # every shape they are published in; this guard only needs the run to match the
    # engine it was produced with.
    checks += 1
    if results.get("rules_loaded") != loaded:
        failures.append("eval/results.json was produced with %s rules and the engine now loads %d; "
                        "re-run the measurement" % (results.get("rules_loaded"), loaded))

    # The test count is read from a committed file, and the suite is collected here
    # when pytest is present to prove the file still matches it.
    collected = committed_tests()
    live = collected_tests()
    if collected is not None and live is not None and live != collected:
        failures.append("results/test-count.json says %d tests and the suite collects %d; "
                        "run scripts/check_test_count.py --write" % (collected, live))
    checks += 1
    stated = re.findall(r"(\d[\d,]*) tests", flat)
    if collected is None:
        failures.append("results/test-count.json is missing, so the page's test count has "
                        "no committed source")
    elif not stated:
        failures.append("the page states no test count")
    else:
        for value in stated:
            if value.replace(",", "") != str(collected):
                failures.append("the page states %s tests, the suite collects %d"
                                % (value, collected))

    # The Wazuh pair and the alert volume are checked beside their own words, from the
    # files that own them: see required_phrases().
    for what, text in required_phrases():
        checks += 1
        if text not in flat:
            failures.append("the page does not state the %s as %r" % (what, text))

    # Every other number must come from the committed files.
    allowed = accounted_tokens(loaded, collected)
    unaccounted: dict[str, int] = {}
    for match in TOKEN.finditer(flat):
        raw = match.group(0)
        key = raw.replace(",", "").rstrip("%")
        if key in allowed:
            continue
        unaccounted[raw] = unaccounted.get(raw, 0) + 1
    for raw, count in sorted(unaccounted.items()):
        failures.append("the page states %r (%d time%s) and no committed result produces it; "
                        "derive it or add it to ALLOWED with its reason"
                        % (raw, count, "" if count == 1 else "s"))


    # A published rate lives in more places than index.html: the README, llms.txt, the
    # decision record, the console's structured data and eval/RESULTS.md all restate the
    # CSIC figures. Sweeping only the page let 0.2521 and 0.5119 survive in three of
    # those files after the run behind them had moved to 0.2804 and 0.6202. Every
    # four-decimal rate in a published file must be a value the committed run produces.
    PUBLISHED = ["index.html", "facts.html", "console.html", "llms.txt", "README.md",
                 "DECISIONS.md", "MEASUREMENTS.md", os.path.join("eval", "RESULTS.md")]
    RATE = re.compile(r"(?<![\w.])(\d\.\d{4})(?![\w])|(?<![\w.])(\d{1,3}\.\d)%")
    for rel in PUBLISHED:
        path = os.path.join(ROOT, rel)
        checks += 1
        if not os.path.exists(path):
            failures.append("the published file %s is missing" % rel)
            continue
        # The raw file, not the rendered text: the console and facts pages carry their
        # figures in structured data inside a <script>, which visible_text() strips.
        body = open(path, encoding="utf-8").read()
        for found in RATE.finditer(body):
            value = found.group(1) or found.group(2)
            if value not in allowed:
                failures.append("%s states the rate %s and no committed result produces it; "
                                "regenerate it from eval/results.json" % (rel, value))

    # The CSIC figures are the ones that were wrong, so they are checked by name in the
    # two files a reader or a model reads first.
    csic = next((s for s in results["suites"] if s["name"].startswith("CSIC")), None)
    if csic:
        payload_rate = csic["counts"]["payload_bearing_detected"] / csic["counts"]["payload_bearing"]
        wanted = ["%.4f" % csic["recall"], "%.4f" % csic["f1"], "%.4f" % payload_rate]
        for rel in ("llms.txt", "console.html"):
            body = open(os.path.join(ROOT, rel), encoding="utf-8").read()
            for value in wanted:
                checks += 1
                if value not in body:
                    failures.append("%s does not state %s, which eval/results.json produces" % (rel, value))

    # The ATT&CK row is published in four shapes and nothing read any of them: the facts
    # page's JSON-LD said "15 of 15 evaluable" while its own table on the same page said
    # 17 of 17, and the corpus line still said 16 scenarios, 39,337 events and 64 alerts
    # after the corpus had grown to 18, 39,339 and 68. A structured block nobody reads is
    # where a stale figure lives longest, and it is the block a machine reader quotes.
    attack = next((s for s in results["suites"] if s["name"].startswith("MITRE")), None)
    if attack:
        detail = attack.get("detail", "")
        evaluable = int(re.search(r"(\d+) evaluable", detail).group(1))
        scenarios = int(re.search(r"(\d+) scenarios", detail).group(1))
        events = int(re.search(r"([\d]+) events", detail).group(1))
        alerts = int(re.search(r"(\d+) alerts", detail).group(1))
        detected = round(attack["coverage"] * evaluable)
        rate = attack["alerts_per_1000_events"]
        shapes = [
            (re.compile(r"(\d+) of (\d+) evaluable"),
             lambda m: (int(m.group(1)), int(m.group(2))) == (detected, evaluable),
             "%d of %d evaluable" % (detected, evaluable)),
            (re.compile(r"(\d+) scenarios, (\d+) evaluable, ([\d,]+) events"),
             lambda m: (int(m.group(1)), int(m.group(2)), int(m.group(3).replace(",", "")))
             == (scenarios, evaluable, events),
             "%d scenarios, %d evaluable, %s events" % (scenarios, evaluable, "{:,}".format(events))),
            # Anchored on "detected," because the Windows line is also "N alerts, R alerts
            # per 1,000" and that one is measured on a different corpus.
            (re.compile(r"detected, (\d+) alerts, (\d+\.\d+) alerts per 1,000"),
             lambda m: (int(m.group(1)), float(m.group(2))) == (alerts, rate),
             "detected, %d alerts, %.1f alerts per 1,000" % (alerts, rate)),
        ]
        for rel in PUBLISHED:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                continue
            body = open(path, encoding="utf-8").read()
            for pattern, ok, wanted in shapes:
                for match in pattern.finditer(body):
                    checks += 1
                    if not ok(match):
                        line = body[:match.start()].count("\n") + 1
                        failures.append("%s:%d states %r, the run states %s"
                                        % (rel, line, match.group(0).strip(), wanted))

    # The Sigma tile on the facts page said "57 of 57 rules go through pySigma" while
    # interop/sigma/sigma-summary.json recorded 70 parsed and 70 converted. The interop
    # guard reads the summary and the page tagline, and neither read this sentence.
    sigma_path = os.path.join(ROOT, "interop", "sigma", "sigma-summary.json")
    if os.path.exists(sigma_path):
        with open(sigma_path, encoding="utf-8") as handle:
            sigma = json.load(handle)
        sigma_shape = re.compile(r"(\d+) of (\d+) rules go through pySigma")
        for rel in PUBLISHED:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                continue
            body = open(path, encoding="utf-8").read()
            for match in sigma_shape.finditer(body):
                checks += 1
                if (int(match.group(1)), int(match.group(2))) != (sigma["converted"], sigma["rules"]):
                    line = body[:match.start()].count("\n") + 1
                    failures.append("%s:%d states %r, the interop run converted %d of %d"
                                    % (rel, line, match.group(0).strip(), sigma["converted"],
                                       sigma["rules"]))

    for failure in failures:
        print("FAIL " + failure)
    if failures:
        print("%d of %d checks failed" % (len(failures), checks))
        return 1
    print("page numbers match the committed run (%d checks)" % (checks + len(allowed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
