#!/usr/bin/env python3
"""A rate on the page has to carry its denominator, and the denominator has to be the record's.

A rate is self-normalising: 0.03 per 1,000 reads the same whether it was counted over 11,218 events
or 1,026,289, and a page that states the rate without the count cannot be checked by comparing
numbers alone. The three identities this guard asserts, in the order they can break:

1. **The record's rate is its own counts.** For every record that states a per-1,000 rate, the same
   object must carry the count and the denominator, the denominator must be positive, and
   ``1000 * count / denominator`` must equal the rate it states. A rate typed beside counts it did
   not come from fails here.
2. **The page states a denominator for every rate it states.** A rate with no denominator anywhere
   is a red, not a warning: a page that says "precision 0.94" still says it.
3. **The page's denominator is the record's.** The denominator printed beside a rate must be a
   denominator some record states for that same rate. Two copies that agree because both were
   typed is the failure mode this half exists for; the page's number is compared with the record's,
   never with another copy on the page.

Nothing here holds a typed rate or a typed denominator: the page's rates are read out of the
document, the record's out of the JSON, and the comparison is between the two.

Exit 0 every rate carries its own denominator, 1 one does not or the two disagree, 3 a file this
needs is missing (cannot decide).

    python3 scripts/check_rate_denominators.py
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
DIRECTORIES = (("eval",), ("results",), ("docs", "data"), ("bench",))
EXTRA = ("interop/wazuh/wazuh-summary.json",)

# A rate the page states, and the noun it is counted over. "0.03 alerts per 1,000 benign events"
# and "1.8 per 1,000 events" are the same shape with and without the word alerts.
PAGE_RATE = re.compile(r"([\d][\d.,]*)\s+(?:alerts?\s+)?per\s+1,?000\s+([a-z ]{0,24})")
# A count stated in the page's own words: "1,026,289 events", "over a 250,000-request slice",
# "39,339 events". The noun is kept so a rate over events is not matched with a count of files.
PAGE_COUNT = re.compile(r"([\d][\d,]{2,})\s*[- ]?\s*(events?|requests?|blocks?|lines?|files?|"
                        r"logs?|alerts?)\b")
# A per-1,000 rate in a record. Named keys only: a "flag_rate" is a fraction of one, not a rate per
# thousand, and treating the two as one thing would compare a 0.9 with a 900.
RECORD_RATE_KEY = re.compile(r"per_1000|per_thousand", re.I)
DENOMINATOR_KEYS = ("events", "lines", "requests", "blocks", "events_total", "total_events",
                    "benign_events", "test_events", "sample_size", "denominator")
COUNT_KEYS = ("alerts", "incidents", "false_positives", "benign_alerts", "flags", "fired")
UNIT = {"events": "events", "event": "events", "lines": "lines", "line": "lines",
        "requests": "requests", "request": "requests", "blocks": "blocks", "block": "blocks",
        "files": "files", "file": "files", "logs": "logs", "log": "logs", "alerts": "alerts",
        "alert": "alerts"}


def visible_text(page: str) -> str:
    """What a reader sees: no markup, no script, no style."""
    import html as _html
    page = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<style\b.*?</style>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", _html.unescape(page))


def as_number(text: str) -> float:
    return float(text.replace(",", ""))


def page_rates(text: str) -> list:
    """(rate, unit, denominator or None) for every rate the page states, in page order."""
    found = []
    for match in PAGE_RATE.finditer(text):
        rate = as_number(match.group(1))
        unit = "events"
        for word in match.group(2).split():
            if word in UNIT:
                unit = UNIT[word]
        # The denominator is stated in the same sentence as the rate, never the digits of the
        # rate itself and never the "1,000" the rate is per. A window is used rather than a
        # parse: the page states these in prose and in table cells, and both read as one sentence.
        left = text.rfind(". ", 0, match.start())
        right = text.find(". ", match.end())
        sentence = text[(left + 2 if left >= 0 else 0):(right if right >= 0 else len(text))]
        offset = (left + 2 if left >= 0 else 0)
        candidates = []
        for count in PAGE_COUNT.finditer(sentence):
            start, end = offset + count.start(), offset + count.end()
            if start <= match.start() < end or (start < match.end() and end > match.start()):
                continue
            if count.group(1) in ("1,000", "1000"):
                continue
            if UNIT.get(count.group(2).rstrip("s"), count.group(2)) != unit:
                continue
            candidates.append((abs(start - match.start()), as_number(count.group(1))))
        candidates.sort()
        found.append((rate, unit, candidates[0][1] if candidates else None))
    return found


def record_rates() -> list:
    """(file, path, rate, count, denominator) for every per-1,000 rate a record states."""
    out = []
    for parts in DIRECTORIES:
        directory = os.path.join(ROOT, *parts)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith(".json"):
                _walk(os.path.join(*parts, name), json.load(open(os.path.join(directory, name),
                                                                 encoding="utf-8")), "", out)
    for name in EXTRA:
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            _walk(name, json.load(open(path, encoding="utf-8")), "", out)
    return out


def _walk(file: str, node, path: str, out: list) -> None:
    if isinstance(node, dict):
        counts = node.get("counts") if isinstance(node.get("counts"), dict) else {}
        for key in [key for key in node if RECORD_RATE_KEY.search(key)]:
            # The key names the unit the rate is counted over: alerts_per_1000_events is per 1,000
            # events and alerts_per_1000_lines is per 1,000 lines, and they are different numbers.
            suffix = key.split("per_1000")[-1].split("per_thousand")[-1].strip("_")
            suffix = re.sub(r"_(max|min)$", "", suffix)
            unit = UNIT.get(suffix.rstrip("s"), suffix or None)
            stated_unit = node.get("unit")
            denominator = count = None
            for candidate in DENOMINATOR_KEYS:
                for source in (node, counts):
                    if isinstance(source.get(candidate), (int, float)) and not isinstance(
                            source.get(candidate), bool):
                        denominator = denominator or (candidate, source[candidate])
            for candidate in COUNT_KEYS:
                for source in (node, counts):
                    if isinstance(source.get(candidate), (int, float)) and not isinstance(
                            source.get(candidate), bool):
                        count = count or (candidate, source[candidate])
            out.append({"file": file, "path": "%s.%s" % (path, key) if path else key,
                        "rate": node[key], "denominator": denominator, "count": count,
                        "unit": unit, "stated_unit": stated_unit,
                        "floor": key.endswith(("_max", "_min"))})
        for key, value in node.items():
            _walk(file, value, "%s.%s" % (path, key) if path else key, out)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _walk(file, value, "%s.%d" % (path, index), out)


def same(rate: float, count: float, denominator: float) -> bool:
    """1000*count/denominator equals the rate, to the precision the rate is printed at."""
    if not denominator:
        return False
    computed = 1000.0 * count / denominator
    places = max(0, len(("%r" % rate).split(".")[1]) if "." in repr(rate) else 0)
    return abs(round(computed, places) - round(rate, places)) < 10 ** -(places + 1)


def main() -> int:
    problems = []
    records = record_rates()
    if not records:
        print("cannot decide no record states a per-1,000 rate, so this check examined nothing",
              file=sys.stderr)
        return 3

    # 1. the record's rate is its own counts
    for record in records:
        where = "%s %s" % (record["file"], record["path"])
        if record["stated_unit"] and record["unit"] and record["stated_unit"] != record["unit"]:
            problems.append("%s says its unit is %r and its key says %r"
                            % (where, record["stated_unit"], record["unit"]))
        if record["floor"]:
            # A floor is a ceiling the gate must stay under, not a measurement of a run, so it has
            # no counts to be consistent with. It still has to name the unit it is counted over.
            if not record["unit"]:
                problems.append("%s states a rate with no unit in its key" % where)
            continue
        if record["denominator"] is None:
            problems.append("%s states a rate with no denominator beside it" % where)
            continue
        if record["count"] is None:
            problems.append("%s states a rate with no count beside it" % where)
            continue
        name, denominator = record["denominator"]
        if denominator <= 0:
            problems.append("%s divides by a denominator of %s" % (where, denominator))
            continue
        if not same(record["rate"], record["count"][1], denominator):
            problems.append("%s states %s per 1,000, but %s %s over %s %s is %.4f per 1,000"
                            % (where, record["rate"], record["count"][0], record["count"][1],
                               name, denominator,
                               1000.0 * record["count"][1] / denominator))

    # 2. and 3. the page carries a denominator, and it is the record's
    rates = page_rates(visible_text(open(PAGE, encoding="utf-8").read()))
    if not rates:
        print("cannot decide the page states no rate, so this check examined nothing",
              file=sys.stderr)
        return 3
    print("page states %d rate(s); records state %d" % (len(rates), len(records)))
    for rate, unit, denominator in rates:
        matching = [record for record in records
                    if record["rate"] is not None and abs(float(record["rate"]) - rate) < 5e-4]
        if not matching:
            problems.append("the page states %.3f per 1,000 %s and no record states that rate"
                            % (rate, unit))
            continue
        wrong_unit = [record for record in matching if record["unit"] and record["unit"] != unit]
        if len(wrong_unit) == len(matching):
            problems.append("the page states %.3f per 1,000 %s and every record that states that "
                            "rate counts it per 1,000 %s"
                            % (rate, unit, ", ".join(sorted({r["unit"] for r in matching}))))
            continue
        if denominator is None:
            problems.append("the page states %.3f per 1,000 %s with no denominator beside it; "
                            "the record's is %s" % (rate, unit, ", ".join(
                                str(record["denominator"][1]) for record in matching
                                if record["denominator"])))
            continue
        record_denominators = [record["denominator"][1] for record in matching
                               if record["denominator"]]
        if denominator not in record_denominators:
            problems.append("the page states %.3f per 1,000 %s over %s, and the record says %s"
                            % (rate, unit, format(int(denominator), ","),
                               " or ".join(format(int(value), ",") for value in record_denominators)
                               or "nothing"))
        else:
            print("  %.3f per 1,000 %-8s over %-10s matches %s"
                  % (rate, unit, format(int(denominator), ","),
                     next(record["file"] for record in matching
                          if record["denominator"] and record["denominator"][1] == denominator)))

    if problems:
        print("FAIL %d rate(s) do not carry the denominator that produced them" % len(problems),
              file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every rate states its denominator, and every denominator is the record's")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
