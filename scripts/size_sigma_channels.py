#!/usr/bin/env python3
"""Size what each log source this engine does not read would add, before anyone builds one.

The refusal table's largest remaining groups are channels, not conditions: registry_set,
file_event, ps_script and the rest. Whether loghawk should read them is a scope decision,
and a scope decision needs a number rather than an impression - the same argument that sized
|all and the conjunction.

For each channel this counts, from the rules already in the checkout:

  * how many rules are refused for it,
  * how many of those would convert if the channel were mapped and the parser reused its
    current field extraction (the channel's rules are converted again with that log source
    pointed at this engine's Windows parser),
  * which fields those rules need that the parser does not already emit, from
    results/sigma-fields.json, so "cheap" means "the fields are already there",
  * the cumulative coverage if the channels come in one at a time, cheapest first.

    python3 scripts/size_sigma_channels.py --sigma /tmp/sigma [--write]
"""
from __future__ import annotations

import argparse
import collections
import glob
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

REQUIRES = ["a SigmaHQ checkout (--sigma, default /tmp/sigma)"]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "sigma-channels.json")
FIELD_RECORD = os.path.join(ROOT, "results", "sigma-fields.json")


def importer():
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rules_of(sigma_dir: str):
    import yaml

    for path in sorted(glob.glob(os.path.join(sigma_dir, "rules", "**", "*.yml"), recursive=True)):
        try:
            rule = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception:
            continue
        if isinstance(rule, dict) and isinstance(rule.get("detection"), dict):
            yield path, rule


def channel_of(rule: dict) -> str:
    logsource = rule.get("logsource") or {}
    product = str(logsource.get("product", "")).lower()
    category = str(logsource.get("category", "")).lower()
    service = str(logsource.get("service", "")).lower()
    return "%s/%s" % (product or "-", category or service or "-")


def fields_used(sigma, rule: dict) -> set:
    """The engine-side field names a rule's selections ask for."""
    used = set()
    detection = rule.get("detection") or {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        entries = selection if isinstance(selection, list) else [selection]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for key in entry:
                try:
                    field, operator, _ = sigma._condition_field(key)
                except Exception:
                    used.add(str(key).split("|")[0])
                    continue
                used.add(field)
    return used


def measure(sigma_dir: str) -> dict:
    sigma = importer()
    with open(FIELD_RECORD, encoding="utf-8") as handle:
        emitted = set(json.load(handle)["fields"])
    # Event.flat() carries these beside the parsed fields, so a rule matching one of them
    # reads a value the engine really has. The record counts parsed fields only, and
    # reading that as the whole surface reported "user" missing on 207 registry rules.
    from loghawk.model import Event
    emitted |= set(Event(seq=0, ts=None, source="windows", host="", event_type="",
                         user="", src_ip="", message="", raw="", dataset="").flat())

    refused = collections.Counter()
    by_channel = collections.defaultdict(list)
    expressible = 0
    scanned = 0
    for path, rule in rules_of(sigma_dir):
        scanned += 1
        try:
            sigma.convert(rule)
            expressible += 1
            continue
        except sigma.Refused as error:
            refused[error.reason] += 1
        logsource = rule.get("logsource") or {}
        if logsource and sigma.SOURCES.get((str(logsource.get("product", "")).lower(),
                                           str(logsource.get("category", "")).lower())) is None:
            by_channel[channel_of(rule)].append(rule)

    channels = []
    for channel, rules in by_channel.items():
        product, _, category = channel.partition("/")
        needed = set()
        for rule in rules:
            needed |= fields_used(sigma, rule)
        missing = sorted(field for field in needed if field not in emitted)
        # The counterfactual: map this one channel at this engine's Windows parser and
        # convert its rules again. Nothing else changes, so the difference is the channel.
        saved = dict(sigma.SOURCES)
        sigma.SOURCES[(product, "" if category == "-" else category)] = "windows"
        converted = 0
        blocked_by_fields = collections.Counter()
        for rule in rules:
            try:
                sigma.convert(rule)
                converted += 1
            except sigma.Refused as error:
                blocked_by_fields[error.reason] += 1
        sigma.SOURCES.clear()
        sigma.SOURCES.update(saved)
        channels.append({
            "channel": channel,
            "rules_refused": len(rules),
            "would_convert": converted,
            "fields_needed": sorted(needed),
            "fields_the_parser_already_emits": sorted(field for field in needed if field in emitted),
            "fields_missing": missing,
            "top_blockers_after_mapping": dict(blocked_by_fields.most_common(4)),
        })
    channels.sort(key=lambda row: (-row["would_convert"], row["channel"]))

    running = expressible
    cumulative = []
    for row in channels:
        running += row["would_convert"]
        cumulative.append({"channel": row["channel"], "rules": running,
                           "share": round(100.0 * running / scanned, 1)})
    cheapest = max(channels, key=lambda row: (row["would_convert"] - 3 * len(row["fields_missing"]),
                                              row["would_convert"])) if channels else None
    return {
        "sigma_rules": scanned,
        "expressible_today": expressible,
        "channels": channels,
        "cumulative_if_each_channel_comes_in_alone": [
            {"channel": row["channel"], "rules": expressible + row["would_convert"],
             "share": round(100.0 * (expressible + row["would_convert"]) / scanned, 1)}
            for row in channels],
        "cumulative_all_in_cheapest_first": cumulative,
        "cheapest_single_channel": None if cheapest is None else {
            "channel": cheapest["channel"], "rules": cheapest["would_convert"],
            "fields_missing": len(cheapest["fields_missing"]),
            "fields_missing_names": cheapest["fields_missing"][:12],
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", default="/tmp/sigma")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="recompute and compare with the committed results file")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.sigma):
        # 3 is this repository's "cannot examine here" exit, so a gate can count
        # it apart from a stale file rather than reading it as a failure.
        print("skip needs a SigmaHQ checkout at %s (git clone --depth 1 "
              "https://github.com/SigmaHQ/sigma.git)" % args.sigma)
        return 3
    measured = measure(args.sigma)
    print("%d rules, %d expressible today" % (measured["sigma_rules"], measured["expressible_today"]))
    print("\n%-28s %7s %9s %8s  %s" % ("channel", "refused", "would in", "missing", "fields missing"))
    for row in measured["channels"][:12]:
        print("%-28s %7d %9d %8d  %s"
              % (row["channel"], row["rules_refused"], row["would_convert"],
                 len(row["fields_missing"]), ", ".join(row["fields_missing"][:4]) or "none"))
    print("\ncumulative, cheapest first:")
    for row in measured["cumulative_all_in_cheapest_first"][:8]:
        print("  %-28s %4d rules  %.1f%%" % (row["channel"], row["rules"], row["share"]))
    cheapest = measured["cheapest_single_channel"]
    if cheapest:
        print("\ncheapest single channel: %s, %d rules for %d missing field(s): %s"
              % (cheapest["channel"], cheapest["rules"], cheapest["fields_missing"],
                 ", ".join(cheapest["fields_missing_names"])))
    if args.check:
        if not os.path.exists(OUT):
            print("skip no committed %s to compare against" % os.path.relpath(OUT, ROOT))
            return 3
        committed = json.load(open(OUT, encoding="utf-8"))
        if committed != measured:
            for key in sorted(set(committed) | set(measured)):
                if committed.get(key) != measured.get(key):
                    print("FAIL %s: %r is %r in the committed file and %r now"
                          % (os.path.relpath(OUT, ROOT), key, committed.get(key), measured.get(key)))
                    break
            return 1
        print("ok   %s is what this script produces now" % os.path.relpath(OUT, ROOT))
        return 0
    if args.write:
        with open_atomic(OUT, "w", encoding="utf-8") as handle:
            json.dump(measured, handle, indent=2)
            handle.write("\n")
        print("\nwrote %s" % os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
