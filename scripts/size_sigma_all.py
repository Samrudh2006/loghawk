#!/usr/bin/env python3
"""Size the |all-over-several-values refusal before the model grows a list-valued field.

321 Sigma rules are refused because a condition asks one field to contain two values at
once - "CommandLine|contains|all: [a, b]" - and this model holds one condition per field
name, so the second value would overwrite the first.

The honest way to size that without building it is to make the rule strictly WEAKER than
Sigma wrote and measure the weaker version. Keeping only the first value fires at least as
often as the real condition, so the weakened set's alert count on a benign corpus is an
upper bound: if the weaker rules cost nothing extra, the real ones cannot either.

    python3 scripts/size_sigma_all.py --sigma /tmp/sigma [--data datasets]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys

REQUIRES = ["a SigmaHQ checkout (--sigma, default /tmp/sigma)",
            "datasets/raw/evtx-baseline, the benign Windows corpus"]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def importer(weaken: bool):
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.WEAKEN_ALL = weaken
    return module


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", default="/tmp/sigma")
    parser.add_argument("--data", default=os.path.join(ROOT, "datasets"))
    parser.add_argument("--skip", default="Sysmon%4Operational")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)

    from loghawk.rules import Rule

    strict = importer(False).scan(args.sigma)
    weak_module = importer(True)
    weak = weak_module.scan(args.sigma)
    print("expressible today:                  %d of %d" % (strict["expressible"], strict["sigma_rules"]))
    print("with |all weakened to its first:    %d (+%d)"
          % (weak["expressible"], weak["expressible"] - strict["expressible"]))
    print("of those, converted rules that load: %d, that do not: %d"
          % (weak["converted_that_load"], weak["converted_that_do_not_load"]))
    print("still refused for another reason, top 6:")
    for reason, count in list(weak["refused"].items())[:6]:
        print("   %-60s %5d" % (reason[:60], count))

    rules = [Rule(id="SIGMA-" + str(rule.get("sigma_id") or index)[:8],
                  title=rule["title"], match=rule["match"], sources=rule["source"],
                  severity=rule.get("severity", "medium"), mitre=rule.get("mitre", []))
             for index, rule in enumerate(weak["converted"])]
    from eval import suites

    benign = suites.suite_windows_benign(args.data, rules, prefix="SIGMA-",
                                         skip=args.skip, with_scan_metadata=True,
                                         name="|all weakened to the first value")
    print("\nweakened set on the benign corpus: %s events, %s alerts, %s per 1,000, %d rules firing"
          % (benign.get("events"), benign.get("alerts"), benign.get("alerts_per_1000_events"),
             benign.get("rules_fired") or 0))
    print("an upper bound: the real |all condition is strictly narrower than this")
    if args.write:
        out = os.path.join(ROOT, "results", "sigma-all-sizing.json")
        with open(out, "w", encoding="utf-8") as handle:
            json.dump({
                "expressible_today": strict["expressible"],
                "expressible_with_all_weakened": weak["expressible"],
                "added_by_weakening": weak["expressible"] - strict["expressible"],
                "weakened_that_load": weak["converted_that_load"],
                "weakened_that_do_not_load": weak["converted_that_do_not_load"],
                "benign": {"events": benign.get("events"), "alerts": benign.get("alerts"),
                           "alerts_per_1000_events": benign.get("alerts_per_1000_events"),
                           "rules_fired": benign.get("rules_fired") or 0,
                           "files_scanned": benign.get("files_scanned")},
                "note": ("a rule whose |all is cut to its first value is strictly wider than the "
                         "rule Sigma wrote, so these alert counts are an upper bound on what "
                         "the real condition would cost"),
            }, handle, indent=2)
            handle.write("\n")
        print("wrote %s" % os.path.relpath(out, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
