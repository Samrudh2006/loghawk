"""Precision and recall gate for CI.

Recomputes the CSIC 2010 numbers with the current rules and fails when either
drops below the floors committed in eval/gate.json. The floors are set slightly
under the numbers in the README so an unrelated change does not fail the build,
while a regression in a rule does.

    python -m eval.gate --data datasets --floors eval/gate.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from loghawk.rules import load_rules

from . import suites

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail the build when detection quality drops")
    parser.add_argument("--data", default=os.path.join(ROOT, "datasets"))
    parser.add_argument("--floors", default=os.path.join(ROOT, "eval", "gate.json"))
    parser.add_argument("--rules", nargs="+", default=[os.path.join(ROOT, "rules")])
    args = parser.parse_args(argv)

    with open(args.floors, "r", encoding="utf-8") as handle:
        floors = json.load(handle)

    rules = load_rules(args.rules)
    result = suites.suite_csic(args.data, rules)
    precision = result["precision"]
    recall = result["recall"]
    benign_rate = result["extra_normal_flag_rate"]
    # The benign test capture is the honest one: the request profile is trained
    # on the benign training capture, so that capture cannot flag anything and a
    # ceiling there would pass for the wrong reason.
    benign_test_rate = result.get("normal_test_flag_rate", 0.0)

    failures = []
    if precision < floors["precision_min"]:
        failures.append("precision %.4f < floor %.4f" % (precision, floors["precision_min"]))
    if recall < floors["recall_min"]:
        failures.append("recall %.4f < floor %.4f" % (recall, floors["recall_min"]))
    if benign_rate > floors["benign_flag_rate_max"]:
        failures.append("benign flag rate %.4f > ceiling %.4f" % (benign_rate, floors["benign_flag_rate_max"]))
    ceiling = floors.get("normal_test_flag_rate_max")
    if ceiling is not None and benign_test_rate > ceiling:
        failures.append(
            "benign test flag rate %.4f > ceiling %.4f" % (benign_test_rate, ceiling)
        )

    print("precision %.4f (floor %.4f)" % (precision, floors["precision_min"]))
    print("recall    %.4f (floor %.4f)" % (recall, floors["recall_min"]))
    print("benign    %.4f (ceiling %.4f)" % (benign_rate, floors["benign_flag_rate_max"]))
    if ceiling is not None:
        print("benign    %.4f on the test capture (ceiling %.4f)" % (benign_test_rate, ceiling))
    if failures:
        for failure in failures:
            print("FAIL: %s" % failure, file=sys.stderr)
        return 1
    print("gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
