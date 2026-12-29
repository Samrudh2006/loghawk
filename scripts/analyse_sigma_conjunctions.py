#!/usr/bin/env python3
"""Size what the Sigma rules refused for a conjunction would add if the model had one.

The importer refuses two condition shapes because this engine's spec can hold one
``any_of``: a condition with more than one positive clause (``selection1 and
selection2``) and ``all of selection*`` where each selection is itself a set of
alternatives. Both are the same missing thing - an AND of OR-groups - so before
changing the matcher the question is what those rules would actually add.

This answers it without touching the engine: for every rule the importer refuses
for a conjunction, it rebuilds the OR-groups the condition asks for, checks
whether an AND of OR-groups could carry them inside the existing alternative cap,
and reports how many of those rules are tagged with a technique one of the 18
ATT&CK scenarios exercises. A rule that would still be refused, or that no
scenario exercises, is not a reason to change the model.

    python3 scripts/analyse_sigma_conjunctions.py [--write]

Needs the SigmaHQ checkout at /tmp/sigma; --sigma points somewhere else.
"""
from __future__ import annotations

import argparse
import collections
import glob
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "sigma-conjunctions.json")
ATTACK = os.path.join(ROOT, "datasets", "attack")
# An AND of more than a handful of groups is a rule nobody will read; refusing
# past this keeps the extension honest rather than open-ended.
MAX_GROUPS = 6


def importer():
    path = os.path.join(ROOT, "scripts", "import_sigma.py")
    spec = importlib.util.spec_from_file_location("import_sigma", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def groups_of(condition: str, selections: dict, sigma) -> list:
    """The OR-groups a condition asks for, in the order it names them."""
    text = condition.strip()
    low = text.lower()
    if low.startswith("not "):
        raise sigma.Refused("a condition that is only a negation")
    if " and not " in low:
        head = text[: low.index(" and not ")]
    else:
        head = text
    clauses = [clause for clause in re.split(r"\s+(?:and|AND)\s+", head) if clause.strip()]
    groups = []
    for clause in clauses:
        clause = clause.strip()
        lowered = clause.lower()
        for lead, every in (("all of ", True), ("1 of ", False), ("any of ", False)):
            if lowered.startswith(lead):
                rest = clause[len(lead):].strip()
                if rest.lower() in ("them", "selection_*"):
                    names = [name for name in selections if name != "filter"]
                else:
                    names = sigma._names_from(rest, selections)
                if every:
                    for name in names:
                        groups.append(sigma._group(selections, [name]))
                else:
                    groups.append(sigma._group(selections, names))
                break
        else:
            groups.append(sigma._group(selections, sigma._names_from(clause, selections)))
    return groups


def techniques(rule: dict) -> list:
    found = []
    for tag in rule.get("tags") or []:
        text = str(tag).strip()
        if text.lower().startswith("attack.t"):
            found.append(text[len("attack."):].upper())
    return sorted(set(found))


def scenario_techniques() -> list:
    return sorted(os.path.basename(path).split("-")[0]
                  for path in glob.glob(os.path.join(ATTACK, "T*")))


def measure(sigma_dir: str) -> dict:
    sigma = importer()
    import yaml

    refused = collections.Counter()
    scanned = 0
    expressible = 0
    candidates = []
    for path in sorted(glob.glob(os.path.join(sigma_dir, "rules", "**", "*.yml"), recursive=True)):
        try:
            with open(path, encoding="utf-8") as handle:
                rule = yaml.safe_load(handle)
        except Exception:
            continue
        if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
            continue
        scanned += 1
        try:
            sigma.convert(rule)
            expressible += 1
            continue
        except sigma.Refused as error:
            reason = error.reason
        refused[reason] += 1
        if "conjunction" not in reason and "more than one positive clause" not in reason:
            continue
        condition = rule["detection"].get("condition")
        if not isinstance(condition, str):
            continue
        selections = {name: value for name, value in rule["detection"].items()
                      if name != "condition"}
        try:
            groups = groups_of(condition, selections, sigma)
        except sigma.Refused as error:
            candidates.append({"path": os.path.relpath(path, sigma_dir), "carried": False,
                               "why": error.reason, "techniques": techniques(rule)})
            continue
        sizes = [len(group) for group in groups]
        carried = bool(groups) and all(size >= 1 for size in sizes) and len(groups) <= MAX_GROUPS
        why = ""
        if not groups:
            why = "the condition names no group"
        elif any(size == 0 for size in sizes):
            why = "a group expands to nothing"
        elif len(groups) > MAX_GROUPS:
            why = "more than %d groups" % MAX_GROUPS
        candidates.append({
            "path": os.path.relpath(path, sigma_dir),
            "carried": carried,
            "why": why,
            "groups": len(groups),
            "sizes": sizes,
            "techniques": techniques(rule),
            "level": str(rule.get("level", "")),
        })

    carried = [row for row in candidates if row["carried"]]
    tagged = [row for row in carried if row["techniques"]]
    scenarios = scenario_techniques()
    exercised = [row for row in carried
                 if set(row["techniques"]) & set(scenarios)]
    exercised_techniques = sorted({tech for row in exercised for tech in row["techniques"]
                                   if tech in scenarios})
    uncovered = [tech for tech in scenarios if tech not in exercised_techniques]
    return {
        "sigma_rules": scanned,
        "expressible_today": expressible,
        "refused": dict(refused.most_common()),
        "conjunction_refused": len(candidates),
        "carried_by_an_and_of_or_groups": len(carried),
        "carried_with_an_attack_tag": len(tagged),
        "carried_that_a_scenario_exercises": len(exercised),
        "scenario_techniques": scenarios,
        "techniques_those_rules_would_reach": exercised_techniques,
        "scenarios_no_carried_rule_reaches": uncovered,
        "group_counts": dict(collections.Counter(row["groups"] for row in carried)),
        "still_refused": dict(collections.Counter(row["why"] for row in candidates
                                                  if not row["carried"])),
        "rules": sorted(candidates, key=lambda row: row["path"]),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--sigma", default="/tmp/sigma")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.sigma):
        print("no SigmaHQ checkout at %s: git clone --depth 1 "
              "https://github.com/SigmaHQ/sigma.git %s" % (args.sigma, args.sigma),
              file=sys.stderr)
        return 2
    measured = measure(args.sigma)
    print("%d rules scanned, %d expressible today" % (measured["sigma_rules"],
                                                      measured["expressible_today"]))
    for reason, count in list(measured["refused"].items())[:6]:
        print("  refused, %-58s %5d" % (reason[:58], count))
    print("conjunction-refused: %d" % measured["conjunction_refused"])
    print("  an AND of OR-groups would carry: %d" % measured["carried_by_an_and_of_or_groups"])
    print("  of those, ATT&CK-tagged:         %d" % measured["carried_with_an_attack_tag"])
    print("  of those, a scenario exercises:  %d" % measured["carried_that_a_scenario_exercises"])
    print("  group counts:                    %s" % measured["group_counts"])
    print("  still refused:                   %s" % measured["still_refused"])
    print("scenario techniques reached: %s" % ", ".join(
        measured["techniques_those_rules_would_reach"]) or "-")
    print("scenario techniques reached by nothing: %s" % (", ".join(
        measured["scenarios_no_carried_rule_reaches"]) or "none"))
    if args.write:
        with open(OUT, "w", encoding="utf-8") as handle:
            json.dump(measured, handle, indent=2)
            handle.write("\n")
        print("wrote %s" % os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
