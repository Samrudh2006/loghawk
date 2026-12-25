"""Ablation: what each profile signal buys, on the dev half, and what it costs.

Dev half only for attack figures. The benign capture is scored whole because
nothing is tuned on it; it is read here to know the cost of each signal, and any
change is justified by what the character set means, not by the two requests.
"""
from __future__ import annotations

import collections

from loghawk.parsers import parse_file
from loghawk.profile import RequestProfile, request_params, request_path, one_edit_apart
from loghawk.rules import load_rules
from eval.suites import _per_event_rules, csic_split
from loghawk.engine import matches

BASE = "datasets/raw/csic/"
SETS = {
    "current": set("'\"<>|;`?~\\()[]{}*=+ \t\r\n%&$#!,"),
    "narrow": set("'\"<>|;`?~\\()[]{}*% \t\r\n/"),
    "narrow-no-percent": set("'\"<>|;`?~\\()[]{}* \t\r\n/"),
    "narrow-plus-colon": set("'\"<>|;`?~\\()[]{}*% \t\r\n/:"),
}

rules = _per_event_rules(load_rules(["rules"]), "weblog")
prof = RequestProfile.train(parse_file(BASE + "normalTrafficTraining.txt", fmt="httpraw"))


def signals(flat, metachars):
    pairs = request_params(flat)
    out = set()
    for name, _ in pairs:
        if name and name not in prof.names and any(one_edit_apart(name, k) for k in prof.names):
            out.add("renamed")
            break
    for name, value in pairs:
        if name not in prof.chars or prof.values.get(name, 0) < 20:
            continue
        if set(value) & (metachars - set(prof.chars[name])):
            out.add("metachar")
            break
    path = request_path(flat)
    if path and path not in prof.paths and not any(path.startswith(d) for d in prof.directories):
        out.add("path")
    return out


dev = collections.Counter()
for ev in parse_file(BASE + "anomalousTrafficTest.txt", fmt="httpraw"):
    flat = ev.flat()
    if csic_split(flat) != "dev":
        continue
    if [r for r in rules if matches(flat, r.match)]:
        dev["detected_by_rules"] += 1
        continue
    dev["missed"] += 1
    for name in signals(flat, SETS["current"]):
        dev["dev_" + name] += 1
    for label, metachars in SETS.items():
        if signals(flat, metachars):
            dev["dev_any_" + label] += 1

print("dev: %d requests, %d detected by the content rules, %d missed"
      % (dev["detected_by_rules"] + dev["missed"], dev["detected_by_rules"], dev["missed"]))
for key in sorted(dev):
    if key.startswith("dev_"):
        print("  %-24s %6d  %5.1f%% of misses" % (key, dev[key], 100.0 * dev[key] / dev["missed"]))

normal = collections.Counter()
examples = collections.defaultdict(list)
for ev in parse_file(BASE + "normalTrafficTest.txt", fmt="httpraw"):
    flat = ev.flat()
    normal["n"] += 1
    for label, metachars in SETS.items():
        sig = signals(flat, metachars)
        if sig:
            normal[label] += 1
            if len(examples[label]) < 6:
                examples[label].append((sorted(sig), flat.get("url", "")[:140]))

print("\nbenign test capture: %d requests" % normal["n"])
for label in SETS:
    print("  %-20s flagged %d (%.5f)" % (label, normal[label], normal[label] / normal["n"]))
for label in SETS:
    print("\n%s examples:" % label)
    for sig, url in examples[label]:
        print("   ", sig, url)
