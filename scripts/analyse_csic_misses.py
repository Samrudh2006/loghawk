"""The CSIC miss taxonomy: what the rule set misses, and what the profile adds.

Run before and after a change to say what moved and why:

    python scripts/analyse_csic_misses.py --data datasets            # both halves
    python scripts/analyse_csic_misses.py --data datasets --half dev # development half

The attack capture is split by ``eval.suites.csic_split``. The benign training
capture is the only traffic the request profile is trained on; the benign test
capture is scored but never used to choose anything.
"""
from __future__ import annotations

import argparse
import collections
import os
import re
from typing import Dict, List

from loghawk.engine import matches
from loghawk.parsers import parse_file
from loghawk.profile import (
    FIELD_DOMAIN,
    FIELD_PATH_APPENDED,
    FIELD_PATH_UNSERVED,
    RequestProfile,
    request_params,
)
from loghawk.rules import load_rules

from eval.suites import _per_event_rules, csic_split

BASE = os.path.join("raw", "csic")


def tags_for(flat: Dict, profile: RequestProfile) -> List[str]:
    """Which mechanism would have to change for this request to be caught."""
    pairs = request_params(flat)
    names = [k for k, _ in pairs]
    blob = "%s %s" % (flat.get("url_decoded") or "", flat.get("body_decoded") or "")
    out = []
    if not pairs:
        out.append("no parameters")
    elif all(k in profile.names for k in names):
        out.append("every parameter name is legitimate")
    if re.search(r"[^@\s]@[^@\s]*@", blob):
        out.append("malformed email (extra @)")
    if re.search(r"\d{6,}", blob):
        out.append("long digit run")
    if re.search(r"['\"<>]", blob):
        out.append("quote or angle bracket")
    return out or ["no visible difference from benign traffic"]


def _reads(spec, field: str) -> bool:
    """True when a match spec reads this exact field name."""
    for key, value in spec.items():
        if key == field or key.startswith(field + ":"):
            return True
        if key in ("any_of", "none_of") and any(_reads(sub, field) for sub in value):
            return True
        elif isinstance(value, dict) and _reads(value, field):
            return True
    return False


def reads_profile(rule) -> bool:
    """True when the rule matches on a field only the request profile fills."""
    def walk(spec):
        for key, value in spec.items():
            if isinstance(key, str) and key.startswith("profile_"):
                return True
            if key in ("any_of", "none_of"):
                if any(walk(sub) for sub in value):
                    return True
            elif isinstance(value, dict) and walk(value):
                return True
        return False
    return walk(rule.match)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="datasets")
    ap.add_argument("--rules", nargs="+", default=["rules"])
    ap.add_argument("--half", default="all", choices=["dev", "test", "all"])
    ap.add_argument("--examples", type=int, default=2)
    args = ap.parse_args()

    rules = _per_event_rules(load_rules(args.rules), "weblog")
    profile = RequestProfile.train(
        parse_file(os.path.join(args.data, BASE, "normalTrafficTraining.txt"), fmt="httpraw")
    )
    print("profile: %d parameter names, %d paths (trained on the benign training capture only)"
          % (len(profile.names), len(profile.paths)))

    totals = collections.Counter()
    taxonomy = collections.Counter()
    # What the profile's own signals cover, and whether a rule reads each one.
    # Counted here so the claim "they add no recall on this capture" is a number
    # the script prints rather than a sentence in a document. The reader list is
    # derived from the rules, because a document that says "no rule reads this"
    # goes stale the moment someone writes one.
    unread = collections.Counter()
    readers = {}
    for field in (FIELD_PATH_APPENDED, FIELD_PATH_UNSERVED, FIELD_DOMAIN):
        readers[field] = [r.id for r in load_rules(args.rules) if _reads(r.match, field)]
    examples = collections.defaultdict(list)
    for event in parse_file(os.path.join(args.data, BASE, "anomalousTrafficTest.txt"), fmt="httpraw"):
        flat = event.flat()
        split = csic_split(flat)
        if args.half != "all" and split != args.half:
            continue
        totals[split + "_requests"] += 1
        before = [r for r in rules if not reads_profile(r) and matches(flat, r.match)]
        annotated = {**flat, **profile.annotate(flat)}
        after = [r for r in rules if matches(annotated, r.match)]
        for field in (FIELD_PATH_APPENDED, FIELD_PATH_UNSERVED, FIELD_DOMAIN):
            if annotated.get(field):
                unread[field] += 1
                if not after:
                    unread[field + "_missed"] += 1
        totals[split + "_before"] += 1 if before else 0
        totals[split + "_after"] += 1 if after else 0
        if after:
            continue
        for tag in tags_for(flat, profile):
            taxonomy[tag] += 1
            if len(examples[tag]) < args.examples:
                examples[tag].append((split, flat))

    for split in ("dev", "test"):
        n = totals[split + "_requests"]
        if not n:
            continue
        print("\n%s half: %d attack requests" % (split, n))
        print("  before the request profile: %d detected (%.4f)"
              % (totals[split + "_before"], totals[split + "_before"] / n))
        print("  after:                      %d detected (%.4f)"
              % (totals[split + "_after"], totals[split + "_after"] / n))
        print("  still missed:               %d" % (n - totals[split + "_after"]))
    for event in parse_file(os.path.join(args.data, BASE, "normalTrafficTest.txt"), fmt="httpraw"):
        annotated = {**event.flat(), **profile.annotate(event.flat())}
        unread["benign_requests"] += 1
        for field in (FIELD_PATH_APPENDED, FIELD_PATH_UNSERVED, FIELD_DOMAIN):
            if annotated.get(field):
                unread["benign_" + field] += 1
    print("\nthe profile's own signals, and what they cover on this capture:")
    for field in (FIELD_PATH_APPENDED, FIELD_PATH_UNSERVED, FIELD_DOMAIN):
        print("  %-24s %6d attack requests, %d of them missed, %d of %d benign, read by %s"
              % (field, unread[field], unread[field + "_missed"],
                 unread["benign_" + field], unread["benign_requests"],
                 ", ".join(readers[field]) or "no rule"))
    print("\nwhat the remaining misses are made of (a request can be in several classes):")
    missed = sum(totals[s + "_requests"] - totals[s + "_after"] for s in ("dev", "test")
                 if totals[s + "_requests"])
    for name, count in taxonomy.most_common():
        print("  %6d  %5.1f%% of misses  %s" % (count, 100.0 * count / max(1, missed), name))
    for name in taxonomy:
        print("\n%s:" % name)
        for split, flat in examples[name]:
            print("   [%s] %s %s" % (split, flat.get("http_method"), (flat.get("url") or "")[:160]))
            if (flat.get("body") or "").strip():
                print("        body: %r" % flat["body"][:160])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
