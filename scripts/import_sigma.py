#!/usr/bin/env python3
"""How much of SigmaHQ's rule set this engine can actually express, and why not.

The README roadmap says to import SigmaHQ's rules so the community set and these
70 hand-written rules can be scored on the same captures. This is the first half
of that: a converter that maps a Sigma rule onto this engine's rule model, and a
count of the rules it cannot map with the reason for each, so the size of the job
is a number rather than an impression.

What maps:

* ``logsource.product: windows`` with ``category: process_creation`` - the source
  this engine calls ``windows``.
* A condition that reduces to one positive group of alternatives and at most one
  ``not`` group, because that is the shape ``match`` has: ``any_of`` and
  ``none_of``.
* Field modifiers ``contains``, ``startswith``, ``endswith``, ``re``, ``all``,
  and plain equality. Field names come from a fixed table of what the Windows
  parser produces; a rule that matches on a field this engine never fills cannot
  fire, so it is refused rather than imported as a rule that is always false.

What is refused, with a counter for each: another log source, an aggregation
(``| count() > 5``), a modifier this model has no operator for (``windash``,
``cidr``, ``fieldref``, ``base64offset``, ``gt``/``lt``), a field the parser does
not produce, or a condition with two positive groups that cannot be merged.

    python3 scripts/import_sigma.py --sigma /path/to/SigmaHQ/sigma --write
"""
from __future__ import annotations

import argparse
import collections
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
OUT = os.path.join(ROOT, "results", "sigma-import.json")

# Sigma field -> the name this engine's Windows parser fills. Anything not here
# is refused: a rule matching a field that is always empty is a rule that can
# never fire, and importing it would inflate a coverage count with dead rules.
FIELDS = {
    "EventID": "event_id",
    "Channel": "channel",
    "Image": "process_name",
    "CommandLine": "command_line",
    "ParentImage": "parent_process",
    "TargetImage": "target_image",
    "User": "user",
    "TargetUserName": "target_user",
    "Computer": "host",
    "LogonType": "logon_type",
}

# Sigma fields this engine's parser emits under the same name, so a rule matching
# them reads a value that is really there. Every name below was measured present
# in parsed events by scripts/measure_sigma_fields.py, which writes the counts to
# results/sigma-fields.json; tests/test_import_sigma.py refuses a name here that
# the record shows with no events. Mapping a field the parser never fills would
# import rules that can never fire, which is exactly what the refusal above
# exists to prevent - so this list is evidence, not convenience.
SAME_NAME_FIELDS = {
    "QueryName", "Configuration", "TargetUserSid", "LogonProcessName",
    "AuthenticationPackageName", "TargetOutboundUserName", "SubjectUserSid",
    "IpAddress", "WorkstationName", "ProcessName", "ObjectType", "ObjectServer",
    "Properties", "ObjectName", "ServiceName", "Status", "TicketEncryptionType",
    "AccessMask", "SamAccountName", "AccessList", "TicketOptions", "TaskName",
    "Service", "PrivilegeList", "Name", "Operation", "OriginalFileName",
    "Description", "IntegrityLevel", "ParentCommandLine", "Product", "Hashes",
    "Company", "ParentUser", "CurrentDirectory",
}
for _name in SAME_NAME_FIELDS:
    FIELDS.setdefault(_name, _name)

SOURCES = {
    ("windows", "process_creation"): "windows",
    ("windows", "security"): "windows",
    ("windows", ""): "windows",
    # Linux process creation arrives as auditd SYSCALL/EXECVE records, which this
    # engine's auditd parser reads and fills the same process_name and command_line
    # names with. There is no parent path in an audit record, so a rule that needs
    # ParentImage is refused for that field rather than matched on a guess.
    ("linux", "process_creation"): "auditd",
}

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "eq"}


class Refused(Exception):
    """A rule this model cannot express, with the reason it is counted under."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _flatten(selection) -> list:
    """A selection as a list of alternative maps: a list in Sigma means OR."""
    if isinstance(selection, dict):
        return [selection]
    if isinstance(selection, list):
        if not all(isinstance(item, dict) for item in selection):
            raise Refused("selection is not a map or a list of maps")
        return list(selection)
    raise Refused("selection is not a map or a list of maps")


def _condition_field(key: str):
    """(field, operator) from a Sigma key like ``CommandLine|contains|all``."""
    parts = key.split("|")
    field = parts[0]
    modifiers = [part.lower() for part in parts[1:]]
    unknown = [part for part in modifiers if part not in SUPPORTED_MODIFIERS]
    if unknown:
        raise Refused("modifier %s has no operator here" % unknown[0])
    mapped = FIELDS.get(field)
    if mapped is None:
        raise Refused("field %s is not one this parser fills" % field)
    operator = "eq"
    for candidate in ("contains", "startswith", "endswith", "re"):
        if candidate in modifiers:
            operator = candidate
    return mapped, operator, "all" in modifiers


MAX_ALTERNATIVES = 8
# A rule that needs more than a handful of clauses is a rule nobody reads, and one
# this model should refuse rather than approximate.
MAX_GROUPS = 6


def _expand(entry: dict) -> list:
    """One Sigma map as the alternatives that mean the same thing.

    ``{A: 1, B: [x, y]}`` is ``A = 1 and B in (x, y)``, which is the two
    alternatives ``{A: 1, B: x}`` and ``{A: 1, B: y}``: a list is an OR, and this
    model has OR at the spec level only. The product is capped, because a rule
    that expands to hundreds of alternatives is not a rule this model should
    carry.
    """
    alternatives = [{}]
    for key, value in entry.items():
        field, operator, needs_all = _condition_field(key)
        name = field + ":" + operator if operator != "eq" else field
        values = value if isinstance(value, list) else [value]
        if not values:
            raise Refused("a condition has no values")
        if needs_all and len(values) > 1:
            # Every value has to hold. The model carries that as one condition on one
            # field - "field:contains_all: [a, b]" - which is what Sigma's
            # "field|contains|all" means. Plain equality has no such reading: "field is
            # a and field is b" cannot hold unless the two values are the same one.
            if operator == "eq":
                raise Refused("|all on plain equality is two equalities on one field")
            grown = []
            for alternative in alternatives:
                copy = dict(alternative)
                copy[name + "_all"] = list(values)
                grown.append(copy)
            alternatives = grown
            if len(alternatives) > MAX_ALTERNATIVES:
                raise Refused("a selection expands past %d alternatives" % MAX_ALTERNATIVES)
            continue

        grown = []
        for item in values:
            for alternative in alternatives:
                copy = dict(alternative)
                copy[name] = item
                grown.append(copy)
        alternatives = grown
        if len(alternatives) > MAX_ALTERNATIVES:
            raise Refused("a selection expands past %d alternatives" % MAX_ALTERNATIVES)
    return alternatives


def _group(selections: list, names: list) -> list:
    """The alternatives of a positive group: every map of every named selection."""
    alternatives = []
    for name in names:
        for entry in _flatten(selections[name]):
            alternatives.extend(_expand(entry))
    return alternatives


def _names_from(token: str, selections: dict) -> list:
    token = token.strip()
    if token.endswith("*"):
        prefix = token[:-1]
        names = [name for name in selections if name.startswith(prefix)]
        if not names:
            raise Refused("condition names no selection")
        return names
    if token not in selections:
        raise Refused("condition names a selection that is not there")
    return [token]


def _clause_groups(token: str, selections: dict) -> list:
    """The OR-groups one positive clause asks for, each of which must hold.

    A clause is a conjunction already: "all of selection_*" is one group per named
    selection, and a plain name is one group of that selection's alternatives.
    """
    lowered = token.lower().strip()
    for lead, every in (("all of ", True), ("1 of ", False), ("any of ", False)):
        if lowered.startswith(lead):
            rest = token[len(lead):].strip()
            if rest in ("them", "selection_*"):
                names = [name for name in selections if name != "filter"]
            else:
                names = _names_from(rest, selections)
            if every:
                return [_group(selections, [name]) for name in names]
            return [_group(selections, names)]
    return [_group(selections, _names_from(token, selections))]


def _positive_clauses(text: str, selections: dict) -> list:
    """Every positive clause of a condition, as the OR-groups it requires.

    Sigma joins clauses with "and": "selection1 and selection2", "1 of selection_a*
    and not filter". Each clause is one group of alternatives that must hold, and
    the groups are a conjunction, which this engine's ``all_of`` carries.
    """
    clauses = [clause for clause in re.split(r"\s+and\s+", text.strip(), flags=re.I)
               if clause.strip()]
    if len(clauses) > MAX_GROUPS:
        raise Refused("a condition with more than %d positive clauses" % MAX_GROUPS)
    groups = []
    for clause in clauses:
        groups.extend(_clause_groups(clause, selections))
    if len(groups) > MAX_GROUPS:
        raise Refused("a condition with more than %d positive groups" % MAX_GROUPS)
    return groups


def convert(rule: dict) -> dict:
    """This engine's rule model for one Sigma rule, or Refused with a reason."""
    logsource = rule.get("logsource") or {}
    product = str(logsource.get("product", "")).lower()
    category = str(logsource.get("category", "")).lower()
    source = SOURCES.get((product, category))
    if source is None:
        raise Refused("log source %s/%s is not one this engine reads"
                      % (product or "-", category or "-"))
    detection = rule.get("detection") or {}
    selections = {name: value for name, value in detection.items() if name != "condition"}
    condition = detection.get("condition")
    if isinstance(condition, list):
        raise Refused("the condition is a list of alternatives")
    if not isinstance(condition, str) or not condition.strip():
        raise Refused("no condition")

    negative: list = []
    text = condition.strip()
    lowered = text.lower()
    if lowered.startswith("not "):
        raise Refused("a condition that is only a negation")
    if " or " in lowered:
        # Sigma's "or" between clauses is a different shape from "and": it widens
        # what fires, and reading it as a conjunction would quietly narrow the rule.
        raise Refused("a condition that joins clauses with or")
    # A Sigma condition can carry several negative clauses - "selection and not 1 of
    # filter_main_* and not 1 of filter_optional_*" - and each one is a set of
    # alternatives, not a single name. Splitting on every "and not" and reading each
    # tail the way a positive clause is read is what makes those rules expressible.
    parts = re.split(r"\s+and\s+not\s+", text, flags=re.I)
    head = parts[0]
    for tail in parts[1:]:
        for group in _clause_groups(tail, selections):
            negative.extend(group)
    groups = _positive_clauses(head, selections)
    if not groups or not any(groups):
        raise Refused("the condition selects nothing")

    match: dict = {}
    if len(groups) == 1:
        alternatives = groups[0]
        if len(alternatives) == 1:
            match.update(alternatives[0])
        else:
            match["any_of"] = [dict(alternative) for alternative in alternatives]
    else:
        match["all_of"] = [dict(group[0]) if len(group) == 1
                           else {"any_of": [dict(alternative) for alternative in group]}
                           for group in groups]
    if negative:
        match["none_of"] = [dict(alternative) for alternative in negative]
    return {
        "title": str(rule.get("title", "")),
        "source": [source],
        "match": match,
        "severity": str(rule.get("level", "medium")),
        "sigma_id": str(rule.get("id", "")),
        "mitre": mitre_from_tags(rule.get("tags")),
    }


ATTACK_TAG = __import__("re").compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", __import__("re").IGNORECASE)


def mitre_from_tags(tags) -> list:
    """ATT&CK ids from a Sigma rule's ``attack.tXXXX`` tags.

    Carried through because a detection that fires without naming the technique is
    scored as a miss on this engine's ATT&CK suite, which matches a scenario's
    technique against the alerts' ATT&CK entries. Measured before this existed: the
    converted set raised 60 alerts on the 18 scenarios and scored 0 of 17 techniques,
    against 17 of 17 for the hand-written rules. The tactic and name are left empty
    here and filled by whatever catalogue the reader has; the id is what is matched.
    """
    out = []
    seen = set()
    for tag in tags or []:
        match = ATTACK_TAG.match(str(tag).strip())
        if not match:
            continue
        identifier = match.group(1).upper()
        if identifier in seen:
            continue
        seen.add(identifier)
        out.append({"id": identifier, "tactic": "", "name": ""})
    return out


def scan(directory: str) -> dict:
    try:
        import yaml
    except ModuleNotFoundError:      # pragma: no cover - the dependency is declared
        # Said plainly rather than as a traceback: the engine installs nothing, and
        # this is the one script that needs a library to read someone else's format.
        raise SystemExit("reading Sigma rules needs PyYAML: python -m pip install pyyaml "
                         "(it is in the dev extra: pip install -e '.[dev]')")

    paths = sorted(glob.glob(os.path.join(directory, "rules", "**", "*.yml"), recursive=True))
    if not paths:
        raise SystemExit("no .yml rules under %s/rules" % directory)
    counts = collections.Counter()
    refused = collections.Counter()
    products = collections.Counter()
    converted = []
    for path in paths:
        counts["rules"] += 1
        try:
            with open(path, encoding="utf-8") as handle:
                rule = yaml.safe_load(handle)
        except Exception:
            refused["the file is not valid YAML"] += 1
            continue
        if not isinstance(rule, dict) or "detection" not in rule:
            refused["not a detection rule (a collection or a config)"] += 1
            continue
        logsource = rule.get("logsource") or {}
        products["%s/%s" % (logsource.get("product", "-"), logsource.get("category", "-"))] += 1
        try:
            converted.append(convert(rule))
            counts["expressible"] += 1
        except Refused as error:
            refused[error.reason] += 1
    # What the converter emits has to be a rule this engine can load: a converter
    # whose output does not compile is a converter that measures nothing.
    loaded = 0
    for index, rule in enumerate(converted):
        from loghawk.rules import Rule
        try:
            Rule(id="SIGMA-IMPORT-%04d" % index, title=rule["title"], match=rule["match"],
                 sources=rule["source"])
            loaded += 1
        except Exception:
            counts["unloadable"] += 1
    return {
        "sigma_rules": counts["rules"],
        "converted_that_load": loaded,
        "converted_that_do_not_load": counts["unloadable"],
        "expressible": counts["expressible"],
        "share_expressible": round(100.0 * counts["expressible"] / counts["rules"], 1),
        "refused": dict(refused.most_common()),
        "log_sources": dict(products.most_common(8)),
        "converted": converted,
    }


CACHE = os.path.join(tempfile.gettempdir(), "loghawk-sigma-import-cache.json")


def _cache_key(sigma_dir: str) -> str:
    """What a cached conversion is only valid for: this importer, at this checkout.

    A cached check answers from memory, so the key has to cover every input that
    could change the answer: the converter's own source, and the SigmaHQ commit
    the rules came from. Without the checkout's identity a rule edit upstream
    would leave a stale cache agreeing with a stale file.
    """
    digest = hashlib.sha256(open(os.path.abspath(__file__), "rb").read())
    try:
        head = subprocess.run(["git", "-C", sigma_dir, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
    except OSError:
        head = ""
    if not head:
        # No commit to name, so name the bytes. A timestamp would be defeated by a
        # same-size edit that keeps its mtime, which is the fault that made git's
        # own stat cache call a modified file clean on this box.
        content = hashlib.sha256()
        for path in sorted(glob.glob(os.path.join(sigma_dir, "rules", "**", "*.yml"), recursive=True)):
            content.update(os.path.relpath(path, sigma_dir).encode("utf-8"))
            content.update(hashlib.sha256(open(path, "rb").read()).digest())
        head = "content:" + content.hexdigest()
    digest.update(head.encode("utf-8"))
    return digest.hexdigest()


def _cached_result(sigma_dir: str):
    try:
        with open(CACHE, encoding="utf-8") as handle:
            stored = json.load(handle)
    except (OSError, ValueError):
        return None
    if stored.get("key") != _cache_key(sigma_dir):
        return None
    return stored.get("result")


def _store_result(sigma_dir: str, result: dict) -> None:
    with open_atomic(CACHE, "w", encoding="utf-8") as handle:
        json.dump({"key": _cache_key(sigma_dir), "result": result}, handle)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma", default="/tmp/sigma", help="a SigmaHQ/sigma checkout")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="recompute and compare with the committed results file")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.sigma):
        # 3 is this repository's "cannot examine here" exit, so a gate counts it
        # apart from a stale file rather than reading it as a failure.
        print("skip needs a SigmaHQ checkout at %s (git clone --depth 1 "
              "https://github.com/SigmaHQ/sigma.git)" % args.sigma)
        return 3
    if args.check:
        cached = _cached_result(args.sigma)
        if cached is not None:
            print("cache hit: this importer at this checkout was converted before")
            result = dict(cached)
            result["converted"] = []
        else:
            print("cache miss: converting %s" % args.sigma)
            result = scan(args.sigma)
            converted_for_cache = result.pop("converted", [])
            _store_result(args.sigma, result)
            result["converted"] = converted_for_cache
    else:
        result = scan(args.sigma)
    converted = result.pop("converted")
    if args.check:
        if not os.path.exists(OUT):
            print("skip no committed %s to compare against" % os.path.relpath(OUT, ROOT))
            return 3
        committed = json.load(open(OUT, encoding="utf-8"))
        if committed != result:
            for key in sorted(set(committed) | set(result)):
                if committed.get(key) != result.get(key):
                    print("FAIL %s: %r is %r in the committed file and %r now"
                          % (os.path.relpath(OUT, ROOT), key, committed.get(key), result.get(key)))
                    break
            return 1
        print("ok   %s is what this script produces now" % os.path.relpath(OUT, ROOT))
        return 0
    if args.write:
        with open_atomic(OUT, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=False)
            handle.write("\n")
        print("wrote %s: %d of %d rules expressible (%.1f%%)"
              % (os.path.relpath(OUT, ROOT), result["expressible"],
                 result["sigma_rules"], result["share_expressible"]))
        for reason, count in list(result["refused"].items())[:8]:
            print("  %5d  %s" % (count, reason))
        print("  converted rules kept in memory: %d" % len(converted))
        return 0
    print(json.dumps(result, indent=2)[:2000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
