"""Export LogHawk's Windows detections as Wazuh rules, and check them against Wazuh's own ruleset.

Wazuh is where a lot of Windows telemetry already lands. A rule there is XML: a
parent rule for the channel, a field match on the event ID, and optionally a
frequency and a timeframe for the burst rules. This writes that file from
`rules/windows.json` and then checks it against the ruleset Wazuh ships, so the
claim is not "the XML is well formed" but "every parent rule and every field
name this file uses exists in Wazuh's own Windows rules".

    python scripts/build_wazuh.py            # write interop/wazuh/loghawk_rules.xml
    python scripts/build_wazuh.py --check    # verify it, and the pins, without writing

A live import needs a Wazuh manager, which is not available here; this is
validation against Wazuh's shipped ruleset, not an import.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic, write_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "windows.json")
OUT = os.path.join(ROOT, "interop", "wazuh", "loghawk_rules.xml")
SUMMARY = os.path.join(ROOT, "interop", "wazuh", "wazuh-summary.json")

# The ruleset files this is checked against, pinned by content hash. They are not
# copied into this repository (they are Wazuh's, GPLv2); the hash is what makes
# the check repeatable.
UPSTREAM = {
    "0575-win-base_rules.xml": "https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules/0575-win-base_rules.xml",
    "0580-win-security_rules.xml": "https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules/0580-win-security_rules.xml",
}
PINNED = {
    "0575-win-base_rules.xml": "8dade6bd635f7b701878c6b31bc07d1b99169bdd66f106d665252309bd67843f",
    "0580-win-security_rules.xml": "7d2d9b004f8cae7f6f3b36ffc805db12044ad9e8c712c5184b60182ebd94aa37",
}

PARENT_SID = 60001  # Wazuh: group of Windows Security channel rules
SEVERITY_LEVEL = {"critical": 14, "high": 12, "medium": 8, "low": 4}
GROUP_FIELD = {"target_user": "win.eventdata.targetUserName", "src_ip": "win.eventdata.ipAddress"}


def load_rules() -> list[dict]:
    return json.load(open(RULES, encoding="utf-8"))


def event_ids(rule: dict):
    """The Windows event ids a rule keys on, as a list, or None if it names none.

    A rule may carry one id ("event_id": 4688) or several ("event_id:in": [4688,
    4104]). This exported only the scalar, and skipped the rest - which turned one
    function's type handling into a published claim that fifteen multi-event rules
    were "behaviour rules with no single event id". They have two, three or four.
    """
    match = rule.get("match") or {}
    single = match.get("event_id")
    if isinstance(single, int):
        return [single]
    many = match.get("event_id:in")
    if isinstance(many, list) and many:
        return [int(value) for value in many]
    return None


def to_rule_xml(rule: dict, index: int) -> ET.Element:
    ids = event_ids(rule)
    attrs = {"id": str(100000 + index), "level": str(SEVERITY_LEVEL.get(rule.get("severity"), 8))}
    # Wazuh carries the burst threshold as attributes on <rule>, not as child
    # elements: <rule id="3151" level="10" frequency="8" timeframe="120">. Written
    # as elements they would load and be ignored, and the rule would fire on one
    # event instead of a burst.
    if rule.get("threshold") and rule.get("window"):
        attrs["frequency"] = str(rule["threshold"])
        attrs["timeframe"] = str(rule["window"])
    node = ET.Element("rule", attrs)
    ET.SubElement(node, "if_sid").text = str(PARENT_SID)
    # Anchored either way: one id is ^4688$, several are ^(4688|4104)$. An
    # unanchored alternation would match 46880, and a rule that exports but
    # matches more than it says is worse than one that was skipped.
    ET.SubElement(node, "field", {"name": "win.system.eventID"}).text = (
        "^%d$" % ids[0] if len(ids) == 1 else "^(%s)$" % "|".join(str(i) for i in ids))
    for key in rule.get("group_by") or []:
        field = GROUP_FIELD.get(key)
        if field:
            ET.SubElement(node, "same_field").text = field
    for mitre in rule.get("mitre") or []:
        ET.SubElement(ET.SubElement(node, "mitre"), "id").text = mitre["id"]
    ET.SubElement(node, "description").text = "%s: %s" % (rule["id"], rule["title"])
    ET.SubElement(node, "group").text = "loghawk,windows,"
    return node


def build(rules: list[dict]) -> tuple[str, list[str]]:
    root = ET.Element("group", {"name": "loghawk,windows,"})
    exported, skipped = [], []
    for rule in rules:
        if event_ids(rule) is None:
            skipped.append(rule["id"])
            continue
        root.append(to_rule_xml(rule, len(exported)))
        exported.append(rule["id"])
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n", exported, skipped


def fetch_pinned() -> dict[str, str]:
    out = {}
    for name, url in UPSTREAM.items():
        with urllib.request.urlopen(url, timeout=60) as response:
            body = response.read()
        digest = hashlib.sha256(body).hexdigest()
        out[name] = digest
        if PINNED.get(name):
            if digest != PINNED[name]:
                raise SystemExit("%s changed upstream: sha256 %s, pinned %s. Re-check the field names, then update the pin."
                                 % (name, digest, PINNED[name]))
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    # --out lets the audit that proves --check can fail point it at a copy, so no instant
    # exists in which the tracked XML holds a mutation. This is the artefact a killed audit
    # left changed in CI, which is what the copy case exists to stop happening.
    parser.add_argument("--out", default=None,
                        help="the XML to compare against (default: the committed one)")
    args = parser.parse_args()
    target = args.out or OUT

    rules = load_rules()
    body, exported, skipped = build(rules)
    if not args.check:
        # The declared path is written through the constant that declares it: the ownership
        # check reads this line to decide which script owns the file.
        if args.out:
            os.makedirs(os.path.dirname(args.out), exist_ok=True)
            write_text(args.out, body)
        else:
            os.makedirs(os.path.dirname(OUT), exist_ok=True)
            write_text(OUT, body)

    if args.check:
        # Validate the file that is committed, not the one this run just built:
        # the previous version checked the fresh output, so a hand-edited or stale
        # XML file passed. It also has to be the file the rules produce.
        try:
            committed = open(target, encoding="utf-8").read()
        except FileNotFoundError:
            print("%s is missing; run scripts/build_wazuh.py" % target)
            return 1
        if committed != body:
            print("%s does not match the rules; run scripts/build_wazuh.py" % target)
            return 1
        body = committed

    # 1. the file parses, and every rule id is in the range Wazuh reserves for local rules
    root = ET.fromstring(body)
    ids = [int(rule.get("id")) for rule in root.findall("rule")]
    problems = []
    for rid in ids:
        if not 100000 <= rid <= 119999:
            problems.append("rule id %d is outside Wazuh's local range 100000-119999" % rid)

    # 2. every parent rule this file references exists in Wazuh's shipped ruleset
    hashes = fetch_pinned()
    shipped = ""
    for name in UPSTREAM:
        with urllib.request.urlopen(UPSTREAM[name], timeout=60) as response:
            shipped += response.read().decode("utf-8", "replace")
    shipped_ids = set()
    for chunk in shipped.split("<rule id=")[1:]:
        shipped_ids.add(chunk.split('"')[1])
    for rule in root.findall("rule"):
        parent = (rule.findtext("if_sid") or "").strip()
        if parent not in shipped_ids:
            problems.append("rule %s references if_sid %s, which Wazuh does not ship" % (rule.get("id"), parent))

    # 3. every field name this file uses appears in Wazuh's own Windows rules
    fields = {f.get("name") for f in root.iter("field")}
    fields |= {f.text for f in root.iter("same_field") if f.text}
    for field in sorted(fields):
        if field not in shipped:
            problems.append("field %s is not used by Wazuh's own Windows rules" % field)

    # 4. every element and every rule attribute this file emits is one Wazuh's own
    #    rules use. A rule that is well formed XML but spells an element the engine
    #    does not read would load and never fire, which is the failure this catches.
    elements = {node.tag for node in root.iter() if node is not root}
    for element in sorted(elements):
        if "<%s>" % element not in shipped and "<%s " % element not in shipped:
            problems.append("element <%s> does not appear in Wazuh's own Windows rules" % element)
    attributes = {"id", "level"} | {key for node in root.iter() for key in node.keys()}
    for name in sorted(attributes):
        if ' %s="' % name not in shipped:
            problems.append("attribute %s is not used by Wazuh's own Windows rules" % name)

    summary = {
        "rules_in_loghawk_windows": len(rules),
        "rules_exported": len(exported),
        "rules_skipped_no_event_id": skipped,
        "parent_sid": PARENT_SID,
        "parent_sid_in_wazuh": str(PARENT_SID) in shipped_ids,
        "field_names_checked": sorted(fields),
        "elements_checked": sorted(elements),
        "attributes_checked": sorted(attributes),
        "upstream_sha256": hashes,
        "problems": problems,
        "validated_against": "wazuh master ruleset/rules 0575-win-base and 0580-win-security, pinned by sha256",
        "not_an_import": "no Wazuh manager ran here; this is validation against the shipped ruleset",
    }
    # The counts have to compose. Printing three numbers that do not add up is not
    # a check: 19 exported plus 15 skipped against 35 rules sat on this page for a
    # rule addition, and every one of the three was individually right.
    if len(exported) + len(skipped) != len(rules):
        problems.append("%d exported + %d skipped is not %d rules"
                        % (len(exported), len(skipped), len(rules)))
    if len(skipped) != len(summary["rules_skipped_no_event_id"]):
        problems.append("the skipped list holds %d ids but the count says %d"
                        % (len(summary["rules_skipped_no_event_id"]), len(skipped)))
    if args.check:
        if not os.path.exists(SUMMARY):
            problems.append("%s is missing" % os.path.relpath(SUMMARY, ROOT))
        else:
            committed = json.load(open(SUMMARY, encoding="utf-8"))
            for key in sorted(set(committed) | set(summary)):
                if committed.get(key) != summary.get(key):
                    problems.append("%s: %r is %r in the committed summary and %r now"
                                    % (os.path.relpath(SUMMARY, ROOT), key,
                                       committed.get(key), summary.get(key)))
                    break
    if not args.check:
        with open_atomic(SUMMARY, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")
    print("rules exported %d of %d (%d have no Windows event id), parent %s in Wazuh: %s, "
          "field names %d, elements %d, attributes %d, problems %d"
          % (len(exported), len(rules), len(skipped), PARENT_SID, summary["parent_sid_in_wazuh"],
             len(fields), len(elements), len(attributes), len(problems)))
    for problem in problems:
        print("  - " + problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
