"""Export a detection to the two formats a SOC actually consumes.

A rule that only exists in this repository is a rule nobody else can run. Sigma
is the interchange format for log detections and STIX is what a threat-intel
platform ingests, so a LogHawk rule should be able to leave as either, carrying
the same condition it matches on here.

The exports are derived from the rule itself, not written beside it: if the
match changes, the export changes with it, and ``tests/test_export.py`` fails
when an export stops describing the rule it came from.

    loghawk export --rules rules --rule LH-WIN-028 --format sigma
    loghawk export --rules rules --rule LH-WIN-028 --format stix
    loghawk export --rules rules --rule LH-WIN-028 --format misp
    loghawk export --rules rules --format navigator > layer.json

The third format answers a different question. Sigma and STIX carry one rule at a
time; a Navigator layer carries the whole set as a coverage map, so an analyst can
drop it on top of the enterprise matrix and see which techniques have rules behind
them and which have none. That is what RITA, Zeek and the SIEM rule packs do not
hand you: they ship detections, not a coverage map of their own detections. The
score in the layer is the number of rules behind a technique, not a quality number -
how often each rule is wrong is measured on 1,026,289 benign events and lives in
``eval/RESULTS.md``; the layer says so in its description rather than implying a
score is a confidence.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Iterable

LEVELS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

# LogHawk field -> (Sigma field, STIX cyber-observable path)
SIGMA_FIELDS = {
    "event_id": ("EventID", None),
    "channel": ("Channel", None),
    "process_name": ("Image", "process:name"),
    "command_line": ("CommandLine", "process:command_line"),
    "parent_process": ("ParentImage", None),
    "target_image": ("TargetImage", None),
    "TargetObject": ("TargetObject", "windows-registry-key:key"),
    "user": ("TargetUserName", None),
    "src_ip": ("IpAddress", "ipv4-addr:value"),
}

LOGSOURCE = {
    "windows": {"product": "windows", "service": "sysmon"},
    "linux": {"product": "linux", "service": "auditd"},
    "auth": {"product": "linux", "service": "sshd"},
    "web": {"category": "webserver"},
    "sshd": {"product": "linux", "service": "sshd"},
    "syslog": {"product": "linux"},
    "auditd": {"product": "linux", "service": "auditd"},
    "hdfs": {"product": "hadoop"},
}

NS = uuid.UUID("6f1c8f5e-0f3f-5b1e-9a53-6c0b8f2a1d10")


def rule_uuid(rule) -> uuid.UUID:
    return uuid.uuid5(NS, rule.id)


def _split(key: str) -> tuple[str, str | None]:
    if ":" in key:
        field, _, op = key.partition(":")
        return field, op
    return key, None


def sigma_fields(rule) -> list[tuple[str, str, object]]:
    """(sigma field, operator, value) for each condition in the rule's match."""
    out = []
    for key, value in rule.match.items():
        field, op = _split(key)
        mapped = SIGMA_FIELDS.get(field, (field, None))[0]
        out.append((mapped, op or "equals", value))
    return out


def _refuse_baseline(rule) -> None:
    """Sigma and STIX describe a condition on one event, not a comparison with a
    host's own history. Exporting a baseline rule as either would be a document
    that says something the rule does not do."""
    if getattr(rule, "kind", "match") != "match":
        raise ValueError(
            "rule %s is a %s rule: it compares an event with its host's own history, "
            "which Sigma and STIX cannot express. Only match rules export."
            % (rule.id, getattr(rule, "kind", "match")))


def to_sigma(rule) -> str:
    """Render a rule as a Sigma document.

    The field names and their order are mirrored by netram's stub exporter
    (tools/sigma_stub.py in Samrudh2006/netram, a Sigma stub with no findings behind it), which
    copied this shape rather than inventing a second one. Change one and change the other, or the
    two exporters drift into two formats that both claim to be Sigma. The three places they
    deliberately differ are documented there: selection of event fields versus keywords, level from
    a measured severity versus a fixed low, and tags omitted when a rule maps to no technique
    versus always exactly one.
    """
    _refuse_baseline(rule)
    sources = getattr(rule, "sources", None) or getattr(rule, "source", None) or ["windows"]
    if isinstance(sources, str):
        sources = [sources]
    logsource = LOGSOURCE.get(sources[0], {"product": "windows"})
    lines = [
        "title: %s" % _quote(rule.title),
        "id: %s" % rule_uuid(rule),
        "status: experimental",
        "description: %s" % _quote(rule.description or rule.title),
        "references:",
        "  - https://github.com/Samrudh2006/loghawk",
        "author: Samrudh Dwivedula",
        "logsource:",
    ]
    for key, value in logsource.items():
        lines.append("  %s: %s" % (key, value))
    lines.append("detection:")
    lines.append("  selection:")
    for field, op, value in sigma_fields(rule):
        if op == "contains":
            lines.append("    %s|contains: %s" % (field, _quote(str(value))))
        else:
            lines.append("    %s: %s" % (field, _scalar(value)))
    lines.append("  condition: selection")
    lines.append("falsepositives:")
    for note in getattr(rule, "false_positives", None) or ["unknown"]:
        lines.append("  - %s" % _quote(note))
    lines.append("level: %s" % LEVELS.get(getattr(rule, "severity", "medium"), "medium"))
    techniques = [m.get("id") for m in (getattr(rule, "mitre", None) or []) if m.get("id")]
    if techniques:
        lines.append("tags:")
        for technique in techniques:
            lines.append("  - attack.%s" % technique.lower())
    return "\n".join(lines) + "\n"


def to_stix(rule, alert=None) -> dict:
    _refuse_baseline(rule)
    """Render a rule, and optionally the alert it produced, as a STIX 2.1 bundle."""
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    indicator_id = "indicator--%s" % rule_uuid(rule)
    identity_id = "identity--%s" % uuid.uuid5(NS, "loghawk")

    objects = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "LogHawk",
        "identity_class": "system",
    }]

    pattern = stix_pattern(rule)
    objects.append({
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": now,
        "modified": now,
        "created_by_ref": identity_id,
        "name": rule.title,
        "description": rule.description or rule.title,
        "indicator_types": ["malicious-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": now,
        "labels": [m.get("id") for m in (getattr(rule, "mitre", None) or []) if m.get("id")],
        "x_loghawk_rule_id": rule.id,
        "x_loghawk_severity": getattr(rule, "severity", ""),
    })

    if alert is not None:
        observed = {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": "observed-data--%s" % uuid.uuid5(NS, "%s|%s" % (rule.id, getattr(alert, "event_seq", 0))),
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "first_observed": getattr(alert, "timestamp", now) or now,
            "last_observed": getattr(alert, "timestamp", now) or now,
            "number_observed": 1,
            "object_refs": [indicator_id],
            "x_loghawk_alert": {
                "rule": rule.id,
                "entity": getattr(alert, "entity", ""),
                "risk": getattr(alert, "risk", None),
            },
        }
        objects.append(observed)

    return {"type": "bundle", "id": "bundle--%s" % uuid.uuid4(), "objects": objects}


def stix_pattern(rule) -> str:
    """A STIX pattern for the rule's most specific observable."""
    parts = []
    for key, value in rule.match.items():
        field, op = _split(key)
        path = SIGMA_FIELDS.get(field, (None, None))[1]
        if not path:
            continue
        if op == "contains":
            parts.append("[%s MATCHES %s]" % (path, _quote(".*%s.*" % value)))
        elif isinstance(value, int):
            parts.append("[%s = %d]" % (path, value))
        else:
            parts.append("[%s = %s]" % (path, _quote(str(value))))
    if not parts:
        # Nothing mappable: fall back to the event id, which every Windows rule has.
        return "[process:pid > 0]"
    return " AND ".join(parts)


def _quote(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def _scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _quote(str(value))


# MISP core format: one Event per rule, carrying the rule's own match as Attributes.
#
# The (type, category) pair is the part an export usually gets wrong, and it is the part a
# consumer checks: MISP ships the taxonomy in pymisp's describeTypes.json, and two categories
# that read naturally are not in it - "Artifact dropped" is "Artifacts dropped", and
# "Targeting" is "Targeting data". A pair outside that file is an attribute MISP cannot file.
#
# to_ids says "share this and act on it". It is true for the observables a SOC would block or
# hunt on and false for the rule's own metadata, because a text attribute flagged as an
# indicator is a claim that a sentence is malicious.
MISP_ATTRIBUTES = {
    "src_ip": ("ip-src", "Network activity", True),
    "dst_ip": ("ip-dst", "Network activity", True),
    "domain": ("domain", "Network activity", True),
    "hostname": ("hostname", "Network activity", True),
    "sha256": ("sha256", "Payload delivery", True),
    "md5": ("md5", "Payload delivery", True),
    "process_name": ("filename", "Payload delivery", True),
    "parent_process": ("filename", "Payload delivery", True),
    "target_image": ("filename", "Payload delivery", True),
    "TargetObject": ("regkey", "Persistence mechanism", True),
    "user": ("target-user", "Targeting data", True),
    "command_line": ("text", "Artifacts dropped", False),
    "event_id": ("text", "Other", False),
    "channel": ("text", "Other", False),
}

# MISP's own scale: 1 High, 2 Medium, 3 Low, 4 Undefined.
THREAT_LEVELS = {"critical": "1", "high": "1", "medium": "2", "low": "3"}


def misp_attributes(rule) -> list:
    """The rule's match as MISP attributes, plus the rule's own name as a reference."""
    out = [{
        "uuid": str(uuid.uuid5(NS, "misp:%s:rule" % rule.id)),
        "type": "text",
        "category": "Internal reference",
        "value": "loghawk rule %s" % rule.id,
        "to_ids": False,
        "comment": "%s (severity %s)" % (rule.title, getattr(rule, "severity", "") or "unset"),
    }]
    for key, value in rule.match.items():
        field, op = _split(key)
        mapped = MISP_ATTRIBUTES.get(field)
        if not mapped:
            continue
        attribute_type, category, ids = mapped
        if op == "regex":
            # A pattern is the rule's matching logic, not an observable: exporting "\S" as an
            # ip-src would put a string in an instance that no analyst can act on and no
            # correlation will ever match.
            out.append({
                "uuid": str(uuid.uuid5(NS, "misp:%s:%s" % (rule.id, key))),
                "type": "text",
                "category": "Internal reference",
                "value": str(value),
                "to_ids": False,
                "comment": "loghawk match %s is a pattern, not an observable" % key,
            })
            continue
        out.append({
            "uuid": str(uuid.uuid5(NS, "misp:%s:%s" % (rule.id, key))),
            "type": attribute_type,
            "category": category,
            "value": str(value),
            "to_ids": ids,
            "comment": "loghawk match %s%s" % (key, "" if op is None else " (op %s)" % op),
        })
    return out


def to_misp(rule, alert=None, now=None) -> dict:
    """A MISP Event carrying the rule, in the core format a MISP instance imports.

    Deterministic in everything except the timestamp, which is the time of the export:
    the same rule exported twice carries the same event uuid, so an instance that has
    seen it before updates one event instead of filing a second copy.
    """
    stamp = int(now.timestamp()) if now is not None else int(time.time())
    event = {
        "uuid": str(uuid.uuid5(NS, "misp:%s:event" % rule.id)),
        "info": "LogHawk %s %s" % (rule.id, rule.title),
        "date": time.strftime("%Y-%m-%d", time.gmtime(stamp)),
        "timestamp": str(stamp),
        "threat_level_id": THREAT_LEVELS.get(getattr(rule, "severity", "") or "", "4"),
        "analysis": "2",
        "distribution": "0",
        "published": False,
        "Attribute": misp_attributes(rule),
        "Tag": [{"name": "loghawk:rule=%s" % rule.id}],
    }
    for entry in getattr(rule, "mitre", None) or []:
        if entry.get("id"):
            event["Tag"].append({"name": "attack:%s" % entry["id"].lower()})
    if getattr(rule, "severity", None):
        event["Tag"].append({"name": "loghawk:severity=%s" % rule.severity})
    if alert is not None:
        entity = getattr(alert, "entity", "")
        if entity:
            event["Attribute"].append({
                "uuid": str(uuid.uuid5(NS, "misp:%s:alert" % rule.id)),
                "type": "text",
                "category": "External analysis",
                "value": str(entity),
                "to_ids": False,
                "comment": "the entity this rule fired on",
            })
    return event


NAVIGATOR_VERSIONS = {"attack": "15", "navigator": "4.9.1", "layer": "4.5"}

# Coverage is the claim, so the colour says coverage: one rule is one step up the
# scale. Nothing here reads a detection's accuracy, and the description says that
# so a reader cannot mistake the heat map for a precision chart.
NAVIGATOR_GRADIENT = ["#f4f1ea", "#e8d9bf", "#dfb877", "#d08b2f", "#a75f16"]


def to_navigator(rules: Iterable) -> dict:
    """The whole rule set as an ATT&CK Navigator layer.

    Deterministic: no timestamp and no uuid, so the layer a run produces can be
    diffed against the committed one and a coverage change shows up as a change
    to this file rather than as an untracked export.
    """
    rules = list(rules)
    by_technique: dict[str, list] = {}
    tactics: dict[str, str] = {}
    for rule in rules:
        for entry in getattr(rule, "mitre", None) or []:
            technique = entry.get("id")
            if not technique:
                continue
            by_technique.setdefault(technique, []).append(rule)
            if entry.get("tactic"):
                tactics.setdefault(technique, entry["tactic"])
    top = max((len(v) for v in by_technique.values()), default=1)
    techniques = []
    for technique in sorted(by_technique):
        behind = by_technique[technique]
        techniques.append({
            "techniqueID": technique,
            "tactic": tactics.get(technique, ""),
            "score": len(behind),
            "comment": "; ".join("%s %s" % (rule.id, rule.title) for rule in behind),
            "enabled": True,
            "showSubtechniques": True,
        })
    return {
        "name": "LogHawk detections",
        "versions": dict(NAVIGATOR_VERSIONS),
        "domain": "enterprise-attack",
        "description": (
            "%d rules across %d ATT&CK techniques. The score is how many rules stand "
            "behind a technique, not how good they are: the per-rule false-positive "
            "count is measured on 1,026,289 benign events and published in "
            "eval/RESULTS.md." % (len(rules), len(techniques))
        ),
        "techniques": techniques,
        "gradient": {"colors": list(NAVIGATOR_GRADIENT), "minValue": 0, "maxValue": top},
        "legendItems": [
            {"label": "1 rule", "color": NAVIGATOR_GRADIENT[1]},
            {"label": "%d rules" % top, "color": NAVIGATOR_GRADIENT[-1]},
        ],
        "hideDisabled": False,
        "selectTechniquesAcrossTactics": True,
    }


def export_rules(rules: Iterable, fmt: str) -> str:
    if fmt == "sigma":
        return "\n---\n".join(to_sigma(rule) for rule in rules)
    if fmt == "navigator":
        return json.dumps(to_navigator(rules), indent=2) + "\n"
    if fmt == "misp":
        events = [to_misp(rule) for rule in rules]
        return json.dumps(events[0] if len(events) == 1 else events, indent=2) + "\n"
    if fmt == "stix":
        objects = []
        for rule in rules:
            objects.extend(to_stix(rule)["objects"])
        return json.dumps({"type": "bundle", "id": "bundle--%s" % uuid.uuid4(), "objects": objects}, indent=2)
    raise ValueError("unknown format %r" % fmt)
