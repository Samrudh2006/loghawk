"""Build tests/fixtures/rule_samples.json from the downloaded public captures.

Every entry is a real log line the rule must fire on: the script scans the
captures in datasets/ (fetched by datasets/fetch.py) and records the first line
each single-event rule matches, with its provenance. Aggregated rules are covered
in tests/test_rule_samples.py with a small real sequence.

    python scripts/build_rule_fixtures.py
"""
from __future__ import annotations

import json
import tempfile
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import parse_file
from loghawk.profile import load_beside
from loghawk.rules import load_rules, matches

import glob

CORPORA = [
    ("sshd", "datasets/raw/openssh/OpenSSH_2k.log", "sshd"),
    ("weblog", "datasets/raw/csic/anomalousTrafficTest.txt", "httpraw"),
    ("auditd", "datasets/attack/T1003.008.log", "auditd"),
    ("windows", "datasets/attack/T1003.001-sysmon.log", "windows"),
] + [
    ("windows", "datasets/attack/%s.log" % t, "windows")
    for t in ("T1053.005", "T1070.001", "T1098", "T1136.001", "T1110.003",
              "T1078.002", "T1218.005", "T1059.001", "T1105", "T1558.003",
              # Re-added 24 Dec 2026: rules were written against these after the
              # first held-out set stopped being blind, so their captures belong
              # in the fixture corpus rather than in a held-out set.
              "T1218.010", "T1490", "T1547.001",
              # Promoted from the held-out set on 24 Dec 2026, when LH-WIN-032..034
              # were written against them.
              "T1197", "T1548.002", "T1553.004",
              # The only public 7045 attack capture found: RemCom Service installed
              # from %SystemRoot%\\system32, which is why narrowing LH-WIN-007 to
              # user-writable image paths would have dropped a real detection.
              "T1543.003", "T1021.002")
] + [
    # Captures kept for a single rule: they are in datasets/external/ rather than
    # in the ATT&CK suite, and a fixture taken from one has to be reproducible
    # from here or the committed file is a hand edit.
    ("windows", path, "windows") for path in sorted(glob.glob("datasets/external/*.log"))
] + [
    # External captures kept for a single rule, each with the format it is read as.
    # A glob over them has to guess the format, and guessing dropped the open
    # redirect rule's sample the first time this file was regenerated.
    ("weblog", "datasets/raw/external/acunetix-scans.log", "weblog"),
    ("windows", "datasets/raw/external/T1105-linux.log", "windows")
] + [
    ("windows", path, "windows") for path in sorted(glob.glob("samples/evtx/*.xml"))
]


# Aggregated rules need a sequence. Each entry names real events to pull from a
# capture: the same line repeated, or distinct values where the rule counts
# distinct fields. Nothing here is written by hand.
SEQUENCES = [
    {"rule": "LH-AUTH-001", "source": "sshd", "format": "sshd", "repeat": True,
     "dataset": "datasets/raw/openssh/OpenSSH_2k.log",
     "picks": [{"event_type": "auth_failure"}] * 8},
    {"rule": "LH-AUTH-002", "source": "sshd", "format": "sshd", "same_field": "src_ip",
     "dataset": "datasets/raw/openssh/OpenSSH_2k.log",
     "picks": [{"event_type": "auth_failure", "distinct": "user"}] * 5},
    {"rule": "LH-WIN-001", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625}] * 10},
    {"rule": "LH-WIN-002", "source": "windows", "format": "windows", "same_field": "target_user",
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4625}] * 5 + [{"event_id": 4624}]},
    {"rule": "LH-WIN-013", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4740}] * 3},
    {"rule": "LH-WIN-017", "source": "windows", "format": "windows", "same_field": "src_ip",
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625, "distinct": "target_user"}] * 5},
]


def build_sequences(root: str):
    out = {}
    for spec in SEQUENCES:
        path = os.path.join(root, spec["dataset"])
        if not os.path.exists(path):
            continue
        events = list(parse_file(path, fmt=spec["format"]))
        chosen, used, seen_values, anchor = [], set(), set(), {}
        if spec.get("repeat"):
            first = None
            for event in events:
                flat = event.flat()
                if all(str(flat.get(k)) == str(v) for k, v in spec["picks"][0].items()):
                    first = event
                    break
            if first is not None:
                out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                     "dataset": spec["dataset"],
                                     "lines": [first.raw.strip()] * len(spec["picks"])}
                continue
        for pick in spec["picks"]:
            found = None
            for index, event in enumerate(events):
                if index in used:
                    continue
                flat = event.flat()
                ok = all(str(flat.get(k)) == str(v) for k, v in pick.items()
                         if k not in ("distinct", "same_user"))
                if not ok:
                    continue
                if pick.get("distinct") and str(flat.get(pick["distinct"])) in seen_values:
                    continue
                if spec.get("same_field") and anchor.get(spec["same_field"]) not in (None, str(flat.get(spec["same_field"]))):
                    continue
                found = (index, event)
                break
            if not found:
                break
            index, event = found
            used.add(index)
            chosen.append(event.raw.strip())
            if pick.get("distinct"):
                seen_values.add(str(event.flat().get(pick["distinct"])))
            if spec.get("same_field") and spec["same_field"] not in anchor:
                anchor[spec["same_field"]] = str(event.flat().get(spec["same_field"]))
        if len(chosen) == len(spec["picks"]):
            out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                 "dataset": spec["dataset"], "lines": chosen}
        else:
            print("could not build a full sequence for %s" % spec["rule"])
    return out


def original_line(path: str, raw: str) -> str:
    """Return the source line an event came from.

    The parser keeps at most 2,000 characters of an event as evidence, and a
    Windows event written as a single XML line is longer than that, so the raw
    text alone can cut the event before the fields a rule reads. The fixtures
    must hold the whole line, or a re-parse in CI sees a different event.
    """
    line = raw.strip()
    if len(line) < 1900:
        return line
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        lines = [candidate.strip() for candidate in handle]
    # Sysmon events share a long identical XML header, so a short prefix
    # matches the first event in the file rather than the right one. Match on
    # as much of the kept text as possible, and only shorten when that fails.
    for width in (1900, 1200, 700, 300):
        head = line[:width]
        for candidate in lines:
            if candidate.startswith(head):
                return candidate
    return line


def fires(rule, fmt: str, line: str, profile=None) -> bool:
    """Parse one line on its own and check the rule still fires on it."""
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8") as handle:
        handle.write(line + "\n")
        path = handle.name
    try:
        for event in parse_file(path, fmt=fmt):
            if profile is not None:
                profile.annotate_event(event)
            if matches(event.flat(), rule.match):
                return True
        return False
    finally:
        os.unlink(path)


def verify(rule, fixture: dict, path: str, profile=None) -> bool:
    """Make sure the stored line fires the rule when it is parsed by itself.

    A capture can hold several events on one line or split one event across
    lines, so the text an event was read from is not always text that parses
    back to the same event. Any fixture that fails here is replaced with a real
    line from the same capture that does fire, and a rule with no such line is
    dropped so the coverage test reports it instead of shipping a false sample.
    """
    if fires(rule, fixture["format"], fixture["line"], profile):
        return True
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for candidate in handle:
            line = candidate.strip()
            if len(line) < 20:
                continue
            if fires(rule, fixture["format"], line, profile):
                fixture["line"] = line
                return True
    return False


def main() -> int:
    rules = load_rules([os.path.join(ROOT, "rules")])
    # A rule that reads the request profile only fires once the request carries
    # the profile's signals, so the fixture scan has to annotate events exactly
    # as the engine does; otherwise those rules get no sample and the coverage
    # test reports them as unpinned.
    profile = load_beside(rules)
    fixtures = {}
    for source, path, fmt in CORPORA:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        pending = {
            r.id: r for r in rules
            if source in r.sources and not r.threshold and not r.follows and r.id not in fixtures
        }
        if not pending:
            continue
        for event in parse_file(full, fmt=fmt):
            if not pending:
                break
            if profile is not None:
                profile.annotate_event(event)
            flat = event.flat()
            for rule_id in list(pending):
                if matches(flat, pending[rule_id].match):
                    fixtures[rule_id] = {
                        "source": source,
                        "format": fmt,
                        "dataset": path,
                        "line": original_line(full, event.raw),
                    }
                    pending.pop(rule_id)
    by_id = {rule.id: rule for rule in rules}
    corpus = {}
    for source, path, fmt in CORPORA:
        corpus.setdefault(source, []).append(path)
    for rule_id in sorted(fixtures):
        fixture = fixtures[rule_id]
        source = fixture["source"]
        paths = [fixture["dataset"]] + [
            path for path in corpus.get(source, []) if path != fixture["dataset"]
        ]
        for path in paths:
            if verify(by_id[rule_id], fixture, os.path.join(ROOT, path), profile):
                fixture["dataset"] = path
                break
        else:
            print("no verified sample for %s, leaving it to the exceptions list" % rule_id)
            del fixtures[rule_id]

    sequences = build_sequences(ROOT)
    seq_out = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
    with open(seq_out, "w", encoding="utf-8") as handle:
        json.dump(sequences, handle, indent=2, sort_keys=True)
    print("wrote %d sequences to %s" % (len(sequences), seq_out))

    out = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=2, sort_keys=True)
    print("wrote %d fixtures to %s" % (len(fixtures), out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
