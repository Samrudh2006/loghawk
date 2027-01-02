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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

CORPORA = [
    ("sshd", "datasets/raw/openssh/OpenSSH_2k.log", "sshd"),
    # One LAN client hitting the server's authentication limit: the only real
    # "maximum authentication attempts exceeded" line in reach of LH-AUTH-006.
    ("sshd", "datasets/raw/freebsd/auth.log", "sshd"),
    ("weblog", "datasets/raw/csic/anomalousTrafficTest.txt", "httpraw"),
    ("auditd", "datasets/attack/T1003.008.log", "auditd"),
    # The only syslog capture in the downloaded set: 2,000 lines of production
    # syslog, no cron and no account-creation line in it, so the syslog rules that
    # need those stay on the exceptions list with that reason stated.
    ("syslog", "datasets/raw/syslog/Linux_2k.log", "syslog"),
    # A real host's auth.log: it carries sudo and useradd lines, which the syslog
    # parser used to throw away because it searched for them after stripping the
    # process prefix. LH-LNX-005's sample comes from here.
    ("syslog", "datasets/raw/elastic/auth.log", "syslog"),
    # A real exploit capture in the nginx key=value format: it carries a tool that
    # announces itself with its repository URL, which is what pins LH-WEB-005.
    ("nginxkv", "datasets/raw/external/nginx-kv-confluence.log", "nginxkv"),
    ("windows", "datasets/attack/T1003.001-sysmon.log", "windows"),
] + [
    ("windows", "datasets/attack/%s.log" % t, "windows")
    for t in ("T1053.005", "T1070.001", "T1098", "T1136.001", "T1110.003",
              "T1078.002", "T1218.005", "T1059.001", "T1105", "T1558.003",
              # T1218.010, T1490 and T1547.001 were listed here and their captures
              # are not in datasets/attack at all: the fetch puts them in
              # datasets/external, where the glob below reads them. The entries were
              # dead and nothing noticed, because the same files arrive from the
              # other list - which is why this file now refuses a path that is not
              # there.
              # Promoted from the held-out set on 24 Dec 2026, when LH-WIN-032..034
              # were written against them.
              "T1197", "T1548.002", "T1553.004",
              # The only public 7045 attack capture found: RemCom Service installed
              # from %SystemRoot%\\system32, which is why narrowing LH-WIN-007 to
              # user-writable image paths would have dropped a real detection.
              "T1543.003", "T1021.002",
              # The RemCom capture sits beside the lateral_movement one since the
              # fetch collision was fixed; LH-WIN-007's 7045 sample comes from it.
              "T1543.003-remcom")
] + [
    # Captures kept for a single rule: they are in datasets/external/ rather than
    # in the ATT&CK suite, and a fixture taken from one has to be reproducible
    # from here or the committed file is a hand edit.
    ("windows", path, "windows") for path in sorted(glob.glob("datasets/external/*.log"))
] + [
    # External captures kept for a single rule, each with the format it is read as.
    # A glob over them has to guess the format, and guessing dropped the open
    # redirect rule's sample the first time this file was regenerated.
    ("weblog", "datasets/external/acunetix-scans.log", "weblog"),
    ("windows", "datasets/external/T1105-linux.log", "windows"),
    # The two labelled authentication-bypass captures, each in the format that was
    # added to read it. Without these entries the rule they were found for has no
    # real sample and cannot be published.
    ("nginxkv", "datasets/raw/external/nginx-kv-confluence.log", "nginxkv"),
    ("suricata", "datasets/raw/external/suricata-teamcity.json", "suricata")
] + [
    ("windows", path, "windows") for path in sorted(glob.glob("samples/evtx/*.xml"))
] + [
    # Added 2 Jan 2027 with LH-WIN-037. At the end of the list on purpose: a corpus
    # inserted earlier changes which capture an unrelated rule's sample comes from,
    # because the first capture that matches wins. These two carry a DNS tunnel -
    # one payload label of 121 characters, one of 48 that stays under the 63-octet
    # protocol limit, which is the shape a 63-octet threshold would have missed.
    ("windows", "datasets/attack/T1048.003.log", "windows"),
    ("windows", "datasets/attack/T1071.004.log", "windows"),
] + [
    # The four Linux attack captures (splunk/attack_data, auditd). They are in the
    # corpus and in datasets/manifest.json, but they were not in this list, so a
    # regenerated fixture file dropped LH-LNX-008's sample and nothing failed: the
    # rule simply stopped being pinned. At the end of the list so no rule that
    # already had a sample from another capture changes which line it points at.
    ("auditd", "datasets/raw/linux-attack/%s.log" % t, "auditd")
    for t in ("T1082-enumeration", "T1082-lsmod", "T1548.003-sudo-su",
              "T1053.003-crontab-edit")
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
    # Five reverse-DNS warnings from one address inside the 600-second window: the
    # OpenSSH sample holds a run of 80 from 187.141.143.180 at five-second spacing,
    # so this is the capture's own burst rather than a line copied five times.
    {"rule": "LH-AUTH-005", "source": "sshd", "format": "sshd", "same_field": "src_ip",
     "dataset": "datasets/raw/openssh/OpenSSH_2k.log",
     "picks": [{"event_type": "reverse_dns_failure"}] * 5},
    # Five failures from one address, then a success from that same address: the shape
    # LH-AUTH-003 is about. The OpenSSH sample has no such address, which is why the
    # rule sat on the exception list; the Elastic host has one, an account owner whose
    # client failed 306 times and then logged in 47.
    {"rule": "LH-AUTH-003", "source": "sshd", "format": "sshd", "same_field": "src_ip",
     "dataset": "datasets/raw/elastic/auth.log",
     "picks": [{"event_type": "auth_failure"}] * 5 + [{"event_type": "auth_success"}]},
    {"rule": "LH-WIN-001", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625}] * 10},
    {"rule": "LH-WIN-002", "source": "windows", "format": "windows", "same_field": "target_user",
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4625}] * 5 + [{"event_id": 4624}]},
    # A rate rule needs a run of real requests, not one line repeated: the first
    # 200 consecutive requests from the busiest address in the scan capture sit
    # inside the rule's 60-second window (the capture's longest such run is 436).
    {"rule": "LH-WEB-007", "source": "weblog", "format": "weblog", "run": 200,
     "same_field": "src_ip",
     "dataset": "datasets/external/acunetix-scans.log",
     "picks": [{"event_type": "http_request"}] * 200},
    {"rule": "LH-WIN-013", "source": "windows", "format": "windows", "repeat": True,
     "dataset": "datasets/attack/T1078.002.log",
     "picks": [{"event_id": 4740}] * 3},
    {"rule": "LH-WIN-017", "source": "windows", "format": "windows", "same_field": "src_ip",
     "dataset": "datasets/attack/T1110.003.log",
     "picks": [{"event_id": 4625, "distinct": "target_user"}] * 5},
    # Twelve enumeration commands in the rule's 300-second window. This sequence was
    # in the committed file with no spec here, so regenerating the fixtures dropped
    # it and the rule went back to being unpinned without anything failing.
    {"rule": "LH-LNX-007", "source": "auditd", "format": "auditd", "run": 12,
     "within": 300, "same_field": "host",
     "dataset": "datasets/raw/linux-attack/T1082-enumeration.log",
     "picks": [{"event_type": "process_create"}] * 12},
]


def build_run(events, spec):
    """N consecutive real events from one value of a field, in file order.

    A rate rule needs a burst, and repeating one line would be a fixture written
    by hand. This takes the first run of the required length whose field value
    stays the same, which is what the capture actually recorded.
    """
    need = int(spec["run"])
    within = int(spec.get("within", 60))
    field = spec["same_field"]
    want = spec["picks"][0]
    run, value = [], None
    for event in events:
        flat = event.flat()
        if not all(str(flat.get(k)) == str(v) for k, v in want.items()):
            continue
        if value is None or str(flat.get(field)) != value:
            run, value = [], str(flat.get(field))
        run.append(event)
        # The rule counts requests inside a window, so the fixture has to sit
        # inside one: 200 consecutive requests from an address can span minutes.
        while run and event.ts is not None and run[0].ts is not None \
                and (event.ts - run[0].ts).total_seconds() > within:
            run.pop(0)
        if len(run) >= need:
            return [item.raw.strip() for item in run[:need]]
    return []


def build_anchored(events, spec):
    """Build a sequence for the field value that can actually satisfy it.

    The old code anchored on the first matching event and then failed when that
    account had no follow-up, which is how LH-WIN-002 stayed unpinned while the
    capture held the pair for another account. Candidates are tried most common
    first, so the choice is made from the data rather than from file order.
    """
    field = spec["same_field"]
    counts = {}
    for event in events:
        flat = event.flat()
        if all(str(flat.get(k)) == str(v) for k, v in spec["picks"][0].items()
               if k not in ("distinct", "same_user")):
            counts[str(flat.get(field))] = counts.get(str(flat.get(field)), 0) + 1
    for candidate in sorted(counts, key=lambda key: -counts[key]):
        chosen, used, seen_values = [], set(), set()
        for pick in spec["picks"]:
            found = None
            for index, event in enumerate(events):
                if index in used:
                    continue
                flat = event.flat()
                if str(flat.get(field)) != candidate:
                    continue
                if not all(str(flat.get(k)) == str(v) for k, v in pick.items()
                           if k not in ("distinct", "same_user")):
                    continue
                if pick.get("distinct") and str(flat.get(pick["distinct"])) in seen_values:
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
        if len(chosen) == len(spec["picks"]):
            return chosen
    return []


def _first_firing_window(built, events, spec, rules_by_id):
    """The first window of the required length that the engine actually fires on."""
    from loghawk.engine import Engine
    rule = (rules_by_id or {}).get(spec["rule"])
    if rule is None:
        return built
    need = int(spec["run"])
    raw = [event.raw.strip() for event in events]
    for start in range(0, max(0, len(raw) - need) + 1):
        window = raw[start:start + need]
        if not window:
            break
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False,
                                         encoding="utf-8") as handle:
            handle.write("\n".join(window) + "\n")
            path = handle.name
        try:
            engine = Engine([rule])
            for event in parse_file(path, fmt=spec["format"]):
                engine.process(event)
            if any(alert.rule_id == rule.id for alert in engine.run([]).alerts):
                return window
        finally:
            os.unlink(path)
    return []


def build_sequences(root: str, rules_by_id=None):
    out = {}
    rules_by_id = rules_by_id or {}
    for spec in SEQUENCES:
        path = os.path.join(root, spec["dataset"])
        if not os.path.exists(path):
            continue
        events = list(parse_file(path, fmt=spec["format"]))
        if spec.get("only_rule"):
            # The pick has to be the events the rule itself matches. Selecting on
            # event_type alone built a 12-event run the rule never fired on: the
            # capture is full of process creations and only some are enumeration.
            rule = rules_by_id.get(spec["only_rule"])
            if rule is not None:
                events = [e for e in events if matches(e.flat(), rule.match)]
        if spec.get("run"):
            built = build_run(events, spec)
            if built and spec.get("only_rule"):
                # A run of events the rule's own pattern matches is not the same
                # thing as a run the engine fires on: the engine decides with the
                # parsed event, and one event in the first window carried a process
                # name the regex does not accept. Slide the window until the
                # sequence actually raises the alert, so what is written is proved
                # rather than assumed.
                built = _first_firing_window(built, events, spec, rules_by_id)
            if built:
                out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                     "dataset": spec["dataset"], "lines": built}
            else:
                print("could not build a run for %s" % spec["rule"])
            continue
        if spec.get("same_field") and len(spec["picks"]) > 1:
            built = build_anchored(events, spec)
            if built:
                out[spec["rule"]] = {"source": spec["source"], "format": spec["format"],
                                     "dataset": spec["dataset"], "lines": built}
            else:
                print("could not build a full sequence for %s" % spec["rule"])
            continue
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
    missing = [path for _, path, _ in CORPORA if not os.path.exists(os.path.join(ROOT, path))]
    if missing:
        # A path that does not exist is not a corpus with nothing in it: it is a
        # corpus that silently contributes no fixtures, and every rule whose only
        # sample came from it loses that sample with nothing failing. That is how
        # LH-WEB-009 and LH-WEB-022 were one `--write` away from being unpinned:
        # the list said datasets/raw/external/acunetix-scans.log and the fetch
        # writes datasets/external/acunetix-scans.log.
        print("corpus paths in this list do not exist: %s" % ", ".join(missing), file=sys.stderr)
        print("a corpus that is not there contributes no fixtures and drops the rules that "
              "depended on it; fix the path rather than letting the file get smaller",
              file=sys.stderr)
        # 1, not 2: 2 belongs to argparse. This is a defect in the tree, not a
        # command line the caller got wrong.
        return 1
    # A capture the manifest pins and this list omits is the same defect from the
    # other side: it is in the corpus, it was downloaded and hashed, and no rule
    # can take a sample from it. LH-LNX-008 was lost that way.
    listed = {path for _, path, _ in CORPORA}
    omitted = []
    for folder in ("attack", "external"):
        for path in sorted(glob.glob(os.path.join(ROOT, "datasets", folder, "*.log"))):
            rel = os.path.relpath(path, ROOT)
            if rel not in listed:
                omitted.append(rel)
    if omitted:
        print("captures in datasets/ that no fixture corpus reads: %s" % ", ".join(omitted),
              file=sys.stderr)
        print("add them to CORPORA with their format, or they are measured by nothing",
              file=sys.stderr)
        return 1

    for source, path, fmt in CORPORA:
        full = os.path.join(ROOT, path)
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

    sequences = build_sequences(ROOT, {rule.id: rule for rule in rules})
    seq_out = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
    with open_atomic(seq_out, "w", encoding="utf-8") as handle:
        json.dump(sequences, handle, indent=2, sort_keys=True)
    print("wrote %d sequences to %s" % (len(sequences), seq_out))

    out = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    try:
        with open(out, "r", encoding="utf-8") as handle:
            committed = json.load(handle)
    except (OSError, ValueError):
        committed = {}
    dropped = sorted(set(committed) - set(fixtures))
    if dropped:
        # The count matching the committed file is the check. A rule losing its
        # sample is a coverage claim quietly withdrawn: the class matrix stops
        # counting it as covered and the rule goes back to being a guess, and
        # without this the only trace is a smaller number in a rewritten file.
        print("these rules have a committed sample and no sample in this run: %s"
              % ", ".join(dropped), file=sys.stderr)
        print("a fixture is not dropped because a corpus moved: fix the corpus path, or "
              "remove the rule from the tree deliberately", file=sys.stderr)
        return 1
    print("read %d corpora, produced %d samples and %d sequences, and kept every rule that "
          "had one (%d committed, %d now)"
          % (len(CORPORA), len(fixtures), len(sequences), len(committed), len(fixtures)))
    with open_atomic(out, "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=2, sort_keys=True)
    print("wrote %d fixtures to %s" % (len(fixtures), out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
