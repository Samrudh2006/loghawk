#!/usr/bin/env python3
"""Write results/figures.json: every figure this tool publishes, and where it lives.

A citation reads this file at HEAD and needs no commit: each figure names the file
that owns the number, the key inside it, and the value as it is printed. The commit
is provenance, not the gate.

Generated, never typed. Each entry's value is resolved from its own file at build
time, so a figure that drifts is a figure this script prints differently - and
`--check` fails on the difference.

    python scripts/render_figures.py --write
    python scripts/render_figures.py --check

A figure with no field to read - the collected test count, the Sigma round trip that
only CI runs - is marked `derivable: false` with the reason, and is still listed so a
reader can see every number the tool publishes in one place.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

RESULTS = "eval/results.json"
SCALE = "bench/scale.json"
STREAM = "eval/stream.json"
MANY = "bench/many-files.json"
COMPARISON = "results/comparison.json"

# name, file, keys, note, format. The format is part of the figure: it is the string
# a citation prints, and the page prints the same one.
FIGURES = [
    ("Chainsaw detections on the six captures", COMPARISON, ["chainsaw.detections"],
     "chainsaw hunt, SigmaHQ r2026-01-01, EVTX-ATTACK-SAMPLES 4ceed2f", "{:,}", ""),
    ("Events behind those Chainsaw detections", COMPARISON, ["chainsaw.documents_with_a_detection"],
     "one detection is one rule on one event, so this is below the detection count", "{:,}", ""),
    ("Chainsaw rules that fired", COMPARISON, ["chainsaw.distinct_rules_fired"],
     "distinct Sigma rules behind the detections", "{:,}", ""),
    ("Largest number of events in one Chainsaw detection", COMPARISON, ["chainsaw.max_documents_per_detection"],
     "chainsaw hunt has no correlation layer; measured on the same run", "{:,}", ""),
    ("LogHawk alerts on the same six captures", COMPARISON, ["loghawk.alerts"],
     "same six .evtx, {events} events", "{:,}", ""),
    ("LogHawk incidents", COMPARISON, ["loghawk.incidents"],
     "alerts grouped into tickets by host, time and entities", "{:,}", ""),
    ("Alerts in the largest LogHawk incident", COMPARISON, ["loghawk.max_alerts_in_one_incident"],
     "the rundll32/schtasks chain on one host inside 41 seconds", "{:,}", ""),
    # name, file, keys, note, format, hub label (empty when the hub does not cite it)
    ("Rules in the rule set", RESULTS, ["rules_loaded"],
     "rules/*.json, one rule per object, reviewed like code", "{:,}", ""),
    ("Windows rules", RESULTS, ["suites.4.rules_in_family"],
     "the family the benign Windows corpus measures", "{:,}", ""),
    ("Web requests evaluated", RESULTS, ["suites.0.counts.requests"],
     "CSIC 2010 test split: 36,000 normal requests and 13,144 held-out attacks",
     "{:,}", "Web requests evaluated"),
    ("CSIC labelled requests", RESULTS, ["suites.0.counts.labelled"],
     "the whole labelled corpus: 36,000 benign and 25,065 attack requests, of which "
     "13,144 are the held-out half the attack figures are measured on", "{:,}", ""),
    ("CSIC labelled attack requests", RESULTS, ["suites.0.counts.labelled_attack"],
     "both attack halves; the held-out half is 13,144 of them", "{:,}", ""),
    ("CSIC precision", RESULTS, ["suites.0.precision"],
     "labelled CSIC 2010 HTTP requests, test split", "%.3f", "Web precision"),
    ("CSIC recall", RESULTS, ["suites.0.recall"],
     "labelled CSIC 2010 HTTP requests, test split", "%g", "Web recall"),
    ("CSIC F1", RESULTS, ["suites.0.f1"],
     "labelled CSIC 2010 HTTP requests, test split", "%.3f", ""),
    ("CSIC payload-bearing recall", RESULTS, ["suites.0.payload_bearing_recall"],
     "2,448 of the 2,477 attacks that carry a payload, scored apart from the rest",
     "%g", "CSIC payload-bearing recall"),
    ("HDFS precision", RESULTS, ["suites.1.precision"],
     "labelled HDFS blocks, threshold fixed on the training half", "%.3f", ""),
    ("HDFS recall", RESULTS, ["suites.1.recall"],
     "labelled HDFS blocks, threshold fixed on the training half", "%g", ""),
    ("HDFS F1", RESULTS, ["suites.1.f1"],
     "labelled HDFS blocks, threshold fixed on the training half", "%g", "HDFS F1"),
    ("HDFS test blocks", RESULTS, ["suites.1.test_blocks"],
     "1,561 test blocks, 69 of them anomalous, out of 7,940 labelled blocks",
     "{:,}", "HDFS test blocks"),
    ("ATT&CK technique coverage", RESULTS, ["suites.2.coverage"],
     "17 of 17 evaluable scenarios detected, out of 18 scenarios in the corpus",
     "%.3f", ""),
    ("ATT&CK scenarios detected", RESULTS, ["suites.2.counts.detected"],
     "of 17 evaluable scenarios in 18; one scenario has no evaluable capture",
     "{:,}", "ATT&CK scenarios detected"),
    ("ATT&CK capture events", RESULTS, ["suites.2.counts.events"],
     "Splunk attack_data Windows Security and Sysmon captures", "{:,}", ""),
    ("ATT&CK alerts per 1,000 events", RESULTS, ["suites.2.alerts_per_1000_events"],
     "{alerts} alerts over {events:,} events of attack captures", "%.1f",
     "ATT&CK alerts per 1,000 events"),
    ("Benign Windows alerts per 1,000 events", RESULTS, ["suites.4.alerts_per_1000_events"],
     "{alerts} alerts over {events:,} events of ordinary Windows activity", "%.2f",
     "Windows benign alerts per 1,000 events"),
    ("Benign Windows alerts", RESULTS, ["suites.4.alerts"],
     "every alert on the benign corpus is a false positive by construction", "{:,}", ""),
    ("Benign Windows events scanned", RESULTS, ["suites.4.events"],
     "682 evtx files from trial Windows VMs, Nextron evtx-baseline (Apache-2.0)", "{:,}", ""),
    ("Parse throughput, lines per second", SCALE, ["triage_lines_per_second"],
     "1,000,000 CSIC lines, single run, peak RSS in the same file", "{:,}", ""),
    ("Events parsed from 1,000,000 lines", SCALE, ["events_parsed"],
     "the same run as the throughput figure", "{:,}", ""),
    # Published in SCALE.md and the README since the throughput figure was split: a
    # lines/s number on its own is a property of the input, and these are what make it
    # comparable, so they are figures in their own right.
    ("Throughput, events per second", SCALE, ["triage_events_per_second"],
     "the same run as the lines/s figure: {events_parsed:,} events through parse, rules, scoring "
     "and correlation", "{:,}", ""),
    ("Events per line", SCALE, ["events_per_line"],
     "how many of the input's lines become events, which is what makes a lines/s figure "
     "comparable or not", "%g", ""),
    ("Stream throughput, events per second", STREAM, ["result.events_per_second"],
     "{input[events]:,} events through the bounded-state follower", "{:,}",
     "Streaming events per second"),
    # The many-files row is one figure with three keys on purpose: a per-file overhead
    # quoted without the two wall times beside it is a number a reader cannot check.
    ("Many files, one file: the same 200,000 lines", MANY,
     ["one_file_seconds", "many_files_seconds", "per_file_ms"],
     "200,000 real NASA access-log lines: one file vs 1,000 files, wall seconds, then "
     "what a file costs end to end in the split run; the same {events:,} events and {alerts} "
     "alerts either way", ("%g", "%g", "%.1f"), "Many files, one file: the same 200,000 lines"),
    ("Many files, events parsed", MANY, ["events"],
     "the same run, identical in one file and in 1,000", "{:,}", ""),
    # The header SVG draws "0 of 11", which is a count of scenarios, not the 0.000
    # coverage figure: two shapes of the same result, and only one of them can be
    # compared with a drawn number. This entry gives the drawn shape a source.
    ("Held-out techniques caught", RESULTS, ["suites.3.scenarios"],
     "techniques detected out of the techniques in the held-out suite", "of", ""),
    ("Held-out technique coverage", RESULTS, ["suites.3.coverage"],
     "0 of 11 techniques written up on purpose to stay blind, {events:,} events", "%.3f", ""),
    ("Held-out events", RESULTS, ["suites.3.counts.events"],
     "the traffic the held-out techniques were measured on", "{:,}", ""),
    ("Held-out alerts", RESULTS, ["suites.3.counts.alerts"],
     "every alert the rules raised on that traffic; none of them for a held-out technique",
     "{:,}", ""),
    ("Held-out alerts per 1,000 events", RESULTS, ["suites.3.alerts_per_1000_events"],
     "{alerts} alerts over {events:,} events of held-out attack captures", "%.2f", ""),
    # Numbers the page prints in its tables that had no entry here: a reader who
    # quotes "2,448 of 2,477" or "34 of 69" is quoting this file, not the page.
    ("Payload-bearing attacks detected", RESULTS, ["suites.0.payload_bearing_detected"],
     "the attacks that carry a payload, scored apart from parameter tampering", "{:,}", ""),
    ("Payload-bearing attacks", RESULTS, ["suites.0.payload_bearing_attacks"],
     "the denominator behind the payload-bearing recall", "{:,}", ""),
    ("CSIC held-out attack requests", RESULTS, ["suites.0.counts.attack_heldout"],
     "the half of the attack set the figures are measured on", "{:,}", ""),
    ("HDFS anomalous test blocks", RESULTS, ["suites.1.test_anomalous"],
     "anomalous blocks in the HDFS test half", "{:,}", ""),
    ("HDFS anomalous blocks caught", RESULTS, ["suites.1.tp"],
     "of the anomalous blocks, how many the 99th-percentile threshold flagged", "{:,}", ""),
    ("HDFS normal test blocks", RESULTS, ["suites.1.tn"],
     "normal blocks in the test half, none of them flagged", "{:,}", ""),
    ("Windows benign capture files", RESULTS, ["suites.4.files"],
     "the evtx captures the false-positive figure was measured on", "{:,}", ""),
    ("Windows rules that fired on benign activity", RESULTS, ["suites.4.rules_fired"],
     "of the Windows family, how many raised an alert on ordinary trial-VM activity", "{:,}", ""),
    # The combined-log timestamp parser: the parser on its own, then what it did to
    # a whole triage of the same 200,000 real lines. Both sides measured in one
    # process, alternating, because this box's wall clock moves by a factor of ten
    # between runs and a before/after taken minutes apart measures the machine.
    ("Combined-log timestamps parsed per second, strptime", "bench/weblog-ts.json",
     ["timestamps.strptime_per_second"],
     "datetime.strptime on 200,000 real NASA access-log timestamps", "{:,}", ""),
    ("Combined-log timestamps parsed per second", "bench/weblog-ts.json",
     ["timestamps.parse_clf_ts_per_second"],
     "the same 200,000 timestamps through the slicing parser, same process", "{:,}", ""),
    ("Triage of 200,000 access-log lines, before and after", "bench/weblog-ts.json",
     ["triage.with_strptime_lines_per_second", "triage.with_parse_clf_ts_lines_per_second"],
     "lines per second over the whole file, strptime path against the shipped one",
     ("{:,}", "{:,}"), ""),
    # The matcher itself: the same rules, the same 100,000 real lines, the compiled
    # tree against the dict walk it replaced, both in one process alternating.
    ("Triage of 100,000 access-log lines, matcher before and after", "bench/matcher.json",
     ["triage.reference_lines_per_second", "triage.compiled_lines_per_second"],
     "lines per second over the whole file, the dict-walking matcher against the "
     "compiled one", ("{:,}", "{:,}"), ""),
    # The Sigma import: how many of the community set this rule model can express.
    ("SigmaHQ rules this model can express", "results/sigma-import.json",
     ["expressible", "sigma_rules"],
     "scripts/import_sigma.py over a SigmaHQ checkout; the rest are counted by reason "
     "in docs/SIGMA-IMPORT.md", ("{:,}", "{:,}"), ""),
    # The SigmaHQ set scored on the same benign files and the same captures as the
    # hand-written rules: noise per 1,000 events, and how much of the attack set it
    # caught.
    ("SigmaHQ rules, alerts per 1,000 benign events", "results/sigma-scoring.json",
     ["benign.alerts_per_1000_events"],
     "197 converted SigmaHQ rules over the same 680 benign evtx files the hand-written "
     "Windows rules are measured on", "{:.2f}", ""),
    ("SigmaHQ rules that fired on benign activity", "results/sigma-scoring.json",
     ["benign.rules_fired", "scored_rules"],
     "of the rules scored; the hand-written Windows set fires 4 of 35 on the same files",
     ("{:,}", "{:,}"), ""),
    ("ATT&CK captures alerted by the SigmaHQ rules", "results/sigma-scoring.json",
     ["attack.captures_with_an_alert", "attack.captures"],
     "the six captures in samples/evtx; the hand-written rules alert on all six",
     ("{:,}", "{:,}"), ""),
    # The suppression policy: chosen on one Windows VM, reported on the other, with the
    # hand-written set on the same half for scale.
    ("SigmaHQ rules on the reporting half, before and after suppression",
     "results/sigma-scoring.json",
     ["suppression.reporting.alerts_per_1000_events",
      "suppression.reporting_without_suppressed.alerts_per_1000_events"],
     "alerts per 1,000 benign events on the Logs_Client VM: every converted rule, then "
     "with the rules the win2022 VM flagged suppressed", ("{:.2f}", "{:.2f}"), ""),
    ("Hand-written rules on the same reporting half", "results/sigma-scoring.json",
     ["suppression.hand_written_reporting.alerts_per_1000_events"],
     "the 35 hand-written Windows rules over the same 351 files, for scale", "{:.2f}", ""),
    ("ATT&CK techniques the SigmaHQ rules detect", "results/sigma-scoring.json",
     ["attack_scenarios.converted.detected", "attack_scenarios.converted.evaluable"],
     "the 18-scenario set the hand-written rules score 17 of 17 on; the imported set is "
     "process-creation and Security-event rules only", ("{:,}", "{:,}"), ""),
    # The detection half of the Linux measurement: the same rules over public
    # attack captures. It is zero, and it is published beside the false-positive
    # rate so a reader sees what the rules do not catch.
    # The denominator a false-positive claim needs. "No false positive" is an assurance;
    # "0 of 11,218" is a claim a reader can weigh against the imported set's 21, and the page
    # can only cite it because it is here.
    ("Linux benign events scanned", "results/linux-comparison.json",
     ["loghawk.benign_events"],
     "the five benign auditd captures from visiutrgv/visi-detections, scored by loghawk's own "
     "rules and by the imported Sigma set on the same files", "{:,}", ""),
    ("Linux benign alerts from loghawk's own rules", "results/linux-comparison.json",
     ["loghawk.benign_alerts"],
     "the numerator beside the denominator: 0 of the events above", "{:,}", ""),
    ("Linux attack captures alerted by the process rules", "results/linux-attack.json",
     ["captures_alerted", "capture_count"],
     "the 98 converted linux/process_creation rules over four public auditd attack captures "
     "from splunk/attack_data", ("{:,}", "{:,}"), ""),
    ("Linux process-creation alerts on attack captures", "results/linux-attack.json",
     ["alerts"], "none of the four captures is alerted by any converted rule", "{:,}", ""),
    # The Linux side: the converted linux/process_creation rules scored on a benign
    # auditd capture, because the Windows corpus cannot answer for them.
    ("Linux process rules, alerts per 1,000 benign events", "results/linux-benign.json",
     ["alerts_per_1000_events"],
     "98 converted linux/process_creation rules over a benign auditd capture recorded on "
     "Debian 13 (visiutrgv/visi-detections, Apache-2.0), where the same lab's attack "
     "emulations used /bin/true given miner-style names", "{:.2f}", ""),
    ("Linux process rules that fired on benign activity", "results/linux-benign.json",
     ["rules_fired", "rules"],
     "of the rules scored on that capture; every alert is a false positive by construction",
     ("{:,}", "{:,}"), ""),
    ("Benign Linux events scored", "results/linux-benign.json", ["events"],
     "auditd records grouped by audit id, one event per id", "{:,}", ""),
    ("Distinct command lines in the benign Linux capture", "results/linux-benign.json",
     ["distinct_command_lines"],
     "the denominator's own check: distinct command lines over the events above", "{:,}", ""),
    # The HDFS recall analysis: the published f1 and the diagnosis of what it misses.
    ("HDFS recall analysis, test f1", "results/hdfs-recall.json",
     ["published.test.f1"],
     "the same test split the suite reports, from scripts/analyse_hdfs_recall.py", "{:.3f}",
     ""),
    ("HDFS misses with no unseen template", "results/hdfs-recall.json",
     ["misses.with_no_unseen_template", "misses.count"],
     "anomalous test blocks the model misses that are built only from templates it has "
     "seen", ("{:,}", "{:,}"), ""),
    # It used to be typed here as 460 while the suite collected 498, which is the
    # drift this file exists to make impossible: scripts/check_test_count.py keeps
    # results/test-count.json equal to what pytest collects.
    ("Tests collected", "results/test-count.json", ["collected"],
     "what python -m pytest --collect-only counts; the README, the badge and the page "
     "print the same number", "{:,}", ""),
]

# Numbers the tool publishes that no field owns. They stay in the file so a citation
# can see the whole surface, and say why they cannot be resolved.
NOT_DERIVABLE = [
    ("Sigma exports the reference parser accepts", "70/70",
     "checked in CI with pySigma, which is not a dependency of this repository; the count "
     "moves with the rule set"),
]


def resolve(document, key: str):
    """Follow a dotted key, with numeric segments indexing lists."""
    node = document
    for part in key.split("."):
        if isinstance(node, list):
            node = node[int(part)]
        else:
            node = node[part]
    return node


def format_value(value, fmt: str) -> str:
    if fmt == "%g":
        return "%g" % value
    if fmt.startswith("%"):
        return fmt % value
    return fmt.format(value)


def note_for(note: str, document, keys) -> str:
    """A note that states a count is generated from the same block as the value.

    The ATT&CK rate's note read "68 alerts over 39,339 events" for a day after the run
    moved to 71, because the sentence was a literal beside a number that was resolved.
    Two writers for one row, and the hub copies the note verbatim, so its row read 1.8
    beside a note saying 68. A note with {alerts}/{events} in it is filled from the
    block the value comes from, so the two cannot disagree.
    """
    if "{" not in note:
        return note
    parent = document
    for part in keys[0].split(".")[:-1]:
        parent = parent[int(part)] if isinstance(parent, list) else parent[part]
    block = parent.get("counts") if isinstance(parent, dict) and isinstance(parent.get("counts"), dict) else parent
    if not isinstance(block, dict):
        return note

    class Lookup(dict):
        """The block's own counts first, then any dotted key off the document root."""

        def __missing__(self, key):
            found = document
            for part in key.split("."):
                found = found[int(part)] if isinstance(found, list) else found[part]
            return found

    try:
        return note.format_map(Lookup(block))
    except (KeyError, IndexError, TypeError, ValueError):
        return note


def build() -> dict:
    cache = {}
    figures = []
    for name, path, keys, note, fmt, hub_name in FIGURES:
        full = os.path.join(ROOT, path)
        if full not in cache:
            with open(full, encoding="utf-8") as handle:
                cache[full] = json.load(handle)
        if fmt == "of":
            # "0 of 11": detected out of total, both counted from the scenario list.
            scenarios = resolve(cache[full], keys[0])
            shown = "%d of %d" % (sum(1 for row in scenarios if row.get("detected")),
                                  len(scenarios))
            figures.append({
                "name": name, "value": shown, "file": path, "keys": keys,
                "computed": [sum(1 for row in scenarios if row.get("detected")), len(scenarios)],
                "note": note_for(note, cache[full], keys), "derivable": True, "hub_name": hub_name,
            })
            continue
        values = [resolve(cache[full], key) for key in keys]
        if len(values) == 1:
            shown = format_value(values[0], fmt)
            computed = values[0]
        else:
            # A figure with several keys can need a different format per key: the
            # per-file overhead is quoted as 77.0 us beside wall times of 16.67 s, and
            # one format for all three prints it as 77.
            formats = fmt if isinstance(fmt, (list, tuple)) else [fmt] * len(values)
            shown = "/".join(format_value(value, one) for value, one in zip(values, formats))
            # Every key's value, in key order: a citation that prints "16.67/16.75/77.0"
            # has to be checkable against the file key by key.
            computed = values
        figures.append({
            "name": name,
            "value": shown,
            "file": path,
            "keys": keys,
            "computed": computed,
            "note": note_for(note, cache[full], keys),
            "derivable": True,
            "hub_name": hub_name,
        })
    for name, value, note in NOT_DERIVABLE:
        figures.append({
            "name": name,
            "value": value,
            "file": None,
            "keys": [],
            "computed": None,
            "note": note_for(note, cache[full], keys),
            "derivable": False,
            "hub_name": "",
        })
    with open(os.path.join(ROOT, RESULTS), encoding="utf-8") as handle:
        generated = json.load(handle).get("generated_at", "")
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key "
                    "inside it. A citation reads this file at HEAD; a commit is provenance, "
                    "not the gate. Generated by scripts/render_figures.py.",
        "tool": "loghawk",
        "version": "1.0.0",
        "measurement_generated": generated,
        "figures": figures,
    }


def render(document: dict) -> str:
    return json.dumps(document, indent=1) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    # --out exists so the audit that proves this check can fail does not have to write into
    # the repository: it breaks a COPY and points --check at it, so no instant exists in
    # which a tracked file holds the mutation. One generator at a time.
    parser.add_argument("--out", default=OUT,
                        help="the artefact to compare against (default: the committed one)")
    args = parser.parse_args(argv)
    out = args.out
    body = render(build())
    if args.write:
        # The declared path is written through the constant that declares it. The ownership
        # check reads this line to decide which script owns results/figures.json, and a
        # writer that only ever names a variable reads as a script that does not write its
        # own file - which is the check working, not the check being wrong.
        if args.out and args.out != OUT:
            with open_atomic(args.out, "w", encoding="utf-8") as handle:
                handle.write(body)
        else:
            os.makedirs(os.path.dirname(OUT), exist_ok=True)
            with open_atomic(OUT, "w", encoding="utf-8") as handle:
                handle.write(body)
        print("wrote %s (%d figures)" % (args.out or OUT, len(build()["figures"])))
        return 0
    try:
        with open(out, encoding="utf-8") as handle:
            committed = handle.read()
    except OSError as exc:
        # Cannot decide (3), not a usage error (2): nothing was compared.
        print("skip %s cannot be read (%s), so nothing was compared" % (out, exc))
        return 3
    if committed == body:
        print("ok   results/figures.json matches the files that own its numbers")
        return 0
    published = json.loads(committed)["figures"]
    fresh = json.loads(body)["figures"]
    for old, new in zip(published, fresh):
        if old.get("value") != new.get("value"):
            print("figures: '%s' publishes %s; %s says %s"
                  % (old.get("name"), old.get("value"), new.get("file"), new.get("value")),
                  file=sys.stderr)
    if len(published) != len(fresh):
        print("figures: the file lists %d figures, the generator produces %d"
              % (len(published), len(fresh)), file=sys.stderr)
    print("run scripts/render_figures.py --write", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
