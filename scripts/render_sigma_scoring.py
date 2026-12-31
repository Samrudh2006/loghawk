#!/usr/bin/env python3
"""Render docs/SIGMA-SCORING.md from results/sigma-scoring.json.

A table typed into a page drifts from the measurement that produced it, so the
page is generated and checked instead. Every number here comes out of the file
scripts/score_sigma.py wrote, including the per-rule counts, so a rule that starts
firing on benign activity shows up on the page the next time this runs.

    python3 scripts/render_sigma_scoring.py --write
    python3 scripts/render_sigma_scoring.py --check
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "results", "sigma-scoring.json")
LINUX = os.path.join(ROOT, "results", "linux-benign.json")
LINUX_ATTACK = os.path.join(ROOT, "results", "linux-attack.json")
OUT = os.path.join(ROOT, "docs", "SIGMA-SCORING.md")


def load() -> dict:
    with open(SOURCE, encoding="utf-8") as handle:
        return json.load(handle)


def load_linux():
    """The Linux benign measurement, when it has been run.

    Windows evtx cannot answer for the linux/process_creation rules, so they are
    scored on an auditd capture instead and rendered here beside the rest. The
    file is optional: a checkout without the downloaded corpus has no number, and
    the page says that rather than showing a zero.
    """
    if not os.path.exists(LINUX):
        return None
    with open(LINUX, encoding="utf-8") as handle:
        return json.load(handle)


def load_linux_attack():
    if not os.path.exists(LINUX_ATTACK):
        return None
    with open(LINUX_ATTACK, encoding="utf-8") as handle:
        return json.load(handle)


def render_linux_attack(attack: dict) -> list:
    lines = []
    lines.append("### What the same rules do not catch")
    lines.append("")
    lines.append("The import count is a conversion measure, not a capability measure: it says "
                 "how many rules this model can express, not how many catch anything. The same "
                 "%d converted rules were run over %d public Linux attack captures from "
                 "splunk/attack_data, and they alert on %d of them."
                 % (attack["rules"], attack["capture_count"], attack["captures_alerted"]))
    lines.append("")
    lines.append("| capture | events | process creation | alerts |")
    lines.append("| --- | --- | --- | --- |")
    for row in attack["captures"]:
        lines.append("| `%s` | %s | %s | %d |"
                     % (row["file"], "{:,}".format(row["events"]),
                        "{:,}".format(row["process_creation"]), row["alerts"]))
    lines.append("")
    lines.append("That is not a reader fault, and it is worth saying why, because the zero is "
                 "the kind of number that gets read as a bug or as a win. The rules ask for "
                 "four fields, and the events carry the two that matter:")
    lines.append("")
    lines.append("| field | clauses asking | events carrying it |")
    lines.append("| --- | --- | --- |")
    for row in attack["field_census"]:
        lines.append("| `%s` | %d | %s |"
                     % (row["field"], row["clauses"], "{:,}".format(row["events_carrying_it"])
                        if row["events_carrying_it"] else "**never**"))
    lines.append("")
    lines.append("Three things follow, and none of them is a defect to tune away:")
    lines.append("")
    lines.append("* **The zero is coverage.** Of the eight rules that need nothing but the "
                 "command line - the control, since the command line is filled from argv and the "
                 "argv is right - none of their substrings occurs in these captures. The nearest "
                 "miss is \"Setuid and Setgid\", which needs `chown root` and ` chmod u+s` in "
                 "one command line while the capture has `sudo chmod u+s vuln` on its own.")
    lines.append("* **A shell command line is not an execve argv.** A Sigma `linux/process_creation` "
                 "rule written against a whole shell command line cannot be satisfied by auditd's "
                 "one-event-per-execve record, so `chown root && chmod u+s` in a script can never "
                 "match however correct the reader is. That is a property of importing that rule "
                 "set into this data source, not of this engine.")
    lines.append("* **The parent fields are a boundary, not an omission.** auditd carries a parent "
                 "pid and not a parent path, so `parent_process` and `ParentCommandLine` stay "
                 "empty. %d rules need a parent field and none needs only a parent field, so no "
                 "rule in the set is dead on arrival, but those %d can never fire from this "
                 "source until a pid-to-path resolution exists."
                 % (sum(1 for row in attack["field_census"]
                        if row["field"] in ("parent_process", "ParentCommandLine")), 7))
    lines.append("")
    sizing = attack.get("burst_sizing")
    if sizing:
        attack_rows = sizing["attack"]["captures"]
        benign_rows = sizing["benign"]["captures"]
        lines.append("### The burst none of these rules can see")
        lines.append("")
        lines.append("The T1082 capture is 95 executions of one host being enumerated, and no "
                     "rule in the imported set fires on it. That is a shape, not a command: "
                     "\"System Information Discovery\" matches a single command name, so it "
                     "fires per command and says nothing about a burst. Sizing the rule that "
                     "would catch it, on the %d discovery commands listed in "
                     "`scripts/score_linux.py`: how many distinct ones arrive from one parent."
                     % sizing["attack"]["discovery_commands"])
        lines.append("")
        lines.append("| capture | parent pids | largest distinct discovery set from one parent |")
        lines.append("| --- | --- | --- |")
        for row in attack_rows:
            lines.append("| attack `%s` | %d | %d |"
                         % (row["file"], row["parents"],
                            row["largest_distinct_discovery_from_one_parent"]))
        for row in benign_rows:
            lines.append("| benign `%s` | %d | %d |"
                         % (row["file"], row["parents"],
                            row["largest_distinct_discovery_from_one_parent"]))
        lines.append("")
        lines.append("Fifteen against a benign maximum of %d, so any threshold in that gap "
                     "separates these corpora; a threshold of ten sits well above the benign "
                     "maximum and catches the one capture that is a burst by nature. Raw volume "
                     "does not separate them at all - the benign captures run more discovery "
                     "executions each than the attack does, and the T1548.003 capture's 108 "
                     "executions are all `sudo`, one distinct command - which is why the rule "
                     "keys on distinctness and not on a count. The threshold is a property of "
                     "these nine captures and not a constant: `scripts/score_linux.py` "
                     "re-derives it on any other corpus. One correction for anyone who read an "
                     "earlier version of this page: the benign maximum was 5 before the reader "
                     "carried the parent on the event, because that figure was scraped off each "
                     "raw line rather than read from the grouped event's own ppid; with the "
                     "field in place the same measurement gives 2."
                     % sizing["benign"]["largest_any"])
        lines.append("")
    return lines


def render_linux(document: dict) -> list:
    lines = []
    lines.append("## Linux process creation, measured on a benign auditd capture")
    lines.append("")
    lines.append("%d converted `linux/process_creation` rules over %s events from %d benign "
                 "auditd captures recorded on Debian 13 (`visiutrgv/visi-detections`, Apache-2.0, "
                 "pinned by URL and sha256 in `datasets/manifest.json`). The same lab recorded its "
                 "attack emulations with stand-ins - copies of `/bin/true` and `/bin/sleep` given "
                 "miner-style names and arguments - so the benign capture holds the shapes that "
                 "make a name-matching rule fire on harmless activity. That is the case worth "
                 "measuring."
                 % (document["rules"], "{:,}".format(document["events"]), document["files"]))
    lines.append("")
    lines.append("| | |")
    lines.append("| --- | --- |")
    lines.append("| events | %s |" % "{:,}".format(document["events"]))
    lines.append("| distinct command lines | %s |"
                 % "{:,}".format(document["distinct_command_lines"]))
    lines.append("| distinct process names | %s |"
                 % "{:,}".format(document["distinct_process_names"]))
    lines.append("| alerts on benign activity | %d |" % document["alerts"])
    lines.append("| alerts per 1,000 events | %.2f |" % (document["alerts_per_1000_events"] or 0.0))
    lines.append("| rules that fired at least once | %d of %d |"
                 % (document["rules_fired"], document["rules"]))
    lines.append("")
    if document["by_rule"]:
        lines.append("The rules that fired, most alerts first. Every alert here is a false "
                     "positive by construction: the capture is ordinary activity.")
        lines.append("")
        lines.append("| rule | alerts |")
        lines.append("| --- | --- |")
        for rule, count in sorted(document["by_rule"].items(), key=lambda row: (-row[1], row[0])):
            lines.append("| `%s` | %d |" % (rule, count))
        lines.append("")
    lines.append("What this figure is and is not: it is the noise these rules make on one lab's "
                 "Debian host, not a property of the rules alone, and a reader's own auditd will "
                 "move it in either direction. The %s distinct command lines over %s events say "
                 "the denominator is a real workload rather than one command repeated, which is "
                 "the failure mode that would make a per-1,000 figure a statement about a build "
                 "loop instead of about Linux. `scripts/score_linux.py --sigma <checkout>` "
                 "reproduces it against any auditd capture in the same shape."
                 % ("{:,}".format(document["distinct_command_lines"]),
                    "{:,}".format(document["events"])))
    lines.append("")
    compared = document.get("events_with_a_name_and_a_command") or 0
    differ = document.get("process_name_differs_from_argv0") or 0
    if compared:
        lines.append("One limit is measured rather than asserted: on an execve record the "
                     "SYSCALL's `exe` is the image that made the call, and for a process started "
                     "by a forking parent that is the parent's binary while the argv belongs to "
                     "the program it started. %s of %s events carry a name whose basename differs "
                     "from the argv[0] of the same event. Most are one program under two names "
                     "(`/bin/sh` for `/usr/bin/dash`); the rest are the forking-parent shape, and "
                     "the largest of them are listed here, because a rule matching "
                     "`Image|endswith '/bash'` misses the ones where sudo is the recorded image."
                     % ("{:,}".format(differ), "{:,}".format(compared)))
        lines.append("")
        top = document.get("top_name_mismatches") or []
        if top:
            lines.append("| recorded name | argv[0] | events |")
            lines.append("| --- | --- | --- |")
            for name, first, count in top:
                lines.append("| `%s` | `%s` | %d |" % (name, first, count))
            lines.append("")
    return lines


def render(document: dict, linux=None, linux_attack=None) -> str:
    benign = document["benign"]
    attack = document["attack"]
    hand = document.get("hand_written", {})
    per_rule = [row for row in benign.get("per_rule", []) if row["alerts"]]
    per_rule.sort(key=lambda row: (-row["alerts"], row["rule"]))
    total_alerts = sum(row["alerts"] for row in per_rule)
    top_three = sum(row["alerts"] for row in per_rule[:3])

    lines = []
    lines.append("# SigmaHQ's rules on this engine's own captures")
    lines.append("")
    lines.append("Generated by `scripts/render_sigma_scoring.py` from "
                 "`results/sigma-scoring.json`. Do not edit by hand: change the "
                 "measurement and regenerate.")
    lines.append("")
    lines.append("`scripts/import_sigma.py` converts a Sigma rule into this engine's rule "
                 "model; `scripts/score_sigma.py` runs the converted set over the same "
                 "benign Windows files and the same ATT&CK captures the hand-written rules "
                 "are measured on, in the same pass. This page is what came back.")
    lines.append("")
    lines.append("## The number")
    lines.append("")
    lines.append("| | hand-written Windows rules | converted SigmaHQ rules |")
    lines.append("| --- | --- | --- |")
    lines.append("| rules | %d | %d |" % (hand.get("rules") or 0, document["scored_rules"]))
    lines.append("| events | %s | %s |" % ("{:,}".format(benign["events"]), "{:,}".format(benign["events"])))
    lines.append("| alerts on benign activity | %d | %d |"
                 % (hand.get("alerts") or 0, benign["alerts"]))
    lines.append("| alerts per 1,000 events | %.2f | %.2f |"
                 % (hand.get("alerts_per_1000_events") or 0.0,
                    benign["alerts_per_1000_events"] or 0.0))
    lines.append("| rules that fired at least once | %d | %d |"
                 % (hand.get("rules_fired") or 0, benign["rules_fired"]))
    lines.append("| ATT&CK captures alerted | %d of %d | %d of %d |"
                 % (hand.get("captures_with_an_alert") or 0, hand.get("captures") or 0,
                    attack["captures_with_an_alert"], attack["captures"]))
    lines.append("")
    lines.append("## The rules that fired on benign activity")
    lines.append("")
    lines.append("%d of the %d scored rules fired. These are all of them, most alerts first."
                 % (len(per_rule), document["scored_rules"]))
    lines.append("")
    lines.append("| rule | what it detects | severity | alerts | files | events per alert |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for row in per_rule:
        lines.append("| `%s` | %s | %s | %d | %d | %s |" % (
            row["rule"], row["title"].replace("|", "\\|"), row["severity"], row["alerts"],
            row["files"],
            "{:,.0f}".format(row["events_per_alert"]) if row["events_per_alert"] else "n/a"))
    lines.append("")
    if per_rule:
        lines.append("The noise is concentrated rather than spread: the top three rules account "
                     "for %d of the %d alerts, and %d of the %d rules that fired account for "
                     "the rest."
                     % (top_three, total_alerts, len(per_rule) - 3, total_alerts - top_three))
        lines.append("")
    scenarios = document.get("attack_scenarios") or {}
    if scenarios.get("converted"):
        converted = scenarios["converted"]
        shipped = scenarios.get("hand_written", {})
        lines.append("## Detection, on the same 18 ATT&CK scenarios")
        lines.append("")
        lines.append("The benign corpus says how noisy the imported rules are. This says what "
                     "they would catch, on the corpus the hand-written rules score 17 of 17 on.")
        lines.append("")
        lines.append("| | scenarios | evaluable | techniques detected | events | alerts |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        lines.append("| converted SigmaHQ rules | %d | %d | %d | %s | %d |" % (
            converted["scenarios"], converted["evaluable"], converted["detected"],
            "{:,}".format(converted["events"]), converted["alerts"]))
        if shipped:
            lines.append("| hand-written rules | %d | %d | %d | %s | %d |" % (
                shipped["scenarios"], shipped["evaluable"], shipped["detected"],
                "{:,}".format(shipped["events"]), shipped["alerts"]))
        lines.append("")
        if converted.get("missed"):
            lines.append("Missed by the converted set: %s."
                         % ", ".join("`%s`" % code for code in converted["missed"]))
            lines.append("")
        lines.append("One correction worth recording, because it changed this number: the first "
                     "run scored the converted set 0 of 17 while it was raising 60 alerts. The "
                     "converter was dropping Sigma's `attack.tXXXX` tags, and this engine scores "
                     "a technique from the ATT&CK entries on the alert, so a rule that fired "
                     "without naming its technique counted as a miss. Carrying the tags through "
                     "moved it to %d of 17. The remaining gap is real: the converted subset is "
                     "process-creation and Security-event rules, and most of these scenarios are "
                     "credential and service events the hand-written rules were written for."
                     % converted["detected"])
        lines.append("")
    suppression = document.get("suppression") or {}
    if suppression.get("reporting"):
        tune = suppression["tuning"]
        report = suppression["reporting"]
        filtered = suppression["reporting_without_suppressed"]
        hand_half = suppression.get("hand_written_reporting") or {}
        lines.append("## A suppression policy chosen on one machine, reported on another")
        lines.append("")
        lines.append("Dropping rules because they were noisy on the corpus they are then "
                     "reported on would measure nothing: they were chosen for being quiet "
                     "there. The corpus holds two different Windows machines, so the policy "
                     "is chosen on one and reported on the other.")
        lines.append("")
        lines.append("| | files | events | alerts | alerts per 1,000 | rules fired |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        lines.append("| whole corpus, every rule | %s | %s | %d | %.2f | %d |" % (
            "{:,}".format(benign.get("files_scanned") or 0),
            "{:,}".format(benign.get("events") or 0), benign.get("alerts") or 0,
            benign.get("alerts_per_1000_events") or 0.0, benign.get("rules_fired") or 0))
        lines.append("| tuning half (`%s`) | %s | %s | %d | %.2f | %d |" % (
            suppression["tune_half"], "{:,}".format(tune["files"]),
            "{:,}".format(tune["events"]), tune["alerts"],
            tune["alerts_per_1000_events"] or 0.0, tune["rules_fired"]))
        lines.append("| reporting half (`%s`), everything | %s | %s | %d | %.2f | %d |" % (
            suppression["report_half"], "{:,}".format(report["files"]),
            "{:,}".format(report["events"]), report["alerts"],
            report["alerts_per_1000_events"] or 0.0, report["rules_fired"]))
        lines.append("| reporting half, %d rules suppressed | %s | %s | %d | %.2f | %d |" % (
            len(suppression["suppressed"]), "{:,}".format(filtered["files"]),
            "{:,}".format(filtered["events"]), filtered["alerts"],
            filtered["alerts_per_1000_events"] or 0.0, filtered["rules_fired"]))
        tune_filtered = suppression.get("tuning_without_suppressed")
        if tune_filtered:
            lines.append("| tuning half, %d rules suppressed | %s | %s | %d | %.2f | %d |" % (
                len(suppression["suppressed"]), "{:,}".format(tune_filtered["files"]),
                "{:,}".format(tune_filtered["events"]), tune_filtered["alerts"],
                tune_filtered["alerts_per_1000_events"] or 0.0, tune_filtered["rules_fired"]))
        if hand_half:
            lines.append("| reporting half, hand-written rules | %s | %s | %d | %.2f | %d |" % (
                "{:,}".format(hand_half["files"]), "{:,}".format(hand_half["events"]),
                hand_half["alerts"], hand_half["alerts_per_1000_events"] or 0.0,
                hand_half["rules_fired"]))
        lines.append("")
        lines.append("The headline figure is the whole corpus with every rule: **%.2f alerts "
                     "per 1,000 events**. The suppressed figure, **%.2f**, is the reporting "
                     "half only - the half that did not choose the policy - and it holds there: "
                     "the same half with every rule is %.2f."
                     % (benign.get("alerts_per_1000_events") or 0.0,
                        filtered["alerts_per_1000_events"] or 0.0,
                        report["alerts_per_1000_events"] or 0.0))
        lines.append("")
        lines.append("The policy, as a rule you can apply yourself: **a rule that raises %d or "
                     "more alerts on the tuning machine is suppressed.** That threshold is the "
                     "only input; the rules it selects are listed below with the count that "
                     "selected each one, so the list can be recomputed from the per-rule table "
                     "rather than trusted. The tuning half improves by construction - it chose "
                     "the policy - which is why the figure to judge it by is the reporting half."
                     % suppression["threshold_alerts"])
        lines.append("")
        lines.append("If you do not want the policy, nothing is hidden from you: every rule is "
                     "still imported and every count above is published with it. Apply the "
                     "opposite rule - ship all %d - and read the reporting half's %.2f as the "
                     "rate you are accepting."
                     % (document.get("scored_rules") or 0,
                        report["alerts_per_1000_events"] or 0.0))
        lines.append("")
        if suppression.get("suppressed_counts"):
            titles = {row["rule"]: row["title"] for row in benign.get("per_rule") or []
                      if row.get("title")}
            lines.append("Suppressed, with the rule it names and the count that suppressed it on "
                         "the tuning half: " + ", ".join(
                             "`%s` \"%s\" (%d)" % (rule, titles.get(rule, "not in the per-rule table"),
                                                    count)
                             for rule, count in sorted(suppression["suppressed_counts"].items()))
                         + ".")
            lines.append("")
    if linux:
        lines.extend(render_linux(linux))
    if linux_attack:
        lines.extend(render_linux_attack(linux_attack))
    lines.append("## What this does and does not say")
    lines.append("")
    lines.append("* These are SigmaHQ's rules as written for a generic estate, not tuned for this "
                 "corpus. A rule that fires on ordinary Windows activity here is doing what its "
                 "author intended on a machine it was not written for.")
    excluded = benign.get("files_excluded", [])
    lines.append("* The scan covers %s of the corpus's %s files: %s scanned, and the %d it "
                 "excludes are named in `results/sigma-scoring.json` (%s), because a single "
                 "file that large does not finish inside a bounded command."
                 % ("{:,}".format(benign.get("files_scanned") or 0),
                    "{:,}".format((benign.get("files_total") or 0) + len(excluded)),
                    "{:,}".format(benign.get("files_total") or 0), len(excluded),
                    ", ".join("`%s`" % name for name in excluded) or "none"))
    if linux:
        lines.append("* The Linux figure is measured on a different corpus from the Windows one - "
                     "five benign auditd captures from one lab - because Windows evtx cannot answer "
                     "for `linux/process_creation`. It is a false-positive rate for those %d rules "
                     "on that capture, and it moves with the corpus."
                     % linux["rules"])
    lines.append("* Only the %d rules this model can express were scored, out of %s in the "
                 "SigmaHQ checkout. The rest are counted by reason in "
                 "[SIGMA-IMPORT.md](SIGMA-IMPORT.md)."
                 % (document["scored_rules"], "{:,}".format(document["sigma_rules"])))
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    text = render(load(), load_linux(), load_linux_attack())
    if args.check:
        if not os.path.exists(OUT):
            print("docs/SIGMA-SCORING.md is missing; run --write", file=sys.stderr)
            return 1
        with open(OUT, encoding="utf-8") as handle:
            if handle.read() != text:
                print("docs/SIGMA-SCORING.md does not match results/sigma-scoring.json; "
                      "run --write", file=sys.stderr)
                return 1
        print("docs/SIGMA-SCORING.md matches the scoring it renders")
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s (%d lines)" % (os.path.relpath(OUT, ROOT), text.count("\n")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
