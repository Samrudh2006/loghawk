"""Reproduce the numbers in the README.

    python -m eval.run_eval --data datasets --out eval

Writes ``eval/results.json`` (machine readable) and ``eval/RESULTS.md`` (the
tables quoted in the README).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import subprocess
from typing import Dict, List

from loghawk.rules import load_rules

from . import suites

from loghawk.atomic_io import open_atomic  # noqa: E402
from loghawk.stamp import measurement_stamp  # noqa: E402

NOTE = (
    "Precision and recall are computed only where the dataset ships per-record "
    "labels (CSIC 2010 requests, HDFS blocks). The ATT&CK captures are attack-only, "
    "so they measure technique coverage and alert volume, not precision, and the "
    "coverage figure is an upper bound because the rules were written against "
    "these captures rather than held out from them."
)


def _git_state() -> Dict[str, object]:
    """Which code produced these numbers, or an explicit reason it is unknown."""
    def run(*args):
        return subprocess.run(args, capture_output=True, text=True, timeout=15)

    try:
        head = run("git", "rev-parse", "HEAD")
    except (OSError, subprocess.SubprocessError) as exc:
        return {"source_commit": "unknown", "source_commit_note": "git could not be run: %s" % exc}
    if head.returncode != 0:
        return {
            "source_commit": "unknown",
            "source_commit_note": "not a git checkout, so the commit cannot be named",
        }
    commit = head.stdout.strip()
    state: Dict[str, object] = {"source_commit": commit, "quotable": True}
    try:
        status = run("git", "status", "--porcelain")
        # The result files are what this run is writing, so their own change is
        # not a dirty source tree; anything else is.
        changed = [
            line
            for line in status.stdout.splitlines()
            if line.strip() and not line.strip().endswith(("eval/results.json", "eval/RESULTS.md"))
        ]
        if status.returncode == 0 and changed:
            state["source_dirty"] = True
            state["source_dirty_note"] = "uncommitted changes to: %s" % ", ".join(
                line[3:].strip() for line in changed[:5]
            )
            state["quotable"] = False
            state["quotable_note"] = (
                "measured with uncommitted changes: do not quote or publish these "
                "figures until a clean re-run"
            )
        else:
            state["quotable"] = True
    except (OSError, subprocess.SubprocessError):
        pass
    return state


def _rules_fingerprint(rule_paths: List[str]) -> Dict[str, object]:
    """sha256 over the rule files the run actually loaded."""
    files: List[str] = []
    for path in rule_paths:
        if os.path.isdir(path):
            files.extend(sorted(glob.glob(os.path.join(path, "*.json"))))
        elif os.path.exists(path):
            files.append(path)
    files = sorted(set(files))
    if not files:
        return {
            "rules_sha256": "unknown",
            "rules_sha256_note": "no rule files matched %s" % (rule_paths,),
        }
    digest = hashlib.sha256()
    for path in files:
        digest.update(os.path.basename(path).encode("utf-8"))
        with open(path, "rb") as handle:
            digest.update(hashlib.sha256(handle.read()).digest())
    return {"rules_sha256": digest.hexdigest(), "rules_files": len(files)}


def _md_table(headers: List[str], rows: List[List[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join([" --- "] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_markdown(payload: Dict) -> str:
    lines = ["# LogHawk detection results", ""]
    lines.append("Generated %s by `python -m eval.run_eval`." % payload["generated_at"])
    lines.append("")
    lines.append(NOTE)
    lines.append("")
    lines.append("## Headline")
    lines.append("")
    rows = []
    for suite in payload["suites"]:
        rows.append(
            [
                suite["name"],
                suite["detail"],
                "%.3f" % suite["precision"] if suite.get("precision") is not None else "not measurable",
                "%.3f" % suite["recall"] if suite.get("recall") is not None else "n/a",
                "%.3f" % suite["f1"] if suite.get("f1") is not None else "n/a",
            ]
        )
    lines.append(_md_table(["Suite", "Data", "Precision", "Recall", "F1"], rows))
    lines.append("")

    for suite in payload["suites"]:
        lines.append("## %s" % suite["name"])
        lines.append("")
        lines.append(suite["detail"])
        lines.append("")
        if suite.get("counts"):
            counts = suite["counts"]
            lines.append(
                "Confusion: TP %s, FP %s, FN %s, TN %s"
                % (counts.get("tp", "-"), counts.get("fp", "-"), counts.get("fn", "-"), counts.get("tn", "-"))
            )
            lines.append("")
        if suite.get("rules_in_family"):
            lines.append(
                "Events read: %d in %d files. Alerts: %d, which is %.2f alerts per 1,000 events. "
                "%d of %d Windows rules fired at least once."
                % (
                    suite["events"],
                    suite["files"],
                    suite["alerts"],
                    suite["alerts_per_1000_events"] or 0.0,
                    suite["rules_fired"],
                    suite["rules_in_family"],
                )
            )
            lines.append("")
            source = suite.get("source") or {}
            lines.append(
                "Corpus: %s (%s), %s" % (source.get("name", ""), source.get("licence", ""), source.get("url", ""))
            )
            lines.append("")
            lines.append("### Per rule, on benign activity")
            lines.append("")
            rows = [
                [
                    item["rule"],
                    item["title"],
                    item["severity"],
                    item["alerts"],
                    item["files"],
                    "%.0f" % item["events_per_alert"] if item["events_per_alert"] else "-",
                ]
                for item in suite["per_rule"]
            ]
            lines.append(
                _md_table(
                    ["Rule", "Title", "Severity", "Alerts", "Files", "Events per alert"],
                    rows,
                )
            )
            lines.append("")
            if suite.get("examples"):
                lines.append("### Every alert on the benign corpus")
                lines.append("")
                rows = [
                    [
                        item["rule"],
                        item["file"],
                        item.get("event_id") or "-",
                        item["count"],
                        ", ".join("%s=%s" % (k, v) for k, v in sorted((item.get("entities") or {}).items())) or "-",
                    ]
                    for item in suite["examples"]
                ]
                lines.append(_md_table(["Rule", "File", "Event ID", "Grouped events", "Entities"], rows))
                lines.append("")
        elif suite.get("per_rule"):
            lines.append("### Per-rule")
            lines.append("")
            rows = [
                [item["rule"], item["attack_requests"], item["normal_requests"], "%.3f" % item["precision"]]
                for item in suite["per_rule"]
            ]
            lines.append(_md_table(["Rule", "Attack requests hit", "Normal requests hit", "Precision"], rows))
            lines.append("")
        if suite.get("split"):
            split = suite["split"]
            lines.append("### Split")
            lines.append("")
            lines.append(
                "Attack-side figures are measured on the held-out half. The split key is %s. "
                "The dev half was used to develop and tune the rules; the test half was not."
                % split["key"]
            )
            lines.append("")
            rows = [
                [
                    name,
                    row["requests"],
                    row["detected"],
                    "%.4f" % row["recall"],
                ]
                for name, row in (("dev", split["dev"]), ("test (held out)", split["test"]), ("all", split["all"]))
            ]
            lines.append(_md_table(["Half", "Attack requests", "Detected", "Recall"], rows))
            lines.append("")
            lines.append(split["note"])
            lines.append("")
        if suite.get("not_scored_per_event"):
            lines.append("### Rules this pass cannot score")
            lines.append("")
            lines.append(
                "This capture is scored one request at a time, so a rule with a window or a "
                "precondition cannot fire here and its detections are not in the recall above: "
                "%s. They are scored by the engine (`loghawk triage`) instead, and the number "
                "above is a per-event number, not a total."
                % ", ".join("`%s`" % rid for rid in suite["not_scored_per_event"])
            )
            lines.append("")
        if suite.get("profile"):
            profile = suite["profile"]
            lines.append("### Request profile")
            lines.append("")
            lines.append(
                "The rules that catch parameter renaming, unseen metacharacters and unseen paths read a "
                "profile learned from benign traffic: %s, %d requests, %d parameter names, %d paths, "
                "fingerprint `%s`."
                % (
                    profile["trained_on"],
                    profile["trained_requests"],
                    profile["parameter_names"],
                    profile["paths"],
                    profile["fingerprint"],
                )
            )
            lines.append("")
        if suite.get("normal_test_requests"):
            lines.append(
                "Benign test capture: %d requests, %d flagged (%.4f)."
                % (
                    suite["normal_test_requests"],
                    suite["normal_test_flagged"],
                    suite["normal_test_flag_rate"],
                )
            )
            lines.append("")
        if suite.get("extra_normal_requests"):
            lines.append(
                "Second benign capture (normalTrafficTraining): %d requests, %d flagged (%.2f%%)."
                % (
                    suite["extra_normal_requests"],
                    suite["extra_normal_flagged"],
                    100.0 * suite["extra_normal_flag_rate"],
                )
            )
            lines.append("")
        if suite.get("sweep"):
            lines.append("### Threshold sweep")
            lines.append("")
            rows = [
                ["%.1f%%" % item["percentile"], "%.3f" % item["threshold"], "%.3f" % item["precision"], "%.3f" % item["recall"], "%.3f" % item["f1"]]
                for item in suite["sweep"]
            ]
            lines.append(_md_table(["Train-normal percentile", "Threshold", "Precision", "Recall", "F1"], rows))
            lines.append("")
        if suite.get("scenarios"):
            lines.append("### ATT&CK scenarios")
            lines.append("")
            rows = []
            for item in suite["scenarios"]:
                state = "not evaluable" if not item.get("evaluable", True) else ("detected" if item["detected"] else "missed")
                rows.append(
                    [
                        item["technique"],
                        item["name"],
                        item["events"],
                        item["alerts"],
                        state,
                        ", ".join(item["detected_techniques"]) or "-",
                    ]
                )
            lines.append(_md_table(["Technique", "Scenario", "Events", "Alerts", "Result", "Techniques alerted"], rows))
            lines.append("")
            lines.append(
                "Alert volume across the captures: %.1f alerts per 1,000 events."
                % suite["alerts_per_1000_events"]
            )
            lines.append("")
    return "\n".join(lines)


SUITE_SLUGS = ["csic", "hdfs", "attack", "holdout", "windows-benign"]


def _suite_path(out_dir: str, slug: str) -> str:
    return os.path.join(out_dir, "suite-%s.json" % slug)


def _write_suite(out_dir: str, slug: str, suite: dict, loaded: int, fingerprint: dict) -> None:
    """One suite, one file, so a suite that fits in a command is a unit of work.

    The whole measurement takes longer than a lane's command may run on a small
    machine. Writing each suite as it finishes means the run can be made in five
    commands and assembled, instead of being unavailable to anyone whose command
    has a two-minute ceiling - which is how a rule ended up unmeasurable.
    """
    payload = {"slug": slug, "suite": suite, "rules_loaded": loaded}
    payload.update(fingerprint)
    with open_atomic(_suite_path(out_dir, slug), "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def _load_suites(out_dir: str, rule_paths) -> list:
    """Assemble the per-suite files, refusing a missing or stale one.

    A stale suite is worse than a missing one: it would be published beside suites
    measured with a different rule set and read as one run. The fingerprint and the
    rule count are compared before anything is assembled.
    """
    fingerprint = _rules_fingerprint(rule_paths)
    loaded = len(load_rules(rule_paths))
    suites_out, problems = [], []
    for slug in SUITE_SLUGS:
        path = _suite_path(out_dir, slug)
        if not os.path.exists(path):
            problems.append("%s is missing (run --suite %s)" % (path, slug))
            continue
        payload = json.load(open(path, encoding="utf-8"))
        if payload.get("rules_sha256") != fingerprint.get("rules_sha256"):
            problems.append("%s was measured with different rules (%s, now %s)"
                            % (path, payload.get("rules_sha256"), fingerprint.get("rules_sha256")))
            continue
        if payload.get("rules_loaded") != loaded:
            problems.append("%s was measured with %s rules, the tree loads %d"
                            % (path, payload.get("rules_loaded"), loaded))
            continue
        suites_out.append(payload["suite"])
    if problems:
        raise SystemExit("cannot assemble results.json:\n  " + "\n  ".join(problems))
    return suites_out


def main(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    data_dir = args.data
    wanted = args.suite
    out_dir = args.out
    os.makedirs(out_dir, exist_ok=True)
    # Snapshot the source tree before this run writes anything. Taken at the end,
    # the check saw the chart data this same run had just written and marked a
    # clean checkout unquotable, so every run that moved the alert timeline was
    # recorded as "measured with uncommitted changes".
    state = _git_state()

    fingerprint = _rules_fingerprint(args.rules)
    runners = [
        ("csic", lambda: suites.suite_csic(data_dir, rules)),
        ("hdfs", lambda: suites.suite_hdfs(data_dir)),
        ("attack", lambda: suites.suite_attack(data_dir, rules)),
        ("holdout", lambda: suites.suite_attack_holdout(data_dir, rules)),
        ("windows-benign", lambda: suites.suite_windows_benign(data_dir, rules)),
    ]
    if wanted == "assemble":
        results = _load_suites(out_dir, args.rules)
    else:
        results = []
        for slug, run in runners:
            if wanted not in ("all", slug):
                continue
            suite = run()
            _write_suite(out_dir, slug, suite, len(rules), fingerprint)
            results.append(suite)

    # A single-suite run writes only its own suite file. results.json is written by
    # --suite all or --suite assemble, because a run that rewrote it here would leave
    # the tree dirty for the next suite, and every suite after the first would then
    # record itself as measured with uncommitted changes - which is what makes the
    # numbers unquotable and sends a lane looking for a dirty tree it does not have.
    if wanted not in ("all", "assemble"):
        for suite in results:
            print("%-46s measured; written to %s"
                  % (suite["name"], os.path.basename(_suite_path(out_dir, wanted))))
        return 0

    # The chart data is written from the same run, so a chart cannot quote an
    # older alert volume than the results file beside it.
    for suite in results:
        if suite["name"].startswith("MITRE ATT&CK"):
            timeline = {
                "note": "Generated by eval/run_eval.py from the ATT&CK suite. Do not edit by hand.",
                "events": suite["counts"]["events"],
                "alerts": suite["counts"]["alerts"],
                "captures": [
                    {
                        "capture": row["scenario"],
                        "events": row["events"],
                        "alerts": row["alerts"],
                        "priorities": row.get("priorities", {}),
                        "first_event": row.get("first_event"),
                    }
                    for row in suite["scenarios"]
                ],
            }
            os.makedirs(os.path.join("docs", "data"), exist_ok=True)
            with open_atomic(os.path.join("docs", "data", "alert-timeline.json"), "w", encoding="utf-8") as handle:
                json.dump(timeline, handle, indent=2)
                handle.write("\n")

    payload = {
        "generated_at": measurement_stamp([args.data] + list(args.rules)),
        "note": NOTE,
        "rules_loaded": len(rules),
        "suites": results,
    }
    # A count is not an identity: rules can change without the count moving. Name
    # the code and hash the rules that produced these numbers, or say why not.
    payload.update(state)
    payload.update(fingerprint)
    with open_atomic(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    with open_atomic(os.path.join(out_dir, "RESULTS.md"), "w", encoding="utf-8") as handle:
        handle.write(render_markdown(payload))

    for suite in results:
        precision = "%.3f" % suite["precision"] if suite.get("precision") is not None else "n/a"
        recall = "%.3f" % suite["recall"] if suite.get("recall") is not None else "n/a"
        print("%-46s precision=%s recall=%s" % (suite["name"], precision, recall))
    print("written to %s" % os.path.join(out_dir, "results.json"))
    return 0


def _parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="measure LogHawk detections on labelled public data")
    parser.add_argument("--suite", default="all", choices=["all", "assemble", "csic", "hdfs", "attack", "holdout", "windows-benign"])
    parser.add_argument("--data", default="datasets")
    parser.add_argument("--out", default="eval")
    parser.add_argument("--rules", nargs="+", default=["rules"])
    return parser.parse_args(argv)


if __name__ == "__main__":
    raise SystemExit(main(_parse_args()))
