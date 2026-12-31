"""Evaluation suites.

Each suite answers one question with a number:

* ``csic``   - for labelled web requests, does a rule fire on attacks and stay
               quiet on normal traffic? Precision/recall at request level.
* ``hdfs``   - for labelled HDFS blocks, does the template baseline separate
               anomalous blocks from normal ones? Precision/recall at block
               level.
* ``attack`` - for ATT&CK-labelled Windows/Linux captures, does at least one
               detection map to the technique the capture exercises? Coverage,
               plus how many alerts the capture produced.

Nothing here invents a label. Where a dataset has no ground truth (the OpenSSH
sample) it is used as a parser check and excluded from scoring.
"""
from __future__ import annotations

import csv
import glob
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Optional

from loghawk import baseline, template_baseline
from loghawk.engine import Engine
from loghawk.parsers import parse_file
from loghawk.profile import PROFILE_NAME, fingerprint, load_beside
from loghawk.rules import Rule, matches

from loghawk.atomic_io import open_atomic  # noqa: E402

# Event IDs that carry the technique's own signal. When a capture does not
# contain any of them the scenario is reported as not evaluable instead of
# counted as a miss, because no rule could have fired on data that is absent.
SCENARIO_EXPECTED_EVENTS = {
    "T1070.001": [1102],
    "T1136.001": [4720],
    "T1098": [4728, 4732, 4756],
    "T1053.005": [4698],
    "T1543.003": [7045],
    "T1059.001": [4688, 4104],
    "T1218.005": [4688, 1],
    "T1110.003": [4625, 4776],
    "T1078.002": [4740, 4625],
    "T1558.003": [4769],
    "T1105": [4688, 1],
    "T1003.008": [],
}

SCENARIO_NAMES = {
    "T1070.001": "Windows security log cleared",
    "T1136.001": "Local account created",
    "T1098": "Account added to a privileged group",
    "T1053.005": "Scheduled task created",
    "T1543.003": "Service installed",
    "T1059.001": "Encoded / bypassed PowerShell",
    "T1218.005": "mshta remote payload",
    "T1110.003": "Password spray across accounts",
    "T1078.002": "Account lockout / valid accounts",
    "T1558.003": "Kerberoasting (RC4 service ticket)",
    "T1105": "PowerShell download of a remote tool",
    "T1003.008": "Read of /etc/shadow (Linux auditd)",
}


# Heuristic grouping of the CSIC attack set, used only to explain recall.
# These are not dataset labels: they classify the request text by the payload
# family it looks like, so the README can say which families the rules cover
# and which ones are semantic tampering that no content rule can separate.
PAYLOAD_FAMILIES = {
    "SQL injection": r"(\bunion\b[^&]{0,20}\bselect\b|\bselect\b[^&]{0,40}\bfrom\b|\bdrop\s+table\b|information_schema|'\s*(or|and)\s)",
    "Cross-site scripting": r"(<script|javascript\s*:|onerror\s*=|alert\s*\()",
    "Path traversal": r"(\.\./|/etc/passwd|/etc/shadow)",
    "CRLF injection": r"(%0d%0a|%0D%0A|%250D%250A|%250d%250a)",
    "Command injection": r"([;|`]\s*(cat|id|ls|whoami)|/bin/sh|cmd\.exe)",
    "File or backup probe": r"(\.(bak|old|inc|cnf|exe|dll)(\?|$)|/(scripts|bin)/)",
}
INJECTION_METACHARS = re.compile(r"('|\"|<|%3c|%27|\.\./|;|\||%0d|%25|\(|\))")


def _confusion(tp: int, fp: int, fn: int, tn: int) -> Dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def _per_event_rules(rules: Iterable[Rule], source: str) -> List[Rule]:
    return [rule for rule in rules if rule.applies_to(source) and not rule.threshold]


def unscored_per_event(rules: Iterable[Rule], source: str) -> List[str]:
    """Rules a one-request-at-a-time pass cannot score, named rather than dropped.

    CSIC and the scanner captures are scored per request. A rule with a window
    (``threshold``) or a precondition (``follows``) cannot fire there, and
    excluding it silently makes the recall a number that is missing whatever the
    rule catches. Found by measuring a corroborated LH-WEB-015: it left this pass
    and CSIC recall read 0.892 with nothing on the page saying why.
    """
    return sorted(
        rule.id for rule in rules
        if rule.applies_to(source) and (rule.threshold or rule.follows)
    )


def csic_split(flat: Dict) -> str:
    """Which half of the attack set one request belongs to.

    The rule set that scores this capture was developed while looking at the
    dev half only, so the number that gets published is the one measured on the
    half no change was written against. The key is the request itself, so the
    split is the same on every machine and in every process; ``hash()`` would
    not be, which is the mistake the HDFS split already made once.
    """
    blob = "%s %s %s" % (flat.get("http_method"), flat.get("url"), flat.get("body") or "")
    bucket = int(hashlib.sha1(blob.encode("utf-8")).hexdigest()[:8], 16) % 100
    return "dev" if bucket < 50 else "test"


def suite_csic(data_dir: str, rules: List[Rule]) -> Dict:
    """Request-level precision and recall on CSIC 2010, on a held-out half.

    The attack capture is split in two by a hash of the request. Every published
    attack-side figure here is measured on the held-out (test) half; the dev half
    is reported beside it only so a reader can see the two agree. The benign
    capture is scored whole, because nothing is tuned on it.
    """
    base = os.path.join(data_dir, "raw", "csic")
    files = [
        (os.path.join(base, "anomalousTrafficTest.txt"), "attack"),
        (os.path.join(base, "normalTrafficTest.txt"), "normal"),
    ]
    extra = (os.path.join(base, "normalTrafficTraining.txt"), "normal")
    active = _per_event_rules(rules, "weblog")
    # This pass scores one request at a time, so a rule with a window or a
    # precondition cannot fire here. Dropping such a rule silently would report a
    # recall that is missing whatever it catches, so it is named in the result.
    # (Found by measuring a corroborated LH-WEB-015: it left the per-event pass
    # and CSIC recall read 0.892 with nothing saying why.)
    unscored = unscored_per_event(rules, "weblog")

    # The request profile the web rules rely on ships beside them. If it is
    # missing, three rules can never fire and recall would silently mean
    # something else, so this refuses rather than reports a lower number.
    profile = load_beside(rules)
    if profile is None:
        raise RuntimeError(
            "no %s beside the rules: run `python scripts/build_request_profile.py` first, "
            "because the web rules that read a request profile cannot fire without it"
            % PROFILE_NAME
        )

    per_rule: Dict[str, Counter] = defaultdict(Counter)
    families: Dict[str, Counter] = defaultdict(Counter)
    totals = Counter()
    by_split: Dict[str, Counter] = defaultdict(Counter)
    extra_fp = 0
    extra_total = 0
    normal_fp = 0
    normal_total = 0

    def scan(path: str, label: str, count_extra: bool = False) -> None:
        nonlocal extra_fp, extra_total, normal_fp, normal_total
        for event in parse_file(path, fmt="httpraw"):
            event.fields.update(profile.annotate(event.flat()))
            flat = event.flat()
            fired = [rule for rule in active if matches(flat, rule.match)]
            if count_extra:
                extra_total += 1
                if fired:
                    extra_fp += 1
                continue
            if label == "attack":
                split = csic_split(flat)
                by_split[split]["requests"] += 1
                by_split[split]["detected"] += 1 if fired else 0
                if split != "test":
                    # The dev half exists to show the two halves agree. It is not
                    # part of any published figure, so it stops here.
                    continue
            else:
                normal_total += 1
                normal_fp += 1 if fired else 0
            totals["requests"] += 1
            totals["attack" if label == "attack" else "normal"] += 1
            if label == "attack":
                totals["tp"] += 1 if fired else 0
                totals["fn"] += 0 if fired else 1
            else:
                totals["fp"] += 1 if fired else 0
                totals["tn"] += 0 if fired else 1
            for rule in fired:
                per_rule[rule.id]["attack" if label == "attack" else "normal"] += 1
            if label == "attack":
                blob = "%s %s" % (flat.get("url_decoded") or "", flat.get("body_decoded") or "")
                if INJECTION_METACHARS.search(blob):
                    totals["payload_bearing"] += 1
                    totals["payload_bearing_detected"] += 1 if fired else 0
                for family, pattern in PAYLOAD_FAMILIES.items():
                    if re.search(pattern, blob, re.IGNORECASE):
                        families[family]["attacks"] += 1
                        families[family]["detected"] += 1 if fired else 0

    for path, label in files:
        scan(path, label)
    scan(extra[0], extra[1], count_extra=True)

    headline = _confusion(totals["tp"], totals["fp"], totals["fn"], totals["tn"])
    rows = []
    for rule_id, counts in sorted(per_rule.items()):
        attack_hits = counts.get("attack", 0)
        normal_hits = counts.get("normal", 0)
        rows.append(
            {
                "rule": rule_id,
                "attack_requests": attack_hits,
                "normal_requests": normal_hits,
                "precision": round(attack_hits / (attack_hits + normal_hits), 4) if attack_hits + normal_hits else 0.0,
            }
        )
    split_rows = {}
    for name in ("dev", "test"):
        row = by_split[name]
        split_rows[name] = {
            "requests": row["requests"],
            "detected": row["detected"],
            "recall": round(row["detected"] / row["requests"], 4) if row["requests"] else 0.0,
        }
    return {
        "name": "CSIC 2010 (web requests)",
        "detail": "%d labelled requests: %d benign, and %d attack requests of which %d are the "
                  "held-out half every attack figure below is measured on"
        % (totals["requests"] + by_split["dev"]["requests"], normal_total,
           by_split["test"]["requests"] + by_split["dev"]["requests"], by_split["test"]["requests"]),
        **headline,
        # The corpus and the evaluated set are two different numbers, and they were one
        # number in prose only: 61,065 labelled requests, of which 36,000 are benign and
        # 25,065 are attack, and every attack figure here is measured on the 13,144-request
        # held-out half. A downstream citation published the corpus size under a label
        # that said "evaluated", which is what a number with no field invites.
        "counts": dict(
            totals,
            labelled=normal_total + by_split["test"]["requests"] + by_split["dev"]["requests"],
            labelled_benign=normal_total,
            labelled_attack=by_split["test"]["requests"] + by_split["dev"]["requests"],
            attack_heldout=by_split["test"]["requests"],
        ),
        "split": {
            "key": "sha1(method + target + body) mod 100; below 50 is dev",
            "dev": split_rows["dev"],
            "test": split_rows["test"],
            "all": {
                "requests": by_split["dev"]["requests"] + by_split["test"]["requests"],
                "detected": by_split["dev"]["detected"] + by_split["test"]["detected"],
                "recall": round(
                    (by_split["dev"]["detected"] + by_split["test"]["detected"])
                    / max(1, by_split["dev"]["requests"] + by_split["test"]["requests"]), 4),
            },
            "note": "Attack-side figures are on the test half. The rules and the request profile were "
                    "developed and tuned on the dev half only, and the profile was trained on benign "
                    "traffic alone.",
        },
        "profile": {
            "file": PROFILE_NAME,
            "fingerprint": fingerprint(profile),
            "trained_on": profile.source.get("name", ""),
            "trained_requests": profile.source.get("requests", 0),
            "parameter_names": len(profile.names),
            "paths": len(profile.paths),
        },
        "extra_normal_requests": extra_total,
        "extra_normal_flagged": extra_fp,
        "extra_normal_flag_rate": round(extra_fp / extra_total, 4) if extra_total else 0.0,
        "normal_test_requests": normal_total,
        "normal_test_flagged": normal_fp,
        "normal_test_flag_rate": round(normal_fp / normal_total, 4) if normal_total else 0.0,
        "per_rule": rows,
        "families": [
            {
                "family": name,
                "attacks": counts["attacks"],
                "detected": counts["detected"],
                "recall": round(counts["detected"] / counts["attacks"], 4) if counts["attacks"] else 0.0,
            }
            for name, counts in sorted(families.items(), key=lambda kv: -kv[1]["attacks"])
        ],
        "not_scored_per_event": unscored,
        "payload_bearing_attacks": totals["payload_bearing"],
        "payload_bearing_detected": totals["payload_bearing_detected"],
        "payload_bearing_recall": round(
            totals["payload_bearing_detected"] / totals["payload_bearing"], 4
        ) if totals["payload_bearing"] else 0.0,
    }


def split_bucket(key: str) -> str:
    """Assign one labelled block to train (60%), validation (20%) or test (20%).

    hashlib, not hash(): CPython salts str hashing per process, so hash(key)
    moved the split on every run and the published HDFS number could not be
    reproduced. sha1 is stable across processes and machines.
    """
    bucket = int(hashlib.sha1(key.encode("utf-8")).hexdigest()[:8], 16) % 100
    if bucket < 60:
        return "train"
    return "validation" if bucket < 80 else "test"


def suite_hdfs(data_dir: str) -> Dict:
    """Block-level anomaly detection with a validation split.

    Blocks are split by hash into train (60%), validation (20%) and test (20%).
    The model is trained only on normal training blocks, the alerting threshold
    is taken from the training-normal surprise distribution, and the number
    reported is measured on the untouched test split.
    """
    structured = os.path.join(data_dir, "raw", "hdfs", "HDFS_100k.log_structured.csv")
    labels_path = os.path.join(data_dir, "raw", "hdfs", "anomaly_label.csv")
    labels: Dict[str, str] = {}
    with open(labels_path, "r", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            labels[row["BlockId"]] = row["Label"]

    blocks = template_baseline.group_blocks(parse_file(structured, fmt="hdfs"))
    for key, block in blocks.items():
        block.label = labels.get(key)
    labelled = [block for block in blocks.values() if block.label]
    if not labelled:
        return {
            "name": "HDFS 100k (log anomaly baseline)",
            "detail": "no labelled blocks found",
            "precision": 0,
            "recall": 0,
            "f1": 0,
        }

    def split(block) -> str:
        return split_bucket(block.key)

    train_normal = [b for b in labelled if split(b) == "train" and b.label == "Normal"]
    validation = [b for b in labelled if split(b) == "validation"]
    test = [b for b in labelled if split(b) == "test"]

    model = template_baseline.TemplateModel().train([b.templates for b in train_normal])
    for block in labelled:
        block.surprise, block.unseen, block.rare = model.score(block.templates)

    threshold = template_baseline.percentile([b.surprise for b in train_normal], 99)
    result = template_baseline.evaluate(test, threshold)
    validation_result = template_baseline.evaluate(validation, threshold)

    sweep = []
    for pct in (90, 95, 99):
        candidate = template_baseline.percentile([b.surprise for b in train_normal], pct)
        scored = template_baseline.evaluate(test, candidate)
        sweep.append(
            {
                "percentile": pct,
                "threshold": round(candidate, 4),
                "precision": scored["precision"],
                "recall": scored["recall"],
                "f1": scored["f1"],
            }
        )

    test_anomalous = sum(1 for b in test if b.label == "Anomaly")
    return {
        "name": "HDFS 100k (log anomaly baseline)",
        "detail": "%d labelled blocks: %d normal training blocks, %d validation, %d test (%d anomalous). Threshold = 99th percentile of training-normal surprise, unseen templates always alert."
        % (len(labelled), len(train_normal), len(validation), len(test), test_anomalous),
        **{key: result[key] for key in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")},
        "threshold": result["threshold"],
        "validation": {key: validation_result[key] for key in ("precision", "recall", "f1", "tp", "fp", "fn", "tn")},
        "train_normal_blocks": len(train_normal),
        "validation_blocks": len(validation),
        "test_blocks": len(test),
        "test_anomalous": test_anomalous,
        "sweep": sweep,
    }



WINDOWS_BENIGN_SOURCE = {
    "name": "Nextron evtx-baseline",
    "url": "https://github.com/NextronSystems/evtx-baseline",
    "licence": "Apache-2.0",
    "detail": "goodware evtx logs from trial Windows VMs (win2022 and win10 client) doing "
    "software installation and ordinary user activity, collected by Nextron with Sysmon and "
    "the default audit policy on",
}


def suite_windows_benign(data_dir: str, rules: List[Rule], prefix: str = "LH-WIN-",
                         name: str = "Windows false positives (benign corpus)",
                         skip: str = "", with_scan_metadata: bool = False) -> Dict:
    """Measure the false-positive rate of the Windows rule family on benign activity.

    Every event in this corpus is goodware, so every alert a Windows rule raises
    here is a false positive. The rate is reported per rule and for the family,
    over the same events the engine actually read.
    """
    root = os.path.join(data_dir, "raw", "evtx-baseline")
    windows_rules = [rule for rule in rules if rule.id.startswith(prefix)]
    files = sorted(glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True))
    excluded = [path for path in files if skip and skip in path]
    files = [path for path in files if not (skip and skip in path)]
    if not files:
        return {
            "name": name,
            "detail": "corpus not downloaded: run python datasets/fetch.py --only evtx-baseline",
            "precision": None,
            "recall": None,
            "f1": None,
            "events": 0,
            "alerts": 0,
            "alerts_per_1000_events": None,
            "per_rule": [],
        }

    if not windows_rules:
        return {
            "name": name,
            "detail": "no rules matched the %s prefix, so the scan is refused rather than "
            "cached as zero alerts" % prefix,
            "precision": None,
            "recall": None,
            "f1": None,
            "events": 0,
            "alerts": None,
            "alerts_per_1000_events": None,
            "per_rule": [],
        }

    # One pass over a million events does not fit in a short command, so each
    # file's result is cached and the scan resumes where it stopped. Delete the
    # cache to re-measure from scratch.
    #
    # The cache is keyed by the rule set as well as the file: a cached count is
    # only valid for the rules that produced it. Without the fingerprint, a run
    # with a different (or empty) rule set silently rewrote the numbers for
    # every later run.
    fingerprint = hashlib.sha256(
        json.dumps([rule.__dict__ for rule in windows_rules], sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    # The default prefix keeps the cache file it has always used, so the million-event
    # scan that produced the published Windows figure is not thrown away; any other
    # rule set gets its own cache, because a cached count is only valid for the rules
    # that produced it.
    cache_path = os.path.join(
        root, ".scan-cache.json" if prefix == "LH-WIN-"
        else ".scan-cache-%s.json" % prefix.strip("-").lower())
    cache: Dict[str, Dict] = {}
    if os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as handle:
                stored = json.load(handle)
        except (OSError, ValueError):
            stored = {}
        if isinstance(stored, dict) and stored.get("fingerprint") == fingerprint:
            cache = stored.get("files", {})

    events = 0
    alerts = 0
    per_file: Dict[str, Dict] = {}
    fired = Counter()
    fired_files = defaultdict(set)
    examples: List[Dict] = []
    scanned = 0
    for path in files:
        key = os.path.relpath(path, root)
        entry = cache.get(key)
        if entry is None:
            engine = Engine(windows_rules)
            count = 0
            file_alerts = []
            for event in parse_file(path, fmt="evtx"):
                count += 1
                engine.process(event)
            for alert in engine.run([]).alerts:
                file_alerts.append(
                    {
                        "rule": alert.rule_id,
                        "count": alert.count,
                        "entities": {k: v for k, v in alert.entities.items() if v},
                        "event_id": (alert.evidence[0].get("event_id") if alert.evidence else None),
                    }
                )
            entry = {"events": count, "alerts": file_alerts}
            cache[key] = entry
            with open_atomic(cache_path, "w", encoding="utf-8") as handle:
                json.dump({"fingerprint": fingerprint, "files": cache}, handle)
        scanned += 1
        if with_scan_metadata:
            per_file[key] = {"events": entry["events"],
                             "alerts": [alert["rule"] for alert in entry["alerts"]]}
        events += entry["events"]
        for alert in entry["alerts"]:
            alerts += 1
            fired[alert["rule"]] += 1
            fired_files[alert["rule"]].add(key)
            if len(examples) < 25:
                examples.append(dict(alert, file=key))

    per_rule = []
    for rule in windows_rules:
        hits = fired.get(rule.id, 0)
        per_rule.append(
            {
                "rule": rule.id,
                "title": rule.title,
                "severity": rule.severity,
                "alerts": hits,
                "files": len(fired_files.get(rule.id, ())),
                "events_per_alert": (events / hits) if hits else None,
            }
        )
    per_rule.sort(key=lambda item: (-item["alerts"], item["rule"]))

    result = {
        "name": name,
        "detail": "%d evtx files, %d events of ordinary Windows activity from %s (%s). Every alert "
        "raised on this corpus is a false positive by construction: %d alerts, %.2f per 1,000 events, "
        "%d of %d Windows rules fired."
        % (
            len(files),
            events,
            WINDOWS_BENIGN_SOURCE["name"],
            WINDOWS_BENIGN_SOURCE["licence"],
            alerts,
            (1000.0 * alerts / events) if events else 0.0,
            sum(1 for item in per_rule if item["alerts"]),
            len(windows_rules),
        ),
        "precision": None,
        "recall": None,
        "f1": None,
        "source": WINDOWS_BENIGN_SOURCE,
        "events": events,
        "files": len(files),
        "alerts": alerts,
        "alerts_per_1000_events": round(1000.0 * alerts / events, 2) if events else None,
        "rules_in_family": len(windows_rules),
        "rules_fired": sum(1 for item in per_rule if item["alerts"]),
        "per_rule": per_rule,
        "examples": examples,
    }
    if with_scan_metadata:
        # Off by default, and that matters: eval/results.json is compared field by
        # field against a fresh run, so an extra key here turns CI red for a rule set
        # whose numbers did not change. The scoring script asks for it, because a
        # partial scan has to be visible in its own output.
        result["files_scanned"] = scanned
        result["files_total"] = len(files)
        result["files_excluded"] = [os.path.relpath(path, root) for path in excluded]
        result["per_file"] = per_file
    return result


def suite_attack_holdout(data_dir: str, rules: List[Rule]) -> Dict:
    """The same coverage question, on captures no rule was written against.

    ``datasets/fetch.py`` downloads these from splunk/attack_data, one capture
    per technique, and ``tests/test_holdout.py`` fails if a rule starts mapping
    to one of them: a technique stops being held out the moment a rule targets
    it, so the number can only be improved by writing detections that generalise
    rather than by adding a rule for the capture.
    """
    directory = os.path.join(data_dir, "holdout")
    assert_pinned(directory, data_dir)
    rows = []
    totals = Counter()
    for path in sorted(glob.glob(os.path.join(directory, "*.log"))):
        label = os.path.basename(path).replace(".log", "")
        match = re.match(r"(T\d{4}(?:\.\d{3})?)", label)
        technique = match.group(1) if match else label
        engine = Engine(rules)
        events = 0
        for event in parse_file(path, fmt="windows"):
            events += 1
            engine.process(event)
        detected_techniques = sorted({entry["id"] for alert in engine.result.alerts for entry in alert.mitre})
        detected = any(
            entry == technique or entry.startswith(technique + ".") or technique.startswith(entry + ".")
            for entry in detected_techniques
        )
        totals["scenarios"] += 1
        totals["detected"] += 1 if detected else 0
        totals["events"] += events
        totals["alerts"] += len(engine.result.alerts)
        rows.append(
            {
                "technique": technique,
                "name": "held out (no rule targets it)",
                "scenario": label,
                "events": events,
                "alerts": len(engine.result.alerts),
                "detected_techniques": detected_techniques,
                "detected": detected,
                "evaluable": True,
            }
        )
    coverage = totals["detected"] / totals["scenarios"] if totals["scenarios"] else 0.0
    return {
        "name": "Held-out ATT&CK techniques (no rule written for them)",
        # The same totals the detail line prints, as fields: a page that says
        # "31 alerts over 153,824 events" needs something to cite, and a sentence
        # inside a detail string is not a source a figure can be resolved from.
        "counts": {
            "scenarios": totals["scenarios"],
            "detected": totals["detected"],
            "events": totals["events"],
            "alerts": totals["alerts"],
        },
        "detail": "%d techniques, %d events, %d alerts, coverage %d/%d"
        % (totals["scenarios"], totals["events"], totals["alerts"], totals["detected"], totals["scenarios"]),
        "precision": None,
        "recall": round(coverage, 4),
        "f1": None,
        "coverage": round(coverage, 4),
        "alerts_per_1000_events": round(1000.0 * totals["alerts"] / totals["events"], 2) if totals["events"] else None,
        "scenarios": rows,
    }


def _pinned(data_dir: str) -> Optional[set]:
    """The capture paths datasets/manifest.json pins, or None without one."""
    path = os.path.join(data_dir, "manifest.json")
    try:
        with open(path, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        return None
    return {entry.get("path") for entry in manifest.get("files", [])}


def assert_pinned(directory: str, data_dir: str) -> None:
    """Refuse a capture the manifest does not describe.

    A corpus is what the manifest says it is. A capture that happens to be
    sitting in the directory is not part of it: on 23 Dec 2026 three unpinned
    captures left over from earlier work turned a clean re-run of the ATT&CK
    suite into 16 scenarios and 15 evaluable instead of 13 and 12, which would
    have republished "15 of 15" and 65 alerts from a corpus nobody had defined.
    The failure is loud on purpose: the file is named, the manifest is named,
    and the two ways out are named.
    """
    pinned = _pinned(data_dir)
    if pinned is None:
        return
    kind = os.path.basename(directory.rstrip(os.sep))
    stray = [
        path
        for path in sorted(glob.glob(os.path.join(directory, "*.log")))
        if "%s/%s" % (kind, os.path.basename(path)) not in pinned
    ]
    if not stray:
        return
    names = ", ".join(os.path.basename(path) for path in stray)
    raise ValueError(
        "%s is not pinned in %s. A capture the manifest does not describe cannot "
        "be scored as part of the corpus: either add it to the manifest with its "
        "hash and its own measurement, or move it out of %s. Refusing to run."
        % (names, os.path.join(data_dir, "manifest.json"), kind)
    )


def suite_attack(data_dir: str, rules: List[Rule]) -> Dict:
    directory = os.path.join(data_dir, "attack")
    assert_pinned(directory, data_dir)
    rows = []
    totals = Counter()
    for path in sorted(glob.glob(os.path.join(directory, "*.log"))):
        label = os.path.basename(path).replace(".log", "")
        # A capture directory can carry a suffix (T1003.001-sysmon). The
        # technique is the leading ID; comparing the whole name against the
        # detected technique IDs silently scored those captures as misses.
        match = re.match(r"(T\d{4}(?:\.\d{3})?)", label)
        technique = match.group(1) if match else label
        fmt = "auditd" if technique.startswith("T1003.008") else "windows"
        engine = Engine(rules)
        event_ids = Counter()
        events = 0
        first_event = None
        for event in parse_file(path, fmt=fmt):
            events += 1
            if event.ts is not None and (first_event is None or event.ts < first_event):
                first_event = event.ts
            event_ids[event.fields.get("event_id")] += 1
            engine.process(event)
        detected_techniques = sorted({entry["id"] for alert in engine.result.alerts for entry in alert.mitre})
        expected = SCENARIO_EXPECTED_EVENTS.get(technique, [])
        present = [code for code in expected if event_ids.get(code)]
        evaluable = bool(present) if expected else events > 0
        detected = any(
            entry == technique or entry.startswith(technique + ".") or technique.startswith(entry + ".")
            for entry in detected_techniques
        )
        totals["scenarios"] += 1
        totals["evaluable"] += 1 if evaluable else 0
        totals["detected"] += 1 if (evaluable and detected) else 0
        totals["events"] += events
        totals["alerts"] += len(engine.result.alerts)
        rows.append(
            {
                "technique": technique,
                "scenario": label,
                "name": SCENARIO_NAMES.get(technique, ""),
                "events": events,
                "alerts": len(engine.result.alerts),
                "priorities": dict(Counter(alert.priority for alert in engine.result.alerts)),
                "first_event": first_event.isoformat() if first_event else None,
                "detected_techniques": detected_techniques,
                "expected_event_ids": expected,
                "expected_present": present,
                "evaluable": evaluable,
                "detected": bool(evaluable and detected),
            }
        )
    recall = totals["detected"] / totals["evaluable"] if totals["evaluable"] else 0.0
    return {
        "name": "MITRE ATT&CK captures (technique coverage)",
        "detail": "%d scenarios, %d evaluable, %d events, %d alerts"
        % (totals["scenarios"], totals["evaluable"], totals["events"], totals["alerts"]),
        "precision": None,
        "recall": round(recall, 4),
        "f1": None,
        "coverage": round(recall, 4),
        "scenarios": rows,
        "alerts_per_1000_events": round(1000.0 * totals["alerts"] / totals["events"], 1) if totals["events"] else 0.0,
        "counts": dict(totals),
    }
