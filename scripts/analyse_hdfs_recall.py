#!/usr/bin/env python3
"""Why HDFS recall is 0.49, and what was tried that did not raise it.

The suite reports f1 0.66 on the untouched test split. This asks the two questions
that number invites: are the missed anomalies distinguishable at all by the signals
this model has, and does a sequence-aware model do better than a bag of templates?

Everything here is measured on the same splits the suite uses: the model and the
threshold are fitted on training-normal blocks, the operating point is chosen on
the validation split, and every number quoted as a result is from the test split.
Two candidate improvements are tested and both are reported whether they win or
lose, because a model change reported only when it wins is not a measurement.

    python3 scripts/analyse_hdfs_recall.py --write
    python3 scripts/analyse_hdfs_recall.py --check
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "results", "hdfs-recall.json")
DATA = os.path.join(ROOT, "datasets", "raw", "hdfs")


def blocks():
    from eval.suites import split_bucket
    from loghawk import template_baseline
    from loghawk.parsers import parse_file

    labels = {}
    with open(os.path.join(DATA, "anomaly_label.csv"), encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            labels[row["BlockId"]] = row["Label"]
    grouped = template_baseline.group_blocks(
        parse_file(os.path.join(DATA, "HDFS_100k.log_structured.csv"), fmt="hdfs"))
    for key, block in grouped.items():
        block.label = labels.get(key)
    labelled = [block for block in grouped.values() if block.label]
    train = [b for b in labelled if split_bucket(b.key) == "train" and b.label == "Normal"]
    validation = [b for b in labelled if split_bucket(b.key) == "validation"]
    test = [b for b in labelled if split_bucket(b.key) == "test"]
    return labelled, train, validation, test


def evaluate(blocks_, threshold: float, unseen_limit: int = 0) -> dict:
    tp = fp = fn = tn = 0
    for block in blocks_:
        predicted = block.unseen > unseen_limit or block.surprise > threshold
        actual = block.label == "Anomaly"
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(f1, 3)}


class Bigram:
    """Template-order model with backoff, the sequence-aware candidate."""

    def __init__(self, smoothing: float = 0.1) -> None:
        self.pairs: Counter = Counter()
        self.first: Counter = Counter()
        self.uni: Counter = Counter()
        self.total = 0
        self.smoothing = smoothing

    def train(self, sequences) -> "Bigram":
        for sequence in sequences:
            for left, right in zip(sequence, sequence[1:]):
                self.pairs[(left, right)] += 1
                self.first[left] += 1
            for template in sequence:
                self.uni[template] += 1
                self.total += 1
        return self

    def score(self, sequence) -> float:
        if len(sequence) < 2:
            return 0.0
        vocab = max(1, len(self.uni))
        total = 0.0
        for left, right in zip(sequence, sequence[1:]):
            uni = (self.uni.get(right, 0) + self.smoothing) / (
                self.total + self.smoothing * vocab)
            denom = self.first.get(left, 0) + self.smoothing * vocab
            bi = (self.pairs.get((left, right), 0) + self.smoothing * uni * vocab) / denom
            total += -math.log(max(bi, 1e-12))
        return total / (len(sequence) - 1)


IP_RE = __import__("re").compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
BLOCK_RE = __import__("re").compile(r"blk_-?\d+")


def content_features(block) -> dict:
    """What the parameters inside a block's messages look like.

    Shape and order were the first two candidates; this is the third, the one the
    analysis page said was left. It reads the values a template masks out: the
    addresses, the block ids, the components, the processes.
    """
    addresses, blocks, components, processes = set(), set(), set(), set()
    levels: Counter = Counter()
    for event in block.events:
        text = str(event.fields.get("content") or event.message or "")
        addresses.update(IP_RE.findall(text))
        blocks.update(BLOCK_RE.findall(text))
        components.add(str(event.fields.get("component") or ""))
        processes.add(str(event.fields.get("pid") or ""))
        levels[str(event.fields.get("level") or "")] += 1
    count = max(1, len(block.events))
    return {
        "distinct_addresses": len(addresses),
        "distinct_block_ids": len(blocks),
        "distinct_components": len(components),
        "distinct_pids": len(processes),
        "addresses_per_event": len(addresses) / count,
        "warn_share": levels.get("WARN", 0) / count,
    }


def measure() -> dict:
    from loghawk import template_baseline

    labelled, train, validation, test = blocks()
    model = template_baseline.TemplateModel().train([b.templates for b in train])
    for block in labelled:
        block.surprise, block.unseen, block.rare = model.score(block.templates)
    train_surprise = [b.surprise for b in train]

    published = template_baseline.percentile(train_surprise, 99)
    curve = []
    chosen = None
    for pct in (90, 92, 94, 95, 96, 97, 98, 99):
        threshold = template_baseline.percentile(train_surprise, pct)
        row = {"percentile": pct, "threshold": round(threshold, 4),
               "validation": evaluate(validation, threshold),
               "test": evaluate(test, threshold)}
        curve.append(row)
        if chosen is None or row["validation"]["f1"] > chosen["validation"]["f1"]:
            chosen = row

    missed = [b for b in test
              if b.label == "Anomaly" and not (b.unseen > 0 or b.surprise > published)]
    missed_no_unseen = sum(1 for b in missed if b.unseen == 0)
    lengths = Counter(len(b.templates) for b in missed)
    normal_lengths = Counter(len(b.templates) for b in test if b.label == "Normal")

    bigram = Bigram().train([b.templates for b in train])
    for block in labelled:
        block.bigram = bigram.score(block.templates)
    validation_bigram = [b.bigram for b in validation if b.label == "Normal"]
    order_rows = []
    for pct in (95, 97, 99, 99.5):
        limit = template_baseline.percentile(validation_bigram, pct)
        tp = fp = fn = tn = 0
        for block in test:
            predicted = block.unseen > 0 or block.surprise > published or block.bigram > limit
            actual = block.label == "Anomaly"
            if predicted and actual:
                tp += 1
            elif predicted and not actual:
                fp += 1
            elif not predicted and actual:
                fn += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        order_rows.append({
            "percentile": pct, "threshold": round(limit, 4),
            "test": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                     "precision": round(precision, 3), "recall": round(recall, 3),
                     "f1": round(2 * precision * recall / (precision + recall), 3)
                     if precision + recall else 0.0},
        })

    # Candidate 2: the content of the parameters the templates mask out.
    features = {block.key: content_features(block) for block in labelled}
    validation_normal = [features[b.key] for b in validation if b.label == "Normal"]
    content_rows = []
    for name in ("distinct_addresses", "distinct_block_ids", "distinct_components",
                 "distinct_pids", "addresses_per_event", "warn_share"):
        for pct in (99, 99.5):
            values = sorted(row[name] for row in validation_normal)
            limit = values[min(len(values) - 1, int(pct / 100.0 * len(values)))]
            tp = fp = fn = tn = 0
            for block in test:
                predicted = (block.unseen > 0 or block.surprise > published
                             or features[block.key][name] > limit)
                actual = block.label == "Anomaly"
                if predicted and actual:
                    tp += 1
                elif predicted and not actual:
                    fp += 1
                elif not predicted and actual:
                    fn += 1
                else:
                    tn += 1
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            content_rows.append({
                "feature": name, "percentile": pct, "threshold": round(limit, 4),
                "test": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                         "precision": round(precision, 3), "recall": round(recall, 3),
                         "f1": round(2 * precision * recall / (precision + recall), 3)
                         if precision + recall else 0.0},
            })
    return {
        "source": "datasets/raw/hdfs, the same splits eval/suites.py uses",
        "blocks": {"labelled": len(labelled), "train_normal": len(train),
                   "validation": len(validation), "test": len(test)},
        "published": {"percentile": 99, "threshold": round(published, 4),
                      "test": evaluate(test, published)},
        "chosen_on_validation": chosen,
        "curve": curve,
        "misses": {
            "count": len(missed),
            "with_no_unseen_template": missed_no_unseen,
            # String keys: JSON turns integer keys into strings on the way out, and a
            # file that does not compare equal to its own measurement fails --check.
            "length_histogram": {str(k): v for k, v in sorted(lengths.items())},
            "normal_length_histogram": {str(k): v for k, v in sorted(normal_lengths.items())},
        },
        "parameter_content": {
            "what": "counts of the values the templates mask out: addresses, block ids, "
                    "components, processes, warning share",
            "rows": content_rows,
            "best_test_f1": max(row["test"]["f1"] for row in content_rows) if content_rows else None,
            "published_test_f1": evaluate(test, published)["f1"],
        },
        "sequence_model": {
            "what": "template-order bigram with backoff, added to the published signals",
            "rows": order_rows,
            "best_test_f1": max(row["test"]["f1"] for row in order_rows) if order_rows else None,
            "published_test_f1": evaluate(test, published)["f1"],
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    if not os.path.exists(DATA):
        # Exit 3 is the fleet's "cannot decide", and the sweep reads the reason from a
        # stdout line beginning "skip ". Printed to stderr without the prefix it was a
        # skip nobody could see: check_all counted the guard as skipped with the reason
        # "no reason given", and the audit could not tell it from a guard that broke.
        print("skip the HDFS corpus is not downloaded: python3 datasets/fetch.py --only hdfs")
        return 3
    measured = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/hdfs-recall.json is missing; run --write", file=sys.stderr)
            return 1
        with open(OUT, encoding="utf-8") as handle:
            recorded = json.load(handle)
        if recorded != measured:
            print("results/hdfs-recall.json does not match a fresh measurement", file=sys.stderr)
            return 1
        print("results/hdfs-recall.json matches a fresh measurement")
        return 0
    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        json.dump(measured, handle, indent=2)
        handle.write("\n")
    print("wrote results/hdfs-recall.json: published test f1 %.3f, validation prefers p%d "
          "(test f1 %.3f); %d of %d misses have no unseen template; best sequence-model f1 %.3f"
          % (measured["published"]["test"]["f1"], measured["chosen_on_validation"]["percentile"],
             measured["chosen_on_validation"]["test"]["f1"],
             measured["misses"]["with_no_unseen_template"], measured["misses"]["count"],
             measured["sequence_model"]["best_test_f1"] or 0.0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
