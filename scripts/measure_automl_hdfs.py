"""Does an AutoML classifier beat the HDFS template baseline? Measured, not argued.

The baseline scores an HDFS block by unseen templates and mean surprise, with the
alerting threshold at the 99th percentile of training-normal surprise. This fits
AutoGluon Tabular on the same split and reports both, so "we tried a modern model and it
did not help" is a number rather than a claim.

    pip install "autogluon.tabular"          # not a dependency of this package
    python scripts/measure_automl_hdfs.py --data datasets --time-limit 120

Two feature sets are tried: the template-count vector plus the baseline's own three
signals, and the template-count vector alone. The second matters - if AutoGluon needed
the baseline's signals to match it, the comparison would be circular.

Requires the HDFS corpus under datasets/raw/hdfs (see eval/run_eval.py).
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from eval.suites import split_bucket  # noqa: E402
from loghawk import template_baseline  # noqa: E402
from loghawk.parsers import parse_file  # noqa: E402


def load(data: str):
    directory = os.path.join(data, "raw", "hdfs")
    labels = {}
    with open(os.path.join(directory, "anomaly_label.csv"), encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            labels[row["BlockId"]] = row["Label"]
    blocks = template_baseline.group_blocks(
        parse_file(os.path.join(directory, "HDFS_100k.log_structured.csv"), fmt="hdfs"))
    for key, block in blocks.items():
        block.label = labels.get(key)
    return [block for block in blocks.values() if block.label]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="datasets")
    parser.add_argument("--time-limit", type=int, default=120)
    args = parser.parse_args()

    import pandas as pd
    from autogluon.tabular import TabularPredictor

    labelled = load(args.data)
    train_normal = [b for b in labelled if split_bucket(b.key) == "train" and b.label == "Normal"]
    test = [b for b in labelled if split_bucket(b.key) == "test"]
    print("blocks %d, train normal %d, test %d (%d anomalous)"
          % (len(labelled), len(train_normal), len(test),
             sum(1 for b in test if b.label != "Normal")))

    model = template_baseline.TemplateModel().train([b.templates for b in train_normal])
    for block in labelled:
        block.surprise, block.unseen, block.rare = model.score(block.templates)
    threshold = template_baseline.percentile([b.surprise for b in train_normal], 99)
    baseline = template_baseline.evaluate(test, threshold)
    print("template baseline: precision %.4f recall %.4f f1 %.4f"
          % (baseline["precision"], baseline["recall"], baseline["f1"]))

    vocab = [t for t, _ in Counter(t for b in train_normal for t in b.templates).most_common(40)]

    def frame(blocks, with_signals: bool):
        rows = []
        for block in blocks:
            counts = Counter(block.templates)
            row = [counts.get(t, 0) for t in vocab] + [len(block.templates)]
            if with_signals:
                row += [block.surprise, float(block.unseen), float(block.rare)]
            rows.append(row)
        columns = ["t%d" % i for i in range(len(vocab))] + ["n_templates"]
        if with_signals:
            columns += ["surprise", "unseen", "rare"]
        frame_ = pd.DataFrame(rows, columns=columns)
        frame_["label"] = [0 if b.label == "Normal" else 1 for b in blocks]
        return frame_

    train_all = [b for b in labelled if split_bucket(b.key) in ("train", "validation")]
    for with_signals in (True, False):
        train_frame, test_frame = frame(train_all, with_signals), frame(test, with_signals)
        started = time.time()
        predictor = TabularPredictor(label="label", eval_metric="f1", verbosity=0).fit(
            train_frame, presets="medium_quality", time_limit=args.time_limit,
            ag_args_fit={"num_cpus": 1})
        probability = predictor.predict_proba(test_frame)[1].values
        truth = test_frame["label"].values
        best = None
        for cut in (0.3, 0.5, 0.7):
            guess = (probability >= cut).astype(int)
            tp = int(((guess == 1) & (truth == 1)).sum())
            fp = int(((guess == 1) & (truth == 0)).sum())
            fn = int(((guess == 0) & (truth == 1)).sum())
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
            if best is None or f1 > best[3]:
                best = (cut, precision, recall, f1, tp, fp, fn)
        print("autogluon (%s signals): cut %.1f precision %.4f recall %.4f f1 %.4f "
              "(tp %d fp %d fn %d) in %.1fs"
              % ("with" if with_signals else "without", best[0], best[1], best[2], best[3],
                 best[4], best[5], best[6], time.time() - started))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
