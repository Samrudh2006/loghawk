"""The HDFS template model: the anomaly baseline the evaluation scores.

This is not a detection rule and it is not the per-host baseline in
``loghawk.baseline``. It learns which message templates normal activity produces
and scores a unit of work (an HDFS block) by two signals:

* **unseen templates** - a message shape that never appeared in normal training
  data. On HDFS this is the strongest single signal: an anomalous block usually
  carries an exception or a retry path that healthy blocks do not.
* **mean surprise** - the average negative log probability of the block's
  templates under the normal model, which catches blocks built from familiar
  templates in an unusual proportion.

Templates come from the dataset when it ships them (LogHub structured CSV) and
from a light token masker otherwise. ``eval/suites.py`` is its only caller: the
HDFS suite is a measurement of this model, not a rule an analyst runs, which is
why it lives here rather than in the engine's rule path.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .model import Event

NUM_RE = re.compile(r"\b\d+\b")
HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
BLOCK_RE = re.compile(r"blk_-?\d+")


def mask(message: str) -> str:
    """Collapse variable parts of a message so equal shapes compare equal."""
    text = BLOCK_RE.sub("<blk>", message)
    text = IP_RE.sub("<ip>", text)
    text = HEX_RE.sub("<hex>", text)
    text = NUM_RE.sub("<num>", text)
    return " ".join(text.split())[:200]


@dataclass
class Block:
    key: str
    templates: List[str] = field(default_factory=list)
    events: List[Event] = field(default_factory=list)
    label: Optional[str] = None
    surprise: float = 0.0
    unseen: int = 0
    rare: int = 0


def group_blocks(events: Iterable[Event], key_field: str = "block_id") -> Dict[str, Block]:
    blocks: Dict[str, Block] = {}
    for event in events:
        key = str(event.fields.get(key_field) or "")
        if not key:
            continue
        block = blocks.setdefault(key, Block(key=key))
        template = event.fields.get("template") or mask(event.message)
        block.templates.append(template)
        block.events.append(event)
    return blocks


class TemplateModel:
    """Unigram template model with Laplace smoothing plus a rarity counter."""

    def __init__(self, smoothing: float = 0.1, rare_below: int = 3) -> None:
        self.counts: Counter = Counter()
        self.total = 0
        self.smoothing = smoothing
        self.rare_below = rare_below

    def train(self, sequences: Iterable[Sequence[str]]) -> "TemplateModel":
        for sequence in sequences:
            for template in sequence:
                self.counts[template] += 1
                self.total += 1
        return self

    @property
    def vocabulary(self) -> int:
        return max(1, len(self.counts))

    def logprob(self, template: str) -> float:
        count = self.counts.get(template, 0)
        return math.log(
            (count + self.smoothing) / (self.total + self.smoothing * self.vocabulary)
        )

    def score(self, sequence: Sequence[str]) -> Tuple[float, int, int]:
        """Return (mean surprise, unseen template count, rare template count)."""
        if not sequence:
            return 0.0, 0, 0
        unseen = sum(1 for template in sequence if template not in self.counts)
        rare = sum(1 for template in sequence if 0 < self.counts.get(template, 0) <= self.rare_below)
        surprise = -sum(self.logprob(template) for template in sequence) / len(sequence)
        return surprise, unseen, rare


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def predict(block: Block, threshold: float, unseen_limit: int = 0) -> bool:
    return block.unseen > unseen_limit or block.surprise > threshold


def evaluate(blocks: Sequence[Block], threshold: float, unseen_limit: int = 0) -> Dict[str, float]:
    tp = fp = fn = tn = 0
    for block in blocks:
        if block.label is None:
            continue
        predicted = predict(block, threshold, unseen_limit)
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
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "threshold": round(threshold, 4),
        "unseen_limit": unseen_limit,
    }
