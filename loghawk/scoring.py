"""Risk scoring.

A rule says how bad the behaviour is (severity) and how sure it is
(confidence). Scoring turns that into a 0-100 risk number that also accounts
for volume, asset value and how many distinct entities are involved, so an
analyst can sort a queue without reading every alert first.
"""
from __future__ import annotations

import math
from typing import Dict, Optional

from .model import SEVERITY_BASE, priority_for

# Default asset weights. Override per host or subnet in the config file.
DEFAULT_ASSET_WEIGHTS: Dict[str, float] = {
    "domain_controller": 1.25,
    "database": 1.15,
    "jump_host": 1.15,
    "workstation": 1.0,
    "honeypot": 0.6,
}


def volume_bonus(count: int) -> float:
    """More events behind an alert mean more confidence, but with a cap."""
    if count <= 1:
        return 0.0
    return min(10.0, 2.0 * math.log2(count))


def score(
    severity: str,
    confidence: float,
    count: int = 1,
    asset_weight: float = 1.0,
    distinct_entities: int = 1,
) -> float:
    base = SEVERITY_BASE.get(severity.lower(), 30)
    risk = base * max(0.0, min(1.0, confidence))
    risk += volume_bonus(count)
    if distinct_entities > 1:
        risk += min(8.0, 2.0 * math.log2(distinct_entities))
    risk *= asset_weight
    return round(min(100.0, risk), 1)


def asset_weight(host: str, weights: Optional[Dict[str, float]] = None) -> float:
    weights = weights or {}
    if not host:
        return 1.0
    lowered = host.lower()
    for key, value in weights.items():
        if key in lowered:
            return float(value)
    return 1.0


def priority(risk: float) -> str:
    return priority_for(risk)
