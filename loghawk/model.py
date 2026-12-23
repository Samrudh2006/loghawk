"""Core data model: events, alerts and incidents.

Everything in LogHawk is a plain dataclass so the engine stays dependency free
and a run can be serialised to JSON without a schema layer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

# Base risk weight per severity. Confidence and volume adjust these in scoring.py.
SEVERITY_BASE = {
    "critical": 90,
    "high": 70,
    "medium": 50,
    "low": 30,
    "info": 10,
}

PRIORITY_BANDS = [
    (80, "P1"),
    (60, "P2"),
    (40, "P3"),
    (0, "P4"),
]


def priority_for(risk: float) -> str:
    for floor, name in PRIORITY_BANDS:
        if risk >= floor:
            return name
    return "P4"


@dataclass
class Event:
    """A normalised log record."""

    seq: int = 0
    ts: Optional[datetime] = None
    source: str = ""          # sshd | syslog | weblog | windows | auditd | hdfs
    host: str = ""
    event_type: str = ""      # auth_failure | http_request | process_create | ...
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    service: str = ""
    status: str = ""
    message: str = ""
    raw: str = ""
    dataset: str = ""
    sensor: str = ""
    fields: Dict[str, Any] = field(default_factory=dict)

    def flat(self) -> Dict[str, Any]:
        """Flattened view used by the rule matcher."""
        out: Dict[str, Any] = {
            "source": self.source,
            "host": self.host,
            "event_type": self.event_type,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "service": self.service,
            "status": self.status,
            "message": self.message,
            "dataset": self.dataset,
            "sensor": self.sensor,
            "ts": self.ts.isoformat() if self.ts else None,
        }
        for key, value in self.fields.items():
            if key not in out:
                out[key] = value
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts.isoformat() if self.ts else None,
            "source": self.source,
            "host": self.host,
            "event_type": self.event_type,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "service": self.service,
            "status": self.status,
            "message": self.message,
            "raw": self.raw,
            "dataset": self.dataset,
            "sensor": self.sensor,
            "fields": self.fields,
        }


@dataclass
class Alert:
    """One rule firing, after scoring."""

    alert_id: str
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: float
    risk: float
    priority: str
    ts: Optional[datetime]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    count: int
    entities: Dict[str, str]
    mitre: List[Dict[str, str]]
    evidence: List[Dict[str, Any]]
    false_positives: List[str] = field(default_factory=list)
    response: List[str] = field(default_factory=list)
    data_source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "risk": round(self.risk, 1),
            "priority": self.priority,
            "ts": self.ts.isoformat() if self.ts else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "count": self.count,
            "entities": self.entities,
            "mitre": self.mitre,
            "evidence": self.evidence,
            "false_positives": self.false_positives,
            "response": self.response,
            "data_source": self.data_source,
        }


@dataclass
class Incident:
    """Correlated alerts that describe one thing happening."""

    incident_id: str
    title: str
    severity: str
    priority: str
    risk: float
    alerts: List[Alert]
    entities: Dict[str, str]
    techniques: List[str]
    tactics: List[str]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    event_count: int
    data_sources: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "priority": self.priority,
            "risk": round(self.risk, 1),
            "entities": self.entities,
            "techniques": self.techniques,
            "tactics": self.tactics,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_count": self.event_count,
            "data_sources": self.data_sources,
            "alerts": [a.to_dict() for a in self.alerts],
        }
