"""LogHub HDFS parser.

Two input shapes:

* the structured CSV produced by the LogHub template miner
  (``LineId,Date,Time,Pid,Level,Component,Content,EventId,EventTemplate``)
* the raw HDFS block log lines.

Every event keeps its ``block_id`` when one is present, which is what the
anomaly baseline groups on.
"""
from __future__ import annotations

import csv
import re
from datetime import datetime
from typing import Iterator, Optional

from ..model import Event
from . import register

BLOCK_RE = re.compile(r"(blk_-?\d+)")
RAW_RE = re.compile(
    r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+(?P<level>\w+)\s+(?P<component>[^:]+):\s*(?P<content>.*)$"
)


@register("hdfs")
def parse_hdfs(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        first = handle.readline()
        handle.seek(0)
        if first.startswith("LineId,"):
            for row in csv.DictReader(handle):
                # A truncated row leaves DictReader's restval as None, and a None
                # content crashed the regex and took the whole file down with it.
                content = row.get("Content") or ""
                if not content.strip():
                    continue
                block = BLOCK_RE.search(content)
                ts = None
                try:
                    ts = datetime.strptime((row.get("Date") or "") + (row.get("Time") or ""), "%y%m%d%H%M%S")
                except ValueError:
                    ts = None
                yield Event(
                    seq=int(row.get("LineId") or 0) if str(row.get("LineId") or "").isdigit() else 0,
                    ts=ts,
                    source="hdfs",
                    host="hdfs",
                    event_type="hdfs_log",
                    service=row.get("Component") or "",
                    message=content[:400],
                    raw=content,
                    dataset=name,
                    fields={
                        "level": row.get("Level") or "",
                        "component": row.get("Component") or "",
                        "template": row.get("EventTemplate", ""),
                        "event_id": row.get("EventId", ""),
                        "block_id": block.group(1) if block else "",
                        "pid": row.get("Pid", ""),
                    },
                )
            return

        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            match = RAW_RE.match(line)
            block = BLOCK_RE.search(line)
            fields = {"block_id": block.group(1) if block else "", "template": ""}
            ts = None
            component = ""
            if match:
                component = match.group("component").strip()
                fields["level"] = match.group("level")
                fields["component"] = component
                try:
                    ts = datetime.strptime(match.group("date") + match.group("time"), "%y%m%d%H%M%S")
                except ValueError:
                    ts = None
            yield Event(
                seq=idx,
                ts=ts,
                source="hdfs",
                host="hdfs",
                event_type="hdfs_log",
                service=component,
                message=line[:400],
                raw=line,
                dataset=name,
                fields=fields,
            )
