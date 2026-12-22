"""Parser registry and format sniffing.

Each parser turns one line (or one raw HTTP request block) into a normalised
:class:`loghawk.model.Event`. Parsers never guess a field they cannot read:
unknown values stay empty rather than being invented.
"""
from __future__ import annotations

import os
from typing import Callable, Dict, Iterator, List, Optional

from ..model import Event

# name -> callable(path, **kwargs) -> iterator of Event
PARSERS: Dict[str, Callable[..., Iterator[Event]]] = {}


def register(name: str):
    def _wrap(fn):
        PARSERS[name] = fn
        return fn

    return _wrap


def _load():
    # Importing the modules registers their parsers.
    from . import auditd, hdfs, sshd, syslog, weblog, windows  # noqa: F401


def available() -> List[str]:
    _load()
    return sorted(PARSERS)


def get(name: str) -> Callable[..., Iterator[Event]]:
    _load()
    if name not in PARSERS:
        raise KeyError(
            "unknown log format %r (known: %s)" % (name, ", ".join(available()))
        )
    return PARSERS[name]


def sniff(path: str) -> str:
    """Best-effort format detection from the first few lines of a file."""
    _load()
    head: List[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for _ in range(40):
            line = handle.readline()
            if not line:
                break
            head.append(line)
    blob = "".join(head)
    lower = os.path.basename(path).lower()

    if "<Event" in blob and ("EventID" in blob or "Provider Name" in blob):
        return "windows"
    if "EventCode=" in blob or ("EventID=" in blob and "ComputerName=" in blob):
        return "windows"
    if head and head[0].lstrip().startswith("LineId,") or "EventTemplate" in blob:
        return "hdfs"
    if "sshd[" in blob or "Failed password for" in blob or "Accepted publickey" in blob:
        return "sshd"
    if 'type=EXECVE' in blob or "type=USER_CMD" in blob or "audit(" in blob:
        return "auditd"
    if " HTTP/1." in blob and ('"GET ' in blob or '"POST ' in blob or blob.startswith(("GET ", "POST "))):
        return "weblog"
    if "combined" in lower or "access.log" in lower:
        return "weblog"
    if "secure" in lower or "auth.log" in lower:
        return "syslog"
    return "syslog"


def parse_file(path: str, fmt: str = "auto", **kwargs) -> Iterator[Event]:
    if fmt == "auto":
        fmt = sniff(path)
    return get(fmt)(path, **kwargs)
