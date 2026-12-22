"""Parser registry and format sniffing.

Each parser turns one line (or one raw HTTP request block) into a normalised
:class:`loghawk.model.Event`. Parsers never guess a field they cannot read:
unknown values stay empty rather than being invented.
"""
from __future__ import annotations

import os
import re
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


class UnknownFormat(ValueError):
    """Raised when a file matches no known shape and no format was given.

    Guessing a format here is worse than stopping: a misidentified file parses
    to zero events, and zero events reads like a clean host rather than a
    failed read. Callers get the shapes that were tried so the fix is obvious.
    """

    def __init__(self, path: str, sample: str, shapes: List[str]):
        self.path = path
        self.sample = sample
        self.shapes = shapes
        super().__init__(
            "cannot identify the log format of %s: no parser shape matched.\n"
            "  shapes tried: %s\n"
            "  first line:   %r\n"
            "  nothing was parsed, so a zero-alert result here would mean nothing.\n"
            "  pass --format <name> if you know what this file is."
            % (path, ", ".join(shapes), sample)
        )


def _head(path: str, lines: int = 40) -> List[str]:
    head: List[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for _ in range(lines):
            line = handle.readline()
            if not line:
                break
            head.append(line)
    return head


# A syslog line carries a syslog timestamp and a host: "Dec 10 06:55:46 host ..."
# or "2024-01-01T00:00:00+00:00 host ...". Matching that shape is detection, not
# the blind fallback that used to turn any file into a silent empty run.
_SYSLOG_LINE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)\s+\S+\s+\S+"
)


def sniff(path: str) -> Optional[str]:
    """Format detection from the first lines of a file, or None if nothing matches."""
    _load()
    head = _head(path)
    blob = "".join(head)
    lower = os.path.basename(path).lower()

    if lower.endswith(".evtx") or blob[:8] == "ElfFile\x00":
        return "evtx"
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
    first = next((line for line in head if line.strip()), "")
    if _SYSLOG_LINE.match(first):
        return "syslog"
    # No blind fallback: an unrecognised file must fail loudly rather than be
    # parsed as syslog and produce a clean-looking empty run.
    return None


def parse_file(path: str, fmt: str = "auto", **kwargs) -> Iterator[Event]:
    if fmt == "auto":
        detected = sniff(path)
        if detected is None:
            head = _head(path, 1)
            raise UnknownFormat(path, head[0].rstrip("\n") if head else "", available())
        fmt = detected
    return get(fmt)(path, **kwargs)
