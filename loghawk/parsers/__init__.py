"""Parser registry and format sniffing.

Each parser turns one line (or one raw HTTP request block) into a normalised
:class:`loghawk.model.Event`. Parsers never guess a field they cannot read:
unknown values stay empty rather than being invented.
"""
from __future__ import annotations

import json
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
    from . import auditd, hdfs, nginxkv, sshd, suricata, syslog, weblog, windows  # noqa: F401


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


class ParseError(ValueError):
    """Raised when a file matches a format but cannot be read as that format.

    A truncated or corrupt capture is not a clean host: the reader failed, so
    the run has to say that rather than report zero events.
    """


def binary_detail(path: str, window: int = 160, shown: int = 40) -> str:
    """Describe a file whose first bytes are not text, without printing them raw.

    Measured: decoding the bytes as text and escaping the result printed a wall of
    \ufffd - a replacement character escaped as text, which says nothing a reader can
    act on. The raw bytes are counted, and the first few are escaped byte by byte, so
    what a reader sees is the file rather than the decoder's opinion of it.
    """
    with open(path, "rb") as handle:
        raw = handle.read(window)
    printable = sum(1 for byte in raw if 32 <= byte < 127 or byte in (9, 10, 13))
    escaped = "".join(chr(byte) if 32 <= byte < 127 else "\\x%02x" % byte
                      for byte in raw[:shown])
    return ("the first %d bytes are not text (looks binary): %d of them are printable "
            "characters; first %d bytes: %s"
            % (len(raw), printable, min(shown, len(raw)), escaped))


class UnknownFormat(ValueError):
    """Raised when a file matches no known shape and no format was given.

    Guessing a format here is worse than stopping: a misidentified file parses
    to zero events, and zero events reads like a clean host rather than a
    failed read. Callers get the shapes that were tried so the fix is obvious.
    """

    PREVIEW_CHARS = 120

    def __init__(self, path: str, sample: str, shapes: List[str], truncated: bool = False,
                 empty: bool = False, binary: bool = False):
        self.path = path
        self.sample = sample
        self.shapes = shapes
        preview = preview_line(sample, truncated=truncated)
        # The advice has to fit the reason. "pass --format <name>" cannot help an empty
        # file, and saying a file looks binary is more use than asking someone to name a
        # format for it.
        if empty:
            advice = ("  the file is empty (0 bytes), so there is nothing to read; check the\n"
                      "  path and that the log is actually being written.")
        elif binary:
            advice = ("  the first bytes are not text, so this looks like a binary file;\n"
                      "  gzip, bzip2 and xz logs are read directly, and anything else has to\n"
                      "  be unpacked before it can be read.")
        else:
            advice = "  pass --format <name> if you know what this file is."
        if binary:
            detail = binary_detail(path)
        else:
            detail = "first line:   %s" % preview
        super().__init__(
            "cannot identify the log format of %s: no parser shape matched.\n"
            "  shapes tried: %s\n"
            "  %s\n"
            "  nothing was parsed, so a zero-alert result here would mean nothing.\n"
            "%s" % (path, ", ".join(shapes), detail, advice)
        )


class UnknownInputs(ValueError):
    """Raised when several files in one run match no known shape.

    Measured: pointing `triage --input` at a directory stopped at the first file it
    could not read, so a batch with three unrecognised files took three runs to
    diagnose. One message names every file that could not be identified, and the run
    still stops - skipping them would report a clean host for files nobody read.
    """

    LIMIT = 10

    def __init__(self, unreadable, shapes, total, needs_format_advice=True):
        self.unreadable = unreadable
        self.total = total
        lines = ["cannot identify the log format of %d of the %d file(s) given:"
                 % (len(unreadable), total)]
        for path, detail in unreadable[:self.LIMIT]:
            lines.append("  %s" % path)
            lines.append("    %s" % detail)
        if len(unreadable) > self.LIMIT:
            lines.append("  ... and %d more" % (len(unreadable) - self.LIMIT))
        lines.append("  shapes tried: %s" % ", ".join(shapes))
        lines.append("  nothing was parsed from those files, so a run that skipped them "
                     "would report a clean host.")
        if needs_format_advice:
            if total == 1:
                lines.append("  pass --format <name> if you know what this file is.")
            else:
                lines.append("  pass --format <name> if you know what they are.")
        super().__init__("\n".join(lines))


def preview_line(text: str, limit: int = 120, truncated: bool = False) -> str:
    """One escaped, length-capped line of a file, safe to print.

    A preview is for a person reading a terminal and for log capture, so it
    keeps only printable characters and stops at ``limit`` characters. Without
    the cap, a file with no newlines printed megabytes of itself.
    """
    sample = text.rstrip("\r\n")
    cut = sample[:limit]
    printable = "".join(
        character if " " <= character <= "~" else "\\x%02x" % ord(character)
        for character in cut
    )
    if truncated:
        printable += " ... (line continues past %d characters)" % limit
    elif len(sample) > limit:
        printable += " ... (%d characters)" % len(sample)
    return printable if printable else "(empty)"


# A line can be arbitrarily long: a JSON export written without newlines is one
# 5 MB "line". Lines are kept whole, because format detection reads fields that
# can sit far into a JSON event, but the head as a whole is bounded so a file
# like that costs 64 KB rather than its own size.
HEAD_BUDGET = 65536


def text_open(path: str):
    """Open a log for reading, decompressing gzip, bzip2 or xz from its own magic.

    Measured: `triage --input auth.log.gz` read the compressed bytes as text and
    reported 29 events parsed from a 300-line capture - a plausible-looking run over
    data the tool never understood. Compression is detected from the file's bytes,
    not its extension, because a rotated log is often still named `auth.log`.
    """
    with open(path, "rb") as probe:
        magic = probe.read(6)
    if magic[:2] == b"\x1f\x8b":
        import gzip
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if magic[:3] == b"BZh":
        import bz2
        return bz2.open(path, "rt", encoding="utf-8", errors="replace")
    if magic[:6] == b"\xfd7zXZ\x00":
        import lzma
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def _head(path: str, lines: int = 40, budget: int = HEAD_BUDGET) -> List[str]:
    head: List[str] = []
    used = 0
    with text_open(path) as handle:
        for _ in range(lines):
            if used >= budget:
                break
            line = handle.readline(budget - used)
            if not line:
                break
            head.append(line)
            used += len(line)
            if not line.endswith("\n"):
                # The file ends here or the line ran past the budget; either
                # way there is no next line to read.
                break
    return head


# A syslog line carries a syslog timestamp and a host: "Dec 10 06:55:46 host ..."
# or "2024-01-01T00:00:00+00:00 host ...". Matching that shape is detection, not
# the blind fallback that used to turn any file into a silent empty run.
_RAW_REQUEST_LINE = re.compile(
    r"^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+https?://\S+\s+HTTP/\d\.\d\s*$"
)

_SYSLOG_LINE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)\s+\S+\s+\S+"
)


def _is_event_json(line: str) -> bool:
    """True when one line is a Windows event object, in either wrapper shape."""
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return False
    if not isinstance(obj, dict):
        return False
    if "EventID" in obj or "EventId" in obj:
        return True
    event = obj.get("Event")
    if isinstance(event, dict) and ("System" in event or "EventData" in event):
        return True
    winlog = obj.get("winlog")
    if isinstance(winlog, dict) and winlog.get("event_id") is not None:
        return True
    shipper = obj.get("event")
    return isinstance(shipper, dict) and shipper.get("code") is not None


def _is_eve_json(line: str) -> bool:
    """True when one line is a Suricata eve.json record.

    eve.json is one JSON object per line with an ``event_type`` and a
    ``timestamp``; nothing else in this repository's corpus has that shape, and
    the Windows branch below would otherwise claim it and read zero events.
    """
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return False
    if not isinstance(obj, dict):
        return False
    return "event_type" in obj and ("timestamp" in obj or "flow_id" in obj)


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
    first_json = next((line for line in head if line.lstrip().startswith("{")), "")
    if first_json and _is_eve_json(first_json):
        return "suricata"
    if any("uri_path=" in line or "request_uri=" in line for line in head[:5]) and any(
            "status=" in line for line in head[:5]):
        # nginx key="value" (NGINX Plus, some WAFs): positional combined-format
        # parsing reads zero events from it, which looks like a quiet host.
        return "nginxkv"
    if lower.endswith("eve.json"):
        return "suricata"
    if first_json and _is_event_json(first_json):
        # The ATT&CK captures and most Sysmon exports are one JSON event per
        # line. Without this branch an analyst had to know to pass
        # --format windows before the tool would read them at all.
        return "windows"
    if "EventCode=" in blob or ("EventID=" in blob and "ComputerName=" in blob):
        return "windows"
    if head and head[0].lstrip().startswith("LineId,") or "EventTemplate" in blob:
        return "hdfs"
    if "sshd[" in blob or "Failed password for" in blob or "Accepted publickey" in blob:
        # An auth.log is not only sshd: sudo, useradd and cron write to the same file,
        # and the syslog reader delegates the sshd lines to this one while keeping the
        # rest. Sniffing such a file as "sshd" reads it with the narrower parser and the
        # account-creation and sudo rules never see their events - measured on
        # samples/syslog-sample.txt: 18 alerts and 10 incidents as sshd, 20 and 12 as
        # syslog, from the same 400 lines.
        if any(marker in blob for marker in ("sudo:", "useradd[", "CRON[", "groupadd[")):
            return "syslog"
        return "sshd"
    if 'type=EXECVE' in blob or "type=USER_CMD" in blob or "audit(" in blob:
        return "auditd"
    # A raw request capture (CSIC 2010, Burp, mitmproxy) is request lines with an
    # absolute URL and no client address in front of them; an access log wraps
    # the same line in quotes behind one. The two need different parsers, and
    # getting this wrong is silent: the web parser reads zero events from a raw
    # capture and the run looks clean. Measured on samples/http-capture-sample.txt,
    # which produced 0 events before this branch existed.
    first_request = next((line.strip() for line in head if line.strip()), "")
    if _RAW_REQUEST_LINE.match(first_request):
        return "httpraw"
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


def parse_text(text: str, fmt: str = "auto", suffix: str = ".log", **kwargs) -> List[Event]:
    """Parse records held in memory.

    The parsers read files, and a live sensor hands over text. Rather than
    duplicate five parsers, this writes the text to a temporary file with the
    suffix the sniffer expects and parses that. It is meant for a record or a
    small batch: the streaming runner batches records so the cost of the temp
    file is paid once per batch, not once per line.
    """
    import tempfile

    handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False,
                                         encoding="utf-8", errors="replace")
    try:
        handle.write(text)
        handle.close()
        return list(parse_file(handle.name, fmt=fmt, **kwargs))
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass


# Formats where one non-empty line is one event. Only for these can a line
# count be compared with an event count: a Windows capture is many lines per
# event (the ATT&CK security captures run about 31), so "lines - events" there
# measures nothing. Measured on every corpus in this repository: OpenSSH_2k
# 2,000/2,000 lines, HDFS_100k 104,815/104,816, samples/openssh 300/300.
ONE_LINE_PER_EVENT = frozenset({"sshd", "syslog", "hdfs", "suricata", "nginxkv"})


def empty_read_message(lines: int, fmt: str) -> str:
    """The sentence for a non-empty file that produced no events under this format.

    Shared by the console and anything else that parses text in memory: the CLI
    refuses this case with exit 2, and the console used to show "0 events, 0
    alerts" and call it the expected result for clean traffic, which is the one
    wrong answer this tool must not give over a non-empty log.
    """
    return ("%d non-empty line(s) in this input and 0 events parsed as %s: the format "
            "selector does not match the file, so a zero-alert result would mean nothing. "
            "Choose the format the file is in, or auto-detect." % (lines, fmt))


def nonblank_lines(path: str) -> int:
    """Non-empty lines in a text file, counted the way a parser reads it."""
    total = 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                total += 1
    return total


def parse_file(path: str, fmt: str = "auto", **kwargs) -> Iterator[Event]:
    if fmt == "auto":
        detected = sniff(path)
        if detected is None:
            head = _head(path, 1)
            first = head[0] if head else ""
            raise UnknownFormat(
                path,
                first.rstrip("\n"),
                available(),
                truncated=len(first) >= HEAD_BUDGET and not first.endswith("\n"),
                empty=os.path.getsize(path) == 0,
                binary="\x00" in first,
            )
        fmt = detected
    return get(fmt)(path, **kwargs)
