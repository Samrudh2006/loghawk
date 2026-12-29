"""Linux auditd parser.

Audit records for one event arrive as several ``type=`` lines sharing an audit
id. The parser keeps each line as an event and joins the fields it can read, so
rules can look at ``exe``, ``comm``, ``cmd``, ``key`` and the argv values.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterator, Optional

from ..model import Event
from . import register, text_open

AUDIT_TS_RE = re.compile(r"audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\)")
KV_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def _decode_hex(value: str) -> str:
    """Auditd hex-encodes arguments that contain spaces or non-printable bytes."""
    if not value or len(value) % 2 or any(ch not in "0123456789abcdefABCDEF" for ch in value):
        return ""
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return ""
    return " ".join(part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part).strip()


def _kv(line: str) -> dict:
    out = {}
    for key, raw, quoted in KV_RE.findall(line):
        out[key] = quoted if quoted else raw
    return out


@register("auditd")
def parse_auditd(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    argv: dict = {}
    with text_open(path) as handle:
        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            fields = _kv(line)
            audit_id = ""
            ts = None
            ts_match = AUDIT_TS_RE.search(line)
            if ts_match:
                audit_id = ts_match.group("serial")
                try:
                    ts = datetime.fromtimestamp(float(ts_match.group("ts")), tz=timezone.utc).replace(tzinfo=None)
                except (ValueError, OverflowError, OSError):
                    ts = None
            record_type = fields.get("type", "")

            if record_type == "EXECVE":
                argv = {k: v for k, v in fields.items() if re.fullmatch(r"a\d+", k)}
                continue

            if record_type == "PROCTITLE":
                command = _decode_hex(fields.get("proctitle", "")) or fields.get("proctitle", "")
                yield Event(
                    seq=idx,
                    ts=ts,
                    host=fields.get("node", ""),
                    source="auditd",
                    event_type="process_create",
                    user=fields.get("auid") or None,
                    service="auditd",
                    message=command[:400],
                    raw=line,
                    dataset=name,
                    fields={
                        "audit_id": audit_id,
                        "record_type": record_type,
                        "command": command,
                        "exe": command.split(" ")[0] if command else "",
                        "key": fields.get("key", ""),
                        # The same two names the Sysmon parser fills, so a Sigma rule
                        # written for process creation reads the same fields whichever
                        # operating system produced the event.
                        "process_name": command.split(" ")[0] if command else "",
                        "command_line": command,
                    },
                )
                continue

            exe = fields.get("exe", "")
            if argv:
                parts = [_decode_hex(argv[k]) or argv[k] for k in sorted(argv, key=lambda x: int(x[1:]))]
                command = " ".join(parts)
            else:
                command = _decode_hex(fields.get("cmd", "")) or fields.get("cmd", "")
            event_type = "audit_event"
            if record_type == "USER_CMD":
                event_type = "sudo_command"
            elif record_type in ("SYSCALL", "EXECVE"):
                event_type = "process_create"
            elif record_type in ("USER_LOGIN", "USER_AUTH"):
                event_type = "auth_event"
            elif record_type == "SERVICE_START":
                event_type = "service_start"

            yield Event(
                seq=idx,
                ts=ts,
                source="auditd",
                host=fields.get("node", ""),
                event_type=event_type,
                user=fields.get("auid") or fields.get("uid") or None,
                service="auditd",
                message=(command or exe or line)[:400],
                raw=line,
                dataset=name,
                fields={
                    "audit_id": audit_id,
                    "record_type": record_type,
                    "exe": exe,
                    "comm": fields.get("comm", ""),
                    "command": command,
                    "key": fields.get("key", ""),
                    "terminal": fields.get("terminal", ""),
                    "syscall": fields.get("syscall", ""),
                    "success": fields.get("success", ""),
                    # Process creation, in the names this engine's rules match on. exe is
                    # the kernel's own path for the binary and comm is its short name; the
                    # argv values joined are the command line the process was started with.
                    # There is no parent path in an audit record - only a pid - so
                    # parent_process stays absent rather than being guessed.
                    "process_name": exe or fields.get("comm", ""),
                    "command_line": command,
                },
            )
            if record_type in ("SYSCALL", "EXECVE"):
                argv = {}
