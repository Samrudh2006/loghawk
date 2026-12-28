"""Generic syslog / auth.log parser for Linux hosts.

Lines that are really sshd messages are delegated to the sshd line parser so
the same detections apply whether the file is ``/var/log/auth.log`` or a
dedicated sshd capture.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional

from ..model import Event
from . import register
from .sshd import SSHD_HINTS, parse_line as parse_sshd_line

TS_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
PID_RE = re.compile(r"^(?P<proc>[\w./\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")

CRON_RE = re.compile(r"\((?P<user>[^)]+)\) CMD \((?P<cmd>[^)]*)\)")
SUDO_RE = re.compile(r"sudo:\s+(?P<user>\S+) : .*?COMMAND=(?P<cmd>.*)$")
SU_FAIL_RE = re.compile(r"sudo:.*incorrect password|authentication failure", re.IGNORECASE)
USERADD_RE = re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,]+)")


@register("syslog")
def parse_syslog(
    path: str, dataset: Optional[str] = None, assume_year: int = 2024, **_: object
) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if any(hint in line for hint in SSHD_HINTS):
                event = parse_sshd_line(line, idx, name, assume_year)
                if event:
                    yield event
                    continue
                # Delegation is a guess about the line, not a licence to drop it:
                # a line the sshd reader declines still goes through the generic
                # path below, so a hint that misfires costs a wrong event_type,
                # never a missing event.

            ts = None
            host = ""
            rest = line
            head = TS_RE.match(line)
            if head:
                host = head.group("host")
                rest = head.group("rest")
                try:
                    ts = datetime.strptime(
                        "%d %s %s %s" % (assume_year, head.group("mon"), head.group("day"), head.group("time")),
                        "%Y %b %d %H:%M:%S",
                    )
                except ValueError:
                    ts = None

            proc = ""
            message = rest
            pid_match = PID_RE.match(rest)
            if pid_match:
                proc = pid_match.group("proc")
                message = pid_match.group("msg")

            event = Event(
                seq=idx,
                ts=ts,
                source="syslog",
                host=host,
                service=proc,
                message=message,
                raw=line,
                dataset=name,
                fields={"process": proc},
            )

            # These three patterns carry the process name in them ("CRON[2623]:
            # (root) CMD ...", "sudo:   ubuntu : ... COMMAND=...", "useradd[750]:
            # new user: name=..."), so they are searched against the text before the
            # process prefix is stripped. Searching the stripped message found
            # nothing on a real auth.log: sudo and useradd events were parsed as
            # ordinary syslog lines and two rules could never fire on them.
            cron = CRON_RE.search(rest)
            sudo = SUDO_RE.search(rest)
            useradd = USERADD_RE.search(rest)
            if cron:
                event.event_type = "cron_command"
                event.user = cron.group("user")
                event.fields["command"] = cron.group("cmd")
            elif sudo:
                event.event_type = "sudo_command"
                event.user = sudo.group("user")
                event.fields["command"] = sudo.group("cmd")
            elif SU_FAIL_RE.search(message):
                event.event_type = "auth_failure"
                event.service = "sudo"
            elif useradd:
                event.event_type = "user_created"
                event.user = useradd.group("user")
            else:
                event.event_type = "syslog_message"
            yield event
