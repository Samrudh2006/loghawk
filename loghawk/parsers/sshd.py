"""OpenSSH / auth.log parser.

Handles the sshd lines that matter for triage: failed and accepted
authentications, invalid users, reverse-DNS failures, disconnects and PAM
messages. Syslog timestamps carry no year, so the parser uses the
``assume_year`` argument (default 2024) and keeps the original text in ``raw``.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional

from ..model import Event
from . import register

TS_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
PID_RE = re.compile(r"^(?P<proc>[\w./\-]+)\[(?P<pid>\d+)\]:\s*(?P<msg>.*)$")

FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
MAXATT_RE = re.compile(
    r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
BREAKIN_RE = re.compile(r"POSSIBLE BREAK-IN ATTEMPT")
PAM_FAIL_RE = re.compile(r"pam_unix\(sshd:auth\): authentication failure;.*?rhost=(?P<ip>[\d.:a-fA-F]+)")
# The older pam-wrapped form: "sshd(pam_unix)[19939]: authentication failure; ...
# rhost=218.188.2.4 user=root". It carries the same event as the PAM_FAIL_RE shape
# and was read as a sudo failure by the syslog parser, which threw the address away.
PAM_WRAPPED_RE = re.compile(
    r"sshd\(pam_unix\)\[\d+\]: authentication failure;(?P<rest>.*)$")
RHOST_RE = re.compile(r"rhost=(?P<host>\S+)")
RUSER_RE = re.compile(r"\buser=(?P<user>\S+)")
# The account is optional in the line and usually absent: a real host writes
# "Disconnected from 85.245.107.41 port 54259". Requiring " user " matched none of the
# 610 disconnect lines in the Elastic auth.log, so every one of them was parsed as an
# unclassified sshd message.
DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection closed by)(?: invalid| authenticating)?"
    r"(?: user (?P<user>\S+))? ?(?P<ip>[\d.:a-fA-F]+)?"
)
ROOT_LOGIN_RE = re.compile(r"Accepted \S+ for root from")

SSHD_HINTS = (
    "sshd[",
    # pam-wrapped sshd lines carry the process as "sshd(pam_unix)[pid]", not "sshd[pid]".
    "sshd(", 
    "Failed password",
    "Accepted password",
    "Accepted publickey",
    "Invalid user",
)


def parse_line(line: str, idx: int, dataset: str, assume_year: int = 2024) -> Optional[Event]:
    """Turn one sshd/auth.log line into an Event, or None when it is not one.

    A line with no syslog timestamp is not an sshd record. Emitting it with
    ts=None made a file of prose parse to a run full of undated events, which
    reads as a successful triage of nothing.
    """
    line = line.rstrip("\n").lstrip("\ufeff")
    if not line.strip():
        return None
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

    if ts is None:
        return None

    proc = ""
    pid = ""
    message = rest
    pid_match = PID_RE.match(rest)
    if pid_match:
        proc = pid_match.group("proc")
        pid = pid_match.group("pid")
        message = pid_match.group("msg")

    event = Event(
        seq=idx,
        ts=ts,
        source="sshd",
        host=host,
        service="ssh",
        message=message,
        raw=line,
        dataset=dataset,
        fields={"process": proc, "pid": pid},
    )

    match = FAILED_RE.search(message)
    if match:
        event.event_type = "auth_failure"
        event.user = match.group("user")
        event.src_ip = match.group("ip")
        event.fields["auth_method"] = match.group("method")
        event.fields["invalid_user"] = bool(match.group("invalid"))
        event.fields["src_port"] = match.group("port")
    elif ACCEPTED_RE.search(message):
        match = ACCEPTED_RE.search(message)
        event.event_type = "auth_success"
        event.user = match.group("user")
        event.src_ip = match.group("ip")
        event.fields["auth_method"] = match.group("method")
        event.fields["src_port"] = match.group("port")
    elif INVALID_RE.search(message):
        match = INVALID_RE.search(message)
        event.event_type = "invalid_user"
        event.user = match.group("user")
        event.src_ip = match.group("ip")
    elif MAXATT_RE.search(message):
        match = MAXATT_RE.search(message)
        event.event_type = "auth_failure"
        event.user = match.group("user")
        event.src_ip = match.group("ip")
        event.fields["max_attempts_exceeded"] = True
    elif BREAKIN_RE.search(message):
        event.event_type = "reverse_dns_failure"
        match = re.search(r"\[(?P<ip>[\d.:a-fA-F]+)\]", message)
        if match:
            event.src_ip = match.group("ip")
    elif PAM_FAIL_RE.search(message):
        match = PAM_FAIL_RE.search(message)
        event.event_type = "auth_failure"
        event.src_ip = match.group("ip")
        event.fields["pam"] = True
    elif PAM_WRAPPED_RE.search(message):
        match = PAM_WRAPPED_RE.search(message)
        event.event_type = "auth_failure"
        event.fields["pam"] = True
        address = RHOST_RE.search(match.group("rest"))
        if address and address.group("host"):
            value = address.group("host")
            # The address is kept as the log wrote it, hostname or not, because a
            # rule that aggregates per source has to group per source: leaving it
            # empty pools every unnamed client into one group and fires on them.
            event.src_ip = value
            event.fields["src_host"] = value
            event.fields["src_is_hostname"] = not bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value))
        account = RUSER_RE.search(match.group("rest"))
        if account and account.group("user"):
            event.user = account.group("user")
    elif DISCONNECT_RE.search(message):
        match = DISCONNECT_RE.search(message)
        event.event_type = "disconnect"
        event.user = match.group("user")
        event.src_ip = match.group("ip")
    else:
        event.event_type = "sshd_other"

    if ROOT_LOGIN_RE.search(message):
        event.fields["root_login"] = True
    return event


@register("sshd")
def parse_sshd(
    path: str,
    dataset: Optional[str] = None,
    assume_year: int = 2024,
    **_: object,
) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, 1):
            event = parse_line(line, idx, name, assume_year)
            if event:
                yield event
