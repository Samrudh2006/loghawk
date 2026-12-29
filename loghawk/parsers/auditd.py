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
# ``ausearch -i`` and some capture pipelines rewrite the envelope as a wall-clock
# stamp instead of an epoch: ``audit(10/31/26 10:44:53.481:2000345)``. A reader that
# only knows the epoch form produces nothing at all for those files, which is a
# silent drop of every event rather than a parse error.
AUSEARCH_TS_RE = re.compile(
    r"audit\((?P<stamp>\d{1,2}/\d{1,2}/\d{2,4} \d{1,2}:\d{2}:\d{2}(?:\.\d+)?):(?P<serial>\d+)\)"
)
AUSEARCH_FORMATS = ("%m/%d/%y %H:%M:%S.%f", "%m/%d/%y %H:%M:%S",
                    "%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S")


def _envelope(line: str):
    """(audit serial, timestamp) from either envelope shape, or ("", None).

    The wall-clock form carries no zone - ``ausearch -i`` prints the local time of
    the machine that ran it - so the timestamp stays naive rather than being given
    a timezone it does not have.
    """
    match = AUDIT_TS_RE.search(line)
    if match:
        try:
            return match.group("serial"), datetime.fromtimestamp(
                float(match.group("ts")), tz=timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError, OSError):
            return match.group("serial"), None
    match = AUSEARCH_TS_RE.search(line)
    if match:
        for shape in AUSEARCH_FORMATS:
            try:
                return match.group("serial"), datetime.strptime(match.group("stamp"), shape)
            except ValueError:
                continue
        return match.group("serial"), None
    return "", None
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
    """One event per audit id, carrying that group's own fields and no other's.

    auditd writes one logical event as several ``type=`` lines sharing an audit
    id, and the order matters: the SYSCALL record arrives before the EXECVE
    record that carries the arguments. Reading line by line and keeping the last
    argv seen hands a process the arguments of whichever process was recorded
    before it, which is how a chmod event ends up with somebody else's mkdir on
    its command line. So records are grouped by audit id and a group is emitted
    when the next id starts or the file ends. If auditd interleaves two ids, the
    later records of the first become their own event with only what was seen:
    an argument list is never borrowed from another id.

    Two shapes of the same record decide the command line, and they can
    disagree: EXECVE carries the argv that was actually executed, in as many
    records as it needs (a long command line is split, a3 onward arriving in a
    later EXECVE line for the same id), while PROCTITLE is the NUL-separated
    string the process rewrote its own title to and can be shortened or changed
    after the exec. argv wins when EXECVE is present and the proctitle is the
    fallback, because argv is what ran.
    """
    name = dataset or path.rsplit("/", 1)[-1]
    pending: dict = {}

    def blank(seq: int, ts, node: str) -> dict:
        return {"seq": seq, "ts": ts, "node": node, "audit_id": "", "types": [],
                "argv": {}, "exe": "", "comm": "", "key": "", "terminal": "",
                "syscall": "", "success": "", "proctitle": "", "cmd": "",
                "pid": "", "ppid": "", "user": "", "raw": ""}

    def build(group: dict) -> Event:
        types = group["types"]
        command = ""
        if group["argv"]:
            parts = [_decode_hex(group["argv"][key]) or group["argv"][key]
                     for key in sorted(group["argv"], key=lambda x: int(x[1:]))]
            command = " ".join(parts)
        if not command and group["proctitle"]:
            command = _decode_hex(group["proctitle"]) or group["proctitle"]
        if not command and group["cmd"]:
            command = _decode_hex(group["cmd"]) or group["cmd"]
        # exe is the kernel's path for the binary and comm its short name; with
        # neither, the first token of the command line is the best the record
        # offers. There is no parent path in an audit record, only a pid, so
        # parent_process stays absent rather than being guessed.
        process = group["exe"] or group["comm"] or (command.split(" ")[0] if command else "")
        if "USER_CMD" in types:
            event_type = "sudo_command"
        elif "USER_LOGIN" in types or "USER_AUTH" in types:
            event_type = "auth_event"
        elif "SERVICE_START" in types:
            event_type = "service_start"
        elif "EXECVE" in types or "PROCTITLE" in types:
            event_type = "process_create"
        elif "SYSCALL" in types and group["syscall"] in ("59", "322"):
            # execve and execveat. Any other syscall is a file, socket or signal
            # event that happens to be recorded in the same shape, and calling a
            # rename a process creation puts an event in a suite it never belonged to.
            event_type = "process_create"
        else:
            event_type = "audit_event"
        return Event(
            seq=group["seq"],
            ts=group["ts"],
            host=group["node"],
            source="auditd",
            event_type=event_type,
            user=group["user"] or None,
            service="auditd",
            message=(command or group["exe"] or group["raw"])[:400],
            raw=group["raw"],
            dataset=name,
            fields={
                "audit_id": group["audit_id"],
                "record_type": types[0] if types else "",
                "record_types": "+".join(types),
                "exe": group["exe"],
                "comm": group["comm"],
                "command": command,
                "key": group["key"],
                "terminal": group["terminal"],
                "syscall": group["syscall"],
                "success": group["success"],
                # The pid and its parent, which auditd records and nothing else on
                # this side carries: a rule about a burst of commands from one
                # parent has nothing to group by without them.
                "pid": group["pid"],
                "ppid": group["ppid"],
                # The same two names the Sysmon parser fills, so a Sigma rule
                # written for process creation reads the same fields whichever
                # operating system produced the event.
                "process_name": process,
                "command_line": command,
            },
        )

    with text_open(path) as handle:
        current = ""
        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            fields = _kv(line)
            audit_id, ts = _envelope(line)
            record_type = fields.get("type", "")

            if not audit_id:
                # No envelope, so nothing to group it with. An argument record
                # on its own is dropped rather than emitted as a half event; any
                # other line stands alone, as it did before grouping.
                if record_type == "EXECVE":
                    continue
                yield Event(
                    seq=idx, ts=None, host=fields.get("node", ""), source="auditd",
                    event_type="audit_event", user=fields.get("auid") or fields.get("uid") or None,
                    service="auditd", message=line[:400], raw=line, dataset=name,
                    fields={"audit_id": "", "record_type": record_type,
                            "exe": fields.get("exe", ""), "comm": fields.get("comm", ""),
                            "command": "", "key": fields.get("key", ""),
                            "process_name": fields.get("exe") or fields.get("comm", ""),
                            "command_line": ""},
                )
                continue

            if audit_id != current:
                if current and current in pending:
                    yield build(pending.pop(current))
                current = audit_id
            group = pending.get(audit_id)
            if group is None:
                group = pending[audit_id] = blank(idx, ts, fields.get("node", ""))
                group["audit_id"] = audit_id
            group["types"].append(record_type)
            if ts is not None and group["ts"] is None:
                group["ts"] = ts
            if record_type == "EXECVE":
                group["argv"].update({key: value for key, value in fields.items()
                                      if re.fullmatch(r"a\d+", key)})
            elif record_type == "PROCTITLE":
                group["proctitle"] = fields.get("proctitle", "")
            else:
                for key in ("exe", "comm", "key", "terminal", "syscall", "success", "cmd",
                            "pid", "ppid"):
                    if fields.get(key):
                        group[key] = fields[key]
                if fields.get("auid"):
                    group["user"] = fields["auid"]
                elif fields.get("uid") and not group["user"]:
                    group["user"] = fields["uid"]
            if not group["raw"] or record_type in ("SYSCALL", "PROCTITLE"):
                group["raw"] = line
        for audit_id in list(pending):
            yield build(pending.pop(audit_id))
