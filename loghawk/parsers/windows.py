"""Windows event log parser.

Supports the two shapes LogHawk sees most often:

* XML rendered Security/Sysmon records, as produced by ``wevtutil`` and by the
  Splunk attack data captures (one ``<Event>`` per record).
* Winlogbeat/Elastic JSON lines (``event.code`` + ``winlog.event_data``).

The parser reads the fields a detection actually needs and maps each record to
a normalised ``event_type`` so rules stay readable.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterator, Optional

from ..model import Event
from . import ParseError, register

EVENT_SPLIT_RE = re.compile(r"(?=<Event\s)")
EVENT_ID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
TIME_RE = re.compile(r"<TimeCreated\s+SystemTime=['\"]([^'\"]+)['\"]")
CHANNEL_RE = re.compile(r"<Channel>([^<]+)</Channel>")
COMPUTER_RE = re.compile(r"<Computer>([^<]+)</Computer>")
PROVIDER_RE = re.compile(r"<Provider\s+Name=['\"]([^'\"]+)['\"]")
DATA_RE = re.compile(r"<Data\s+Name=['\"]([^'\"]+)['\"]\s*>([^<]*)</Data>")
NAMED_RE = re.compile(r"<([A-Za-z0-9_]+)>([^<]*)</\1>")

# Event ID -> (event_type, severity hint)
SECURITY_EVENT_TYPES = {
    1102: "log_cleared",
    104: "log_cleared",
    4624: "auth_success",
    4625: "auth_failure",
    4634: "auth_logoff",
    4647: "auth_logoff",
    4648: "explicit_credential_logon",
    4672: "special_privileges",
    4688: "process_create",
    4698: "scheduled_task_create",
    4699: "scheduled_task_delete",
    4702: "scheduled_task_update",
    4720: "user_created",
    4722: "user_enabled",
    4724: "password_reset",
    4726: "user_deleted",
    4728: "group_member_add",
    4732: "group_member_add",
    4756: "group_member_add",
    4740: "account_lockout",
    4768: "kerberos_tgt",
    4769: "kerberos_service_ticket",
    4771: "kerberos_preauth_failure",
    4776: "ntlm_auth",
    4794: "dsrm_password_change",
    4876: "backup_policy_change",
    7045: "service_install",
    4104: "powershell_scriptblock",
    1: "process_create",
    3: "network_connection",
    7: "image_load",
    8: "remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_create",
    13: "registry_set",
    22: "dns_query",
}

LOGON_TYPE_NAMES = {
    "2": "interactive",
    "3": "network",
    "4": "batch",
    "5": "service",
    "7": "unlock",
    "8": "network_cleartext",
    "9": "new_credentials",
    "10": "rdp",
    "11": "cached_interactive",
}


def _parse_time(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO timestamp, trimming fractional seconds Python 3.10 rejects."""
    if not value:
        return None
    cleaned = value.replace("Z", "+00:00")
    if "." in cleaned:
        head, _, tail = cleaned.partition(".")
        digits = ""
        while tail and tail[0].isdigit():
            digits += tail[0]
            tail = tail[1:]
        cleaned = "%s.%s%s" % (head, digits[:6].ljust(6, "0"), tail)
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _event_from_xml(blob: str, idx: int, dataset: str) -> Optional[Event]:
    id_match = EVENT_ID_RE.search(blob)
    if not id_match:
        return None
    event_id = int(id_match.group(1))
    data = {name: value for name, value in DATA_RE.findall(blob)}
    for name, value in NAMED_RE.findall(blob):
        if name not in data and name not in ("System", "Event", "Data"):
            data[name] = value
    channel = (CHANNEL_RE.search(blob).group(1) if CHANNEL_RE.search(blob) else "")
    computer = (COMPUTER_RE.search(blob).group(1) if COMPUTER_RE.search(blob) else "")
    provider = (PROVIDER_RE.search(blob).group(1) if PROVIDER_RE.search(blob) else "")
    ts = _parse_time(TIME_RE.search(blob).group(1) if TIME_RE.search(blob) else None)
    return _event_from_fields(event_id, data, channel, computer, provider, ts, idx, dataset, blob)


def _event_from_tree(blob: str, idx: int, dataset: str) -> Optional[Event]:
    """Same mapping as ``_event_from_xml`` but reads the XML with a parser.

    The regex path stays for the plain-text captures that are not always
    well-formed XML. Reading .evtx records goes through here: one ElementTree
    parse is roughly ten times faster than the regex sweep over the same record,
    which matters when a corpus is a million events.
    """
    try:
        root = ET.fromstring(blob)
    except ET.ParseError:
        return _event_from_xml(blob, idx, dataset)
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    system = root.find(ns + "System")
    if system is None:
        return _event_from_xml(blob, idx, dataset)
    id_element = system.find(ns + "EventID")
    if id_element is None or not (id_element.text or "").strip().isdigit():
        return None
    event_id = int(id_element.text.strip())
    data = {}
    for element in root.iter():
        tag = element.tag
        if tag == ns + "Data" or tag == "Data":
            name = element.get("Name")
            if name:
                data[name] = element.text or ""
        elif tag == ns + "EventData" or tag == ns + "UserData":
            for child in element.iter():
                if child is element:
                    continue
                local = child.tag.split("}")[-1]
                if local in ("Data", "Binary"):
                    continue
                if child.text:
                    data.setdefault(local, child.text)
    provider = ""
    provider_element = system.find(ns + "Provider")
    if provider_element is not None:
        provider = provider_element.get("Name") or ""
    channel = ""
    channel_element = system.find(ns + "Channel")
    if channel_element is not None:
        channel = channel_element.text or ""
    computer = ""
    computer_element = system.find(ns + "Computer")
    if computer_element is not None:
        computer = computer_element.text or ""
    ts = None
    time_element = system.find(ns + "TimeCreated")
    if time_element is not None:
        ts = _parse_time(time_element.get("SystemTime"))
    return _event_from_fields(event_id, data, channel, computer, provider, ts, idx, dataset, blob)


def _event_from_fields(
    event_id: int,
    data: dict,
    channel: str,
    computer: str,
    provider: str,
    ts,
    idx: int,
    dataset: str,
    blob: str,
) -> Optional[Event]:
    event_type = SECURITY_EVENT_TYPES.get(event_id, "windows_event")
    user = data.get("TargetUserName") or data.get("SubjectUserName") or data.get("User") or None
    src_ip = data.get("IpAddress") or data.get("SourceIp") or data.get("SourceAddress") or None
    if src_ip in ("-", "::1", "127.0.0.1"):
        src_ip = src_ip if src_ip != "-" else None
    logon_type = data.get("LogonType")
    fields = {
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "logon_type": logon_type,
        "logon_type_name": LOGON_TYPE_NAMES.get(str(logon_type), "") if logon_type else "",
        "target_user": data.get("TargetUserName", ""),
        "subject_user": data.get("SubjectUserName", ""),
        "process_name": data.get("NewProcessName") or data.get("Image") or data.get("ProcessName") or "",
        "parent_process": data.get("ParentProcessName") or data.get("ParentImage") or "",
        "command_line": data.get("CommandLine", ""),
        "service_name": data.get("ServiceName", ""),
        "service_file": data.get("ImagePath", ""),
        "task_name": data.get("TaskName", ""),
        "target_image": data.get("TargetImage", ""),
        "granted_access": data.get("GrantedAccess", ""),
        "group_name": data.get("TargetUserName", "") if event_id in (4728, 4732, 4756) else "",
        "member_name": data.get("MemberName", ""),
        "status": data.get("Status", ""),
        "sub_status": data.get("SubStatus", ""),
    }
    # Keep every EventData field, not only the ones the built-in rules read:
    # directory replication, object access and share access detections need
    # values that are specific to those event IDs.
    for name, value in data.items():
        if name and value not in (None, ""):
            fields.setdefault(name, value)

    return Event(
        seq=idx,
        ts=ts,
        source="windows",
        host=computer,
        event_type=event_type,
        user=user,
        src_ip=src_ip,
        service=channel.lower(),
        status=data.get("Status", ""),
        message="%s %s" % (event_id, data.get("CommandLine") or data.get("ServiceName") or data.get("TaskName") or ""),
        raw=blob[:2000],
        dataset=dataset,
        fields=fields,
    )


def _text(value) -> str:
    """The text of an EVTX-JSON value, which may be a string or {"#text": ...}."""
    if isinstance(value, dict):
        for key in ("#text", "text", "Name"):
            if key in value:
                return _text(value[key])
        return ""
    if isinstance(value, list):
        return _text(value[0]) if value else ""
    return "" if value is None else str(value)


def _event_from_evtx_json(obj: dict, idx: int, dataset: str) -> Optional[Event]:
    """One event in the native Windows EVTX-JSON shape.

    ``wevtutil`` and ``Get-WinEvent -AsJSON`` write ``{"Event": {"System": ...,
    "EventData": ...}}``, which is not the winlogbeat shape ``_event_from_json``
    reads. Without this branch such a file parsed to zero events, and a zero
    -event run reads like a clean host.
    """
    event = obj.get("Event")
    if not isinstance(event, dict):
        return None
    system = event.get("System") or {}
    if isinstance(system, list):
        system = system[0] if system else {}
    if not isinstance(system, dict):
        return None
    code = _text(system.get("EventID"))
    if not code:
        return None
    try:
        event_id = int(code)
    except (TypeError, ValueError):
        return None

    data: dict = {}
    raw_data = event.get("EventData")
    items = raw_data.get("Data") if isinstance(raw_data, dict) else raw_data
    if isinstance(items, dict):
        items = [items]
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            name = item.get("@Name") or item.get("Name")
            if name:
                data[str(name)] = _text(item)
    if isinstance(raw_data, dict):
        for name, value in raw_data.items():
            if name in ("Data",) or str(name).startswith("@"):
                continue
            data.setdefault(str(name), _text(value))

    provider_value = system.get("Provider")
    provider = _text(provider_value)
    if not provider and isinstance(provider_value, dict):
        provider = provider_value.get("@Name") or ""
    time_value = system.get("TimeCreated")
    ts = _parse_time(_text(time_value))
    if ts is None and isinstance(time_value, dict):
        ts = _parse_time(time_value.get("@SystemTime"))
    return _event_from_fields(
        event_id,
        data,
        _text(system.get("Channel")),
        _text(system.get("Computer")),
        provider,
        ts,
        idx,
        dataset,
        json.dumps(obj)[:2000],
    )


def _event_from_json(obj: dict, idx: int, dataset: str) -> Optional[Event]:
    winlog = obj.get("winlog") or {}
    event = obj.get("event") or {}
    code = event.get("code") or winlog.get("event_id")
    if code is None:
        return None
    try:
        event_id = int(code)
    except (TypeError, ValueError):
        return None
    data = winlog.get("event_data") or {}
    ts = _parse_time(obj.get("@timestamp"))
    event_type = SECURITY_EVENT_TYPES.get(event_id, "windows_event")
    fields = {"event_id": event_id}
    fields.update({str(k): v for k, v in data.items()})
    fields["logon_type"] = data.get("LogonType")
    fields["process_name"] = data.get("NewProcessName") or data.get("Image") or ""
    fields["command_line"] = data.get("CommandLine", "")
    fields["target_image"] = data.get("TargetImage", "")
    return Event(
        seq=idx,
        ts=ts,
        source="windows",
        host=obj.get("host", {}).get("name", "") if isinstance(obj.get("host"), dict) else "",
        event_type=event_type,
        user=data.get("TargetUserName") or data.get("SubjectUserName") or None,
        src_ip=data.get("IpAddress") or None,
        service=str(winlog.get("channel", "")).lower(),
        message="%s %s" % (event_id, data.get("CommandLine", "")),
        raw=json.dumps(obj)[:2000],
        dataset=dataset,
        fields=fields,
    )




# --------------------------------------------------------------------------
# Splunk-style text rendering: "MM/DD/YYYY HH:MM:SS AM" header, key=value
# lines, then a free-text Message block. attack_data captures use this shape
# for several techniques, so the parser handles it alongside XML.
# --------------------------------------------------------------------------
TEXT_RECORD_RE = re.compile(r"(?m)^(?P<ts>\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2} [AP]M)\s*$")
TEXT_KV_RE = re.compile(r"^(?P<key>[A-Za-z][A-Za-z0-9_]*)=(?P<value>.*)$")
TEXT_FIELD_RE = re.compile(r"^\s*(?P<name>[A-Za-z][A-Za-z0-9 /_\-]{2,40}):\s*(?P<value>.*)$")

TEXT_FIELDS = {
    "Account Name": "account_name",
    "New Process Name": "process_name",
    "Image": "process_name",
    "Process Command Line": "command_line",
    "CommandLine": "command_line",
    "Source Network Address": "src_ip",
    "IpAddress": "src_ip",
    "Logon Type": "logon_type",
    "Service Name": "service_name",
    "Service File Name": "service_file",
    "Task Name": "task_name",
    "Target Image": "target_image",
    "Granted Access": "granted_access",
    "Member Name": "member_name",
    "Group Name": "group_name",
    "Target Server Name": "target_server",
    "Workstation Name": "workstation",
    "Client Address": "src_ip",
    "Destination Address": "dst_ip",
    "Ticket Encryption Type": "ticket_encryption_type",
    "Service ID": "service_id",
    "Share Name": "share_name",
    "Application Name": "application_name",
    "Caller Process Name": "parent_process",
}


def _text_time(value):
    try:
        return datetime.strptime(value, "%m/%d/%Y %I:%M:%S %p")
    except ValueError:
        return None


def _event_from_text(blob, idx, dataset):
    head = TEXT_RECORD_RE.search(blob)
    if not head:
        return None
    kv = {}
    body_lines = []
    in_message = False
    for line in blob[head.end():].splitlines():
        if in_message:
            body_lines.append(line)
            continue
        match = TEXT_KV_RE.match(line)
        if match:
            kv[match.group("key")] = match.group("value").strip()
            if match.group("key") == "Message":
                in_message = True
                if match.group("value").strip():
                    body_lines.append(match.group("value").strip())
            continue
        if line.strip():
            body_lines.append(line)
    try:
        event_id = int(kv.get("EventCode") or kv.get("EventID") or 0)
    except ValueError:
        event_id = 0
    if not event_id:
        return None
    message = "\n".join(body_lines)

    extracted = {}
    raw_fields = {}
    account_names = []
    for line in body_lines:
        field = TEXT_FIELD_RE.match(line)
        if not field:
            continue
        name = field.group("name").strip()
        value = field.group("value").strip()
        raw_fields.setdefault(name, value)
        target = TEXT_FIELDS.get(name)
        if target:
            extracted.setdefault(target, value)
        if name == "Account Name" and value not in ("-", ""):
            account_names.append(value)

    target_user = None
    lowered = message.lower()
    for marker in ("new logon", "account for which logon failed"):
        pos = lowered.find(marker)
        if pos >= 0:
            tail = message[pos:]
            found = re.search(r"Account Name:\s*(\S+)", tail)
            if found and found.group(1) not in ("-",):
                target_user = found.group(1)
                break
    if not target_user and account_names:
        target_user = account_names[-1]

    event_type = SECURITY_EVENT_TYPES.get(event_id, "windows_event")
    fields = {
        "event_id": event_id,
        "channel": kv.get("LogName", ""),
        "provider": kv.get("SourceName", ""),
        "logon_type": extracted.get("logon_type"),
        "logon_type_name": LOGON_TYPE_NAMES.get(str(extracted.get("logon_type")), ""),
        "target_user": target_user or "",
        "subject_user": extracted.get("account_name", ""),
        "process_name": extracted.get("process_name", ""),
        "command_line": extracted.get("command_line", ""),
        "service_name": extracted.get("service_name", ""),
        "service_file": extracted.get("service_file", ""),
        "task_name": extracted.get("task_name", ""),
        "target_image": extracted.get("target_image", ""),
        "granted_access": extracted.get("granted_access", ""),
        "group_name": extracted.get("group_name", ""),
        "member_name": extracted.get("member_name", ""),
        "ticket_encryption_type": extracted.get("ticket_encryption_type", ""),
        "service_id": extracted.get("service_id", ""),
        "share_name": extracted.get("share_name", ""),
        "dst_ip": extracted.get("dst_ip", ""),
        "status": "",
        "sub_status": "",
    }
    for name, value in raw_fields.items():
        if name and value not in ("-", ""):
            fields.setdefault(name, value)
    return Event(
        seq=idx,
        ts=_text_time(head.group("ts")),
        source="windows",
        host=kv.get("ComputerName", ""),
        event_type=event_type,
        user=target_user,
        src_ip=extracted.get("src_ip") if extracted.get("src_ip") not in ("-", "::1") else None,
        service=kv.get("LogName", "").lower(),
        status="",
        message=message[:400],
        raw=blob[:2000],
        dataset=dataset,
        fields=fields,
    )


def _is_text_log(content):
    return TEXT_RECORD_RE.search(content[:4000]) is not None and "<Event" not in content[:4000]


@register("windows")
def parse_windows(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        content = handle.read()

    if content.lstrip().startswith("{"):
        for idx, line in enumerate(content.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = _event_from_json(obj, idx, name) or _event_from_evtx_json(obj, idx, name)
            if event:
                yield event
        return

    if _is_text_log(content):
        marks = list(TEXT_RECORD_RE.finditer(content))
        for position, mark in enumerate(marks, 1):
            stop = marks[position].start() if position < len(marks) else len(content)
            event = _event_from_text(content[mark.start():stop], position, name)
            if event:
                yield event
        return

    chunks = [c for c in EVENT_SPLIT_RE.split(content) if c.strip().startswith("<Event")]
    for idx, blob in enumerate(chunks, 1):
        event = _event_from_xml(blob, idx, name)
        if event:
            yield event

@register("evtx")
def parse_evtx(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    """Read a Windows .evtx file directly.

    Two optional backends, both producing the same events as an XML export of
    the same log: the Rust ``evtx`` package when it is installed (about a
    hundred times faster, which matters for a corpus of a million events), and
    the pure-Python ``python-evtx`` otherwise.
    """
    name = dataset or os.path.basename(path)
    try:
        from evtx import PyEvtxParser  # type: ignore
    except ImportError:
        PyEvtxParser = None  # type: ignore
    if PyEvtxParser is not None:
        try:
            for idx, record in enumerate(PyEvtxParser(path).records(), 1):
                blob = record.get("data") or ""
                if not blob:
                    continue
                event = _event_from_tree(blob, idx, name)
                if event is not None:
                    yield event
        except Exception as exc:
            # A truncated .evtx raises straight out of the reader. Left
            # uncaught it printed a traceback; swallowed it would have looked
            # like a host with nothing in its logs.
            raise ParseError("cannot read %s as evtx: %s" % (path, exc)) from exc
        return
    try:
        from Evtx.Evtx import Evtx  # type: ignore
    except ImportError:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "reading .evtx needs an optional package: pip install evtx (fast) or python-evtx"
        )
    try:
        log = Evtx(path)
    except Exception as exc:
        raise ParseError("cannot read %s as evtx: %s" % (path, exc)) from exc
    with log:
        for idx, record in enumerate(log.records(), 1):
            try:
                blob = record.xml()
            except Exception:
                continue
            event = _event_from_tree(blob, idx, name)
            if event is not None:
                yield event
