"""Suricata eve.json: one JSON object per line, from the most deployed open IDS.

Suricata's ``eve.json`` is what a SOC actually hands a log tool, and loghawk read
none of it: ``sniff()`` returned no format, so the tool refused the file. Refusing
is better than reading zero events, but a tool that cannot read the default output
of the most widely deployed IDS is missing the format it will meet first.

One line is one event. The shapes that carry a detection or a request are mapped
onto the fields the rules already read:

* ``http``, ``fileinfo`` and ``dns`` with an ``http`` object -> ``http_request``,
  with the same field names the access-log parser produces, so the web rules
  apply unchanged.
* ``alert`` -> ``ids_alert``, carrying the signature, category and severity the
  IDS already decided on.
* ``flow`` -> ``network_flow`` with byte counts, which is what an exfiltration
  rule would need.
* anything else (``stats``, ``tls``, ``ssh``, ...) is counted and skipped, and
  the count is reported: a file whose event types this parser does not map must
  not read as a clean one.

A line that is not a JSON object with an ``event_type`` is counted as skipped.
The triage path reports skipped lines for this format the same way it does for
the one-line text formats (``parsers.ONE_LINE_PER_EVENT``), so a truncated or
mixed file says what it read rather than reporting a quiet host.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Iterator, Optional
from urllib.parse import unquote

from ..model import Event
from . import register

# Event types that carry an HTTP request. Suricata writes the request under
# "http" for http events, and under "http" for fileinfo events that came from an
# HTTP flow; dns carries the query, not a request.
HTTP_TYPES = ("http", "fileinfo")


def _timestamp(value: object) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    # Suricata writes 2024-03-05T02:26:08.550593+0000: an offset with no colon.
    if len(text) >= 5 and text[-5] in "+-" and text[-4:].isdigit():
        # +0000 -> +00:00. The sign is part of the offset, so it has to move with
        # the digits rather than stay on the end of the seconds.
        text = "%s%s%s:%s" % (text[:-5], text[-5], text[-4:-2], text[-2:])
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _http_fields(http: dict) -> dict:
    url = str(http.get("url") or "")
    return {
        "http_method": str(http.get("http_method") or ""),
        "url": url,
        "url_decoded": unquote(url),
        "http_host": str(http.get("hostname") or ""),
        "user_agent": str(http.get("http_user_agent") or ""),
        "referer": str(http.get("http_referer") or ""),
        "content_type": str(http.get("http_content_type") or ""),
        "status_code": http.get("status"),
        "response_length": http.get("length"),
        "xff": str(http.get("xff") or ""),
    }


def _event_from_object(obj: dict, seq: int, dataset: str) -> Optional[Event]:
    kind = str(obj.get("event_type") or "")
    if not kind:
        return None
    ts = _timestamp(obj.get("timestamp"))
    src_ip = obj.get("src_ip") or None
    dst_ip = obj.get("dest_ip") or None
    proto = str(obj.get("proto") or "")
    http = obj.get("http") if isinstance(obj.get("http"), dict) else None

    if kind in HTTP_TYPES and http:
        fields = _http_fields(http)
        fields.update({"event_type": kind, "flow_id": obj.get("flow_id"),
                       "src_port": obj.get("src_port"), "dest_port": obj.get("dest_port")})
        return Event(
            seq=seq,
            ts=ts,
            source="suricata",
            host=str(http.get("hostname") or obj.get("host") or ""),
            event_type="http_request",
            src_ip=src_ip,
            dst_ip=dst_ip,
            service="http",
            status=str(http.get("status") or ""),
            message="%s %s" % (fields["http_method"], fields["url"]),
            raw=json.dumps(obj, separators=(",", ":")),
            dataset=dataset,
            sensor=str(obj.get("host") or ""),
            fields=fields,
        )

    if kind == "alert":
        alert = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
        fields = {
            "event_type": kind,
            "signature": str(alert.get("signature") or ""),
            "category": str(alert.get("category") or ""),
            "severity": alert.get("severity"),
            "action": str(alert.get("action") or ""),
            "src_port": obj.get("src_port"),
            "dest_port": obj.get("dest_port"),
            "proto": proto,
        }
        if http:
            fields.update(_http_fields(http))
        return Event(
            seq=seq,
            ts=ts,
            source="suricata",
            host=str(obj.get("host") or ""),
            event_type="ids_alert",
            src_ip=src_ip,
            dst_ip=dst_ip,
            service=proto.lower() or "alert",
            status=str(fields.get("action") or ""),
            message=fields["signature"],
            raw=json.dumps(obj, separators=(",", ":")),
            dataset=dataset,
            sensor=str(obj.get("host") or ""),
            fields=fields,
        )

    if kind == "flow":
        flow = obj.get("flow") if isinstance(obj.get("flow"), dict) else {}
        fields = {
            "event_type": kind,
            "proto": proto,
            "bytes_toserver": flow.get("bytes_toserver"),
            "bytes_toclient": flow.get("bytes_toclient"),
            "pkts_toserver": flow.get("pkts_toserver"),
            "pkts_toclient": flow.get("pkts_toclient"),
            "src_port": obj.get("src_port"),
            "dest_port": obj.get("dest_port"),
        }
        return Event(
            seq=seq,
            ts=ts,
            source="suricata",
            host=str(obj.get("host") or ""),
            event_type="network_flow",
            src_ip=src_ip,
            dst_ip=dst_ip,
            service=proto.lower() or "flow",
            message="%s flow %s bytes to server" % (proto, fields["bytes_toserver"]),
            raw=json.dumps(obj, separators=(",", ":")),
            dataset=dataset,
            sensor=str(obj.get("host") or ""),
            fields=fields,
        )

    # A shape this parser does not map. Counted as skipped by the caller, because
    # an unmapped event type is not the same as a clean file.
    return None


@register("suricata")
def parse_suricata(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(obj, dict):
                continue
            event = _event_from_object(obj, index, name)
            if event is not None:
                yield event
