"""nginx key="value" access logs, the shape F5/NGINX Plus and many WAFs emit.

This is the format the Confluence CVE-2023-22515 capture uses: one line per
request, every field as ``key="value"``. It is not the combined format the
access-log parser reads (there the line is positional), so a combined-format
parser reads zero events from it - and zero events is the answer that looks like
a quiet host, which is why ``sniff()`` refused the file instead.

The fields are mapped onto the same names the other web parsers produce, so the
web rules apply unchanged:

    src_ip, dest_ip, http_method, uri_path + uri_query -> url, status,
    http_user_agent, http_referer, http_x_forwarded_for, bytes_in, bytes_out,
    time_local -> ts, server/site -> host

One line is one event. A line without the fields that make it a request (no
``uri_path`` and no ``status``) is counted as skipped, and the triage path
reports skipped lines for this format the way it does for the other one-line
formats, so a truncated or mixed file says what it read.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional
from urllib.parse import unquote

from ..model import Event
from . import register

# key="value", where the value may contain escaped quotes.
PAIR_RE = re.compile(r'([A-Za-z0-9_]+)="((?:[^"\\]|\\.)*)"')
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def fields_of(line: str) -> dict:
    return {key: _unescape(value) for key, value in PAIR_RE.findall(line)}


def is_nginx_kv(line: str) -> bool:
    """True when a line carries the key=value request shape."""
    if "uri_path=" not in line and "request_uri=" not in line:
        return False
    return "status=" in line and "=" in line


def _timestamp(value: str) -> Optional[datetime]:
    if not value:
        return None
    for fmt in (TIME_FORMAT, "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _blank(value: str) -> str:
    return "" if value in ("-", "") else value


@register("nginxkv")
def parse_nginx_kv(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle, 1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            if not is_nginx_kv(line):
                continue
            fields = fields_of(line)
            uri = _blank(fields.get("uri_path") or fields.get("request_uri") or "")
            query = _blank(fields.get("uri_query") or "")
            url = uri + (("?" + query) if query else "")
            method = _blank(fields.get("http_method") or fields.get("request_method") or "")
            host = _blank(fields.get("server") or fields.get("site") or "")
            flat = {
                "http_method": method,
                "url": url,
                "url_decoded": unquote(url),
                "http_host": host,
                "user_agent": _blank(fields.get("http_user_agent") or ""),
                "referer": _blank(fields.get("http_referer") or ""),
                "content_type": _blank(fields.get("category") or fields.get("content_type") or ""),
                "xff": _blank(fields.get("http_x_forwarded_for") or ""),
                "status_code": fields.get("status"),
                "bytes_in": fields.get("bytes_in"),
                "bytes_out": fields.get("bytes_out"),
                "response_time": fields.get("response_time"),
                "nginx_version": _blank(fields.get("nginx_version") or ""),
                "event_type": "http_request",
            }
            yield Event(
                seq=index,
                ts=_timestamp(_blank(fields.get("time_local") or "")),
                source="nginxkv",
                host=host,
                event_type="http_request",
                src_ip=_blank(fields.get("src_ip") or fields.get("src") or "") or None,
                dst_ip=_blank(fields.get("dest_ip") or "") or None,
                service="http",
                status=_blank(fields.get("status") or ""),
                message="%s %s" % (method, url),
                raw=line,
                dataset=name,
                sensor=host,
                fields=flat,
            )
