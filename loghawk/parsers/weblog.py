"""Web access log parsers.

Two input shapes are supported:

* Apache/Nginx combined access logs (one request per line).
* Raw HTTP request captures such as the CSIC 2010 HTTP dataset, where each
  request is a block of headers plus an optional body.

Request targets and bodies are URL-decoded before matching so that encoded
payloads are visible to the rules.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, List, Optional
from urllib.parse import unquote, unquote_plus

from ..model import Event
from . import register

COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>[^"]*?) '
    r'(?:HTTP/[\d.]+)?" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

REQUEST_LINE_RE = re.compile(r"^(?P<method>[A-Z]{3,10})\s+(?P<url>\S+)(?:\s+(?P<proto>HTTP/[\d.]+))?\s*$")
HEADER_RE = re.compile(r"^(?P<name>[A-Za-z0-9\-]+):\s*(?P<value>.*)$")


def _event_from_request(
    method: str,
    url: str,
    headers: dict,
    body: str,
    line_no: int,
    dataset: str,
) -> Event:
    decoded_url = unquote(url)
    decoded_body = unquote_plus(body or "")
    # Attack traffic is often double-encoded to slip past a filter that only
    # decodes once, so keep both views of the target and the body.
    twice_url = unquote(decoded_url)
    twice_body = unquote_plus(decoded_body)
    host = headers.get("host", "")
    fields = {
        "http_method": method,
        "url": url,
        "url_decoded": decoded_url,
        "body": body,
        "body_decoded": decoded_body,
        "url_decoded_twice": twice_url,
        "body_decoded_twice": twice_body,
        "user_agent": headers.get("user-agent", ""),
        "referer": headers.get("referer", ""),
        "http_host": host,
        "content_type": headers.get("content-type", ""),
        "request_length": len(url) + len(body or ""),
    }
    return Event(
        seq=line_no,
        source="weblog",
        host=host,
        event_type="http_request",
        src_ip=headers.get("x-forwarded-for") or None,
        service="http",
        message="%s %s" % (method, url),
        raw="%s %s" % (method, url),
        dataset=dataset,
        fields=fields,
    )


@register("weblog")
def parse_weblog(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    """Parse a combined access log, one request per line."""
    name = dataset or path.rsplit("/", 1)[-1]
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            match = COMBINED_RE.match(line)
            if not match:
                continue
            ts = None
            try:
                ts = datetime.strptime(match.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S")
            except ValueError:
                ts = None
            url = match.group("url")
            headers = {
                "user-agent": match.group("ua") or "",
                "referer": match.group("referer") or "",
            }
            event = _event_from_request(
                match.group("method"), url, headers, "", idx, name
            )
            event.ts = ts
            event.src_ip = match.group("ip")
            event.status = match.group("status")
            event.fields["status_code"] = int(match.group("status"))
            event.fields["bytes"] = match.group("size")
            event.raw = line
            yield event


@register("httpraw")
def parse_http_raw(path: str, dataset: Optional[str] = None, **_: object) -> Iterator[Event]:
    """Parse raw HTTP request captures (request line + headers + body blocks)."""
    name = dataset or path.rsplit("/", 1)[-1]
    block: List[str] = []
    line_no = 0
    start_line = 0
    counter = 0

    def flush() -> Optional[Event]:
        nonlocal block, counter
        if not block:
            return None
        lines = list(block)
        block = []
        head = lines[0]
        match = REQUEST_LINE_RE.match(head.strip())
        if not match:
            return None
        headers = {}
        body_lines: List[str] = []
        in_body = False
        for raw_line in lines[1:]:
            if in_body:
                body_lines.append(raw_line)
                continue
            if raw_line.strip() == "":
                in_body = True
                continue
            header = HEADER_RE.match(raw_line)
            if header:
                headers[header.group("name").lower()] = header.group("value").strip()
        counter += 1
        return _event_from_request(
            match.group("method"),
            match.group("url"),
            headers,
            "\n".join(body_lines).strip(),
            counter,
            name,
        )

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if REQUEST_LINE_RE.match(line.strip()) and block:
                event = flush()
                if event:
                    yield event
                start_line = idx
            if not block and not line.strip():
                continue
            if line.strip() or block:
                block.append(line)
            line_no = idx
    event = flush()
    if event:
        yield event
