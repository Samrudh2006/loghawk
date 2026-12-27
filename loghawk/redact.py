"""Take secrets out of the evidence an alert keeps, and say that it did.

A detection tool has to quote what it saw or nobody can check it. The quote is
also real traffic: a query string can carry a token, a Windows command line can
carry a password, and an access-log line can carry a session id in a referer.
Those quotes end up in run.json, the tickets and the stream, which are the files
an analyst shares.

The marker carries the fact that something was removed and how long it was -
``password=[redacted:9 chars]`` - because a bare ``[redacted]`` would read as if
the capture contained that text, and an artifact that lies about the evidence is
worse than one that leaks a length.

Name-based only. A high-entropy heuristic would mask hashes, GUIDs and base64
payloads an analyst needs, and a redaction that eats evidence is worse than one
that misses. Matching is untouched: rules read the real bytes, this only changes
what is written down.
"""
from __future__ import annotations

import re

# Parameter and flag names whose value is a secret. Suffixes and prefixes are
# allowed ("client_secret", "X-Api-Key", "user_password"), which is why the
# patterns below wrap the name in word characters rather than matching exactly.
SECRET_WORDS = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
    "api_key", "api-key", "sessionid", "session_id", "cookie", "authorization",
    "otp", "pin", "csrf", "privatekey", "private_key", "passcode",
)

_NAME = "|".join(word.replace("_", "[_-]?") for word in SECRET_WORDS)

# name=value, the shape of a query string, a form body or a JSON field
_KEY_VALUE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*(?:%s)[A-Za-z0-9_.\-]*)(?P<sep>\s*=\s*)"
    r"(?P<value>[^&\s;,]+)" % _NAME,
    re.IGNORECASE,
)

# "api_key": "abc123", the shape of a JSON body
_JSON = re.compile(
    r'(?P<key>"[A-Za-z0-9_.\-]*(?:%s)[A-Za-z0-9_.\-]*")(?P<sep>\s*:\s*)'
    r'(?P<value>"[^"]*")' % _NAME,
    re.IGNORECASE,
)

# Authorization: Bearer abc / Cookie: sid=abc, the shape of a header line
_HEADER = re.compile(
    r"(?P<key>\b(?:authorization|proxy-authorization|x-api-key|cookie|set-cookie))"
    r"(?P<sep>\s*:\s*)(?P<value>[^\r\n]+)",
    re.IGNORECASE,
)

# -Password hunter2 / --api-key=abc123, the shape of a command line
_FLAG = re.compile(
    r"(?P<flag>--?(?:%s))(?P<sep>\s+|=)(?P<value>[^\s&;]+)" % _NAME,
    re.IGNORECASE,
)


def marker(value: str) -> str:
    """What replaces a removed value: it says something was here, and how long."""
    return "[redacted:%d chars]" % len(value)


def redact(text: str) -> tuple:
    """Return (text with secret values masked, number of values masked)."""
    if not text:
        return text, 0
    count = 0

    def key_value(match: "re.Match") -> str:
        nonlocal count
        count += 1
        return match.group("key") + match.group("sep") + marker(match.group("value"))

    def flag(match: "re.Match") -> str:
        nonlocal count
        count += 1
        return match.group("flag") + match.group("sep") + marker(match.group("value"))

    def json_value(match: "re.Match") -> str:
        nonlocal count
        count += 1
        return match.group("key") + match.group("sep") + '"' + marker(match.group("value")[1:-1]) + '"'

    def header(match: "re.Match") -> str:
        nonlocal count
        count += 1
        return match.group("key") + match.group("sep") + marker(match.group("value").strip())

    redacted = _KEY_VALUE.sub(key_value, text)
    redacted = _JSON.sub(json_value, redacted)
    redacted = _HEADER.sub(header, redacted)
    # The flag pattern runs second: after the first pass a masked value no longer
    # looks like a value, so nothing is masked twice.
    redacted = _FLAG.sub(flag, redacted)
    return redacted, count
