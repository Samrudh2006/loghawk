"""Put captured bytes into a document without letting them edit the document.

Two rules, and they pull in opposite directions, which is why they live together
here.

**Inside a fenced code block the bytes are literal.** No HTML escaping: CommonMark
does not decode entities inside a fence, so escaping there does not protect
anything, it only corrupts the evidence - an analyst would read ``&lt;script&gt;``
where the capture held ``<script>``, and copying the block out would give the
wrong bytes. Escaping belongs in table cells and prose, which are rendered.

**Outside it, the payload is not allowed to close the fence.** The fence is a run
of backticks longer than any run inside the payload, so a line of backticks in the
traffic cannot end the block and turn the rest of the capture into live Markdown.
Every parser today prefixes its raw line with a timestamp, a ``type=`` field or a
brace, which makes a leading backtick run unreachable - but the fix must not
depend on that staying true.

A cut is marked by the tool, never inside the bytes: ``⟦loghawk:cut N/M⟧`` says how
much of the line is shown and how long the line was, in a token the capture cannot
plausibly contain. The longer note after an evidence block says it in words.
"""
from __future__ import annotations

import re

_BACKTICKS = re.compile(r"`+")


def cut(text: str, limit: int) -> tuple:
    """Return (the text cut to ``limit`` characters, the original length)."""
    text = text or ""
    if limit <= 0 or len(text) <= limit:
        return text, len(text)
    return text[:limit], len(text)


def cut_marker(shown: int, total: int) -> str:
    """The tool's own mark that a quote is not the whole line."""
    return "⟦loghawk:cut %d/%d⟧" % (shown, total)


def fence(text: str) -> str:
    """A fenced block whose delimiter the payload cannot close.

    The payload gets one newline appended if it does not end with one: a fence
    appended directly to the last data line would be absorbed by it.
    """
    body = text or ""
    longest = max((len(run) for run in _BACKTICKS.findall(body)), default=0)
    delimiter = "`" * max(3, longest + 1)
    if not body.endswith("\n"):
        body += "\n"
    return "%s\n%s%s\n" % (delimiter, body, delimiter)


def truncation_note(shown: int, total: int) -> str:
    """The sentence after an evidence block, in words rather than a symbol."""
    if total <= shown:
        return ""
    return ("_loghawk: the bytes above are cut at %d of %d characters, so this is not the "
            "whole line._" % (shown, total))
