"""A file's content, independent of the line endings the checkout chose.

A digest over raw bytes answers "what is in the working tree", not "what is in this
build": a Windows checkout writes CRLF where the commit holds LF, so every text file
differs from its own commit and a page that is correct is reported as not the build's.
The comparison belongs to content, so text is normalised and a binary is never touched -
a PNG carrying a CRLF byte pair has to hash as it is, or the digest would name bytes
nobody downloads.
"""
from __future__ import annotations

import hashlib

# Enough bytes to see a NUL in a file that is really binary. A UTF-8 text file cannot
# contain one, and a binary's header is where its signature lives.
PROBE = 8192


def content_bytes(raw: bytes) -> bytes:
    """The bytes to hash: CRLF rewritten to LF for text, unchanged for anything else."""
    if b"\0" in raw[:PROBE]:
        return raw
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    return raw.replace(b"\r\n", b"\n")


def content_digest(raw: bytes) -> bytes:
    """The sha256 of a file's content, as a digest object so a caller can chain it."""
    return hashlib.sha256(content_bytes(raw))


def digest_of(path: str) -> str:
    """Hex digest of a file's content, first 16 characters, as the build stamp prints it."""
    with open(path, "rb") as handle:
        return content_digest(handle.read()).hexdigest()[:16]
