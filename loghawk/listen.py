"""Listen for syslog and triage it as it arrives.

``loghawk stream`` follows files, and a sensor that speaks syslog has no file to
follow: it sends datagrams, or it opens a connection and streams. This is the
other half of live collection - UDP and TCP receivers that hand every message to
the same ``StreamRunner`` the file follower uses, so the rules, the bounded state
and the alert file are the same objects, not a second implementation.

What it reads: one syslog message per datagram on UDP, and on TCP either
newline-delimited messages (RFC 6587 non-transparent framing) or octet-counted
ones (``123 <message>``), because sensors disagree about which they send. A
leading ``<PRI>`` is removed before parsing; the rest is a syslog line, which is
what the syslog parser already reads. A message that parses to no event is
counted as unparsed rather than dropped in silence: a listener that quietly
discards what it cannot read is worse than one that never started.

What it does not do: TLS, RFC 5424 structured data, or a disk buffer. A message
that arrives while the process is down is gone.
"""
from __future__ import annotations

import collections
import select
import socket
from typing import Dict, List, Optional, Tuple

from .stream import Sensor, StreamRunner

PRI_RE = __import__("re").compile(r"^<\d{1,3}>")

DEFAULT_PORT = 5514
# Every counter a status line can show, so a quiet listener reports zeroes rather
# than missing keys: a dashboard should not have to guess which fields exist.
COUNTERS = ("messages", "bytes", "events", "unparsed", "empty", "oversized",
            "clients", "clients_refused", "clients_dropped")
MAX_MESSAGE = 65535
MAX_CLIENTS = 64
CLIENT_BUFFER = 262144          # bytes held per connection before it is dropped


def strip_pri(message: str) -> str:
    """The message without its ``<PRI>`` field, which is a number, not content."""
    return PRI_RE.sub("", message, count=1)


class _Client:
    __slots__ = ("sock", "peer", "buffer")

    def __init__(self, sock: socket.socket, peer: Tuple[str, int]) -> None:
        self.sock = sock
        self.peer = peer
        self.buffer = b""


def _split_messages(buffer: bytes) -> Tuple[List[bytes], bytes]:
    """Messages completed by this buffer, and the partial one left over.

    Octet-counted framing is tried first: a sensor that sends it starts every
    message with a length and a space, and a message that begins with a digit is
    otherwise impossible in syslog, which starts with ``<`` or a timestamp.
    """
    messages: List[bytes] = []
    while buffer:
        if buffer[:1].isdigit():
            space = buffer.find(b" ")
            if space == -1 or space > 10:
                break
            try:
                length = int(buffer[:space])
            except ValueError:
                break
            start = space + 1
            if len(buffer) < start + length:
                break
            messages.append(buffer[start:start + length])
            buffer = buffer[start + length:]
            continue
        newline = buffer.find(b"\n")
        if newline == -1:
            break
        messages.append(buffer[:newline])
        buffer = buffer[newline + 1:]
    return messages, buffer


class SyslogListener:
    """UDP and TCP syslog receivers feeding one stream runner."""

    def __init__(self, runner: StreamRunner,
                 udp: Optional[Tuple[str, int]] = None,
                 tcp: Optional[Tuple[str, int]] = None,
                 sensor: str = "syslog",
                 max_clients: int = MAX_CLIENTS,
                 max_message: int = MAX_MESSAGE) -> None:
        if udp is None and tcp is None:
            raise ValueError("a listener needs a udp address, a tcp address, or both")
        self.runner = runner
        self.sensor = Sensor(sensor, "", "syslog")
        self.max_clients = max_clients
        self.max_message = max_message
        self.counts: Dict[str, int] = collections.Counter()
        self.udp_sock: Optional[socket.socket] = None
        self.tcp_sock: Optional[socket.socket] = None
        self.clients: List[_Client] = []
        if udp is not None:
            self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.udp_sock.bind(udp)
            self.udp_sock.setblocking(False)
        if tcp is not None:
            self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp_sock.bind(tcp)
            self.tcp_sock.listen(16)
            self.tcp_sock.setblocking(False)

    # ------------------------------------------------------------------ addresses
    def addresses(self) -> Dict[str, Tuple[str, int]]:
        """The addresses actually bound, which is how a test learns a port."""
        out: Dict[str, Tuple[str, int]] = {}
        if self.udp_sock is not None:
            out["udp"] = self.udp_sock.getsockname()
        if self.tcp_sock is not None:
            out["tcp"] = self.tcp_sock.getsockname()
        return out

    # --------------------------------------------------------------------- intake
    def handle_message(self, raw: bytes) -> int:
        """Triage one syslog message. Returns the events it produced."""
        self.counts["messages"] += 1
        self.counts["bytes"] += len(raw)
        text = strip_pri(raw.decode("utf-8", "replace")).strip("\x00\r\n ")
        if not text:
            self.counts["empty"] += 1
            return 0
        events = self.runner.feed(self.sensor, [text + "\n"])
        if events:
            self.counts["events"] += events
        else:
            # Named, not silent: a sensor sending a shape this cannot read shows up
            # in the status line instead of looking like a quiet network.
            self.counts["unparsed"] += 1
        return events

    def _read_udp(self) -> None:
        while True:
            try:
                raw, _ = self.udp_sock.recvfrom(self.max_message)
            except BlockingIOError:
                return
            except OSError:
                return
            if len(raw) >= self.max_message:
                self.counts["oversized"] += 1
                continue
            self.handle_message(raw)

    def _accept(self) -> None:
        while True:
            try:
                sock, peer = self.tcp_sock.accept()
            except (BlockingIOError, OSError):
                return
            if len(self.clients) >= self.max_clients:
                sock.close()
                self.counts["clients_refused"] += 1
                continue
            sock.setblocking(False)
            self.clients.append(_Client(sock, peer))
            self.counts["clients"] += 1

    def _read_client(self, client: _Client) -> bool:
        """Read what this connection has. Returns False when it is gone."""
        try:
            chunk = client.sock.recv(65536)
        except BlockingIOError:
            return True
        except OSError:
            return False
        if not chunk:
            return False
        client.buffer += chunk
        if len(client.buffer) > CLIENT_BUFFER:
            # A connection that never frames a message is not a sensor.
            self.counts["clients_dropped"] += 1
            return False
        messages, client.buffer = _split_messages(client.buffer)
        for message in messages:
            self.handle_message(message)
        return True

    def _drop(self, client: _Client) -> None:
        try:
            client.sock.close()
        except OSError:
            pass
        if client in self.clients:
            self.clients.remove(client)

    # ------------------------------------------------------------------- the loop
    def poll(self, timeout: float = 0.2) -> None:
        """One pass: whatever is readable now, then return."""
        readers: List[socket.socket] = []
        if self.udp_sock is not None:
            readers.append(self.udp_sock)
        if self.tcp_sock is not None:
            readers.append(self.tcp_sock)
        readers.extend(client.sock for client in self.clients)
        try:
            ready, _, _ = select.select(readers, [], [], timeout)
        except (OSError, ValueError):
            return
        for sock in ready:
            if sock is self.udp_sock:
                self._read_udp()
            elif sock is self.tcp_sock:
                self._accept()
            else:
                for client in list(self.clients):
                    if client.sock is sock and not self._read_client(client):
                        self._drop(client)

    def serve(self, stop_after: Optional[float] = None,
              max_messages: Optional[int] = None,
              status: Optional[callable] = None) -> Dict[str, int]:
        """Serve until stopped. ``stop_after`` idle seconds is for tests and demos."""
        idle = 0.0
        while True:
            before = self.counts["messages"]
            self.poll()
            if self.counts["messages"] != before:
                idle = 0.0
                if status is not None:
                    # Zero-filled, so a status formatter naming a counter that has
                    # not happened yet prints 0 instead of raising KeyError.
                    status({name: self.counts[name] for name in COUNTERS})
            else:
                idle += 0.2
            if max_messages is not None and self.counts["messages"] >= max_messages:
                break
            if stop_after is not None and idle >= stop_after:
                break
        return {name: self.counts[name] for name in COUNTERS}

    def close(self) -> None:
        for client in list(self.clients):
            self._drop(client)
        for sock in (self.udp_sock, self.tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self.udp_sock = None
        self.tcp_sock = None
