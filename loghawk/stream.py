"""Follow live logs and triage them with bounded state.

A batch run reads files that have finished being written. A sensor does not: the
file grows, rotates, and is truncated, and the process is expected to keep
running for weeks. This module is the reading side of that - a follower that
survives rotation, a sensor map so several hosts feed one engine, and a runner
that holds the engine to the bounds in ``engine.Engine`` and writes every alert
out as it fires.

What it is not: an EVTX reader. Windows event logs are a chunked binary
container, and reading a chunk while Windows is writing it is not something this
can do correctly without a native reader. A sensor for Windows events is a text
stream - Sysmon or Security events rendered as XML or text by the agent that
collects them.
"""
from __future__ import annotations

import collections
import json
import os
import time
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from . import parsers
from .parsers import weblog as weblog_parser, windows as windows_parser
from .engine import Engine
from .model import Alert, Event
from .rules import Rule

from .atomic_io import write_text

DEFAULT_POLL_SECONDS = 0.5


def _text_record_start(text: str) -> bool:
    """True when the buffer looks like the Splunk text rendering of Windows events.

    Decided by the text, not by the sensor's declared format: a sensor may be left on
    auto-detect, and a capture of this shape then has no closing tag to wait for.
    """
    if "<Event" in text:
        return False
    return bool(windows_parser.TEXT_RECORD_RE.search(text))


def _effective_format(fmt: str, buffer: List[str], text: str) -> str:
    """The format to read this buffer as, resolving a sensor left on auto-detect.

    A sensor on "auto" cannot assemble a block it has not recognised: fed one line at
    a time, a raw request capture streamed 262 records of the 263 the batch reader
    reads, because the request lines parsed alone and their headers and bodies did
    not. The first line of a block says what the block is.
    """
    if fmt and fmt != "auto":
        return fmt
    head = buffer[0].strip() if buffer else ""
    if weblog_parser.REQUEST_LINE_RE.match(head):
        return "httpraw"
    if _text_record_start(text):
        return "windows"
    return "auto"


def _line_count(text: str) -> int:
    return text.count("\n")


class Sensor:
    """One feed: a path, a name, and how to parse what it writes."""

    def __init__(self, name: str, path: str, fmt: str = "auto") -> None:
        self.name = name
        self.path = path
        self.fmt = fmt

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "Sensor(%r, %r, %r)" % (self.name, self.path, self.fmt)


def parse_sensors(specs: Iterable[str], formats: Optional[Dict[str, str]] = None) -> List[Sensor]:
    """Turn ``name=path`` strings into sensors, with optional per-sensor formats."""
    formats = formats or {}
    sensors: List[Sensor] = []
    seen = set()
    for spec in specs:
        if "=" not in spec:
            raise ValueError("sensor %r is not name=path" % spec)
        name, _, path = spec.partition("=")
        name = name.strip()
        path = path.strip()
        if not name or not path:
            raise ValueError("sensor %r is not name=path" % spec)
        if name in seen:
            raise ValueError("two sensors are both named %r" % name)
        seen.add(name)
        sensors.append(Sensor(name, path, formats.get(name, "auto")))
    return sensors


def follow_file(path: str, from_start: bool = True,
                poll_seconds: float = DEFAULT_POLL_SECONDS,
                stop_when_idle: Optional[float] = None) -> Iterator[str]:
    """Yield lines from a file that keeps being written, across rotation.

    Rotation is handled by re-opening when the inode under the path changes, and
    truncation by seeking back to the start when the file is shorter than the
    offset already read. ``stop_when_idle`` is for tests and for a bounded run:
    stop once no new line has arrived for that many seconds.
    """
    handle = None
    inode = None
    last_size = 0
    idle_since = time.monotonic()
    while True:
        if handle is None:
            try:
                handle = open(path, "r", encoding="utf-8", errors="replace")
            except FileNotFoundError:
                if stop_when_idle is not None and time.monotonic() - idle_since > stop_when_idle:
                    return
                time.sleep(poll_seconds)
                continue
            stat = os.fstat(handle.fileno())
            inode = stat.st_ino
            last_size = stat.st_size
            if not from_start:
                handle.seek(0, os.SEEK_END)
            from_start = True
        chunk = handle.readline()
        if chunk:
            idle_since = time.monotonic()
            yield chunk
            continue
        # Nothing buffered: check for rotation or truncation before waiting.
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            handle.close()
            handle = None
            continue
        if stat.st_ino != inode:
            handle.close()
            handle = None
            continue
        # Truncation is a shrinking file, which is not the same test as "smaller
        # than my read offset": a rewritten line can leave the size equal.
        if stat.st_size < last_size or stat.st_size < handle.tell():
            last_size = stat.st_size
            handle.seek(0)
            continue
        last_size = stat.st_size
        if stop_when_idle is not None and time.monotonic() - idle_since > stop_when_idle:
            handle.close()
            return
        time.sleep(poll_seconds)


class _PathState:
    """One followed path and what the reader knows about it."""

    __slots__ = ("sensor", "path", "handle", "inode", "last_size", "idle_since")

    def __init__(self, sensor: str, path: str) -> None:
        self.sensor = sensor
        self.path = path
        self.handle = None
        self.inode = None
        self.last_size = 0
        self.idle_since = time.monotonic()


class Follower:
    """Follow several files in one loop, without a thread per sensor.

    Round-robin rather than concurrent: each pass reads whatever is buffered on
    every sensor, then sleeps once. That keeps one process, one engine and one
    ordering, and it means a sensor that disappears cannot take the loop down.
    """

    def __init__(self, sensors: List[Sensor], from_start: bool = True,
                 poll_seconds: float = DEFAULT_POLL_SECONDS) -> None:
        self.states = [_PathState(sensor.name, sensor.path) for sensor in sensors]
        self.from_start = from_start
        self.poll_seconds = poll_seconds

    def _open(self, state: _PathState):
        try:
            handle = open(state.path, "r", encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        stat = os.fstat(handle.fileno())
        state.handle = handle
        state.inode = stat.st_ino
        state.last_size = stat.st_size
        if not self.from_start:
            handle.seek(0, os.SEEK_END)
            self.from_start = True
        return handle

    def poll(self) -> List[Tuple[str, str]]:
        """Everything readable right now, in sensor order."""
        out: List[Tuple[str, str]] = []
        for state in self.states:
            handle = state.handle or self._open(state)
            if handle is None:
                continue
            while True:
                line = handle.readline()
                if not line:
                    break
                state.idle_since = time.monotonic()
                out.append((state.sensor, line))
            try:
                stat = os.stat(state.path)
            except FileNotFoundError:
                handle.close()
                state.handle = None
                continue
            if stat.st_ino != state.inode:
                # The path now points at a new file: reopen it in the same pass so
                # a rotated sensor does not wait a whole poll interval to be read.
                handle.close()
                state.handle = None
                fresh = self._open(state)
                if fresh is None:
                    continue
                while True:
                    line = fresh.readline()
                    if not line:
                        break
                    state.idle_since = time.monotonic()
                    out.append((state.sensor, line))
                continue
            if stat.st_size < state.last_size or stat.st_size < handle.tell():
                state.last_size = stat.st_size
                handle.seek(0)
                continue
            state.last_size = stat.st_size
        return out

    def follow(self, stop_when_idle: Optional[float] = None) -> Iterator[Tuple[str, str]]:
        while True:
            batch = self.poll()
            if batch:
                for item in batch:
                    yield item
                continue
            if stop_when_idle is not None:
                idle = min((time.monotonic() - state.idle_since for state in self.states),
                           default=0.0)
                if idle > stop_when_idle:
                    return
            time.sleep(self.poll_seconds)


class StreamRunner:
    """Feed sensors into one bounded engine and write alerts as they fire."""

    def __init__(self, rules: Iterable[Rule], sensors: List[Sensor],
                 out_dir: str = "", max_groups: int = 4096, max_alerts: int = 2000,
                 correlate_window: int = 3600, status_every: int = 0,
                 status: Optional[Callable[[Dict[str, object]], None]] = None) -> None:
        self.sensors = sensors
        self.out_dir = out_dir
        self.alerts_path = os.path.join(out_dir, "alerts.jsonl") if out_dir else ""
        self.status_every = status_every
        self.status = status
        self.counts: Dict[str, int] = collections.Counter()
        if self.alerts_path:
            os.makedirs(out_dir, exist_ok=True)
            write_text(self.alerts_path, "")
        self.engine = Engine(
            rules,
            correlate_window=correlate_window,
            max_groups=max_groups,
            max_alerts=max_alerts,
            alert_sink=self._sink,
        )

    def _sink(self, alert: Alert) -> None:
        if not self.alerts_path:
            return
        with open(self.alerts_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    def feed_tagged(self, tagged: Iterable[Tuple[str, str]]) -> int:
        """Triage lines that already carry their sensor's name."""
        by_sensor: Dict[str, List[str]] = collections.defaultdict(list)
        parsed = 0
        for name, line in tagged:
            self.counts[name + ":lines"] += 1
            buffer = by_sensor[name]
            buffer.append(line)
            for event in self._parse_block(self._sensor(name), buffer):
                parsed += 1
                self.engine.process(event)
            if self.status_every and self.engine.result.events % self.status_every == 0:
                self.report()
        return parsed

    def _sensor(self, name: str) -> Sensor:
        for sensor in self.sensors:
            if sensor.name == name:
                return sensor
        return Sensor(name, "", "auto")

    def feed(self, sensor: Sensor, lines: Iterable[str]) -> int:
        """Triage one sensor's lines. Returns how many events were parsed."""
        buffer: List[str] = []
        parsed = 0
        for line in lines:
            self.counts[sensor.name + ":lines"] += 1
            buffer.append(line)
            for event in self._parse_block(sensor, buffer):
                parsed += 1
                self.engine.process(event)
                if self.status_every and self.engine.result.events % self.status_every == 0:
                    self.report()
        # A block format holds its last record until the next one starts: read it now.
        for event in self.flush(sensor, buffer):
            parsed += 1
            self.engine.process(event)
        return parsed

    def _parse_block(self, sensor: Sensor, buffer: List[str]) -> List[Event]:
        """The records the buffer now completes, or [] when it holds an incomplete one.

        A single line is the normal case. Some formats are multi-line records - Windows
        XML, the Splunk text rendering of a Windows event, and a raw HTTP request - and
        each says a record has started in its own way. Measured before this existed: a
        73-event Windows text capture streamed as 1 event, and a 140-request raw HTTP
        capture as 1 event, while the batch reader read both in full.

        A completed span can hold more than one record (a batch of requests can arrive
        between two calls), so every event the span produces is returned. Taking only
        the first silently dropped the rest: measured on the benign HTTP capture, 262
        records read where the batch reader reads 263.
        """
        text = "".join(buffer)
        fmt = _effective_format(sensor.fmt, buffer, text)
        if fmt in ("windows", "evtx") or "<Event" in text or _text_record_start(text):
            if "</Event>" in text:
                del buffer[:]
                return self._events_from(text, sensor, fmt)
            if _text_record_start(text):
                # The Splunk text rendering has no closing tag: a record ends where
                # the next one's timestamp line begins.
                cuts = [match.start() for match in windows_parser.TEXT_RECORD_RE.finditer(text)]
                if len(cuts) < 2:
                    return []
                complete = text[: cuts[-1]]
                del buffer[: _line_count(complete)]
                return self._events_from(complete, sensor, fmt)
            if len(buffer) > 200:      # a record that never closes is not a record
                buffer.clear()
            return []
        if fmt == "httpraw":
            # A request block ends where the next request line begins.
            start = weblog_parser.REQUEST_LINE_RE
            cuts = [i for i, line in enumerate(buffer) if i and start.match(line.strip())]
            if not cuts:
                return []
            complete = "".join(buffer[: cuts[-1]])
            del buffer[: cuts[-1]]
            return self._events_from(complete, sensor, fmt)
        # One line is one record: take it and leave the buffer empty.
        del buffer[:]
        return self._events_from(text, sensor, fmt)

    def _events_from(self, text: str, sensor: Sensor, fmt: str = "") -> List[Event]:
        """Every record the parser reads from this span, each tagged with its sensor."""
        try:
            events = list(parsers.parse_text(text, fmt=fmt or sensor.fmt))
        except Exception:
            return []
        for event in events:
            event.sensor = sensor.name
        return events

    def flush(self, sensor: Sensor, buffer: List[str]) -> List[Event]:
        """Read what is left in a block buffer, at the end of a feed."""
        if not buffer:
            return []
        text = "".join(buffer)
        fmt = _effective_format(sensor.fmt, buffer, text)
        del buffer[:]
        return self._events_from(text, sensor, fmt)

    def report(self) -> Dict[str, object]:
        """A status line's worth of truth, including what the bounds did."""
        stats = {
            "events": self.engine.result.events,
            "alerts": len(self.engine.result.alerts),
            "sensors": dict(sorted(self.counts.items())),
        }
        stats.update(self.engine.bounds())
        if self.status is not None:
            self.status(stats)
        return stats

    def finish(self) -> Dict[str, object]:
        """Correlate the retained alerts and return the final state."""
        self.engine.result.incidents = self.engine.correlate(self.engine.result.alerts)
        return self.report()
