"""Server-Sent Events (`text/event-stream`), read as the WHATWG HTML standard's
"event stream interpretation" says, in linear time and bounded memory.

Streamable HTTP answers a POST, and (up to 2025-11-25) a GET, with an event
stream whose `data` fields each carry one JSON-RPC message. A stream arrives in
arbitrary pieces: a line, a CRLF, a UTF-8 character can be cut anywhere, so the
parser keeps the unfinished line between `feed` calls and scans each byte once.

Bounds: an event whose lines add up to more than `max_event_bytes` is reported
as `oversized`, with its size and no data, and its bytes are dropped as they
arrive rather than buffered, so one huge event or one endless line costs the
cap at most.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_EVENT_BYTES = 4 * 1024 * 1024

_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True)
class SseEvent:
    """One dispatched event.

    `data` is the event's `data` lines joined by LF; `event` its type ("message"
    when none was given); `id` the last event id in effect when it was
    dispatched (the id a client would resume from); `retry` the reconnection
    time this event set, if any; `size` the bytes of its lines; `oversized` is
    true when `size` passed the cap, and `data` is then empty.
    """

    data: str
    event: str = "message"
    id: str | None = None
    retry: int | None = None
    size: int = 0
    oversized: bool = False


class SseParser:
    """Incremental `text/event-stream` parser.

    `feed(chunk)` returns the events the chunk completed; `close()` ends the
    stream and returns how many bytes of an unfinished event were discarded (the
    standard drops an event the stream ends inside).

    Lines end at CRLF, LF or CR; a CR that ends one chunk and an LF that starts
    the next are one line end. A leading UTF-8 byte order mark is skipped.
    Comment lines (`:` first) and unknown fields are ignored; an `id` holding a
    NUL is ignored; `retry` counts only when it is all ASCII digits.
    """

    def __init__(self, max_event_bytes: int = MAX_EVENT_BYTES) -> None:
        self._max = max_event_bytes
        self._pending = bytearray()  # the line being read, not yet ended
        self._discarding = False  # that line is past the cap: count it, keep nothing
        self._skip_lf = False  # the last chunk ended in CR
        self._first_line = True
        self._data: list[bytes] = []
        self._event_type = ""
        self._retry: int | None = None
        self._size = 0
        self._oversized = False
        self.last_event_id: str | None = None

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[SseEvent]:
        """Read the next piece of the stream; return the events it completed."""
        data = bytes(chunk)
        events: list[SseEvent] = []
        if self._skip_lf and data:
            self._skip_lf = False
            if data[:1] == b"\n":
                data = data[1:]
        if not data:
            return events
        last = max(data.rfind(b"\n"), data.rfind(b"\r"))
        if last < 0:
            self._extend_pending(data)
            return events
        head, tail = data[: last + 1], data[last + 1:]
        # `last` is the final line end, so a CR there is followed by nothing in
        # this chunk; the next one may start with the LF that completes it.
        self._skip_lf = head.endswith(b"\r") and not tail
        lines = head.splitlines()
        first = lines[0]
        if self._discarding:
            self._size += len(first) + 1
            self._discarding = False
        else:
            if self._pending:
                first = bytes(self._pending) + first
                self._pending.clear()
            self._line(first, events)
        for line in lines[1:]:
            self._line(line, events)
        if tail:
            self._extend_pending(tail)
        return events

    def close(self) -> int:
        """End the stream; the bytes of an event left unfinished, now dropped."""
        dropped = self._size + len(self._pending)
        self._pending.clear()
        self._discarding = False
        self._reset_event()
        return dropped

    def _extend_pending(self, data: bytes) -> None:
        if self._discarding:
            self._size += len(data)
            return
        if self._size + len(self._pending) + len(data) > self._max:
            self._size += len(self._pending) + len(data)
            self._pending.clear()
            self._discarding = True
            self._first_line = False
            self._mark_oversized()
            return
        self._pending += data

    def _mark_oversized(self) -> None:
        self._oversized = True
        self._data = []

    def _line(self, raw: bytes, events: list[SseEvent]) -> None:
        if self._first_line:
            self._first_line = False
            if raw.startswith(_BOM):
                raw = raw[len(_BOM):]
        if not raw:
            self._dispatch(events)
            return
        self._size += len(raw) + 1
        if self._oversized:
            return
        if self._size > self._max:
            self._mark_oversized()
            return
        if raw[:1] == b":":
            return
        colon = raw.find(b":")
        if colon < 0:
            field, value = raw, b""
        else:
            field, value = raw[:colon], raw[colon + 1:]
            if value[:1] == b" ":
                value = value[1:]
        if field == b"data":
            self._data.append(value)
        elif field == b"event":
            self._event_type = value.decode("utf-8", errors="replace")
        elif field == b"id":
            if b"\x00" not in value:
                self.last_event_id = value.decode("utf-8", errors="replace")
        elif field == b"retry":
            if value and value.isdigit():
                self._retry = int(value)

    def _dispatch(self, events: list[SseEvent]) -> None:
        event_type = self._event_type or "message"
        if self._oversized:
            events.append(SseEvent(data="", event=event_type, id=self.last_event_id,
                                   size=self._size, oversized=True))
        elif self._data:
            events.append(SseEvent(
                data=b"\n".join(self._data).decode("utf-8", errors="replace"),
                event=event_type,
                id=self.last_event_id,
                retry=self._retry,
                size=self._size,
            ))
        self._reset_event()

    def _reset_event(self) -> None:
        self._data = []
        self._event_type = ""
        self._retry = None
        self._size = 0
        self._oversized = False
