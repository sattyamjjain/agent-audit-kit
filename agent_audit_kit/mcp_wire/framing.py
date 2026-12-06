"""Newline-delimited framing, as MCP's stdio transport carries JSON-RPC.

On stdio each message is one line of UTF-8 JSON ended by LF, and a message never
holds a raw newline (`jsonrpc.encode` escapes every one inside a string). A
peer's stdout arrives in pieces that can cut a line, or a UTF-8 character,
anywhere, so `LineSplitter` keeps the unfinished line between `feed` calls and
looks at each byte once. A CR before the LF is dropped, for a peer that writes
CRLF.

Bound: a line longer than `max_line_bytes` comes back as one oversized `Line`
with its size and no data, and its bytes are dropped as they arrive rather than
buffered, so one endless line costs the cap at most.

Users: `aak scan --live` (`agent_audit_kit/live/stdio.py`), through
`mcp_wire.process`; `aak proxy --stdio`, which splits a copy of each direction
to read it while the bytes pass unchanged; and `aak mcp serve`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import IO, Any

from agent_audit_kit.mcp_wire.jsonrpc import encode

MAX_LINE_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class Line:
    """One line read: its bytes without the line end, its size, and whether it
    passed the cap (`data` is then empty)."""

    data: bytes
    size: int
    oversized: bool = False


class LineSplitter:
    """Incremental newline splitter with a per-line cap.

    `feed(chunk)` returns the lines the chunk completed; `close()` ends the
    stream and returns the unfinished last line, if there was one (a peer that
    exits without writing the final LF still said something).
    """

    def __init__(self, max_line_bytes: int = MAX_LINE_BYTES) -> None:
        self._max = max_line_bytes
        self._pending = bytearray()
        self._discarding = False  # the current line passed the cap: count it, keep nothing
        self._size = 0  # the bytes of a discarded line so far

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[Line]:
        """Read the next piece of the stream; return the lines it completed."""
        data = bytes(chunk)
        lines: list[Line] = []
        start = 0
        while True:
            end = data.find(b"\n", start)
            if end < 0:
                self._extend(data[start:])
                return lines
            self._extend(data[start:end])
            lines.append(self._finish())
            start = end + 1

    def close(self) -> Line | None:
        """End of the stream: the line left without its LF, or None."""
        if self._discarding or self._pending:
            return self._finish()
        return None

    def _extend(self, piece: bytes) -> None:
        if not piece:
            return
        if self._discarding:
            self._size += len(piece)
            return
        if len(self._pending) + len(piece) > self._max:
            self._size = len(self._pending) + len(piece)
            self._pending.clear()
            self._discarding = True
            return
        self._pending += piece

    def _finish(self) -> Line:
        if self._discarding:
            line = Line(b"", self._size, oversized=True)
            self._discarding = False
            self._size = 0
            return line
        data = bytes(self._pending)
        self._pending.clear()
        if data.endswith(b"\r"):
            data = data[:-1]
        return Line(data, len(data))


def frame(message: Any) -> bytes:
    """One message as a stdio frame: compact UTF-8 JSON and an LF."""
    return encode(message) + b"\n"


def write_message(stream: IO[bytes], message: Any) -> int:
    """Write one framed message to `stream` and flush it; the bytes written."""
    data = frame(message)
    stream.write(data)
    stream.flush()
    return len(data)
