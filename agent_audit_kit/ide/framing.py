"""The Language Server Protocol's base framing: `Content-Length` headers, then a body.

An editor and the language server (`aak inspect-ide --serve`) exchange JSON-RPC
messages over stdin and stdout, each one a header block (`Content-Length: N`, an
optional `Content-Type`, a blank line) followed by exactly N bytes of UTF-8 JSON.

The reader is bounded, so a client that sends a garbled or hostile stream costs the
server time in proportion to what it sent, and never more memory than the caps:

- a header line is read at most `MAX_HEADER_LINE` bytes at a time; a longer one is
  skipped to its end, a chunk at a time, and the frame is refused;
- a frame of more than `MAX_HEADER_LINES` header lines is refused;
- a body larger than `MAX_CONTENT_LENGTH` is read and dropped in chunks, never held,
  and the frame is refused; a missing or unreadable `Content-Length` refuses the
  frame with no body to skip.

A refused frame whose `Content-Length` could be read has its body read past, so the
next frame starts where the client put it.

A refused frame is reported (`Frame.refused`) and the server goes on to the next one;
only the end of the stream stops it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import IO, Any

__all__ = [
    "Frame",
    "MAX_CONTENT_LENGTH",
    "MAX_HEADER_LINE",
    "MAX_HEADER_LINES",
    "encode_frame",
    "read_frame",
]

#: The largest body read: 8 MiB. A buffer is checked only up to
#: `fastpath.CONTENT_MAX_BYTES`, and JSON escaping can grow a buffer's text several
#: times over, so this leaves room for any buffer a check takes.
MAX_CONTENT_LENGTH = 8 * 1024 * 1024

#: The longest header line read, in bytes. A real header is under 40.
MAX_HEADER_LINE = 1024

#: The most header lines one frame may have. The protocol defines two.
MAX_HEADER_LINES = 16

#: How many bytes of a refused body are read and dropped at a time.
_DISCARD_CHUNK = 64 * 1024

#: The longest `Content-Length` value read as a number: 20 digits is past any cap.
_MAX_LENGTH_DIGITS = 20


@dataclass(frozen=True)
class Frame:
    """One frame read from the stream.

    Attributes:
        body: The body's bytes; None when the frame was refused or the stream ended.
        refused: Why the frame was refused; "" otherwise.
        eof: True when the stream ended before a whole frame was read.
    """

    body: bytes | None = None
    refused: str = ""
    eof: bool = False


def _skip_line(stream: IO[bytes]) -> bool:
    """Read the rest of an over-long header line and drop it; False at the end of the stream."""
    while True:
        chunk = stream.readline(MAX_HEADER_LINE)
        if not chunk:
            return False
        if chunk.endswith(b"\n"):
            return True


def _discard(stream: IO[bytes], length: int) -> bool:
    """Read `length` bytes and drop them; False when the stream ends first."""
    left = length
    while left > 0:
        chunk = stream.read(min(left, _DISCARD_CHUNK))
        if not chunk:
            return False
        left -= len(chunk)
    return True


def _content_length(value: str) -> int | None:
    text = value.strip()
    if not text or len(text) > _MAX_LENGTH_DIGITS or not text.isascii() or not text.isdigit():
        return None
    return int(text)


def read_frame(stream: IO[bytes]) -> Frame:
    """Read one frame from a binary stream (the server's stdin).

    Returns:
        The frame's body, or why it was refused (the stream is left at the start of
        the next frame), or `eof` when the stream ended.
    """
    length: int | None = None
    has_length = False
    refused = ""
    lines = 0
    while True:
        line = stream.readline(MAX_HEADER_LINE)
        if not line:
            return Frame(eof=True)
        if not line.endswith(b"\n"):
            lines += 1
            refused = refused or f"a header line is longer than {MAX_HEADER_LINE} bytes"
            if not _skip_line(stream):
                return Frame(eof=True)
            continue
        if line in (b"\r\n", b"\n"):
            if lines == 0:
                continue  # blank lines between frames
            break
        lines += 1
        if lines > MAX_HEADER_LINES:
            # Refused, but its Content-Length is still read, so its body is skipped.
            refused = refused or f"the frame has more than {MAX_HEADER_LINES} header lines"
        name, sep, value = line.decode("latin-1").partition(":")
        if sep and name.strip().lower() == "content-length":
            has_length = True
            length = _content_length(value)
    if length is None:
        return Frame(refused=refused or ("its Content-Length is not a number" if has_length else "it has no Content-Length"))
    if length > MAX_CONTENT_LENGTH:
        if not _discard(stream, length):
            return Frame(eof=True)
        return Frame(refused=f"its body is larger than {MAX_CONTENT_LENGTH:,} bytes ({length:,})")
    body = stream.read(length) if length else b""
    if len(body) < length:
        return Frame(eof=True)
    if refused:
        return Frame(refused=refused)
    return Frame(body=body)


def encode_frame(message: Any) -> bytes:
    """One message, framed: its JSON as UTF-8 behind a `Content-Length` header."""
    from agent_audit_kit.mcp_wire.jsonrpc import encode

    body = encode(message)
    return b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
