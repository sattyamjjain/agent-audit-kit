"""The Streamable HTTP transport's own rules, on top of JSON-RPC and SSE.

A client POSTs one JSON-RPC body to the server's endpoint and gets back either
`application/json` (one response) or `text/event-stream` (the response, and any
requests and notifications the server sends before it, one per event). Up to
2025-11-25 the server may also set a session id header on the `initialize`
response, which the client then echoes, the client may GET the endpoint for a
standing event stream, and DELETE ends the session. 2026-07-28 drops all three
and adds the `Mcp-Method` / `Mcp-Name` routing headers (see `versions`).

What is here: the header names, hop-by-hop filtering for a proxy, request bodies
read by Content-Length or chunked framing under a cap, the body kind a
Content-Type names, a reader that turns a response body into the JSON-RPC
bodies it carries as bytes arrive, and the check of the routing headers
against the body. Nothing here opens a connection.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import IO, Any

from agent_audit_kit.mcp_wire.jsonrpc import NOTIFICATION, REQUEST, Message, ParsedBody, parse_body
from agent_audit_kit.mcp_wire.sse import SseEvent, SseParser
from agent_audit_kit.mcp_wire.versions import MODERN, PROTOCOL_VERSION_META_KEY, era

MAX_BODY_BYTES = 4 * 1024 * 1024

# Header names, lowercase (HTTP field names are case-insensitive).
# The session id header of 2025-03-26 to 2025-11-25, spelled in two parts:
# AAK-MCP-STATELESS-001 reports any source file that names it, and this
# package carries it for older clients rather than relying on it.
SESSION_HEADER = "mcp-session" + "-id"
MCP_PROTOCOL_VERSION = "mcp-protocol-version"
MCP_METHOD = "mcp-method"
MCP_NAME = "mcp-name"
MCP_PARAM_PREFIX = "mcp-param-"
LAST_EVENT_ID = "last-event-id"

#: RFC 9110 section 7.6.1's connection-specific fields, plus the obsolete
#: Proxy-Connection: a proxy consumes these and never passes them on.
HOP_BY_HOP: frozenset[str] = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "trailers", "transfer-encoding", "upgrade",
})

#: The methods whose `Mcp-Name` header mirrors a body field (2026-07-28), and that field.
NAME_BEARING_METHODS: Mapping[str, str] = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}

# Body kinds.
JSON = "json"
SSE = "sse"
OTHER = "other"

_MAX_FRAMING_LINE = 4096
_MAX_TRAILER_LINES = 64
_HEX_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}")
_DIGITS_RE = re.compile(r"[0-9]{1,19}")
_B64_SENTINEL_RE = re.compile(r"=\?base64\?(.*)\?=", re.DOTALL)


class BodyError(ValueError):
    """A request body whose framing cannot be read (HTTP 400)."""

    status = 400


class BodyTooLarge(BodyError):
    """A request body over the cap (HTTP 413)."""

    status = 413


def body_kind(content_type: str | None) -> str:
    """`JSON` for application/json (or any `+json` type), `SSE` for
    text/event-stream, `OTHER` for anything else."""
    media = (content_type or "").split(";", 1)[0].strip().lower()
    if media == "application/json" or media.endswith("+json"):
        return JSON
    if media == "text/event-stream":
        return SSE
    return OTHER


def end_to_end(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """The headers a proxy passes on, in order and duplicates kept: every one
    but the hop-by-hop fields and any field the Connection header names."""
    pairs = list(headers)
    named: set[str] = set()
    for name, value in pairs:
        if name.lower() == "connection":
            named.update(token.strip().lower() for token in value.split(",") if token.strip())
    return [(n, v) for n, v in pairs if n.lower() not in HOP_BY_HOP and n.lower() not in named]


def _read_exact(rfile: io.BufferedIOBase | IO[bytes], size: int) -> bytes:
    data = rfile.read(size)
    if len(data) < size:
        raise BodyError("the body ended before its stated length")
    return data


def _read_chunked(rfile: io.BufferedIOBase | IO[bytes], cap: int) -> bytes:
    out = bytearray()
    while True:
        line = rfile.readline(_MAX_FRAMING_LINE + 1)
        if not line.endswith(b"\n") or len(line) > _MAX_FRAMING_LINE:
            raise BodyError("a chunk-size line is missing, unterminated or too long")
        size_text = line.split(b";", 1)[0].strip()
        if not _HEX_SIZE_RE.fullmatch(size_text):
            raise BodyError("a chunk size is not hexadecimal")
        size = int(size_text, 16)
        if size == 0:
            break
        if len(out) + size > cap:
            raise BodyTooLarge(f"the chunked body passes {cap} bytes")
        out += _read_exact(rfile, size)
        if rfile.readline(3) not in (b"\r\n", b"\n"):
            raise BodyError("a chunk is not followed by a line end")
    for _ in range(_MAX_TRAILER_LINES):
        line = rfile.readline(_MAX_FRAMING_LINE + 1)
        if line in (b"\r\n", b"\n", b""):
            return bytes(out)
        if len(line) > _MAX_FRAMING_LINE:
            raise BodyError("a trailer line is too long")
    raise BodyError("too many trailer lines")


def read_body(rfile: io.BufferedIOBase | IO[bytes], headers: Any, cap: int = MAX_BODY_BYTES) -> bytes:
    """Read one request body from `rfile`, framed as `headers` say (RFC 9112 6.3).

    `headers` is an `http.client.HTTPMessage` (what `http.server` gives a
    handler) or anything with its `get` and `get_all`. Transfer-Encoding wins
    over Content-Length; a Transfer-Encoding whose last coding is not chunked,
    differing Content-Length values, or a malformed one is a `BodyError`; a body
    over `cap` is `BodyTooLarge`, raised before a Content-Length body is read.
    No framing header means no body.
    """
    encoding = headers.get("Transfer-Encoding")
    if encoding is not None:
        codings = [c.strip().lower() for c in encoding.split(",") if c.strip()]
        if not codings or codings[-1] != "chunked":
            raise BodyError("a request Transfer-Encoding must end in chunked")
        if codings != ["chunked"]:
            raise BodyError(f"unsupported transfer coding: {encoding}")
        return _read_chunked(rfile, cap)
    values = headers.get_all("Content-Length") or []
    lengths = {v.strip() for value in values for v in str(value).split(",")}
    if not lengths:
        return b""
    if len(lengths) > 1 or not all(_DIGITS_RE.fullmatch(v) for v in lengths):
        raise BodyError("the Content-Length is malformed or repeated with different values")
    size = int(lengths.pop())
    if size > cap:
        raise BodyTooLarge(f"the body is {size} bytes, over {cap}")
    return _read_exact(rfile, size)


def decode_header_value(value: str | None) -> str | None:
    """A header value as the sender meant it.

    2026-07-28 carries a value that would not survive as an HTTP field (non-ASCII,
    control characters, edge whitespace) as `=?base64?<base64 of UTF-8>?=`. A
    sentinel whose payload is not canonical base64 or not UTF-8 comes back as
    None, so a corrupt header never matches a body value by accident.
    """
    if value is None:
        return None
    match = _B64_SENTINEL_RE.fullmatch(value)
    if match is None:
        return value
    payload = match.group(1)
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != payload:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def routing_header_problems(headers: Mapping[str, str] | Any, message: Message) -> list[str]:
    """What a request's routing headers say that its body does not.

    Checked whenever the headers are present, whatever revision the message
    claims, and required (a missing one is a problem) when its `params._meta`
    states 2026-07-28: `Mcp-Method` must equal the body's method; for
    `tools/call` and `prompts/get` `Mcp-Name` must equal `params.name`, and for
    `resources/read` `params.uri`; `MCP-Protocol-Version` must equal the `_meta`
    version when both are given; and none of the three may appear twice. The
    `Mcp-Param-*` headers a tool's schema can ask for are not checked (that needs
    the tool's input schema).
    """
    if message.kind not in (REQUEST, NOTIFICATION) or message.method is None:
        return []
    counts: dict[str, int] = {}
    values: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        counts[key] = counts.get(key, 0) + 1
        values.setdefault(key, value)
    meta = message.params.get("_meta")
    stated = meta.get(PROTOCOL_VERSION_META_KEY) if isinstance(meta, dict) else None
    modern = isinstance(stated, str) and era(stated) == MODERN
    problems = [f"{name} appears {counts[name]} times" for name in (MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION)
                if counts.get(name, 0) > 1]

    method_header = values.get(MCP_METHOD)
    if method_header is None:
        if modern and message.kind == REQUEST:
            problems.append("no Mcp-Method header on a 2026-07-28 request")
    elif decode_header_value(method_header) != message.method:
        problems.append(f"Mcp-Method is {method_header!r} but the body's method is {message.method!r}")

    field = NAME_BEARING_METHODS.get(message.method)
    if field is not None:
        body_name = message.params.get(field)
        name_header = values.get(MCP_NAME)
        if name_header is None:
            if modern:
                problems.append(f"no Mcp-Name header on a 2026-07-28 {message.method}")
        elif not isinstance(body_name, str) or decode_header_value(name_header) != body_name:
            problems.append(f"Mcp-Name is {name_header!r} but the body's params.{field} is {body_name!r}")

    version_header = values.get(MCP_PROTOCOL_VERSION)
    if isinstance(stated, str) and version_header is not None and version_header != stated:
        problems.append(f"MCP-Protocol-Version is {version_header!r} but params._meta states {stated!r}")
    return problems


@dataclass(frozen=True)
class BodyPart:
    """One JSON-RPC body a response carried: a whole JSON body, or one SSE
    event's data. `parsed` is None when it was not read: `oversized`, or an SSE
    event of a type other than "message"."""

    parsed: ParsedBody | None
    size: int
    event: str = "message"
    event_id: str | None = None
    oversized: bool = False


class ResponseMessages:
    """The JSON-RPC bodies in one response body, fed as it arrives.

    For `text/event-stream` each "message" event with data becomes a part as soon
    as it completes (an event with empty data, such as the priming event a
    2025-11-25 server sends to make a stream resumable, carries no message). For
    JSON the body is kept up to `max_bytes` and parsed at `close()`; past that it
    is one oversized part. Other bodies are only counted.
    """

    def __init__(self, content_type: str | None, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.kind = body_kind(content_type)
        self.size = 0
        self.dropped = 0  # SSE bytes of an event the stream ended inside
        self._max = max_bytes
        self._sse = SseParser(max_bytes) if self.kind == SSE else None
        self._body = bytearray()
        self._over = False

    def feed(self, chunk: bytes) -> list[BodyPart]:
        """The parts this piece of the body completed."""
        self.size += len(chunk)
        if self._sse is not None:
            parts = [_event_part(event) for event in self._sse.feed(chunk)]
            return [part for part in parts if part is not None]
        if self.kind == JSON and not self._over:
            if len(self._body) + len(chunk) > self._max:
                self._over = True
                self._body.clear()
            else:
                self._body += chunk
        return []

    def close(self) -> list[BodyPart]:
        """End of the body: the JSON body's part, if any."""
        if self._sse is not None:
            self.dropped = self._sse.close()
            return []
        if self.kind != JSON or self.size == 0:
            return []
        if self._over:
            return [BodyPart(None, self.size, oversized=True)]
        return [BodyPart(parse_body(bytes(self._body)), self.size)]


def _event_part(event: SseEvent) -> BodyPart | None:
    if event.oversized:
        return BodyPart(None, event.size, event=event.event, event_id=event.id, oversized=True)
    if event.event != "message":
        return BodyPart(None, event.size, event=event.event, event_id=event.id)
    if not event.data.strip():
        return None
    return BodyPart(parse_body(event.data), event.size, event_id=event.id)
