"""`mcp_wire.streamable_http`: request bodies by Content-Length and chunked
framing under a cap, hop-by-hop headers, the 2026-07-28 routing headers
checked against the body, and the response reader."""

from __future__ import annotations

import base64
import email.message
import gzip
import io
import json
from typing import Any

import pytest

from agent_audit_kit.mcp_wire.jsonrpc import classify
from agent_audit_kit.mcp_wire.streamable_http import (
    JSON,
    OTHER,
    SESSION_HEADER,
    SSE,
    BodyError,
    BodyTooLarge,
    ResponseMessages,
    body_kind,
    decode_header_value,
    end_to_end,
    read_body,
    routing_header_problems,
)
from agent_audit_kit.mcp_wire.versions import PROTOCOL_VERSION_META_KEY


def _headers(*pairs: tuple[str, str]) -> email.message.Message:
    message = email.message.Message()
    for name, value in pairs:
        message[name] = value
    return message


def test_content_length_body() -> None:
    assert read_body(io.BytesIO(b"hello-extra"), _headers(("Content-Length", "5"))) == b"hello"
    assert read_body(io.BytesIO(b"abc"), _headers(("Content-Length", "3, 3"))) == b"abc"
    assert read_body(io.BytesIO(b"ignored"), _headers()) == b""


@pytest.mark.parametrize("pairs", [
    (("Content-Length", "5"), ("Content-Length", "6")),
    (("Content-Length", "-1"),),
    (("Content-Length", "5x"),),
    (("Content-Length", "1" * 25),),
    (("Transfer-Encoding", "gzip"),),
    (("Transfer-Encoding", "gzip, chunked"),),
])
def test_malformed_framing_is_a_body_error(pairs: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(BodyError) as raised:
        read_body(io.BytesIO(b"hello"), _headers(*pairs))
    assert raised.value.status == 400


def test_a_short_body_is_a_body_error() -> None:
    with pytest.raises(BodyError):
        read_body(io.BytesIO(b"abc"), _headers(("Content-Length", "10")))


def test_over_the_cap_before_reading() -> None:
    stream = io.BytesIO(b"x" * 100)
    with pytest.raises(BodyTooLarge) as raised:
        read_body(stream, _headers(("Content-Length", "100")), cap=10)
    assert raised.value.status == 413 and stream.tell() == 0


def test_chunked_body_with_extensions_and_trailers() -> None:
    wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: y\r\n\r\nNEXT"
    stream = io.BytesIO(wire)
    assert read_body(stream, _headers(("Transfer-Encoding", "chunked"))) == b"hello world"
    assert stream.read() == b"NEXT"


@pytest.mark.parametrize("wire", [
    b"zz\r\nhello\r\n0\r\n\r\n",       # size not hex
    b"5\r\nhel",                         # ends inside a chunk
    b"5\r\nhelloXX0\r\n\r\n",            # no line end after the chunk
    b"5",                                # unterminated size line
    b"5\r\nhello\r\n0\r\n" + b"T: v\r\n" * 70,  # trailers never end
])
def test_malformed_chunks(wire: bytes) -> None:
    with pytest.raises(BodyError):
        read_body(io.BytesIO(wire), _headers(("Transfer-Encoding", "chunked")))


def test_chunked_over_the_cap() -> None:
    wire = b"8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n"
    with pytest.raises(BodyTooLarge):
        read_body(io.BytesIO(wire), _headers(("Transfer-Encoding", "chunked")), cap=10)


def test_end_to_end_drops_hop_by_hop_and_connection_named_headers() -> None:
    pairs = [("Host", "h"), ("Connection", "close, X-Private"), ("X-Private", "1"), ("Keep-Alive", "5"),
             ("TE", "trailers"), ("Transfer-Encoding", "chunked"), ("Upgrade", "h2c"), ("Proxy-Connection", "x"),
             ("Accept", "a"), ("Accept", "b"), (SESSION_HEADER, "s")]
    assert end_to_end(pairs) == [("Host", "h"), ("Accept", "a"), ("Accept", "b"), (SESSION_HEADER, "s")]


@pytest.mark.parametrize("content_type, kind", [
    ("application/json", JSON), ("application/json; charset=utf-8", JSON), ("application/problem+json", JSON),
    ("text/event-stream", SSE), ("Text/Event-Stream; charset=utf-8", SSE), ("text/plain", OTHER), (None, OTHER),
])
def test_body_kind(content_type: str | None, kind: str) -> None:
    assert body_kind(content_type) == kind


def test_decode_header_value() -> None:
    encoded = "=?base64?" + base64.b64encode("caf\u00e9".encode()).decode() + "?="
    assert decode_header_value(encoded) == "caf\u00e9"
    assert decode_header_value("plain") == "plain"
    assert decode_header_value(None) is None
    assert decode_header_value("=?base64?***?=") is None
    assert decode_header_value("=?base64?" + base64.b64encode(b"\xff").decode() + "?=") is None
    assert decode_header_value("=?base64?YR==?=") is None  # not canonical (YQ== is)


def _call(name: str, modern: bool = True, method: str = "tools/call", field: str = "name") -> Any:
    params: dict[str, Any] = {field: name}
    if modern:
        params["_meta"] = {PROTOCOL_VERSION_META_KEY: "2026-07-28"}
    return classify({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})


def test_routing_headers_that_agree() -> None:
    headers = {"Mcp-Method": "tools/call", "Mcp-Name": "echo", "MCP-Protocol-Version": "2026-07-28"}
    assert routing_header_problems(headers, _call("echo")) == []
    uri = {"mcp-method": "resources/read", "mcp-name": "file:///a"}
    assert routing_header_problems(uri, _call("file:///a", method="resources/read", field="uri")) == []
    encoded = "=?base64?" + base64.b64encode("\u00e9cho".encode()).decode() + "?="
    assert routing_header_problems({"Mcp-Method": "tools/call", "Mcp-Name": encoded}, _call("\u00e9cho")) == []


def test_routing_headers_that_disagree() -> None:
    problems = routing_header_problems(
        {"Mcp-Method": "tools/list", "Mcp-Name": "other", "MCP-Protocol-Version": "2025-11-25"}, _call("echo"))
    assert [p.split(" ")[0] for p in problems] == ["Mcp-Method", "Mcp-Name", "MCP-Protocol-Version"]


def test_missing_routing_headers_count_only_for_2026_07_28() -> None:
    assert routing_header_problems({}, _call("echo")) == [
        "no Mcp-Method header on a 2026-07-28 request", "no Mcp-Name header on a 2026-07-28 tools/call"]
    assert routing_header_problems({}, _call("echo", modern=False)) == []
    # A header sent by an older client is still checked.
    assert routing_header_problems({"Mcp-Method": "ping"}, _call("echo", modern=False))


def test_repeated_routing_headers() -> None:
    headers = _headers(("Mcp-Method", "tools/call"), ("Mcp-Method", "tools/call"), ("Mcp-Name", "echo"))
    assert routing_header_problems(headers, _call("echo")) == ["mcp-method appears 2 times"]


def test_responses_carry_no_routing_check() -> None:
    assert routing_header_problems({"Mcp-Method": "x"}, classify({"jsonrpc": "2.0", "id": 1, "result": {}})) == []


def test_response_reader_json() -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode()
    reader = ResponseMessages("application/json")
    assert reader.feed(body[:5]) == [] and reader.feed(body[5:]) == []
    (part,) = reader.close()
    assert part.parsed is not None and part.parsed.messages[0].id == 1 and part.size == len(body)


def test_response_reader_json_over_the_cap() -> None:
    reader = ResponseMessages("application/json", max_bytes=8)
    reader.feed(b"0123456789")
    (part,) = reader.close()
    assert part.oversized and part.parsed is None and part.size == 10


def test_response_reader_sse() -> None:
    stream = (b"id: p\ndata:\n\n"  # a priming event: no message
              b"event: other\ndata: x\n\n"
              b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n"
              b"data: {\"jsonrpc\"")
    reader = ResponseMessages("text/event-stream")
    parts = reader.feed(stream)
    assert [(p.event, p.parsed is None) for p in parts] == [("other", True), ("message", False)]
    assert parts[1].parsed is not None and parts[1].parsed.messages[0].id == 2
    assert reader.close() == [] and reader.dropped == len(b'data: {"jsonrpc"')


def test_response_reader_counts_other_bodies() -> None:
    reader = ResponseMessages("text/html")
    assert reader.feed(gzip.compress(b"<p>")) == [] and reader.close() == [] and reader.size > 0
