"""`mcp_wire.jsonrpc` and `mcp_wire.versions`: what a message is, parsing that
never raises, id matching, builders, and the protocol-revision table."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from agent_audit_kit.mcp_wire import jsonrpc, versions
from agent_audit_kit.mcp_wire.jsonrpc import (
    ERROR,
    INVALID,
    NOTIFICATION,
    REQUEST,
    RESULT,
    Message,
    PendingRequests,
    classify,
    parse_body,
)


@pytest.mark.parametrize("obj, kind, problem", [
    ({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, REQUEST, None),
    ({"jsonrpc": "2.0", "id": "a", "method": "x", "params": {}}, REQUEST, None),
    ({"jsonrpc": "2.0", "method": "notifications/initialized"}, NOTIFICATION, None),
    ({"jsonrpc": "2.0", "id": 1, "result": {}}, RESULT, None),
    ({"jsonrpc": "2.0", "id": 1, "result": None}, RESULT, None),
    ({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "bad"}}, ERROR, None),
    ([1], INVALID, "not a JSON object"),
    ({"id": 1, "method": "x"}, INVALID, '"jsonrpc" member'),
    ({"jsonrpc": "1.0", "id": 1, "method": "x"}, INVALID, '"jsonrpc" member'),
    ({"jsonrpc": "2.0", "id": 1, "method": 5}, INVALID, "method is not a string"),
    ({"jsonrpc": "2.0", "id": 1, "method": "x", "params": [1]}, INVALID, "params are not an object"),
    ({"jsonrpc": "2.0", "id": None, "method": "x"}, INVALID, "id is not a string or an integer"),
    ({"jsonrpc": "2.0", "id": True, "method": "x"}, INVALID, "id is not a string or an integer"),
    ({"jsonrpc": "2.0", "id": 1.5, "method": "x"}, INVALID, "id is not a string or an integer"),
    ({"jsonrpc": "2.0"}, INVALID, "neither a method nor an id"),
    ({"jsonrpc": "2.0", "id": 1}, INVALID, "exactly one of result and error"),
    ({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": 1, "message": ""}}, INVALID, "exactly one"),
    ({"jsonrpc": "2.0", "id": 1, "error": {"code": "1", "message": "m"}}, INVALID, "integer code"),
    ({"jsonrpc": "2.0", "id": 1, "error": {"code": True, "message": "m"}}, INVALID, "integer code"),
    ({"jsonrpc": "2.0", "id": None, "result": {}}, INVALID, "id is not a string or an integer"),
])
def test_classify(obj: Any, kind: str, problem: str | None) -> None:
    message = classify(obj)
    assert message.kind == kind
    if problem is None:
        assert message.problem is None
    else:
        assert problem in (message.problem or "")


def test_message_accessors() -> None:
    request = classify({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x"}})
    assert request.params == {"name": "x"} and request.result is None and request.error is None
    result = classify({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
    assert result.result == {"tools": []} and result.params == {}
    error = classify({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}})
    assert error.error == {"code": -32601, "message": "no"}


@pytest.mark.parametrize("data, problem", [
    (b"\xff\xfe", "not UTF-8"),
    (b"{", "not JSON"),
    (b"", "not JSON"),
    (b"[]", "an empty batch"),
    (b"[" * 200_000, None),  # RecursionError or ValueError depending on the Python: an error, never a raise
])
def test_parse_body_never_raises(data: bytes, problem: str | None) -> None:
    parsed = parse_body(data)
    assert parsed.messages == () and parsed.error
    if problem is not None:
        assert parsed.error.startswith(problem)


def test_deep_json_in_a_thread_is_an_error_not_a_crash() -> None:
    """Handler threads get a small stack (512 KiB on macOS)."""
    out: list[Any] = []
    thread = threading.Thread(target=lambda: out.append(parse_body("[" * 3_000_000)))
    thread.start()
    thread.join()
    assert out and out[0].error


def test_parse_body_batches_and_single_messages() -> None:
    batch = parse_body(json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "a"}, {"jsonrpc": "2.0", "method": "b"}]))
    assert batch.batch and [m.kind for m in batch.messages] == [REQUEST, NOTIFICATION]
    single = parse_body(b'{"jsonrpc":"2.0","id":"x","result":{}}')
    assert not single.batch and single.messages[0].id == "x"


def test_builders_round_trip() -> None:
    request = jsonrpc.request("tools/list", {"cursor": "c"}, 3)
    assert classify(request).kind == REQUEST
    assert classify(jsonrpc.notification("notifications/initialized")).kind == NOTIFICATION
    error = jsonrpc.error_response(None, jsonrpc.PARSE_ERROR, "bad", {"at": 0})
    assert classify(error).kind == ERROR and error["error"]["data"] == {"at": 0}
    line = jsonrpc.encode({"jsonrpc": "2.0", "method": "n", "params": {"text": "a\nb\u00e9"}})
    assert b"\n" not in line and "\u00e9".encode() in line


def test_ids_of_different_types_never_match() -> None:
    assert jsonrpc.id_key(1) != jsonrpc.id_key("1")
    assert jsonrpc.id_key(True) is None and jsonrpc.id_key(None) is None and jsonrpc.id_key(1.0) is None


def test_pending_requests_match_once_per_scope_and_stay_bounded() -> None:
    pending = PendingRequests(limit=3)
    pending.add("s1", Message(REQUEST, None, id=1, method="tools/list"))
    pending.add("s2", Message(REQUEST, None, id=1, method="tools/call"))
    pending.add("s1", Message(NOTIFICATION, None, method="ignored"))
    assert pending.pop("s1", 1) == "tools/list" and pending.pop("s1", 1) is None
    assert pending.pop("s2", "1") is None and pending.pop("s2", True) is None
    for n in range(10):
        pending.add("s", Message(REQUEST, None, id=n, method=f"m{n}"))
    assert len(pending) == 3
    assert pending.pop("s", 0) is None and pending.pop("s", 9) == "m9"


@pytest.mark.parametrize("version, era, sessions, routing", [
    ("2024-11-05", versions.HANDSHAKE, False, False),
    ("2025-03-26", versions.HANDSHAKE, True, False),
    ("2025-06-18", versions.HANDSHAKE, True, False),
    ("2025-11-25", versions.HANDSHAKE, True, False),
    ("2026-07-28", versions.MODERN, False, True),
    ("2099-01-01", versions.UNKNOWN, None, None),
    (None, versions.UNKNOWN, None, None),
])
def test_revision_table(version: str | None, era: str, sessions: bool | None, routing: bool | None) -> None:
    assert versions.era(version) == era
    assert versions.uses_sessions(version) is sessions
    assert versions.uses_routing_headers(version) is routing


def test_message_version() -> None:
    meta = {versions.PROTOCOL_VERSION_META_KEY: "2026-07-28"}
    assert versions.message_version(classify(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}})) == "2026-07-28"
    assert versions.message_version(classify(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})) == "2025-06-18"
    assert versions.message_version(classify(
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-11-25"}})) == "2025-11-25"
    assert versions.message_version(classify(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"protocolVersion": "x"}})) is None
    assert versions.message_version(classify({"jsonrpc": "2.0", "method": "n"})) is None
