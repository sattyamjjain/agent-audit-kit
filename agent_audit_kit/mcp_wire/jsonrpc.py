"""JSON-RPC 2.0 messages as MCP carries them.

An MCP message is a JSON-RPC 2.0 request, notification or response: one per HTTP
body or SSE event, one per line on stdio, or, in 2025-03-26 only, a batch array.
MCP narrows the base specification in one way that matters here: a request id is
a string or an integer and never null. A response's id may still be null, for an
error raised before the request's id could be read (a parse error).

Nothing here refuses to carry a message. `classify` says what a message is and,
for one that breaks the rules, why; whoever holds it decides what to do. The
proxy forwards every body unchanged whatever this module makes of it.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Union

JSONRPC_VERSION = "2.0"

# JSON-RPC 2.0's own error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
# Codes the 2026-07-28 MCP revision defines (allocated from -32020 down).
HEADER_MISMATCH = -32020
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021
UNSUPPORTED_PROTOCOL_VERSION = -32022

# What `classify` calls a message.
REQUEST = "request"
NOTIFICATION = "notification"
RESULT = "result"
ERROR = "error"
INVALID = "invalid"

RequestId = Union[str, int]


@dataclass(frozen=True)
class Message:
    """One decoded JSON-RPC message and what it is.

    `kind` is one of `REQUEST`, `NOTIFICATION`, `RESULT`, `ERROR` or `INVALID`;
    `obj` is the decoded JSON as received; `problem` says why an `INVALID`
    message is one.
    """

    kind: str
    obj: Any
    id: RequestId | None = None
    method: str | None = None
    problem: str | None = None

    @property
    def params(self) -> dict[str, Any]:
        """The request's or notification's `params` object, or `{}`."""
        params = self.obj.get("params") if isinstance(self.obj, dict) else None
        return params if isinstance(params, dict) else {}

    @property
    def result(self) -> Any:
        """A response's `result` (None for anything else)."""
        return self.obj.get("result") if self.kind == RESULT else None

    @property
    def error(self) -> dict[str, Any] | None:
        """A response's `error` object (None for anything else)."""
        return self.obj.get("error") if self.kind == ERROR else None


@dataclass(frozen=True)
class ParsedBody:
    """What `parse_body` made of one body: its messages, whether it was a batch
    array, and, when it was no JSON at all, why (`error`, with no messages)."""

    messages: tuple[Message, ...]
    batch: bool = False
    error: str | None = None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_request_id(value: Any) -> bool:
    """A request id MCP allows: a string or an integer (`True` is not one)."""
    return isinstance(value, str) or _is_int(value)


def _invalid(obj: Any, problem: str) -> Message:
    return Message(INVALID, obj, problem=problem)


def classify(obj: Any) -> Message:
    """Say what one decoded JSON value is as a JSON-RPC 2.0 message.

    A request has a string `method` and an id; a notification has a `method`
    and no `id` key at all; a response has an id and exactly one of `result`
    and `error`, and an error is an object with an integer `code` and a string
    `message`. `params`, when present, must be an object (MCP never sends the
    positional form JSON-RPC also allows).
    """
    if not isinstance(obj, dict):
        return _invalid(obj, "not a JSON object")
    if obj.get("jsonrpc") != JSONRPC_VERSION:
        return _invalid(obj, 'its "jsonrpc" member is not "2.0"')
    raw_id = obj.get("id")
    if "method" in obj:
        method = obj["method"]
        if not isinstance(method, str):
            return _invalid(obj, "its method is not a string")
        if "params" in obj and not isinstance(obj["params"], dict):
            return Message(INVALID, obj, method=method, problem="its params are not an object")
        if "id" not in obj:
            return Message(NOTIFICATION, obj, method=method)
        if not is_request_id(raw_id):
            return Message(INVALID, obj, method=method, problem="its id is not a string or an integer")
        return Message(REQUEST, obj, id=raw_id, method=method)
    if "id" not in obj:
        return _invalid(obj, "it has neither a method nor an id")
    if ("result" in obj) == ("error" in obj):
        return _invalid(obj, "a response needs exactly one of result and error")
    if "error" in obj:
        err = obj["error"]
        if not (isinstance(err, dict) and _is_int(err.get("code")) and isinstance(err.get("message"), str)):
            return _invalid(obj, "its error lacks an integer code or a string message")
        if raw_id is not None and not is_request_id(raw_id):
            return _invalid(obj, "its id is not a string, an integer or null")
        return Message(ERROR, obj, id=raw_id)
    if not is_request_id(raw_id):
        return _invalid(obj, "its id is not a string or an integer")
    return Message(RESULT, obj, id=raw_id)


def parse_body(data: bytes | bytearray | str) -> ParsedBody:
    """Decode one body (an HTTP body, an SSE event's data, a stdio line).

    Bytes must be UTF-8, as MCP requires. A JSON array is a batch: each element
    is classified on its own, and an empty one is an error. JSON nested past the
    interpreter's limit comes back as an error (`json.loads` raises
    RecursionError or ValueError for it, on every supported Python and in a
    worker thread too), never as an exception.
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            return ParsedBody((), error="not UTF-8")
    else:
        text = data
    try:
        obj = json.loads(text)
    except RecursionError:
        return ParsedBody((), error="nested too deep to parse")
    except ValueError as exc:
        reason = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return ParsedBody((), error=f"not JSON ({reason})")
    if isinstance(obj, list):
        if not obj:
            return ParsedBody((), batch=True, error="an empty batch")
        return ParsedBody(tuple(classify(item) for item in obj), batch=True)
    return ParsedBody((classify(obj),))


def encode(message: Any) -> bytes:
    """One message as compact UTF-8 JSON. `json.dumps` escapes every newline
    inside a string, so the result never holds a raw one (what newline-framed
    stdio needs)."""
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def request(method: str, params: dict[str, Any] | None, request_id: RequestId) -> dict[str, Any]:
    """A request object."""
    msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "id": request_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def notification(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """A notification object (no id, so no answer is expected)."""
    msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def error_response(request_id: RequestId | None, code: int, message: str, data: Any = None) -> dict[str, Any]:
    """An error response; `request_id` is None only when the request's id could
    not be read."""
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "error": err}


def id_key(value: Any) -> tuple[str, RequestId] | None:
    """A request id as a dictionary key. `1` and `"1"` are different ids, and
    Python's `1 == True` must not make `true` match one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, str):
        return ("str", value)
    return None


class PendingRequests:
    """The method of each request sent and not yet answered, per scope.

    A response names only its request's id, and ids are unique only within one
    connection or session, so each is kept under a scope the caller chooses (a
    session id, or "" for none). At most `limit` are kept; past that the oldest
    is forgotten, so a peer that never answers cannot grow the table. Safe to
    share between threads.
    """

    def __init__(self, limit: int = 4096) -> None:
        self._limit = limit
        self._pending: OrderedDict[tuple[str, tuple[str, RequestId]], str] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, scope: str, message: Message) -> None:
        """Remember a request's method until its response arrives."""
        key = id_key(message.id)
        if message.kind != REQUEST or key is None or message.method is None:
            return
        with self._lock:
            self._pending[(scope, key)] = message.method
            self._pending.move_to_end((scope, key))
            while len(self._pending) > self._limit:
                self._pending.popitem(last=False)

    def pop(self, scope: str, request_id: Any) -> str | None:
        """The method of the request `request_id` answers, forgotten once read."""
        key = id_key(request_id)
        if key is None:
            return None
        with self._lock:
            return self._pending.pop((scope, key), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._pending)
