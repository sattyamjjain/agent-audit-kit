"""The proxy's event log: one JSON object per line, and what goes into it.

What a log line may hold is decided here, once. A message is summarized
(`summarize`): its kind, id and method, the tool or prompt a call names, the
*keys* of its arguments, and for a result its shape (how many content items,
whether it is an error, which tools a `tools/list` returned). Argument values,
result content and error messages are never written, and of the headers only
the five in `LOGGED_HEADERS` keep their values; the session id header is written as
a short SHA-256 digest so a session can be followed without the log holding a
token that resumes it. `aak proxy --log-bodies` adds the whole message, and says
before starting that the log will then hold whatever secrets pass through. Both
proxies, HTTP and stdio, write their lines through here.

The file is created mode 0600 (its directory 0700) and opened without following
a symlink, and every line is flushed as it is written.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit.mcp_wire.jsonrpc import ERROR, INVALID, NOTIFICATION, REQUEST, RESULT, Message
from agent_audit_kit.mcp_wire.streamable_http import SESSION_HEADER
from agent_audit_kit.mcp_wire.versions import CLIENT_INFO_META_KEY, message_version
from agent_audit_kit.paths import aak_home

#: The headers whose values a log line keeps. Every other value, `Authorization`,
#: `Cookie`, API-key headers and the `Mcp-Param-*` headers that mirror tool
#: arguments among them, is never written.
LOGGED_HEADERS: frozenset[str] = frozenset({"mcp-method", "mcp-name", "mcp-protocol-version", "content-type", "accept"})

_MAX_TEXT = 200
_MAX_KEYS = 100
_MAX_TOOL_NAMES = 200


def clip(text: str) -> str:
    """A string from the wire, cut to a length a log line can hold."""
    return text if len(text) <= _MAX_TEXT else text[:_MAX_TEXT] + "..."


def describe(exc: BaseException) -> str:
    """An exception as one log field: its type, and its message when it has one."""
    text = str(exc)
    return clip(f"{type(exc).__name__}: {text}" if text else type(exc).__name__)


def session_digest(value: str) -> str:
    """How a session id appears in the log: enough to tell sessions apart, not
    enough to resume one."""
    return "sha256:" + hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:8]


def default_log_path(port: int | str, base: Path | None = None, now: datetime | None = None) -> Path:
    """`proxy/<UTC yyyymmddThhmmss>-<port>.jsonl` in `base`, else in
    `paths.aak_home()` (`~/.agent-audit-kit/` by default); a stdio proxy, which
    has no port, passes `stdio-<its pid>`."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%S")
    return (base or aak_home()) / "proxy" / f"{stamp}-{port}.jsonl"


def loggable_headers(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The headers a log line keeps: `LOGGED_HEADERS` with their values, the
    session id as its digest, nothing else."""
    out: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        if key in LOGGED_HEADERS:
            out[key] = clip(value)
        elif key == SESSION_HEADER:
            out[key] = session_digest(value)
    return out


def _peer_info(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    info = {k: clip(value[k]) for k in ("name", "version") if isinstance(value.get(k), str)}
    return info or None


def _request_fields(message: Message, out: dict[str, Any]) -> None:
    params = message.params
    if message.method in ("tools/call", "prompts/get"):
        name = params.get("name")
        if isinstance(name, str):
            out["tool" if message.method == "tools/call" else "prompt"] = clip(name)
        arguments = params.get("arguments")
        if isinstance(arguments, dict):
            out["argKeys"] = sorted(clip(str(key)) for key in arguments)[:_MAX_KEYS]
    version = message_version(message)
    if version is not None:
        out["protocolVersion"] = clip(version)
    meta = params.get("_meta")
    client = _peer_info(params.get("clientInfo")) or _peer_info(
        meta.get(CLIENT_INFO_META_KEY) if isinstance(meta, dict) else None)
    if client:
        out["clientInfo"] = client


def _result_fields(message: Message, out: dict[str, Any]) -> None:
    result = message.result
    if not isinstance(result, dict):
        return
    if isinstance(result.get("resultType"), str):
        out["resultType"] = clip(result["resultType"])
    if isinstance(result.get("isError"), bool):
        out["isError"] = result["isError"]
    content = result.get("content")
    if isinstance(content, list):
        out["contentItems"] = len(content)
    tools = result.get("tools")
    if isinstance(tools, list):
        out["toolCount"] = len(tools)
        out["toolNames"] = [clip(t["name"]) for t in tools[:_MAX_TOOL_NAMES]
                            if isinstance(t, dict) and isinstance(t.get("name"), str)]
    version = message_version(message)
    if version is not None:
        out["protocolVersion"] = clip(version)
    server = _peer_info(result.get("serverInfo"))
    if server:
        out["serverInfo"] = server


def summarize(message: Message, direction: str, size: int | None = None,
              method: str | None = None) -> dict[str, Any]:
    """What the log keeps of one message, `direction` being "client->server" or
    "server->client".

    Always: `direction`, `kind`, `id` (when it has one), `method` (a response's
    is its request's, passed as `method` when the caller matched it) and
    `bytes` (when known). A `tools/call` adds `tool` and `argKeys`, a
    `prompts/get` `prompt` and `argKeys`; a request stating a protocol version
    adds `protocolVersion`, and `clientInfo`. A result adds what it has of
    `resultType`, `isError`, `contentItems`, `toolCount` and `toolNames`,
    `protocolVersion` and `serverInfo`; an error adds `errorCode` (never its
    message, which can echo arguments); an invalid message adds `problem`.
    """
    out: dict[str, Any] = {"direction": direction, "kind": message.kind}
    if message.id is not None:
        out["id"] = clip(message.id) if isinstance(message.id, str) else message.id
    name = message.method or method
    if name:
        out["method"] = clip(name)
    if size is not None:
        out["bytes"] = size
    if message.kind == INVALID:
        out["problem"] = message.problem
    elif message.kind in (REQUEST, NOTIFICATION):
        _request_fields(message, out)
    elif message.kind == RESULT:
        _result_fields(message, out)
    elif message.kind == ERROR:
        error = message.error or {}
        out["errorCode"] = error.get("code")
    return out


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventLog:
    """A JSONL event log shared by the proxy's threads.

    `write(event, **fields)` appends `{"ts", "event", **fields}`. A record that
    cannot be serialized is written as its event name and the error's type; a
    write the file refuses (a full disk) is counted in `failures` and reported
    on stderr the first time, and the proxy keeps forwarding.
    """

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        self.path = path
        self.failures = 0
        self._file = os.fdopen(fd, "a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, event: str, **fields: Any) -> None:
        record = {"ts": _now(), "event": event, **fields}
        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError) as exc:
            line = json.dumps({"ts": record["ts"], "event": event, "unserializable": type(exc).__name__})
        with self._lock:
            try:
                self._file.write(line + "\n")
                self._file.flush()
            except (OSError, ValueError) as exc:
                self.failures += 1
                if self.failures == 1:
                    print(f"aak proxy: cannot write the event log {self.path}: {exc}", file=sys.stderr)

    def close(self) -> None:
        with self._lock:
            self._file.close()
