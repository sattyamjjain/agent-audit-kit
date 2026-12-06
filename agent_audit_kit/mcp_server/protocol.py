"""The MCP server's protocol: dispatch and version negotiation over stdio frames.

Framing and JSON-RPC are `mcp_wire`'s (`framing.LineSplitter`, `jsonrpc.classify`,
`jsonrpc.error_response`), the code `aak scan --live` and the stdio proxy read the
wire with; this module adds what a server answers. A line is parsed with
`_helpers.loads_json`, which refuses JSON nested past `JSON_MAX_NESTING` rather
than recursing into it.

Two eras, as `mcp_wire.versions` names them:

- 2026-07-28 (stateless): no handshake. Every request carries its version and the
  client's capabilities in `params._meta`; `server/discover` says what the server
  supports; every result carries `resultType` and the server's identity in
  `_meta`; `tools/list` and `server/discover` say how long they may be cached.
  A request with no version gets -32602 and an unsupported one -32022 with the
  versions supported.
- 2024-11-05 to 2025-11-25: an `initialize` request picks the version for the rest
  of the process. It answers with the version asked for when it is one of those
  four, else 2025-11-25. After it, a request without `_meta` is read under that
  version.

What each version is shown: from 2025-06-18 a tool has `title` and `outputSchema`
and a result `structuredContent`; 2025-03-26 has none of those; 2024-11-05 also no
`annotations`.

Bounds: a line over `max_line_bytes` (8 MiB) is dropped as it arrives and answered
with -32700, and the next line is read as usual; a batch (a JSON array) gets
-32600; a result is cut to `max_result_bytes` of JSON by dropping items from the
end of the tool's list and counting them in `omitted`.
"""

from __future__ import annotations

import json
import logging
import sys
import traceback
from typing import IO, Any

from agent_audit_kit import __version__
from agent_audit_kit.mcp_server.schemas import validate
from agent_audit_kit.mcp_server.tools import ToolContext, ToolError, ToolSpec, enabled_tools
from agent_audit_kit.mcp_wire import framing, jsonrpc
from agent_audit_kit.mcp_wire.versions import (
    HANDSHAKE_VERSIONS,
    MODERN,
    MODERN_VERSIONS,
    PROTOCOL_VERSION_META_KEY,
    era,
)

__all__ = [
    "LEGACY_DEFAULT",
    "MAX_LINE_BYTES",
    "MAX_RESULT_BYTES",
    "SERVER_INFO_META_KEY",
    "SUPPORTED",
    "Server",
    "run",
]

#: Every version answered, newest first.
SUPPORTED: tuple[str, ...] = (*MODERN_VERSIONS, *reversed(HANDSHAKE_VERSIONS))
#: What `initialize` answers when the version asked for is not one of the four.
LEGACY_DEFAULT = "2025-11-25"
#: The longest line read; a longer one is answered with -32700 and skipped.
MAX_LINE_BYTES = 8 * 1024 * 1024
#: The default `--max-result-bytes`.
MAX_RESULT_BYTES = 262_144
#: The stdin read size.
CHUNK_BYTES = 64 * 1024
#: Where a 2026-07-28 result carries the server's name and version.
SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"
#: How long a client may keep `server/discover` and `tools/list`: the tool list is
#: fixed for the life of the process.
TTL_MS = 3_600_000

INSTRUCTIONS = (
    "Local, offline security checks for agent configuration. Use aak_check_config on a proposed edit to an MCP, "
    "hook, skill, plugin or instruction file, and aak_vet_install on a package or launch command, before adding it."
)

_SERVER_INFO = {"name": "agent-audit-kit", "version": __version__}
_CAPABILITIES = {"tools": {"listChanged": False}}

log = logging.getLogger("agent_audit_kit.mcp_server")


def _shows_output(version: str) -> bool:
    """`outputSchema`, `structuredContent` and a tool `title` exist from 2025-06-18."""
    return version not in ("2024-11-05", "2025-03-26")


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class _VersionError(Exception):
    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__("version")
        self.response = response


class Server:
    """One server process's state: its tools, and the version an `initialize` picked."""

    def __init__(self, ctx: ToolContext, *, max_result_bytes: int = MAX_RESULT_BYTES) -> None:
        self.ctx = ctx
        self.tools: tuple[ToolSpec, ...] = enabled_tools(ctx.allow_write)
        self.by_name = {t.name: t for t in self.tools}
        self.max_result_bytes = max_result_bytes
        self.legacy_version: str | None = None

    # ---- Lines and messages -------------------------------------------------------------

    def handle_line(self, line: framing.Line) -> dict[str, Any] | None:
        """The response to one line, or None for a notification, a response or a blank line."""
        if line.oversized:
            return jsonrpc.error_response(
                None, jsonrpc.PARSE_ERROR, f"Parse error: the line is longer than {MAX_LINE_BYTES:,} bytes")
        if not line.data.strip():
            return None
        from agent_audit_kit.scanners._helpers import loads_json

        try:
            obj = loads_json(line.data.decode("utf-8"), "<stdin>")
        except UnicodeDecodeError:
            return jsonrpc.error_response(None, jsonrpc.PARSE_ERROR, "Parse error: not UTF-8")
        except (ValueError, RecursionError, MemoryError):
            return jsonrpc.error_response(None, jsonrpc.PARSE_ERROR, "Parse error: not JSON, or nested too deep")
        if isinstance(obj, list):
            return jsonrpc.error_response(None, jsonrpc.INVALID_REQUEST, "Invalid Request: batches are not supported")
        return self.handle_message(obj)

    def handle_message(self, obj: Any) -> dict[str, Any] | None:
        message = jsonrpc.classify(obj)
        if message.kind == jsonrpc.INVALID:
            raw_id = obj.get("id") if isinstance(obj, dict) else None
            request_id = raw_id if jsonrpc.is_request_id(raw_id) else None
            return jsonrpc.error_response(request_id, jsonrpc.INVALID_REQUEST, f"Invalid Request: {message.problem}")
        if message.kind != jsonrpc.REQUEST:
            # Notifications (initialized, cancelled, ...) need no answer, and this
            # server sends no requests, so a response has nothing to match.
            return None
        assert message.id is not None and message.method is not None
        try:
            result = self._dispatch(message.method, message.params)
        except _VersionError as exc:
            response = dict(exc.response)
            response["id"] = message.id
            return response
        if "error" in result and set(result) == {"error"}:
            err = result["error"]
            return jsonrpc.error_response(message.id, err["code"], err["message"], err.get("data"))
        return {"jsonrpc": jsonrpc.JSONRPC_VERSION, "id": message.id, "result": result}

    # ---- Methods -------------------------------------------------------------------------

    def _dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            return self._initialize(params)
        if method == "server/discover":
            return self._discover(params)
        if method == "ping":
            version = self._version(params, required=False)
            return self._shape({}, version)
        if method == "tools/list":
            return self._tools_list(self._version(params))
        if method == "tools/call":
            return self._tools_call(params, self._version(params))
        return _error(jsonrpc.METHOD_NOT_FOUND, f"Method not found: {method}")

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        asked = params.get("protocolVersion")
        version = asked if isinstance(asked, str) and asked in HANDSHAKE_VERSIONS else LEGACY_DEFAULT
        self.legacy_version = version
        log.info("initialize: %s (asked %r)", version, asked)
        return {
            "protocolVersion": version,
            "capabilities": _CAPABILITIES,
            "serverInfo": dict(_SERVER_INFO),
            "instructions": INSTRUCTIONS,
        }

    def _discover(self, params: dict[str, Any]) -> dict[str, Any]:
        stated = self._stated(params)
        if stated is not None and stated not in SUPPORTED:
            raise _VersionError(_unsupported(stated))
        return {
            "resultType": "complete",
            "supportedVersions": list(SUPPORTED),
            "capabilities": _CAPABILITIES,
            "instructions": INSTRUCTIONS,
            "ttlMs": TTL_MS,
            # The same answer for every caller: the server's own description.
            "cacheScope": "public",
            "_meta": {SERVER_INFO_META_KEY: dict(_SERVER_INFO)},
        }

    @staticmethod
    def _stated(params: dict[str, Any]) -> str | None:
        meta = params.get("_meta")
        if not isinstance(meta, dict) or PROTOCOL_VERSION_META_KEY not in meta:
            return None
        value = meta[PROTOCOL_VERSION_META_KEY]
        return value if isinstance(value, str) else repr(value)

    def _version(self, params: dict[str, Any], *, required: bool = True) -> str:
        """The version a request is answered under (see the module docstring)."""
        stated = self._stated(params)
        if stated is not None:
            if stated not in SUPPORTED:
                raise _VersionError(_unsupported(stated))
            return stated
        if self.legacy_version is not None:
            return self.legacy_version
        if not required:
            return LEGACY_DEFAULT
        raise _VersionError(jsonrpc.error_response(
            None, jsonrpc.INVALID_PARAMS,
            f"Invalid params: params._meta must carry {PROTOCOL_VERSION_META_KEY} (2026-07-28), "
            "or the client must send initialize first",
        ))

    def _shape(self, result: dict[str, Any], version: str) -> dict[str, Any]:
        if era(version) == MODERN:
            result["resultType"] = "complete"
            meta = result.setdefault("_meta", {})
            meta[SERVER_INFO_META_KEY] = dict(_SERVER_INFO)
        return result

    def tool_definition(self, spec: ToolSpec, version: str) -> dict[str, Any]:
        """A tool as `tools/list` shows it under `version`."""
        tool: dict[str, Any] = {"name": spec.name}
        if _shows_output(version):
            tool["title"] = spec.title
        tool["description"] = spec.description
        tool["inputSchema"] = spec.input_schema
        if _shows_output(version):
            tool["outputSchema"] = spec.output_schema
        if version != "2024-11-05":
            tool["annotations"] = dict(spec.annotations)
        return tool

    def _tools_list(self, version: str) -> dict[str, Any]:
        result: dict[str, Any] = {"tools": [self.tool_definition(t, version) for t in self.tools]}
        if era(version) == MODERN:
            result["ttlMs"] = TTL_MS
            result["cacheScope"] = "public"
        return self._shape(result, version)

    def _tools_call(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            return _error(jsonrpc.INVALID_PARAMS, "Invalid params: name must be a string")
        spec = self.by_name.get(name)
        if spec is None:
            return _error(jsonrpc.INVALID_PARAMS, f"Invalid params: unknown tool {name[:120]!r}")
        args = params.get("arguments", {})
        if args is None:
            args = {}
        problems = validate(args, spec.input_schema)
        if problems:
            return self._shape(_tool_error("invalid arguments: " + "; ".join(problems[:10])), version)
        try:
            structured = spec.handler(self.ctx, args)
        except ToolError as exc:
            return self._shape(_tool_error(str(exc)), version)
        except Exception as exc:  # noqa: BLE001 - one tool's failure must not end the session
            log.error("tool %s failed:\n%s", name, traceback.format_exc())
            return self._shape(_tool_error(
                f"internal error ({type(exc).__name__}); details on the server's stderr"), version)
        structured = self._capped(spec, structured)
        text = _compact(structured)
        result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
        if _shows_output(version):
            result["structuredContent"] = structured
        return self._shape(result, version)

    def _capped(self, spec: ToolSpec, structured: dict[str, Any]) -> dict[str, Any]:
        """`structured` cut to `max_result_bytes` of JSON, from the end of its `trim` lists."""
        size = len(_compact(structured).encode("utf-8"))
        if size <= self.max_result_bytes or not spec.trim:
            return structured
        out = dict(structured)
        dropped = 0
        for key in spec.trim:
            items = list(out.get(key) or [])
            costs = [len(_compact(item).encode("utf-8")) + 1 for item in items]
            while items and size > self.max_result_bytes:
                items.pop()
                size -= costs.pop()
                dropped += 1
            out[key] = items
            if size <= self.max_result_bytes:
                break
        out["omitted"] = int(out.get("omitted", 0)) + dropped
        if "shown" in out:
            out["shown"] = len(out.get("findings") or [])
        if "notes" in out and dropped:
            out["notes"] = [*out["notes"], f"{dropped} item(s) left out to keep the result under "
                                           f"{self.max_result_bytes:,} bytes"]
        return out


def _error(code: int, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def _unsupported(stated: str) -> dict[str, Any]:
    return jsonrpc.error_response(
        None, jsonrpc.UNSUPPORTED_PROTOCOL_VERSION, f"Unsupported protocol version: {stated[:64]}",
        {"supported": list(SUPPORTED), "requested": stated[:64]},
    )


def _tool_error(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _read_chunk(stream: IO[bytes]) -> bytes:
    read1 = getattr(stream, "read1", None)
    return read1(CHUNK_BYTES) if read1 is not None else stream.read(CHUNK_BYTES)


def run(server: Server, stdin: IO[bytes], stdout: IO[bytes], *, max_line_bytes: int = MAX_LINE_BYTES) -> int:
    """Read requests from `stdin` until it ends and answer each on `stdout`; 0 at EOF.

    `stdout` carries JSON-RPC alone: while the loop runs, anything printed to
    `sys.stdout` goes to stderr instead.
    """
    import contextlib

    splitter = framing.LineSplitter(max_line_bytes)
    with contextlib.redirect_stdout(sys.stderr):
        while True:
            chunk = _read_chunk(stdin)
            lines = splitter.feed(chunk) if chunk else []
            if not chunk:
                last = splitter.close()
                lines = [last] if last is not None else []
            for line in lines:
                response = server.handle_line(line)
                if response is not None:
                    framing.write_message(stdout, response)
            if not chunk:
                return 0
