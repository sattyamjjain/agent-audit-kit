"""What `aak scan --live` may send to an MCP server: a listing, and nothing that runs anything.

Every message a live transport writes passes `checked` on its way out, so a
request outside `ALLOWED_METHODS` (`tools/call`, `resources/read`,
`prompts/get`, or any other) cannot be sent by construction:
it raises `LiveProtocolError` before a byte is written. The only response that
goes out is an error, the `-32601` that refuses a request the server sends.
"""

from __future__ import annotations

from typing import Any

from agent_audit_kit.mcp_wire.jsonrpc import ERROR, NOTIFICATION, REQUEST, classify

#: The methods `--live` sends: the 2026-07-28 probe, the handshake of earlier
#: revisions, and the three lists. No method that calls a tool, reads a resource
#: or gets a prompt is here.
ALLOWED_METHODS: frozenset[str] = frozenset({
    "server/discover",
    "initialize",
    "notifications/initialized",
    "tools/list",
    "prompts/list",
    "resources/list",
})


class LiveProtocolError(RuntimeError):
    """A message `--live` must not send; nothing was sent."""


def checked(message: dict[str, Any]) -> dict[str, Any]:
    """`message`, when it is one `--live` may send.

    Raises:
        LiveProtocolError: a request or notification whose method is not in
            `ALLOWED_METHODS`, a response that is not an error, or anything that
            is not a JSON-RPC message.
    """
    kind = classify(message)
    if kind.kind in (REQUEST, NOTIFICATION):
        if kind.method not in ALLOWED_METHODS:
            raise LiveProtocolError(f"--live never sends {kind.method!r}")
        return message
    if kind.kind == ERROR:
        return message
    raise LiveProtocolError(f"--live sends only list requests and error responses, not a {kind.kind}")
