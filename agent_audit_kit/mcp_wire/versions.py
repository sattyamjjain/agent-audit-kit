"""MCP protocol revisions, and what each one changes on the wire.

Two eras:

- handshake (2024-11-05 to 2025-11-25): an `initialize` request negotiates the
  version once. On Streamable HTTP (from 2025-03-26) the server may hand out a
  session id header that the client echoes, the client may hold a GET stream open
  for server-sent messages, and it ends the session with DELETE. Later requests
  carry the `MCP-Protocol-Version` header (from 2025-06-18).
- modern (2026-07-28): no `initialize` and no sessions. Every request states its
  version and client capabilities in `params._meta`, clients probe with
  `server/discover`, the GET stream is gone (`subscriptions/listen` is a
  long-lived POST stream instead), and an HTTP request repeats its method in
  `Mcp-Method` and, for the methods that name a tool, prompt or resource, that
  name in `Mcp-Name`.

A peer may speak a revision newer than this table. Code that reads the wire
judges a message by what it carries (a session header, routing headers, a
`_meta` version), never by refusing an unknown version, so the `uses_*`
predicates answer None for one: not known, look at the message.
"""

from __future__ import annotations

from typing import Any

from agent_audit_kit.mcp_wire.jsonrpc import REQUEST, RESULT, Message

HANDSHAKE_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSIONS: tuple[str, ...] = ("2026-07-28",)
KNOWN_VERSIONS: tuple[str, ...] = HANDSHAKE_VERSIONS + MODERN_VERSIONS

# The 2026-07-28 per-request envelope, in `params._meta`.
PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_META_KEY = "io.modelcontextprotocol/clientCapabilities"
CLIENT_INFO_META_KEY = "io.modelcontextprotocol/clientInfo"

HANDSHAKE = "handshake"
MODERN = "modern"
UNKNOWN = "unknown"

# The first revision with Streamable HTTP; 2024-11-05 used the older HTTP+SSE
# transport, whose session lived in the POST endpoint's URL.
_STREAMABLE_HTTP_FROM = "2025-03-26"


def era(version: str | None) -> str:
    """`HANDSHAKE`, `MODERN`, or `UNKNOWN` for a revision not in the table."""
    if version in HANDSHAKE_VERSIONS:
        return HANDSHAKE
    if version in MODERN_VERSIONS:
        return MODERN
    return UNKNOWN


def uses_sessions(version: str | None) -> bool | None:
    """Whether Streamable HTTP under `version` may carry a session id header, a GET
    stream and a DELETE: True from 2025-03-26 to 2025-11-25, False for 2024-11-05
    and 2026-07-28, None for a revision not in the table."""
    kind = era(version)
    if kind == HANDSHAKE:
        return KNOWN_VERSIONS.index(str(version)) >= KNOWN_VERSIONS.index(_STREAMABLE_HTTP_FROM)
    if kind == MODERN:
        return False
    return None


def uses_routing_headers(version: str | None) -> bool | None:
    """Whether an HTTP request under `version` repeats its method in `Mcp-Method`
    (and a name in `Mcp-Name`): True for 2026-07-28, False before, None for a
    revision not in the table."""
    kind = era(version)
    if kind == UNKNOWN:
        return None
    return kind == MODERN


def message_version(message: Message) -> str | None:
    """The protocol revision a message states, if it states one.

    A request states it in `params._meta` (2026-07-28); an `initialize` request
    offers one in `params.protocolVersion`, and an `initialize` result (any
    result carrying a string `protocolVersion`) is the negotiated one.
    """
    if message.kind == REQUEST:
        meta = message.params.get("_meta")
        if isinstance(meta, dict) and isinstance(meta.get(PROTOCOL_VERSION_META_KEY), str):
            return str(meta[PROTOCOL_VERSION_META_KEY])
        offered = message.params.get("protocolVersion")
        if message.method == "initialize" and isinstance(offered, str):
            return offered
        return None
    if message.kind == RESULT:
        result: Any = message.result
        if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
            return str(result["protocolVersion"])
    return None
