"""MCP on the wire: the JSON-RPC, Server-Sent Events and Streamable HTTP pieces
every AAK component that talks to an MCP peer shares. Stdlib only.

- `jsonrpc`: JSON-RPC 2.0 message parsing, classification and validation,
  request-id matching, error builders.
- `sse`: a linear, bounded Server-Sent Events parser (`SseParser`).
- `streamable_http`: what the Streamable HTTP transport adds on top: its header
  names, hop-by-hop filtering, request bodies read by Content-Length or chunked
  with a cap, body kinds, and the 2026-07-28 routing headers checked against
  the body.
- `versions`: the protocol revisions and what each one changes on the wire
  (sessions and the GET stream up to 2025-11-25, per-request envelopes and
  routing headers from 2026-07-28), read so that an unknown revision is judged
  by what it sends rather than refused.

Users: `aak proxy` (`agent_audit_kit/proxy/`). The planned stdio proxy, `aak scan
--live` and `aak mcp serve` build on the same modules, adding newline framing
and process handling here when they need them, so the JSON-RPC and SSE rules
are written once.
"""

from __future__ import annotations
