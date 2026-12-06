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
- `framing`: stdio's newline-delimited frames, split with a per-line cap.
- `process`: a child started in a process group of its own, its stdout read
  into lines by a thread (or relayed chunk by chunk), its stderr kept in a ring
  buffer (or inherited), and stopped with every process left in its group.

Users: `aak proxy`, HTTP and stdio (`agent_audit_kit/proxy/`), `aak scan
--live` (`agent_audit_kit/live/`) and `aak mcp serve`, so the JSON-RPC, SSE,
framing and process rules are written once.
"""

from __future__ import annotations
