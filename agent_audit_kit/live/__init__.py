"""`aak scan --live`, `aak pin --live` and `aak verify --live`: list what configured MCP servers offer at run time.

An explicit opt-in (owner decision 2, 2026-12-06): no config-file key turns it
on; a stdio server starts only after a per-server yes (`--yes` for CI), an https
server is contacted without asking, and nothing but listing is ever sent, never
a tool call. Stdlib only.

- `guard`: `ALLOWED_METHODS` and the check every outgoing message passes.
- `inventory`: the servers the configs declare, one `Plan` per launch, the
  refusals, and the environment and headers a server gets.
- `consent`: the per-server question.
- `stdio`, `http`: the two transports, on `agent_audit_kit/mcp_wire/` (JSON-RPC,
  SSE, Streamable HTTP, newline framing, process groups).
- `session`: version negotiation, newest first with the legacy fallback, and
  the paged lists.
- `findings`: the static rules' checks on the live lists.
- `run`: one run, its report and the `live-v1` snapshot; `pins`: `aak pin
  --live` and `aak verify --live`.
"""

from __future__ import annotations
