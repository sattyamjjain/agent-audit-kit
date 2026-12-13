---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build Phase 3 design, 6 Dec 2026; `aak mcp serve` in #44, shipped in 0.7.0
---
`aak mcp serve` speaks MCP itself over stdio (stdlib JSON-RPC on `mcp_wire`, an 8 MiB line cap),
supporting the 2026-07-28 revision and older clients. It adds no dependency. It is offline always: no
tool takes a network flag, and nothing in `mcp_server/` imports `live`, `verification`, `llm_scan`,
`pq_probe` or `advisories`, so it never starts a configured server (`tests/test_mcp_server_offline.py`).
Tools are read-only unless the server starts with `--allow-write`, and its fix tool applies safe fixes
only.

Why: the official MCP SDK needs Python 3.10 while AAK supports 3.9, and it brings pydantic, anyio,
starlette, uvicorn and an HTTP client. An assistant calls these tools on its own, so they must not
reach the network or run third-party code.
