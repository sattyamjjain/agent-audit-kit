---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: completeness build master plan, items R5 and R6
---
One standard-library package, `mcp_wire/`, holds JSON-RPC, SSE, framing, Streamable HTTP and process
code for the proxy, `--live` and `aak mcp serve`. The proxy and `--live` share one poisoning check,
`tool_poisoning.check_server_tools`, extracted with proof that MCPTox's per-item results stayed
identical.

Why: the phase designs had drawn the same wire code three times. One layer means one place to fix a
framing bug, and the shared check means a live listing is judged exactly as a static config is.
