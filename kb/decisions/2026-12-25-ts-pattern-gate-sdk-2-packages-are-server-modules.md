---
date: 2026-12-25
decided_by: Claude (session lead), in the 25 Dec adoption-plan order relayed from Sattyam, on the fix agent's measurement
recorded_by: sattyamjjain
area: scanners
status: accepted
source: lead's review of the SDK 2.x marker change for the TypeScript pattern arm, 25 Dec 2026 (ships in the next release only on Sattyam's yes)
---
In the TypeScript and JavaScript pattern arm, an import of SDK 2.x's server modules is one of the
JavaScript gate's markers, as an import of 1.x's `@modelcontextprotocol/sdk/server/...` is:
`@modelcontextprotocol/server` (its root or a subpath such as `/stdio`), the HTTP middleware
packages `@modelcontextprotocol/node`, `/express`, `/hono` and `/fastify`, and
`@modelcontextprotocol/server-legacy` (its root or a subpath such as `/sse`). Another package
(`server-filesystem`, `client`) and a name outside an import (`vi.mock(...)`, a path in a string, a
key in an object) are not. In a TypeScript file the class name marks a server alone only as
`McpServer` or `MCPServer`; another case (`mcpServer`) counts only beside one of those markers, as
`createServer` does.

Why: 1.x kept its HTTP transport, its Express helpers and its OAuth helpers under `sdk/server/`, so
importing them already marked a 1.x file. 2.x moved them to the middleware packages and kept 1.x's
SSE transport and OAuth helpers in `server-legacy`, and the earlier ruling, which left
`server-legacy` out, would have treated the same file differently on each major version. On
sixteen vendors' MCP server repositories and two MCP framework repositories, 17 files import one of
these packages, and the change puts none of them in scope that was not already, and moves no
finding. The rest of the earlier ruling stands as stated above: the class name had been matched in
any case, so 41 files were in scope through a variable or property named `mcpServer` alone, none
registering a tool; the 2.x server import put two files back in scope on the sixteen repositories
and added one finding on the two framework repositories, a build smoke test that the fixed-command
check now reads as fixed.
