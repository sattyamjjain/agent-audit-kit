---
date: 2026-12-25
decided_by: Claude (session lead), in the 25 Dec adoption-plan order relayed from Sattyam, on the fix agent's measurement
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 25 Dec adoption-plan fix brief for AAK-TAINT-001, follow-up PR for the TypeScript server gate (ships in the next release only on Sattyam's yes)
---
In the TypeScript and JavaScript pattern arm, `createServer` marks a TypeScript file as an MCP server
only beside one of the JavaScript gate's markers: an import of the SDK's server modules, a registered
tool (`server.tool(`, `server.registerTool(`) or `setRequestHandler(CallToolRequestSchema`.
`McpServer` and `@tool` still mark a file on their own. A file with the JavaScript markers and none
of the old TypeScript words stays out of the pattern arm, as it was: that widening is unmeasured.

Why: `createServer` is also Node's `http`, `net` and `tls` `createServer`. The TypeScript gate had
never been measured (the module said so), and a module comment saying so is not a decision to keep
it. On sixteen vendors' MCP server repositories, 20 files were in scope through `createServer`
alone: 18 test files, a profiling script that is an MCP client, and a CLI's local daemon. None was
a server or a tool handler, and they held all 34 AAK-TAINT-001 and 147 of the 150 AAK-TAINT-003
pattern findings there. The repository's own TypeScript fixtures and cached corpora lost three
findings, none a tool argument reaching a sink.
