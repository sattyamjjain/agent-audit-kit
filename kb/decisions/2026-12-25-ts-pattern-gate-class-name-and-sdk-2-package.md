---
date: 2026-12-25
decided_by: Claude (session lead), in the 25 Dec adoption-plan order relayed from Sattyam, on the fix agent's measurement
recorded_by: sattyamjjain
area: scanners
status: superseded-by 2026-12-25-ts-pattern-gate-sdk-2-packages-are-server-modules.md
source: 25 Dec adoption-plan fix brief for AAK-TAINT-001, follow-up to the TypeScript server-gate PR (ships in the next release only on Sattyam's yes)
---
In the TypeScript and JavaScript pattern arm, an import of SDK 2.x's `@modelcontextprotocol/server`
(its root or a subpath such as `/stdio`) is one of the JavaScript gate's markers, as an import of
1.x's `@modelcontextprotocol/sdk/server/...` is. A sibling package (`server-legacy`,
`server-filesystem`) and the name outside an import (`vi.mock(...)`, a path in a string) are not.
In a TypeScript file the class name marks a server alone only as `McpServer` or `MCPServer`; another
case (`mcpServer`) counts only beside one of those markers, as `createServer` does.

Why: 2.x split the SDK into packages, so a 2.x server that registers its tools on a variable not
named `server`, or handles `'tools/call'` by its method string, met none of the markers and was not
read, and once `createServer` needed a marker, neither was a 2.x low-level server built in a
`createServer` factory. The class name had been matched in any case, so on sixteen vendors'
MCP server repositories 41 files were in scope through a variable or property named `mcpServer`
alone. None registers a tool, and the one finding they held sat in a script that writes a README.
On those repositories the 2.x marker put two files back in scope and no finding; on two more MCP
framework repositories it added one finding, in a script that smoke-tests a build. A tool module
that registers on a server it is handed as `mcpServer` without naming the SDK or `McpServer` is
left to the data-flow arm, and the limitation says so.
